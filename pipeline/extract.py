"""Reduce the raw downloads to the small extracts the dbt project reads (committed under data/extract/).

- kev.csv           one row per KEV entry
- nvd.csv           publish date, CVSS v3.x base score and CWE for each KEV CVE
- epss_kev.parquet  every weekly EPSS score for the KEV CVEs only
- epss_totals.csv   per weekly snapshot: how many CVEs sit above each threshold (the workload a team would face)
"""
from __future__ import annotations

import csv
import gzip
import json
import pathlib

import duckdb

ROOT = pathlib.Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"
OUT = ROOT / "data" / "extract"


def kev() -> set[str]:
    data = json.loads((RAW / "kev.json").read_text(encoding="utf-8"))
    rows = [
        {
            "cve_id": v["cveID"],
            "vendor": v["vendorProject"],
            "product": v["product"],
            "date_added": v["dateAdded"],
            "ransomware_use": v.get("knownRansomwareCampaignUse", ""),
            "cwes": ";".join(v.get("cwes") or []),
        }
        for v in data["vulnerabilities"]
    ]
    _write_csv(OUT / "kev.csv", rows)
    (OUT / "kev_version.txt").write_text(f"{data['catalogVersion']}\n")
    return {r["cve_id"] for r in rows}


def _cvss(metrics: dict) -> tuple[str, str, str]:
    """Prefer NVD's own (Primary) CVSS v3.1, then v3.0, then any v3 source."""
    for key in ("cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key) or []
        entries = sorted(entries, key=lambda e: e.get("type") != "Primary")
        if entries:
            d = entries[0]["cvssData"]
            return str(d["baseScore"]), d["baseSeverity"], entries[0].get("type", "")
    return "", "", ""


def nvd(cves: set[str]) -> None:
    rows = []
    for cve in sorted(cves):
        f = RAW / "nvd" / f"{cve}.json"
        if not f.exists():
            continue
        j = json.loads(f.read_text(encoding="utf-8"))
        score, severity, source_type = _cvss(j.get("metrics", {}))
        cwes = sorted({d["value"] for w in j.get("weaknesses", []) for d in w["description"] if d["value"].startswith("CWE-")})
        rows.append(
            {
                "cve_id": cve,
                "published": j["published"][:10],
                "cvss3_score": score,
                "cvss3_severity": severity,
                "cvss3_source": source_type,
                "cwes": ";".join(cwes),
            }
        )
    _write_csv(OUT / "nvd.csv", rows)


def epss(cves: set[str]) -> None:
    con = duckdb.connect()
    con.execute("create table kev(cve varchar primary key)")
    con.executemany("insert into kev values (?)", [(c,) for c in sorted(cves)])
    con.execute(
        "create table epss_kev(score_date date, model_version varchar, cve varchar, epss double, percentile double)"
    )
    totals = []
    for f in sorted((RAW / "epss").glob("*.csv.gz")):
        with gzip.open(f, "rt", encoding="utf-8") as fh:
            header = fh.readline()  # "#model_version:v2023.03.01,score_date:2023-04-03T00:00:00+0000"
            body = fh.read()
        meta = dict(part.split(":", 1) for part in header.lstrip("#").strip().split(","))
        day = f.name[:10]
        tmp = OUT.parent / "tmp_snapshot.csv"
        tmp.write_text(body, encoding="utf-8")
        con.execute(f"create or replace temp table snap as select * from read_csv('{tmp}', header=true, columns={{'cve':'VARCHAR','epss':'DOUBLE','percentile':'DOUBLE'}})")
        con.execute(
            "insert into epss_kev select ?::date, ?, s.cve, s.epss, s.percentile from snap s join kev k on k.cve = s.cve",
            [day, meta["model_version"]],
        )
        n, ge01, ge05, top5 = con.execute(
            "select count(*), count(*) filter (epss >= 0.1), count(*) filter (epss >= 0.5), count(*) filter (percentile >= 0.95) from snap"
        ).fetchone()
        totals.append({"score_date": day, "model_version": meta["model_version"], "n_cves": n, "n_epss_ge_0_1": ge01, "n_epss_ge_0_5": ge05, "n_top_5pct": top5})
        tmp.unlink()
    con.execute(f"copy (select * from epss_kev order by score_date, cve) to '{OUT / 'epss_kev.parquet'}' (format parquet, compression zstd)")
    _write_csv(OUT / "epss_totals.csv", totals)


def epss_day_before() -> None:
    """For each KEV entry, its EPSS score in the last daily file before the listing date (1-3 days before).

    No row means EPSS had not scored the CVE yet when CISA listed it.
    """
    con = duckdb.connect()
    con.execute(f"create view kev as select cve_id, cast(date_added as date) as date_added from read_csv('{OUT / 'kev.csv'}', header=true)")
    rows = []
    for f in sorted((RAW / "epss_daily").glob("*.csv.gz")):
        with gzip.open(f, "rt", encoding="utf-8") as fh:
            header = fh.readline()
        meta = dict(part.split(":", 1) for part in header.lstrip("#").strip().split(","))
        rows.append((f.name[:10], meta["model_version"], str(f)))
    con.execute("create table files(score_date date, model_version varchar, path varchar)")
    con.executemany("insert into files values (?, ?, ?)", rows)
    # Pick, per listing date, the latest daily file strictly before it.
    con.execute(
        """create table pick as
        select k.cve_id, k.date_added, max(f.score_date) as score_date
        from kev k join files f on f.score_date < k.date_added and f.score_date >= k.date_added - interval 3 day
        group by all"""
    )
    con.execute("create table out(cve_id varchar, date_added date, score_date date, model_version varchar, epss double, percentile double)")
    for score_date, model_version, path in rows:
        con.execute(
            f"insert into out select s.cve, p.date_added, date '{score_date}', '{model_version}', s.epss, s.percentile "
            f"from read_csv('{path}', skip=1, header=true, columns={{'cve':'VARCHAR','epss':'DOUBLE','percentile':'DOUBLE'}}) s "
            f"join pick p on p.cve_id = s.cve and p.score_date = date '{score_date}'"
        )
    con.execute(f"copy (select * from out order by date_added, cve_id) to '{OUT / 'epss_day_before.csv'}' (header)")
    con.execute(f"copy (select cve_id, date_added, score_date from pick order by date_added, cve_id) to '{OUT / 'epss_day_before_files.csv'}' (header)")


def _write_csv(path: pathlib.Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def main() -> int:
    cves = kev()
    nvd(cves)
    epss(cves)
    epss_day_before()
    print(f"extracted {len(cves)} KEV CVEs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
