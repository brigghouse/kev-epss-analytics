"""Download the raw sources into data/raw/. Re-running skips files already present.

- CISA KEV catalogue, pinned to a commit of github.com/cisagov/kev-data (CC0-1.0).
- NVD records for every KEV CVE, pinned to a commit of github.com/fkie-cad/nvd-json-data-feeds
  (a mirror of the NVD API; NVD data is public domain).
- EPSS daily scores (FIRST / Empirical Security), one snapshot per week, every Monday.

Nothing downloaded here is committed; pipeline/extract.py writes the small extracts that are.
"""
from __future__ import annotations

import datetime as dt
import json
import pathlib
from concurrent.futures import ThreadPoolExecutor
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"
KEV_COMMIT = "3e9ea62d609114762f7e6d3d210bfb89eb8bac66"
NVD_COMMIT = "20812b43ac092b2b9d3db6889c611eab846f370c"
KEV_URL = f"https://raw.githubusercontent.com/cisagov/kev-data/{KEV_COMMIT}/known_exploited_vulnerabilities.json"
NVD_URL = "https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/{commit}/{year}/{folder}/{cve}.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-{date}.csv.gz"
# EPSS v3 went live on 2023-03-07; the first Monday after it is the first snapshot used.
EPSS_FIRST = dt.date(2023, 4, 3)
EPSS_LAST = dt.date(2026, 11, 30)


def get(url: str, dest: pathlib.Path, tries: int = 4) -> bool:
    if dest.exists() and dest.stat().st_size > 0:
        return True
    dest.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(url, timeout=60) as r:  # noqa: S310 - fixed https sources
                dest.write_bytes(r.read())
            return True
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return False
            time.sleep(5 * (attempt + 1))
        except Exception:  # transient network errors
            time.sleep(5 * (attempt + 1))
    return False


def nvd_path(cve: str) -> str:
    year = cve.split("-")[1]
    folder = cve[:-2] + "xx"
    return NVD_URL.format(commit=NVD_COMMIT, year=f"CVE-{year}", folder=folder, cve=cve)


def day_before(listed: dt.date) -> bool:
    for back in (1, 2, 3):
        d = (listed - dt.timedelta(days=back)).isoformat()
        if get(EPSS_URL.format(date=d), RAW / "epss_daily" / f"{d}.csv.gz"):
            return True
    return False


def main() -> int:
    kev_file = RAW / "kev.json"
    if not get(KEV_URL, kev_file):
        raise SystemExit("could not download KEV")
    kev = json.loads(kev_file.read_text(encoding="utf-8"))
    cves = [v["cveID"] for v in kev["vulnerabilities"]]
    days = []
    day = EPSS_FIRST
    while day <= EPSS_LAST:
        days.append(day.isoformat())
        day += dt.timedelta(days=7)
    with ThreadPoolExecutor(max_workers=12) as pool:
        nvd_ok = list(pool.map(lambda c: get(nvd_path(c), RAW / "nvd" / f"{c}.json"), cves))
        epss_ok = list(pool.map(lambda d: get(EPSS_URL.format(date=d), RAW / "epss" / f"{d}.csv.gz"), days))
        # The day before each listing, so zero-days published days before listing are scored too.
        # If EPSS skipped that day, step back one more day (up to 3).
        listed = sorted({dt.date.fromisoformat(v["dateAdded"]) for v in kev["vulnerabilities"]})
        listed = [d for d in listed if d > EPSS_FIRST]
        pool_ok = list(pool.map(day_before, listed))
    missing = [c for c, ok in zip(cves, nvd_ok) if not ok]
    gaps = [d for d, ok in zip(days, epss_ok) if not ok] + [f"day before {d}" for d, ok in zip(listed, pool_ok) if not ok]
    (RAW / "nvd-missing.txt").write_text("\n".join(missing) + "\n")
    (RAW / "epss-missing.txt").write_text("\n".join(gaps) + "\n")
    print(f"KEV {kev['catalogVersion']}: {kev['count']} CVEs; NVD missing {len(missing)}; EPSS weeks missing {len(gaps)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
