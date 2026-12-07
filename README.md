# Did EPSS see it coming? KEV listings vs. EPSS and CVSS, 2023–2026

[![build](https://github.com/brigghouse/kev-epss-analytics/actions/workflows/build.yml/badge.svg)](https://github.com/brigghouse/kev-epss-analytics/actions/workflows/build.yml)

Vulnerability teams prioritise patching with CVSS (how bad it could be) and EPSS (how likely it is to be exploited in the next 30 days). CISA's [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalogue (KEV) records when exploitation was confirmed. This project asks: **the day before CISA listed a CVE, would EPSS or CVSS already have told you to patch it?**

It is a small, tested analytics pipeline: Python extracts from pinned public sources, a [dbt](https://www.getdbt.com/) project on DuckDB, data tests that guard against look-ahead bias, and a CI job that rebuilds everything and fails if any result changes.

![What each signal said the day before listing](results/signal_by_age.png)

## Findings (910 KEV listings, April 2023 – December 2026)

1. **For new vulnerabilities, EPSS is not an early warning.** 56% of listings (512) were CVEs at most 30 days old. The day before CISA listed them, **48% weren't in EPSS at all yet**, and only **4%** scored ≥ 0.1. For these, KEV itself (and vendor advisories) is the signal to act on; there is no earlier score to wait for.
2. **For the backlog, EPSS earns its place.** For CVEs over a year old when listed, EPSS ≥ 0.1 had flagged **47%** beforehand, with a median of **527 days** of warning. That is where EPSS adds what CVSS can't: CVSS ≥ 9 flagged only 33% of these.
3. **CVSS ≥ 9 alone misses most exploited CVEs.** Across all listings it flagged 41%; combining it with EPSS ≥ 0.1 gets to 49%. CVSS ≥ 7 flags 88%, but the threshold is broad, so it buys coverage by flagging a large share of all CVEs (this repo does not measure that share; see Limits).
4. **EPSS ≥ 0.1 is a big list too.** In an average week, 13,000–22,000 CVEs score ≥ 0.1 depending on the model version, against roughly 5 new KEV listings a week. EPSS narrows the field; it doesn't hand you a short list.
5. **Each new EPSS model moves the threshold.** The share of soon-to-be-listed CVEs scoring ≥ 0.1 was 21% under the 2023 model, 34% under the March 2025 model and 17% under the June 2026 model, and the count of CVEs above 0.1 changed with it. A fixed threshold in a patching policy needs re-checking each time EPSS releases a model.

**What this suggests for a patching policy:** treat a KEV listing as "patch now" regardless of score; use EPSS to rank the backlog of older CVEs; use CVSS for impact, not likelihood; and recalibrate EPSS thresholds when the model version changes.

Full tables: [results/REPORT.md](results/REPORT.md).

## How it works

```
pipeline/fetch.py    KEV (pinned commit) + NVD records for each KEV CVE (pinned commit of an NVD mirror)
                     + weekly EPSS snapshots + the daily EPSS file before each listing date  → data/raw/ (not committed, ~1 GB)
pipeline/extract.py  keep only what the models need                                           → data/extract/ (committed, ~2 MB)
dbt build            staging views → fct_kev_cve (one row per KEV entry) → aggregate marts, + data tests
pipeline/report.py   marts → results/summary.json, REPORT.md, chart
```

| Model | What it holds |
|---|---|
| `stg_kev`, `stg_nvd`, `stg_epss_kev`, `stg_epss_day_before`, `stg_epss_totals` | Typed, renamed views over the extracts |
| `fct_kev_cve` | One row per KEV entry: listing date, CVE age, CVSS, the EPSS score from the daily file 1–3 days before listing, and when EPSS first reached 0.1 in the weekly history |
| `agg_signal_before_listing` | Share of listings each signal had flagged beforehand, by CVE age |
| `agg_signal_by_model` | The same, by EPSS model version |
| `agg_workload` | How many CVEs sit above each EPSS rule in an average week |

### Guarding against look-ahead bias

EPSS uses KEV membership as one of its inputs, so a score taken on or after the listing date partly reflects the listing itself. Every score used here comes from a file dated **strictly before** the listing, at most 3 days before. The dbt test [`no_score_from_after_listing`](tests/no_score_from_after_listing.sql) fails the build if any score breaks that rule. A first version of this analysis used weekly snapshots only; it silently dropped the 336 listings made within a week of publication, which are exactly the ones EPSS can't have seen, and made EPSS look better than it is. Switching to the daily file before each listing fixed that.

## Limits

- **KEV is a lower bound on exploitation.** It lists what CISA confirmed, with a US-government focus, on the date CISA got to it. A CVE exploited for months before listing counts the same as one listed on day one.
- **CVSS is today's score, not the score on the listing date.** NVD often scores a CVE after it is published, sometimes after it is listed, so the CVSS shares may be slightly flattering. The NVD record's own (Primary) v3.x score is preferred, then the CNA's.
- **No CVSS workload.** The repo measures how many CVEs EPSS flags each week, but not how many CVEs score CVSS ≥ 7 overall; that needs the full NVD dataset and is the obvious next step.
- **CVE age** uses the NVD publish date. 30 listings came before NVD published the CVE; they are counted in the 0–30 day group.
- The lead-time numbers use weekly snapshots, so they are accurate to about a week.

## Run it

```bash
pip install -r requirements.txt
dbt build --profiles-dir .          # uses the committed extracts in data/extract/
python pipeline/report.py --check   # what CI runs

# To rebuild the extracts from the sources (~1 GB download, a few minutes):
python pipeline/fetch.py && python pipeline/extract.py
```

## Data and licences

- CISA KEV via [cisagov/kev-data](https://github.com/cisagov/kev-data) (CC0-1.0), commit pinned in `pipeline/fetch.py`.
- NVD records via the [fkie-cad/nvd-json-data-feeds](https://github.com/fkie-cad/nvd-json-data-feeds) mirror of the NVD API, commit pinned. NVD data is public domain. This product uses NVD data but is not endorsed or certified by the NVD.
- EPSS scores: Jacobs, Romanosky, et al., *Exploit Prediction Scoring System*, FIRST, [first.org/epss](https://www.first.org/epss/), daily files from Empirical Security. The committed extract holds only the scores for KEV CVEs.
