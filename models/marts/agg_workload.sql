-- The cost side: how many CVEs a team would have to treat as urgent each week
-- under each EPSS rule, averaged per EPSS model version.
select
    model_version,
    count(*) as weekly_snapshots,
    min(score_date) as first_snapshot,
    max(score_date) as last_snapshot,
    round(avg(n_cves)) as avg_cves_scored,
    round(avg(n_epss_ge_0_1)) as avg_cves_epss_high,
    round(avg(n_epss_ge_0_5)) as avg_cves_epss_ge_0_5,
    round(avg(n_top_5pct)) as avg_cves_top_5pct
from {{ ref('stg_epss_totals') }}
group by model_version
order by first_snapshot
