-- One row per KEV entry: what EPSS and CVSS said about it the day *before* CISA
-- listed it, plus the weekly EPSS history for lead time. EPSS uses KEV membership as an input, so only scores from
-- before the listing date say anything about prediction.
with kev as (
    select * from {{ ref('stg_kev') }}
),

nvd as (
    select * from {{ ref('stg_nvd') }}
),

day_before as (
    select * from {{ ref('stg_epss_day_before') }}
),

before_listing as (
    select e.*
    from {{ ref('stg_epss_kev') }} as e
    inner join kev as k
        on e.cve_id = k.cve_id
        and e.score_date < k.date_added
),

last_before as (
    select
        cve_id,
        max(score_date) as snapshot_before,
        arg_max(epss, score_date) as epss_before,
        arg_max(percentile, score_date) as percentile_before,
        arg_max(model_version, score_date) as epss_model_before,
        count(*) as snapshots_before
    from before_listing
    group by cve_id
),

first_high as (
    select
        cve_id,
        min(score_date) filter (where epss >= {{ var('epss_high') }}) as first_epss_high,
        min(score_date) filter (where percentile >= {{ var('percentile_high') }}) as first_percentile_high
    from before_listing
    group by cve_id
)

select
    k.cve_id,
    k.vendor,
    k.product,
    k.date_added,
    k.used_by_ransomware,
    n.published,
    n.cvss3_score,
    n.cvss3_severity,
    date_diff('day', n.published, k.date_added) as days_published_to_kev,
    case
        when n.published is null then 'unknown'
        when date_diff('day', n.published, k.date_added) <= 30 then '0-30 days'
        when date_diff('day', n.published, k.date_added) <= 365 then '31-365 days'
        else 'over 1 year'
    end as age_at_listing,
    db.date_added is not null as in_scope,
    coalesce(db.scored, false) as scored_before_listing,
    db.score_date as score_date_before,
    db.epss as epss_before,
    db.percentile as percentile_before,
    db.model_version as epss_model_before,
    lb.snapshot_before as weekly_snapshot_before,
    coalesce(lb.snapshots_before, 0) as weekly_snapshots_before,
    fh.first_epss_high,
    date_diff('day', fh.first_epss_high, k.date_added) as lead_days_epss_high,
    fh.first_percentile_high,
    date_diff('day', fh.first_percentile_high, k.date_added) as lead_days_percentile_high
from kev as k
left join day_before as db on k.cve_id = db.cve_id
left join nvd as n on k.cve_id = n.cve_id
left join last_before as lb on k.cve_id = lb.cve_id
left join first_high as fh on k.cve_id = fh.cve_id
