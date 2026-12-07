-- Same question split by the EPSS model version that produced the pre-listing score.
select
    epss_model_before,
    count(*) as kev_entries,
    avg(case when epss_before >= {{ var('epss_high') }} then 1 else 0 end) as share_epss_high,
    avg(case when percentile_before >= {{ var('percentile_high') }} then 1 else 0 end) as share_percentile_high,
    avg(case when cvss3_score >= 9 then 1 else 0 end) as share_cvss_critical,
    min(date_added) as first_listing,
    max(date_added) as last_listing
from {{ ref('fct_kev_cve') }}
where in_scope and scored_before_listing
group by epss_model_before
order by first_listing
