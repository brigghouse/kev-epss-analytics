-- KEV entries listed since EPSS v3 (April 2023): share that each prioritisation signal had
-- already flagged the day before CISA listed them, by age of the CVE at listing.
-- A CVE EPSS had not scored yet counts as not flagged: there was nothing to act on.
with f as (
    select * from {{ ref('fct_kev_cve') }} where in_scope
)

select
    coalesce(age_at_listing, 'all') as age_at_listing,
    count(*) as kev_entries,
    avg(case when not scored_before_listing then 1 else 0 end) as share_not_scored_yet,
    avg(case when epss_before >= {{ var('epss_high') }} then 1 else 0 end) as share_epss_high,
    avg(case when percentile_before >= {{ var('percentile_high') }} then 1 else 0 end) as share_percentile_high,
    avg(case when cvss3_score >= 9 then 1 else 0 end) as share_cvss_critical,
    avg(case when cvss3_score >= 7 then 1 else 0 end) as share_cvss_high_or_critical,
    avg(case when epss_before >= {{ var('epss_high') }} or cvss3_score >= 9 then 1 else 0 end) as share_epss_high_or_cvss_critical,
    median(lead_days_epss_high) as median_lead_days_epss_high,
    median(epss_before) as median_epss_before_if_scored
from f
group by rollup (age_at_listing)
order by case coalesce(age_at_listing, 'all') when '0-30 days' then 1 when '31-365 days' then 2 when 'over 1 year' then 3 when 'unknown' then 4 else 5 end
