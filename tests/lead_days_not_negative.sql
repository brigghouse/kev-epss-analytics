select * from {{ ref('fct_kev_cve') }}
where lead_days_epss_high < 0 or lead_days_percentile_high < 0
