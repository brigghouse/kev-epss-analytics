select
    cast(score_date as date) as score_date,
    model_version,
    n_cves,
    n_epss_ge_0_1,
    n_epss_ge_0_5,
    n_top_5pct
from {{ source('extract', 'epss_totals') }}
