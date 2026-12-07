select
    cast(score_date as date) as score_date,
    model_version,
    cve as cve_id,
    epss,
    percentile
from {{ source('extract', 'epss_kev') }}
