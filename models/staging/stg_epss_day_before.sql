select
    f.cve_id,
    cast(f.date_added as date) as date_added,
    cast(f.score_date as date) as score_date,
    e.model_version,
    e.epss,
    e.percentile,
    e.cve_id is not null as scored
from {{ source('extract', 'epss_day_before_files') }} as f
left join {{ source('extract', 'epss_day_before') }} as e
    on f.cve_id = e.cve_id and cast(f.date_added as date) = cast(e.date_added as date)
