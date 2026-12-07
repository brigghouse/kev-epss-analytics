select
    cve_id,
    vendor,
    product,
    cast(date_added as date) as date_added,
    ransomware_use = 'Known' as used_by_ransomware,
    nullif(cwes, '') as kev_cwes
from {{ source('extract', 'kev') }}
