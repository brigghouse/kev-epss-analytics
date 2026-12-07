select
    cve_id,
    cast(published as date) as published,
    try_cast(nullif(cvss3_score, '') as double) as cvss3_score,
    nullif(cvss3_severity, '') as cvss3_severity,
    nullif(cvss3_source, '') as cvss3_source,
    nullif(cwes, '') as nvd_cwes
from {{ source('extract', 'nvd') }}
