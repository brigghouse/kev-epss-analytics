-- Every score used must be strictly earlier than the listing date; EPSS takes KEV
-- membership as an input, so a later score would leak the answer.
select * from {{ ref('fct_kev_cve') }}
where score_date_before >= date_added
   or weekly_snapshot_before >= date_added
   or first_epss_high >= date_added
   or first_percentile_high >= date_added
   or date_diff('day', score_date_before, date_added) > 3
