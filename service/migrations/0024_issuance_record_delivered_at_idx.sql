-- Retention of signature issuance records (M2 WP19, part 5d;
-- docs/proposals/issuance-log.md, "Grants and retention"): a record is
-- deleted 30 days after its delivery. The pruning looks every minute on
-- every replica, and the table holds those 30 days, so the look must not
-- read the records that are kept.
CREATE INDEX issuance_record_delivered_at_idx
    ON issuance_record (delivered_at) WHERE delivered_at IS NOT NULL;
