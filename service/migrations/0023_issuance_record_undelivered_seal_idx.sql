-- Delivery of signature issuance records (M2 WP19, part 5c;
-- docs/proposals/issuance-log.md, "Delivery and tamper detection"): the
-- sealer takes again, beside the unsealed records, those the sink's cursor
-- passed without delivering them (`delivered_at IS NULL` and
-- `seal_sequence <= audit_sink_cursor.acked_sequence`). It looks every
-- second, so the look must read neither the delivered history nor, in an
-- outage, the backlog sealed above the cursor. One column only: with `id`
-- added, the planner prefers the full `seal_sequence` index of 0022.
CREATE INDEX issuance_record_undelivered_seal_idx
    ON issuance_record (seal_sequence) WHERE delivered_at IS NULL;
