-- Delivery of signature issuance records (M2 WP19, part 5c;
-- docs/proposals/issuance-log.md, "Delivery and tamper detection"): the
-- sealer takes again, beside the unsealed records, those the sink's cursor
-- passed without delivering them (`delivered_at IS NULL` and
-- `seal_sequence <= audit_sink_cursor.acked_sequence`). In an outage every
-- undelivered record is sealed above the cursor, so the sealer, which looks
-- every second, must find none of them without reading the backlog.
CREATE INDEX issuance_record_undelivered_seal_idx
    ON issuance_record (seal_sequence, id) WHERE delivered_at IS NULL;
