-- The signature issuance record (M2 WP19, part 5a;
-- docs/proposals/issuance-log.md, "The record"): one row for each token the
-- server releases, committed in the token's finalize transaction before the
-- token leaves the server, sealed into the audit chain in batches and
-- delivered to the external sink later. The table, its guards and its
-- grants only: no endpoint inserts a record yet, and the sealing loop, the
-- forwarder's delivery and the pruning are later parts. The conventions of
-- 0002 to 0021 apply. "(inferred)" marks a choice the proposal does not
-- dictate; README.md "What 0022 adds" has the details.
--
-- No foreign keys (inferred): a record outlives what it names (a grant, a
-- key, a policy snapshot), and a foreign key would lock the named rows
-- FOR KEY SHARE on every issuance. The row holds no token, signature,
-- proof or key material.
CREATE TABLE issuance_record (
    -- The database's increasing integer. Its sequence stops at 2^53 - 1,
    -- the largest integer JCS writes exactly, as every integer of a
    -- record's canonical JSON must be.
    id                    bigint GENERATED ALWAYS AS IDENTITY (MAXVALUE 9007199254740991)
        PRIMARY KEY
        CONSTRAINT issuance_record_id_check
        CHECK (id BETWEEN 1 AND 9007199254740991),
    -- The token's iat and exp, in the years 0000 to 9999
    -- (issuance_record_years_check): the record's canonical JSON writes no other, and
    -- a row it cannot write could be neither sealed nor delivered, so never
    -- deleted.
    issued_at             timestamptz NOT NULL
        CONSTRAINT issuance_record_issued_at_range_check
        CHECK (issued_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND issued_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    expires_at            timestamptz NOT NULL
        CONSTRAINT issuance_record_expires_at_range_check
        CHECK (expires_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND expires_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    -- The key that signs, as issuer_key_version.kid.
    kid                   text COLLATE "C" NOT NULL CHECK (kid <> '')
        CONSTRAINT issuance_record_kid_octet_length_check
        CHECK (octet_length(kid) <= 255),
    -- As in the claims.
    jti                   text COLLATE "C" NOT NULL CHECK (jti <> '')
        CONSTRAINT issuance_record_jti_octet_length_check
        CHECK (octet_length(jti) <= 255),
    tenant_id             text COLLATE "C" NOT NULL CHECK (tenant_id <> '')
        CONSTRAINT issuance_record_tenant_id_octet_length_check
        CHECK (octet_length(tenant_id) <= 255),
    grant_id              text COLLATE "C" NOT NULL CHECK (grant_id <> '')
        CONSTRAINT issuance_record_grant_id_octet_length_check
        CHECK (octet_length(grant_id) <= 255),
    mode                  text COLLATE "C" NOT NULL
        CHECK (mode IN ('direct', 'delegation')),
    sub                   text COLLATE "C" NOT NULL CHECK (sub <> '')
        CONSTRAINT issuance_record_sub_octet_length_check
        CHECK (octet_length(sub) <= 255),
    -- act.sub; NULL for a direct token.
    act_sub               text COLLATE "C" CHECK (act_sub <> '')
        CONSTRAINT issuance_record_act_sub_octet_length_check
        CHECK (octet_length(act_sub) <= 255),
    -- As resource_server.audience.
    audience              text COLLATE "C" NOT NULL CHECK (audience <> '')
        CONSTRAINT issuance_record_audience_octet_length_check
        CHECK (octet_length(audience) <= 2048),
    policy_revision_id    text COLLATE "C" NOT NULL CHECK (policy_revision_id <> '')
        CONSTRAINT issuance_record_policy_revision_id_octet_length_check
        CHECK (octet_length(policy_revision_id) <= 255),
    -- SHA-256 of the JWS signing input.
    signing_input_sha256  bytea NOT NULL
        CONSTRAINT issuance_record_signing_input_sha256_octet_length_check
        CHECK (octet_length(signing_input_sha256) = 32),
    -- The verified run and attempt of a GitHub exchange, or both NULL.
    github_run_id         bigint
        CONSTRAINT issuance_record_github_run_id_check
        CHECK (github_run_id BETWEEN 1 AND 9007199254740991),
    github_run_attempt    bigint
        CONSTRAINT issuance_record_github_run_attempt_check
        CHECK (github_run_attempt BETWEEN 1 AND 9007199254740991),
    -- The sequence of the issuance_record.seal audit event that sealed the
    -- row; NULL until then.
    seal_sequence         bigint
        CONSTRAINT issuance_record_seal_sequence_check
        CHECK (seal_sequence BETWEEN 1 AND 9007199254740991),
    -- When the sink's receipt of the row was recorded, by the database's
    -- clock; NULL until then.
    delivered_at          timestamptz
        CONSTRAINT issuance_record_delivered_at_range_check
        CHECK (delivered_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND delivered_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    CONSTRAINT issuance_record_validity_check CHECK (expires_at > issued_at),
    -- Year 0000 is 1 BC. One constraint over both columns: a check of one
    -- timestamp column alone is its _range_check.
    CONSTRAINT issuance_record_years_check
        CHECK (issued_at >= timestamptz '0001-01-01 00:00:00+00 BC'
            AND issued_at < timestamptz '10000-01-01 00:00:00+00'
            AND expires_at >= timestamptz '0001-01-01 00:00:00+00 BC'
            AND expires_at < timestamptz '10000-01-01 00:00:00+00'),
    -- A delegation names its actor, a direct token none (inferred: the
    -- signer writes act in a delegation only).
    CONSTRAINT issuance_record_act_sub_mode_check
        CHECK ((mode = 'delegation') = (act_sub IS NOT NULL)),
    CONSTRAINT issuance_record_github_run_check
        CHECK ((github_run_id IS NULL) = (github_run_attempt IS NULL)),
    -- Only a sealed row is delivered.
    CONSTRAINT issuance_record_delivered_sealed_check
        CHECK (delivered_at IS NULL OR seal_sequence IS NOT NULL)
)
-- Every row is inserted, updated twice (sealed, delivered) and deleted 30
-- days later, so the table churns: vacuum and analyze it after about 1% of
-- its rows changed, not the default 20% (inferred). The insert threshold
-- has the inserted rows' pages marked all-visible early, which keeps the
-- index-only reads of the bound cheap.
WITH (
    autovacuum_vacuum_scale_factor = 0.01,
    autovacuum_vacuum_threshold = 1000,
    autovacuum_vacuum_insert_scale_factor = 0.01,
    autovacuum_vacuum_insert_threshold = 1000,
    autovacuum_analyze_scale_factor = 0.01,
    autovacuum_analyze_threshold = 1000
);

-- The backlog bound of the finalize transaction: the smallest and largest
-- id, and the smallest issued_at, of the undelivered rows.
CREATE INDEX issuance_record_undelivered_id_idx
    ON issuance_record (id) WHERE delivered_at IS NULL;
CREATE INDEX issuance_record_undelivered_issued_at_idx
    ON issuance_record (issued_at) WHERE delivered_at IS NULL;
-- The sealer's next batch, in id order.
CREATE INDEX issuance_record_unsealed_id_idx
    ON issuance_record (id) WHERE seal_sequence IS NULL;
-- The rows of one seal event: the forwarder's batch and its delivery.
CREATE INDEX issuance_record_seal_sequence_idx
    ON issuance_record (seal_sequence);

-- The record's own columns are fixed at insert.
CREATE TRIGGER issuance_record_immutable
    BEFORE UPDATE ON issuance_record
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_immutable_change(
        'id', 'issued_at', 'expires_at', 'kid', 'jti', 'tenant_id', 'grant_id', 'mode',
        'sub', 'act_sub', 'audience', 'policy_revision_id', 'signing_input_sha256',
        'github_run_id', 'github_run_attempt');
ALTER TABLE issuance_record ENABLE ALWAYS TRIGGER issuance_record_immutable;

-- The life of a row (SK001 for every refusal):
--
--   * an INSERT sets neither seal_sequence nor delivered_at, its issued_at
--     is within 300 seconds of the inserting transaction's now() (inferred:
--     the server's clock and the database's may differ by that much), and
--     its expires_at at most 300 seconds after issued_at, a public access
--     token's longest life;
--   * an UPDATE changes no column but seal_sequence and delivered_at (also
--     one added later: the row is compared whole);
--   * seal_sequence is set from NULL only to the sequence of an
--     issuance_record.seal audit event inserted in the current transaction;
--   * a set seal_sequence is cleared, or moved to another seal event of the
--     current transaction, only while delivered_at is NULL and only when the
--     old value is at or below audit_sink_cursor.acked_sequence (the reseal
--     at a sink change, part 5c);
--   * delivered_at is set once, only on a sealed row whose seal_sequence the
--     same UPDATE leaves as it is; the database stamps it with its own
--     clock_timestamp(), whatever value the writer gave; it never changes
--     again.
--
-- "Inserted in the current transaction" is read from the event row's xmin,
-- a 32-bit transaction ID, against the current top-level transaction's
-- 64-bit ID (pg_current_xact_id(); its subtransactions' IDs all come
-- after it). An xmin that lies before the top-level ID, in the circular
-- order of 32-bit IDs, is another transaction's: refused. Any other is
-- widened to the 64-bit ID at or after the top-level one, and the event is
-- this transaction's only when pg_xact_status() calls that ID 'in progress':
-- it does so for the current transaction's own IDs, a released or still
-- open savepoint's included, and among the IDs of visible rows for no
-- other, since a row another transaction inserted is visible only once
-- that transaction committed. An ID past the last one assigned, which
-- pg_xact_status() refuses with 22023, is not this transaction's either
-- (the block that catches it is a subtransaction for each sealed row, one
-- that writes nothing and takes no transaction ID). An event a
-- rolled-back savepoint inserted is gone and refuses. Nothing
-- here depends on a snapshot, so it holds under any isolation level. What
-- the raw xmin cannot tell: an event at least 2^31 transactions old whose
-- frozen xmin repeats the low 32 bits of a running transaction's ID would
-- count as that transaction's (README.md "What 0022 adds").
--
-- The function reads audit_event and audit_sink_cursor, so the tables are
-- named with the schema this migration runs in, resolved by
-- current_schema(), the body passed as a quoted literal (%L), and its
-- search_path pinned to pg_catalog, pg_temp, as 0012's. It runs with the
-- caller's privileges (SECURITY INVOKER): the runtime role holds SELECT on
-- both tables. An INSERT reads no table, so the exchange role needs
-- neither.
DO $migration$
DECLARE
    schema_name constant text := current_schema();
BEGIN
    EXECUTE format('CREATE FUNCTION %I() RETURNS trigger
    LANGUAGE plpgsql
    SECURITY INVOKER
    SET search_path = pg_catalog, pg_temp
    AS %L', 'skyoauth_issuance_record_transition',
        replace($body$
DECLARE
    event_xmin xid;
    top xid8;
    ahead numeric;
    status text;
    acked bigint;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.seal_sequence IS NOT NULL OR NEW.delivered_at IS NOT NULL THEN
            RAISE EXCEPTION 'issuance_record: a record is inserted unsealed and undelivered'
                USING ERRCODE = 'SK001';
        END IF;
        IF NEW.issued_at < pg_catalog.now() - interval '300 seconds'
            OR NEW.issued_at > pg_catalog.now() + interval '300 seconds' THEN
            RAISE EXCEPTION 'issuance_record.issued_at: not within 300 seconds of the database''s time'
                USING ERRCODE = 'SK001';
        END IF;
        IF NEW.expires_at > NEW.issued_at + interval '300 seconds' THEN
            RAISE EXCEPTION 'issuance_record.expires_at: more than 300 seconds after issued_at'
                USING ERRCODE = 'SK001';
        END IF;
        RETURN NEW;
    END IF;

    IF (to_jsonb(NEW) - 'seal_sequence' - 'delivered_at')
        IS DISTINCT FROM (to_jsonb(OLD) - 'seal_sequence' - 'delivered_at') THEN
        RAISE EXCEPTION 'issuance_record: only seal_sequence and delivered_at change'
            USING ERRCODE = 'SK001';
    END IF;

    IF OLD.delivered_at IS NOT NULL THEN
        IF NEW.delivered_at IS DISTINCT FROM OLD.delivered_at THEN
            RAISE EXCEPTION 'issuance_record.delivered_at: never changes once set'
                USING ERRCODE = 'SK001';
        END IF;
    ELSIF NEW.delivered_at IS NOT NULL THEN
        IF OLD.seal_sequence IS NULL
            OR NEW.seal_sequence IS DISTINCT FROM OLD.seal_sequence THEN
            RAISE EXCEPTION 'issuance_record.delivered_at: set only on a sealed record, which stays sealed'
                USING ERRCODE = 'SK001';
        END IF;
        NEW.delivered_at := pg_catalog.clock_timestamp();
    END IF;

    IF NEW.seal_sequence IS DISTINCT FROM OLD.seal_sequence THEN
        IF OLD.seal_sequence IS NOT NULL THEN
            IF OLD.delivered_at IS NOT NULL THEN
                RAISE EXCEPTION 'issuance_record.seal_sequence: never changes once delivered'
                    USING ERRCODE = 'SK001';
            END IF;
            SELECT c.acked_sequence INTO acked FROM @schema@.audit_sink_cursor c;
            IF (OLD.seal_sequence <= acked) IS NOT TRUE THEN
                RAISE EXCEPTION 'issuance_record.seal_sequence: % changes only once the sink cursor has passed it',
                    OLD.seal_sequence
                    USING ERRCODE = 'SK001';
            END IF;
        END IF;
        IF NEW.seal_sequence IS NOT NULL THEN
            SELECT e.xmin INTO event_xmin FROM @schema@.audit_event e
            WHERE e.sequence = NEW.seal_sequence AND e.action = 'issuance_record.seal';
            IF NOT FOUND THEN
                RAISE EXCEPTION 'issuance_record.seal_sequence: no issuance_record.seal event at %',
                    NEW.seal_sequence
                    USING ERRCODE = 'SK001';
            END IF;
            top := pg_catalog.pg_current_xact_id();
            ahead := ((event_xmin::text::numeric - top::text::numeric % 4294967296)
                % 4294967296 + 4294967296) % 4294967296;
            status := NULL;
            IF ahead < 2147483648 THEN
                BEGIN
                    status := pg_catalog.pg_xact_status(
                        (top::text::numeric + ahead)::text::xid8);
                EXCEPTION WHEN invalid_parameter_value THEN
                    status := NULL;
                END;
            END IF;
            IF status IS DISTINCT FROM 'in progress' THEN
                RAISE EXCEPTION 'issuance_record.seal_sequence: the seal event at % is not of this transaction',
                    NEW.seal_sequence
                    USING ERRCODE = 'SK001';
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END;
$body$, '@schema@', quote_ident(schema_name)));
END;
$migration$;

CREATE TRIGGER issuance_record_transition
    BEFORE INSERT OR UPDATE ON issuance_record
    FOR EACH ROW EXECUTE FUNCTION skyoauth_issuance_record_transition();
ALTER TABLE issuance_record ENABLE ALWAYS TRIGGER issuance_record_transition;

-- A record is deleted only 30 days of 24 hours after its delivery, by the
-- deleting transaction's now() (as consumed_assertion's retention, 0006): an
-- undelivered row is never removed. The pruning writer, and the runtime
-- role's DELETE, come with part 5d.
CREATE FUNCTION skyoauth_issuance_record_delete_after_delivery() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
BEGIN
    IF (OLD.delivered_at < now() - interval '720 hours') IS NOT TRUE THEN
        RAISE EXCEPTION 'issuance_record: a record is deleted only 30 days after its delivery'
            USING ERRCODE = 'SK001';
    END IF;
    RETURN OLD;
END;
$$;

CREATE TRIGGER issuance_record_delete_after_delivery
    BEFORE DELETE ON issuance_record
    FOR EACH ROW EXECUTE FUNCTION skyoauth_issuance_record_delete_after_delivery();
ALTER TABLE issuance_record ENABLE ALWAYS TRIGGER issuance_record_delete_after_delivery;

CREATE TRIGGER issuance_record_no_truncate
    BEFORE TRUNCATE ON issuance_record
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_reject_truncate();
ALTER TABLE issuance_record ENABLE ALWAYS TRIGGER issuance_record_no_truncate;
