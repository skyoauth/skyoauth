-- The audit sink forwarder's cursor and lease (tasks section 13 D6; slice
-- D6b of docs/proposals/audit-sink-forwarder.md, "The cursor, the lease
-- and replicas"): one row that records how far the external audit sink has
-- confirmed the audit chain, under which sink configuration, and which
-- forwarder replica holds the lease to send. The conventions of 0002 to
-- 0011 apply. "(inferred)" marks a choice the proposal does not dictate;
-- README.md "What 0012 adds" has the details.
--
-- The forwarder keeps no second hash chain: acked_hash is the IR-056 hash
-- of the event at acked_sequence, the hash the next event's prev_hash
-- records, so the forwarder can check that the first event it sends links
-- to what the sink last confirmed. config_digest is the sink configuration
-- digest the cursor was last under, NULL until a forwarder first takes the
-- lease.
-- The lease is a time-limited claim (lease_owner, lease_expires_at, the
-- database's now()), never a lock held across network I/O.
--
-- The row is seeded here, at acked_sequence 0 with no hash, no digest and
-- no lease; the runtime role gets no INSERT and no DELETE (runtime-role
-- proposal, section 4), and the guards below refuse DELETE and TRUNCATE
-- to every role whose triggers fire.
CREATE TABLE audit_sink_cursor (
    -- The highest sequence the sink confirmed; 0 before the first batch.
    acked_sequence    bigint NOT NULL CHECK (acked_sequence >= 0),
    -- The IR-056 hash of the event at acked_sequence; NULL at 0.
    acked_hash        bytea CHECK (octet_length(acked_hash) = 32),
    -- The SHA-256 digest of the sink configuration the cursor was last
    -- under; NULL until a forwarder first takes the lease.
    config_digest     bytea CHECK (octet_length(config_digest) = 32),
    -- The SHA-256 digest of that configuration's sink identity (endpoint
    -- and server name, no TLS material): a cursor under another
    -- config_digest and the same identity keeps its position (IR-053).
    sink_identity     bytea CHECK (octet_length(sink_identity) = 32),
    -- A random value per forwarder process (getrandom). Non-empty
    -- (inferred, as the IDs of 0002).
    lease_owner       text COLLATE "C" CHECK (lease_owner <> ''),
    lease_expires_at  timestamptz
        CONSTRAINT audit_sink_cursor_lease_expires_at_range_check
        CHECK (lease_expires_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND lease_expires_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    updated_at        timestamptz NOT NULL
        CONSTRAINT audit_sink_cursor_updated_at_range_check
        CHECK (updated_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND updated_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    one               boolean PRIMARY KEY DEFAULT true CHECK (one),
    CHECK ((acked_sequence = 0) = (acked_hash IS NULL)),
    -- A lease has an owner and an expiry, or neither (inferred): an owner
    -- without an expiry would hold the lease until released.
    CONSTRAINT audit_sink_cursor_lease_check
        CHECK ((lease_owner IS NULL) = (lease_expires_at IS NULL))
);

INSERT INTO audit_sink_cursor (acked_sequence, updated_at) VALUES (0, now());

-- The row is never deleted or truncated. The 0006 guard functions, not
-- skyoauth_reject_mutation() of 0001, whose message calls a table
-- "append-only": the row is updated.
CREATE TRIGGER audit_sink_cursor_no_delete
    BEFORE DELETE ON audit_sink_cursor
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_delete();
ALTER TABLE audit_sink_cursor ENABLE ALWAYS TRIGGER audit_sink_cursor_no_delete;

CREATE TRIGGER audit_sink_cursor_no_truncate
    BEFORE TRUNCATE ON audit_sink_cursor
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_reject_truncate();
ALTER TABLE audit_sink_cursor ENABLE ALWAYS TRIGGER audit_sink_cursor_no_truncate;

-- The monotonic rule. An UPDATE that changes acked_sequence is refused
-- when the new value lies above the audit chain head (the cursor never
-- runs ahead of the chain; a missing head row refuses too), and when it
-- decreases while config_digest stays the same: the one decrease allowed
-- is the reset that comes with a new sink configuration (the handover of
-- the proposal's "Changing the sink", D6d). An UPDATE that leaves
-- acked_sequence as it is (a lease acquire, renewal or release) is not
-- checked and reads no table (inferred). The head is read with a plain
-- SELECT, no row lock, so the forwarder never waits on the chain writers'
-- head lock; under READ COMMITTED a concurrent append that has not
-- committed is not seen, which only makes the check stricter.
--
-- The function reads audit_chain_head, so the table is named with the
-- schema this migration runs in, resolved by current_schema(), and the
-- body is passed as a quoted literal (%L), as in 0002 and 0011. Its
-- search_path is pinned to pg_catalog, pg_temp, as 0011's: it resolves no
-- unqualified table name. It runs with the caller's privileges (SECURITY
-- INVOKER): the runtime role holds SELECT on audit_chain_head.
DO $migration$
DECLARE
    schema_name constant text := current_schema();
BEGIN
    EXECUTE format('CREATE FUNCTION %I() RETURNS trigger
    LANGUAGE plpgsql
    SECURITY INVOKER
    SET search_path = pg_catalog, pg_temp
    AS %L', 'skyoauth_audit_sink_cursor_monotonic',
        replace($body$
BEGIN
    IF NEW.acked_sequence IS DISTINCT FROM OLD.acked_sequence THEN
        IF NOT EXISTS (
            SELECT FROM @schema@.audit_chain_head h WHERE h.sequence >= NEW.acked_sequence
        ) THEN
            RAISE EXCEPTION 'audit sink cursor cannot pass the audit chain head (to %)',
                NEW.acked_sequence
                USING ERRCODE = 'SK001';
        END IF;
        IF NEW.acked_sequence < OLD.acked_sequence
            AND NEW.config_digest IS NOT DISTINCT FROM OLD.config_digest THEN
            RAISE EXCEPTION 'audit sink cursor cannot move back from % to % under the same sink configuration',
                OLD.acked_sequence, NEW.acked_sequence
                USING ERRCODE = 'SK001';
        END IF;
    END IF;
    RETURN NEW;
END;
$body$, '@schema@', quote_ident(schema_name)));
END;
$migration$;

CREATE TRIGGER audit_sink_cursor_monotonic
    BEFORE UPDATE ON audit_sink_cursor
    FOR EACH ROW EXECUTE FUNCTION skyoauth_audit_sink_cursor_monotonic();
ALTER TABLE audit_sink_cursor ENABLE ALWAYS TRIGGER audit_sink_cursor_monotonic;
