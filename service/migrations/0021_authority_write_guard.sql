-- The writers' side of the exchange's authority locks
-- (`persistence::registry::authority_lock`; the decision record, "Authority
-- locks"). The exchange reads its authority holding the instance key and
-- its tenant's key shared, and locks no row, so every write of a table it
-- reads must hold the key exclusive.
--
-- The keys are the two-integer advisory locks
--   (1397446985, 0)                      the instance key, 0x534B5949, and
--   (1397446996, hashtext(tenant_id))    a tenant's, 0x534B5954.
--
-- Two triggers on each table:
--   * per statement, for the table's owner (or a role with its privileges:
--     manual statements and migrations): takes the instance key, unless the
--     backend holds one of the keys already;
--   * per row, for every role: refuses the write (SK001) unless the backend
--     holds the instance key or the key of the row's tenant exclusive, so an
--     owner that holds a shared key, or another tenant's, is refused too.
--     The trigger's argument is the column that names the tenant; without
--     one the row is the instance's, as is a new tenant's. It takes the key
--     it found for the transaction too, so that releasing a session's lock
--     before the commit does not shorten it.
--
-- On `policy_revision` an insert is not guarded: the exchange inserts its
-- snapshot itself, and a new row changes nothing another exchange read.

CREATE FUNCTION skyoauth_take_authority_key() RETURNS trigger
LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF pg_catalog.pg_has_role(
            (SELECT relowner FROM pg_catalog.pg_class WHERE oid = TG_RELID), 'USAGE')
        AND NOT EXISTS (
            SELECT FROM pg_catalog.pg_locks
            WHERE locktype = 'advisory' AND pid = pg_catalog.pg_backend_pid()
                AND granted AND objsubid = 2
                AND classid IN (1397446985, 1397446996))
    THEN
        PERFORM pg_catalog.pg_advisory_xact_lock(1397446985, 0);
    END IF;
    RETURN NULL;
END
$$;

CREATE FUNCTION skyoauth_require_authority_key() RETURNS trigger
LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    written jsonb;
    tenant text;
BEGIN
    IF TG_OP = 'DELETE' THEN
        written := pg_catalog.to_jsonb(OLD);
    ELSE
        written := pg_catalog.to_jsonb(NEW);
    END IF;
    IF TG_NARGS = 1 THEN
        tenant := written ->> TG_ARGV[0];
    END IF;
    -- The key may be held for the session, which can release it before the
    -- commit: it is taken again for the transaction.
    IF EXISTS (
        SELECT FROM pg_catalog.pg_locks
        WHERE locktype = 'advisory' AND pid = pg_catalog.pg_backend_pid()
            AND granted AND objsubid = 2 AND mode = 'ExclusiveLock'
            AND classid = 1397446985 AND objid = 0)
    THEN
        PERFORM pg_catalog.pg_advisory_xact_lock(1397446985, 0);
    ELSIF EXISTS (
        SELECT FROM pg_catalog.pg_locks
        WHERE locktype = 'advisory' AND pid = pg_catalog.pg_backend_pid()
            AND granted AND objsubid = 2 AND mode = 'ExclusiveLock'
            AND classid = 1397446996
            AND objid = pg_catalog.hashtext(tenant)::oid)
        -- A new tenant has no exchange to hold off by its own key: its
        -- insert is a write of the instance's.
        AND NOT (TG_TABLE_NAME = 'tenant' AND TG_OP = 'INSERT')
    THEN
        PERFORM pg_catalog.pg_advisory_xact_lock(1397446996, pg_catalog.hashtext(tenant));
    ELSE
        RAISE EXCEPTION 'a write of % without its authority lock', TG_TABLE_NAME
            USING ERRCODE = 'SK001';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END
$$;

DO $guards$
DECLARE
    guarded record;
BEGIN
    FOR guarded IN
        SELECT * FROM (VALUES
            ('tenant', 'INSERT OR UPDATE OR DELETE', 'id'),
            ('resource_server', 'INSERT OR UPDATE OR DELETE', NULL),
            ('audience_tenant_assignment', 'INSERT OR UPDATE OR DELETE', 'tenant_id'),
            ('principal', 'INSERT OR UPDATE OR DELETE', 'tenant_id'),
            ('principal_binding', 'INSERT OR UPDATE OR DELETE', 'tenant_id'),
            ('service_grant', 'INSERT OR UPDATE OR DELETE', 'tenant_id'),
            ('service_grant_binding', 'INSERT OR UPDATE OR DELETE', 'tenant_id'),
            ('service_grant_resource_server', 'INSERT OR UPDATE OR DELETE', 'tenant_id'),
            ('service_identity', 'INSERT OR UPDATE OR DELETE', 'tenant_id'),
            ('service_identity_resource_server', 'INSERT OR UPDATE OR DELETE', 'tenant_id'),
            ('trust_keyset', 'INSERT OR UPDATE OR DELETE', 'tenant_id'),
            ('trust_keyset_version', 'INSERT OR UPDATE OR DELETE', 'tenant_id'),
            ('trust_source', 'INSERT OR UPDATE OR DELETE', 'tenant_id'),
            ('policy_revision', 'UPDATE OR DELETE', 'tenant_id')
        ) AS t (name, operations, tenant_column)
    LOOP
        EXECUTE format(
            'CREATE TRIGGER %I BEFORE %s ON %I FOR EACH STATEMENT '
            'EXECUTE FUNCTION skyoauth_take_authority_key()',
            guarded.name || '_authority_key', guarded.operations, guarded.name);
        EXECUTE format(
            'CREATE TRIGGER %I BEFORE %s ON %I FOR EACH ROW '
            'EXECUTE FUNCTION skyoauth_require_authority_key(%s)',
            guarded.name || '_authority_lock', guarded.operations, guarded.name,
            CASE WHEN guarded.tenant_column IS NULL THEN ''
                ELSE quote_literal(guarded.tenant_column) END);
        EXECUTE format('ALTER TABLE %I ENABLE ALWAYS TRIGGER %I',
            guarded.name, guarded.name || '_authority_key');
        EXECUTE format('ALTER TABLE %I ENABLE ALWAYS TRIGGER %I',
            guarded.name, guarded.name || '_authority_lock');
    END LOOP;
END
$guards$;
