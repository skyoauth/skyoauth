-- The exchange role's privileges: the matrix of Q-roles (ruled by the user,
-- 2026-11-27; docs/proposals/runtime-role-split.md, section 4).
--
-- Run by `migrate` after runtime_privileges.sql, when
-- SKYOAUTH_DATABASE_EXCHANGE_ROLE is set, in one transaction, on every run.
-- The caller has set the transaction-local `skyoauth.exchange_role` and
-- `skyoauth.runtime_role`. The role check of the server's start
-- (`persistence::start_checks`) reads the table below as its expectation.
--
-- Unlike the runtime file, a table with no entry here is one the exchange
-- role holds nothing on. The reads are those the Q-roles matrix expects of
-- the exchange, some before the code that reads them; a later privilege is
-- added by the change that needs it.
--
-- Lock-only `UPDATE (id)`: the finalize transaction locks the rows of its
-- authority and its policy snapshot `FOR SHARE`
-- (`persistence::registry::read_authority`, `resolve_policy_revision`),
-- and PostgreSQL asks `UPDATE` on at least one column of a table for any
-- row lock. `id` is the column granted, and no other: it is immutable on
-- every table listed with it (`skyoauth_reject_immutable_change`, SK001),
-- and every one of those but `policy_revision` also refuses an `UPDATE`
-- that does not advance `revision` by one (`skyoauth_check_revision`,
-- SK001), which the role cannot write; so no `UPDATE` the role can write
-- changes a value. On `policy_revision`, which has no revision,
-- `UPDATE ... SET id = id` succeeds and changes nothing. What the grant
-- adds beyond `FOR SHARE` is `FOR NO KEY UPDATE` and `FOR UPDATE` locks
-- and such no-op updates: they make writers wait, as `FOR SHARE` does,
-- and change no row (the migrations README, "What 0010 adds", grants the
-- same `UPDATE (id)` for the same reason).
-- `policy_revision`: `SELECT` and `INSERT`, for the snapshot the finalize
-- transaction resolves or writes; never its `invalidated_at`.
-- The role check refuses any privilege beyond the table, a `SELECT` too.
-- The runtime role keeps its own `INSERT` on `consumed_assertion` for now:
-- older binaries expect it.

SELECT pg_advisory_xact_lock(8316874656153171048);

DO $grants$
DECLARE
    exchange_role CONSTANT text := current_setting('skyoauth.exchange_role');
    runtime_role CONSTANT text := current_setting('skyoauth.runtime_role');
    schema_name CONSTANT text := current_schema();
    schema_oid CONSTANT oid := to_regnamespace(current_schema());
    expected CONSTANT jsonb := $expected$
{
  "_sqlx_migrations":                 {"select": true,  "insert": false, "delete": false, "update": []},
  "tenant":                           {"select": true,  "insert": false, "delete": false, "update": ["id"]},
  "principal":                        {"select": true,  "insert": false, "delete": false, "update": ["id"]},
  "egress_allowlist_entry":           {"select": true,  "insert": false, "delete": false, "update": []},
  "resource_server":                  {"select": true,  "insert": false, "delete": false, "update": ["id"]},
  "audience_tenant_assignment":       {"select": true,  "insert": false, "delete": false, "update": ["id"]},
  "resource_action":                  {"select": true,  "insert": false, "delete": false, "update": []},
  "trust_keyset":                     {"select": true,  "insert": false, "delete": false, "update": ["id"]},
  "trust_keyset_version":             {"select": true,  "insert": false, "delete": false, "update": ["id"]},
  "trust_source":                     {"select": true,  "insert": false, "delete": false, "update": ["id"]},
  "principal_binding":                {"select": true,  "insert": false, "delete": false, "update": ["id"]},
  "service_identity":                 {"select": true,  "insert": false, "delete": false, "update": ["id"]},
  "service_identity_resource_server": {"select": true,  "insert": false, "delete": false, "update": []},
  "service_grant":                    {"select": true,  "insert": false, "delete": false, "update": ["id"]},
  "service_grant_binding":            {"select": true,  "insert": false, "delete": false, "update": []},
  "service_grant_resource_server":    {"select": true,  "insert": false, "delete": false, "update": []},
  "consumed_assertion":               {"select": false, "insert": true,  "delete": false, "update": []},
  "policy_revision":                  {"select": true,  "insert": true,  "delete": false, "update": ["id"]}
}
$expected$;
    entry_table text;
    entry jsonb;
    updates text;
BEGIN
    IF schema_oid IS NULL THEN
        RAISE EXCEPTION 'exchange grants step: no schema is selected';
    END IF;
    -- Refused before anything is revoked: the runtime role's own grants must
    -- not be replaced by these.
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = exchange_role) THEN
        RAISE EXCEPTION 'SKYOAUTH_DATABASE_EXCHANGE_ROLE names a role that does not exist; create it first (a NOLOGIN group role)';
    END IF;
    IF pg_catalog.pg_has_role(exchange_role::name, runtime_role::name, 'MEMBER')
        OR pg_catalog.pg_has_role(runtime_role::name, exchange_role::name, 'MEMBER')
    THEN
        RAISE EXCEPTION 'SKYOAUTH_DATABASE_EXCHANGE_ROLE and SKYOAUTH_DATABASE_RUNTIME_ROLE name the same role, or one is a member of the other; the exchange role must be separate';
    END IF;
    IF pg_catalog.pg_has_role(exchange_role::name, current_user, 'MEMBER') THEN
        RAISE EXCEPTION 'SKYOAUTH_DATABASE_EXCHANGE_ROLE names the migrate role or a member of it';
    END IF;

    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM %I', schema_name, exchange_role);
    EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM %I', schema_name, exchange_role);
    FOR entry_table, entry IN SELECT * FROM jsonb_each(expected) LOOP
        IF (entry ->> 'select')::boolean THEN
            EXECUTE format('GRANT SELECT ON TABLE %I.%I TO %I', schema_name, entry_table, exchange_role);
        END IF;
        IF (entry ->> 'insert')::boolean THEN
            EXECUTE format('GRANT INSERT ON TABLE %I.%I TO %I', schema_name, entry_table, exchange_role);
        END IF;
        -- Column-level only: never `UPDATE` on a whole table.
        SELECT string_agg(format('%I', listed_columns.name), ', ') INTO updates
            FROM jsonb_array_elements_text(entry -> 'update') AS listed_columns(name);
        IF updates IS NOT NULL THEN
            EXECUTE format('GRANT UPDATE (%s) ON TABLE %I.%I TO %I',
                updates, schema_name, entry_table, exchange_role);
        END IF;
    END LOOP;
    -- The role check asks it of every role, as of the runtime role.
    EXECUTE format('GRANT EXECUTE ON FUNCTION %I.skyoauth_is_signature_algorithm_policy(text) TO %I',
        schema_name, exchange_role);
    IF pg_catalog.has_schema_privilege(current_user, schema_oid, 'USAGE WITH GRANT OPTION') THEN
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', schema_name, exchange_role);
    END IF;
END
$grants$;
