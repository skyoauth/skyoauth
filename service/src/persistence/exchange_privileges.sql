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
-- added by the change that needs it. `update` is empty everywhere: the
-- exchange takes no row lock (`persistence::registry::authority_lock`).
-- `insert_columns`, where given, grants `INSERT` on those columns only:
-- on `policy_revision`, the columns of the snapshot the finalize
-- transaction writes, so never `invalidated_at`, `created_at` or
-- `human_access_policy_id`; on `issuance_record`, the record's claims, so
-- never `id` (the database's), `seal_sequence` or `delivered_at` (the
-- runtime role's sealer and forwarder, parts 5b and 5c).
-- `select_columns`, where given, grants `SELECT` on those columns only: on
-- `instance_security_policy`, the sink digest the finalize transaction reads
-- before it records an issuance, and nothing else of that row; on
-- `issuance_record`, what the backlog bound reads and `RETURNING id`; on
-- `issuer_key_version`, whether the loaded key may still sign, and neither
-- its public key nor its reference.
-- The role check refuses any privilege beyond the table, a `SELECT` too,
-- and a `SELECT` on any column a `select_columns` does not list.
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
  "tenant":                           {"select": true,  "insert": false, "delete": false, "update": []},
  "principal":                        {"select": true,  "insert": false, "delete": false, "update": []},
  "egress_allowlist_entry":           {"select": true,  "insert": false, "delete": false, "update": []},
  "resource_server":                  {"select": true,  "insert": false, "delete": false, "update": []},
  "audience_tenant_assignment":       {"select": true,  "insert": false, "delete": false, "update": []},
  "resource_action":                  {"select": true,  "insert": false, "delete": false, "update": []},
  "trust_keyset":                     {"select": true,  "insert": false, "delete": false, "update": []},
  "trust_keyset_version":             {"select": true,  "insert": false, "delete": false, "update": []},
  "trust_source":                     {"select": true,  "insert": false, "delete": false, "update": []},
  "principal_binding":                {"select": true,  "insert": false, "delete": false, "update": []},
  "service_identity":                 {"select": true,  "insert": false, "delete": false, "update": []},
  "service_identity_resource_server": {"select": true,  "insert": false, "delete": false, "update": []},
  "service_grant":                    {"select": true,  "insert": false, "delete": false, "update": []},
  "service_grant_binding":            {"select": true,  "insert": false, "delete": false, "update": []},
  "service_grant_resource_server":    {"select": true,  "insert": false, "delete": false, "update": []},
  "consumed_assertion":               {"select": false, "insert": true,  "delete": false, "update": []},
  "issuer_key_version":               {"select": false, "insert": false, "delete": false, "update": [],
    "select_columns": ["kid", "signing_state", "status", "valid_until"]},
  "policy_revision":                  {"select": true,  "insert": false, "delete": false, "update": [],
    "insert_columns": ["id", "tenant_id", "profile", "resource_server_id", "dependency_revisions",
      "selected_binding_id", "grant_id", "effective_scopes", "effective_constraints",
      "snapshot_digest"]},
  "instance_security_policy":         {"select": false, "insert": false, "delete": false, "update": [],
    "select_columns": ["audit_sink_config_digest"]},
  "issuance_record":                  {"select": false, "insert": false, "delete": false, "update": [],
    "insert_columns": ["issued_at", "expires_at", "kid", "jti", "tenant_id", "grant_id", "mode",
      "sub", "act_sub", "audience", "policy_revision_id", "signing_input_sha256", "github_run_id",
      "github_run_attempt"],
    "select_columns": ["id", "issued_at", "delivered_at"]}
}
$expected$;
    entry_table text;
    entry jsonb;
    inserted text;
    selected text;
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
        SELECT string_agg(format('%I', listed_columns.name), ', ') INTO inserted
            FROM jsonb_array_elements_text(entry -> 'insert_columns') AS listed_columns(name);
        IF inserted IS NOT NULL THEN
            EXECUTE format('GRANT INSERT (%s) ON TABLE %I.%I TO %I',
                inserted, schema_name, entry_table, exchange_role);
        END IF;
        SELECT string_agg(format('%I', listed_columns.name), ', ') INTO selected
            FROM jsonb_array_elements_text(entry -> 'select_columns') AS listed_columns(name);
        IF selected IS NOT NULL THEN
            EXECUTE format('GRANT SELECT (%s) ON TABLE %I.%I TO %I',
                selected, schema_name, entry_table, exchange_role);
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
