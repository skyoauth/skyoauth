-- The runtime role's privileges: the grants step of `skyoauth-service
-- migrate` (docs/proposals/runtime-role-split.md, R2 and section 4).
--
-- Not a migration: it lives outside `service/migrations/`, which
-- `sqlx::migrate!` reads, and is embedded by `persistence::runtime_privileges`.
-- `migrate` runs it only when SKYOAUTH_DATABASE_MIGRATE_URL is set, after the
-- migrations, in one transaction, on every run, so it converges: a corrected
-- grant reaches an existing database without a new migration. The caller has
-- set the transaction-local `skyoauth.runtime_role` to the runtime group role
-- (SKYOAUTH_DATABASE_RUNTIME_ROLE), and has refused before migrating a role
-- that does not exist, is the migrate role, is a superuser, has CREATEROLE or
-- is a member of the migrate role.
--
-- This file holds steps 1 to 3 of R2. Step 4, the verification, is R8's role
-- check (`persistence::start_checks::check_role`), which the caller runs on
-- the runtime role after this file, in the same transaction, and which rolls
-- the whole step back on any violation. It reads the privilege table below
-- (the `$expected$` literal) as its expectation: this file is the one source
-- of truth for both.
--
-- Every table of the schema must have an entry in the privilege table below:
-- a migration that adds a table adds its entry here, or `migrate` fails. No
-- role gets a sequence grant: the one sequence is an identity column's,
-- which needs none (`service/migrations/README.md`, "IDs"); the REVOKE
-- below covers sequences, and the role check refuses any sequence
-- privilege.

-- Step 1: serialize concurrent grants steps. sqlx releases its own session
-- lock when the migrations end, so two runs could otherwise update the same
-- catalog rows at once ("tuple concurrently updated"). The key is this
-- step's own, independent of sqlx's: the bytes of "skyoauth" as a bigint.
-- Advisory locks are per database.
SELECT pg_advisory_xact_lock(8316874656153171048);

DO $grants$
DECLARE
    runtime_role CONSTANT text := current_setting('skyoauth.runtime_role');
    schema_name CONSTANT text := current_schema();
    schema_oid CONSTANT oid := to_regnamespace(current_schema());
    -- The privileges of section 4, one entry per table of the schema:
    -- `select`, `insert` and `delete` are table-level; `update` lists the
    -- columns granted `UPDATE`, `revision` included where the table has one.
    -- An entry may add `select_columns`, the columns granted `SELECT` on a
    -- table without table-level `select` (the role check refuses any other
    -- column's); no entry uses it yet. Nothing gets TRUNCATE, TRIGGER or
    -- REFERENCES.
    expected CONSTANT jsonb := $expected$
{
  "_sqlx_migrations":                 {"select": true,  "insert": false, "delete": false, "update": []},
  "schema_info":                      {"select": false, "insert": false, "delete": false, "update": []},
  "tenant":                           {"select": true,  "insert": true,  "delete": false, "update": ["name", "status", "revision"]},
  "principal":                        {"select": true,  "insert": true,  "delete": false, "update": ["name", "status", "revision"]},
  "instance_security_policy":         {"select": true,  "insert": true,  "delete": false, "update": ["widening_second_approver", "single_actor_mode", "audit_sink_config_digest", "audit_sink_validated_at", "signature_algorithm_policy", "revision"]},
  "egress_allowlist_entry":           {"select": true,  "insert": true,  "delete": false, "update": ["status", "revision"]},
  "audit_chain_head":                 {"select": true,  "insert": false, "delete": false, "update": ["sequence", "head_hash"]},
  "audit_event":                      {"select": true,  "insert": true,  "delete": false, "update": []},
  "audit_sink_cursor":                {"select": true,  "insert": false, "delete": false, "update": ["acked_sequence", "acked_hash", "config_digest", "sink_identity", "lease_owner", "lease_expires_at", "updated_at"]},
  "resource_server":                  {"select": true,  "insert": true,  "delete": false, "update": ["name", "allowed_profiles", "scopes", "constraint_versions", "status", "revision"]},
  "audience_tenant_assignment":       {"select": true,  "insert": true,  "delete": false, "update": ["allowed_profiles", "allowed_scopes", "constraint_versions", "status", "revision"]},
  "resource_server_checker":          {"select": true,  "insert": true,  "delete": false, "update": ["public_mtls_identity", "key_algorithm", "status", "revision"]},
  "resource_server_checker_tenant":   {"select": true,  "insert": true,  "delete": true,  "update": []},
  "resource_action":                  {"select": true,  "insert": true,  "delete": false, "update": ["required_scopes", "accepted_profiles", "required_resource_dimensions", "live_check_required", "stream_capable", "max_stream_duration_seconds", "max_session_lease_seconds", "status", "revision"]},
  "trust_keyset":                     {"select": true,  "insert": true,  "delete": false, "update": ["name", "status", "revision"]},
  "trust_keyset_version":             {"select": true,  "insert": true,  "delete": false, "update": ["status", "revision"]},
  "trust_source":                     {"select": true,  "insert": true,  "delete": false, "update": ["name", "exact_issuer", "discovery_url", "token_review_endpoint", "ca_bundle_ref", "ca_fingerprint", "reviewer_credential_ref", "review_timeout_ms", "audiences", "algorithms", "proof_bounds", "assertion_profile", "stale_revocation_acknowledged", "replay_mode", "status", "revision"]},
  "principal_binding":                {"select": true,  "insert": true,  "delete": true,  "update": ["name", "profile", "claim_match_policy", "status", "revision"]},
  "service_identity":                 {"select": true,  "insert": true,  "delete": false, "update": ["name", "max_scopes", "max_resource_constraints", "status", "revision"]},
  "service_identity_resource_server": {"select": true,  "insert": true,  "delete": true,  "update": []},
  "service_grant":                    {"select": true,  "insert": true,  "delete": true,  "update": ["name", "scopes", "default_scopes", "resource_constraints", "max_ttl", "valid_until", "status", "activation_state", "revision"]},
  "service_grant_binding":            {"select": true,  "insert": true,  "delete": true,  "update": ["grant_id"]},
  "service_grant_resource_server":    {"select": true,  "insert": true,  "delete": true,  "update": []},
  "admin_identity":                   {"select": true,  "insert": true,  "delete": false, "update": ["status"]},
  "admin_credential":                 {"select": true,  "insert": true,  "delete": false, "update": ["status", "revoked_at"]},
  "admin_role_binding":               {"select": true,  "insert": true,  "delete": false, "update": ["status", "revision"]},
  "recovery_state":                   {"select": true,  "insert": true,  "delete": false, "update": ["recovery_key_algorithm", "recovery_public_key", "recovery_key_epoch", "revision"]},
  "recovery_key_history":             {"select": true,  "insert": true,  "delete": false, "update": []},
  "administrative_operation":         {"select": true,  "insert": true,  "delete": false, "update": ["consumed_at", "revoked_at", "revocation_operation_id", "outcome", "revision"]},
  "consumed_assertion":               {"select": false, "insert": true,  "delete": false, "update": []},
  "issuer_key_version":               {"select": true,  "insert": true,  "delete": false, "update": ["signing_state", "status", "revision"]},
  "application_origin":               {"select": true,  "insert": true,  "delete": false, "update": ["security_status", "security_reason", "security_revision"]},
  "oauth_client":                     {"select": true,  "insert": true,  "delete": false, "update": ["status", "revision"]},
  "oauth_client_resource_server":     {"select": true,  "insert": true,  "delete": false, "update": []},
  "human_access_policy":              {"select": true,  "insert": true,  "delete": false, "update": ["status", "revision"]},
  "human_provider":                   {"select": true,  "insert": true,  "delete": false, "update": ["status", "revision"]},
  "tenant_login_state":               {"select": true,  "insert": false, "delete": false, "update": []},
  "human_authentication":             {"select": true,  "insert": true,  "delete": false, "update": ["revoked_at"]},
  "browser_flow_binding":             {"select": true,  "insert": true,  "delete": false, "update": ["consumed_at"]},
  "oidc_transaction":                 {"select": true,  "insert": true,  "delete": false, "update": ["consumed_at"]},
  "session":                          {"select": true,  "insert": true,  "delete": false, "update": ["last_seen_at", "idle_expires_at", "revoked_at"]},
  "oauth_authorization_request":      {"select": true,  "insert": true,  "delete": false, "update": ["browser_flow_hash", "principal_id", "human_authentication_id", "confirmation_status", "approved_at", "consumed_at"]},
  "oauth_authorization_code":         {"select": true,  "insert": true,  "delete": false, "update": ["consumed_at"]},
  "cli_refresh_family":               {"select": true,  "insert": true,  "delete": false, "update": ["absolute_expires_at", "idle_timeout_seconds", "idle_expires_at", "current_generation", "last_issued_at", "revoked_at"]},
  "cli_refresh_credential":           {"select": true,  "insert": true,  "delete": false, "update": ["consumed_at", "retry_request_id_hash", "retry_payload_hash", "retry_until", "retry_successor_generation", "retry_policy_revision", "encrypted_retry_response", "retry_encryption_key_ref"]},
  "policy_revision":                  {"select": true,  "insert": true,  "delete": false, "update": []},
  "issuance_record":                  {"select": true,  "insert": false, "delete": false, "update": ["seal_sequence", "delivered_at"]}
}
$expected$;
    entry_table text;
    entry jsonb;
    updates text;
    table_list text;
BEGIN
    IF runtime_role IS NULL OR runtime_role = '' THEN
        RAISE EXCEPTION 'grants step: no runtime role was given';
    END IF;

    -- Step 2: a schema is selected, the classification is complete, and
    -- the migrate role owns every table, sequence, function and type of the
    -- schema (or has the privileges of their owner). A non-owner would get only
    -- WARNINGs from GRANT and REVOKE, and `migrate` would succeed with
    -- nothing granted; a migrate role without USAGE on the schema would fail
    -- the REVOKE below with a bare "permission denied for schema" (42501).
    -- `current_schema()` skips the schemas of the search_path on which the
    -- role has no USAGE, so it is null then.
    IF schema_oid IS NULL THEN
        RAISE EXCEPTION 'grants step: no schema is selected: the migrate role % has no USAGE on any schema of its search_path; grant it USAGE and CREATE on the application schema as the schema''s owner (GRANT USAGE, CREATE ON SCHEMA <schema> TO %)',
            format('%I', current_user), format('%I', current_user);
    END IF;
    SELECT string_agg(format('%I', c.relname), ', ' ORDER BY c.relname) INTO table_list
    FROM pg_catalog.pg_class AS c
    WHERE c.relnamespace = schema_oid
      AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
      AND NOT expected ? c.relname;
    IF table_list IS NOT NULL THEN
        RAISE EXCEPTION 'grants step: the grants file classifies no privileges for table(s) % of schema %',
            table_list, format('%I', schema_name);
    END IF;
    SELECT string_agg(format('%I', listed.name), ', ' ORDER BY listed.name) INTO table_list
    FROM jsonb_object_keys(expected) AS listed(name)
    WHERE NOT EXISTS (
        SELECT FROM pg_catalog.pg_class AS c
        WHERE c.relnamespace = schema_oid
          AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND c.relname = listed.name);
    IF table_list IS NOT NULL THEN
        RAISE EXCEPTION 'grants step: the grants file names table(s) % that schema % does not have',
            table_list, format('%I', schema_name);
    END IF;
    SELECT string_agg(owned.name, ', ' ORDER BY owned.name) INTO table_list
    FROM (
        SELECT format('%I', c.relname) AS name, c.relowner AS owner
        FROM pg_catalog.pg_class AS c
        WHERE c.relnamespace = schema_oid
          AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
        UNION ALL
        SELECT format('%I()', p.proname), p.proowner
        FROM pg_catalog.pg_proc AS p
        WHERE p.pronamespace = schema_oid
        UNION ALL
        -- Types the migrations create (domains, enums, ranges, standalone
        -- composites): their owner can ALTER or DROP ... CASCADE them, which
        -- drops the columns that use them. Row types of tables and views
        -- and array types follow their relation or element type.
        SELECT format('type %I', t.typname), t.typowner
        FROM pg_catalog.pg_type AS t
        LEFT JOIN pg_catalog.pg_class AS c ON c.oid = t.typrelid
        WHERE t.typnamespace = schema_oid
          AND (t.typtype IN ('d', 'e', 'r') OR (t.typtype = 'c' AND c.relkind = 'c'))
    ) AS owned
    WHERE NOT pg_catalog.pg_has_role(current_user, owned.owner, 'USAGE');
    IF table_list IS NOT NULL THEN
        RAISE EXCEPTION 'grants step: the migrate role % does not own (and has no privileges of the owner of) % in schema %; run migrate as their owner, or grant their owner''s role to % with INHERIT (GRANT <owner> TO %)',
            format('%I', current_user), table_list, format('%I', schema_name),
            format('%I', current_user), format('%I', current_user);
    END IF;

    -- Step 3: revoke everything from the runtime role and from PUBLIC (a
    -- PUBLIC grant survives a revoke from the role), then grant section 4.
    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM %I, PUBLIC',
        schema_name, runtime_role);
    EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM %I, PUBLIC',
        schema_name, runtime_role);
    FOR entry_table, entry IN SELECT * FROM jsonb_each(expected) LOOP
        IF (entry ->> 'select')::boolean THEN
            EXECUTE format('GRANT SELECT ON TABLE %I.%I TO %I', schema_name, entry_table, runtime_role);
        END IF;
        SELECT string_agg(format('%I', name), ', ') INTO updates
        FROM jsonb_array_elements_text(coalesce(entry -> 'select_columns', '[]'::jsonb))
            AS listed_columns(name);
        IF updates IS NOT NULL THEN
            EXECUTE format('GRANT SELECT (%s) ON TABLE %I.%I TO %I',
                updates, schema_name, entry_table, runtime_role);
        END IF;
        IF (entry ->> 'insert')::boolean THEN
            EXECUTE format('GRANT INSERT ON TABLE %I.%I TO %I', schema_name, entry_table, runtime_role);
        END IF;
        IF (entry ->> 'delete')::boolean THEN
            EXECUTE format('GRANT DELETE ON TABLE %I.%I TO %I', schema_name, entry_table, runtime_role);
        END IF;
        SELECT string_agg(format('%I', name), ', ') INTO updates
        FROM jsonb_array_elements_text(entry -> 'update') AS listed_columns(name);
        IF updates IS NOT NULL THEN
            EXECUTE format('GRANT UPDATE (%s) ON TABLE %I.%I TO %I',
                updates, schema_name, entry_table, runtime_role);
        END IF;
    END LOOP;
    -- The function the `CHECK` on `signature_algorithm_policy` calls: the
    -- role that writes the row needs `EXECUTE`, which it otherwise has only
    -- through PUBLIC's default.
    EXECUTE format('GRANT EXECUTE ON FUNCTION %I.skyoauth_is_signature_algorithm_policy(text) TO %I',
        schema_name, runtime_role);
    -- `USAGE` on the schema: granted only when the migrate role may grant
    -- it, that is when it holds USAGE WITH GRANT OPTION (the schema's
    -- owner, a role with its privileges, or a role granted the option). A
    -- migrate role that only has CREATE and USAGE on the schema (the
    -- README's minimum), or is a member of the owner without inheriting its
    -- privileges, would get only a WARNING from the GRANT; it skips it, and
    -- the runtime role relies on PUBLIC's USAGE, which the role check
    -- requires.
    IF pg_catalog.has_schema_privilege(current_user, schema_oid, 'USAGE WITH GRANT OPTION') THEN
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', schema_name, runtime_role);
    END IF;
END
$grants$;
