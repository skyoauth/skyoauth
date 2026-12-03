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
-- Every table of the schema must have an entry in the privilege table below:
-- a migration that adds a table adds its entry here, or `migrate` fails. A
-- migration that adds a sequence adds its grant here too (none exists; the
-- REVOKE below covers sequences, and the verify step expects none).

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
    -- Nothing gets TRUNCATE, TRIGGER or REFERENCES.
    expected CONSTANT jsonb := $expected$
{
  "_sqlx_migrations":                 {"select": true,  "insert": false, "delete": false, "update": []},
  "schema_info":                      {"select": false, "insert": false, "delete": false, "update": []},
  "tenant":                           {"select": true,  "insert": true,  "delete": false, "update": ["name", "status", "revision"]},
  "principal":                        {"select": true,  "insert": true,  "delete": false, "update": ["name", "status", "revision"]},
  "instance_security_policy":         {"select": true,  "insert": true,  "delete": false, "update": ["widening_second_approver", "single_actor_mode", "audit_sink_config_digest", "audit_sink_validated_at", "revision"]},
  "egress_allowlist_entry":           {"select": true,  "insert": true,  "delete": false, "update": ["status", "revision"]},
  "audit_chain_head":                 {"select": true,  "insert": false, "delete": false, "update": ["sequence", "head_hash"]},
  "audit_event":                      {"select": true,  "insert": true,  "delete": false, "update": []},
  "resource_server":                  {"select": true,  "insert": true,  "delete": false, "update": ["name", "allowed_profiles", "scopes", "constraint_versions", "status", "revision"]},
  "audience_tenant_assignment":       {"select": true,  "insert": true,  "delete": false, "update": ["allowed_profiles", "allowed_scopes", "constraint_versions", "status", "revision"]},
  "resource_server_checker":          {"select": true,  "insert": true,  "delete": false, "update": ["public_mtls_identity", "status", "revision"]},
  "resource_server_checker_tenant":   {"select": true,  "insert": true,  "delete": true,  "update": []},
  "resource_action":                  {"select": true,  "insert": true,  "delete": false, "update": ["required_scopes", "accepted_profiles", "required_resource_dimensions", "live_check_required", "status", "revision"]},
  "trust_keyset":                     {"select": true,  "insert": true,  "delete": false, "update": ["name", "status", "revision"]},
  "trust_keyset_version":             {"select": true,  "insert": true,  "delete": false, "update": ["status", "revision"]},
  "trust_source":                     {"select": true,  "insert": true,  "delete": false, "update": ["name", "exact_issuer", "discovery_url", "token_review_endpoint", "ca_bundle_ref", "ca_fingerprint", "reviewer_credential_ref", "review_timeout_ms", "audiences", "algorithms", "proof_bounds", "assertion_profile", "stale_revocation_acknowledged", "replay_mode", "status", "revision"]},
  "principal_binding":                {"select": true,  "insert": true,  "delete": false, "update": ["name", "profile", "claim_match_policy", "status", "revision"]},
  "service_identity":                 {"select": true,  "insert": true,  "delete": false, "update": ["name", "max_scopes", "max_resource_constraints", "status", "revision"]},
  "service_identity_resource_server": {"select": true,  "insert": true,  "delete": true,  "update": []},
  "service_grant":                    {"select": true,  "insert": true,  "delete": true,  "update": ["name", "scopes", "default_scopes", "resource_constraints", "max_ttl", "valid_until", "status", "activation_state", "revision"]},
  "service_grant_binding":            {"select": true,  "insert": true,  "delete": true,  "update": ["grant_id"]},
  "service_grant_resource_server":    {"select": true,  "insert": true,  "delete": true,  "update": []},
  "admin_identity":                   {"select": true,  "insert": true,  "delete": false, "update": ["status"]},
  "admin_credential":                 {"select": true,  "insert": true,  "delete": false, "update": ["status", "revoked_at"]},
  "admin_role_binding":               {"select": true,  "insert": true,  "delete": false, "update": ["status", "revision"]},
  "recovery_state":                   {"select": true,  "insert": true,  "delete": false, "update": ["recovery_public_key", "recovery_key_epoch", "revision"]},
  "administrative_operation":         {"select": true,  "insert": true,  "delete": false, "update": ["consumed_at", "revoked_at", "revocation_operation_id", "outcome", "revision"]},
  "consumed_assertion":               {"select": false, "insert": true,  "delete": false, "update": []}
}
$expected$;
    entry_table text;
    entry jsonb;
    updates text;
    table_list text;
    column_record record;
    table_record record;
    differences text[] := '{}';
    extra_select text[] := '{}';
BEGIN
    IF runtime_role IS NULL OR runtime_role = '' THEN
        RAISE EXCEPTION 'grants step: no runtime role was given';
    END IF;

    -- Step 2: the classification is complete, and the migrate role owns
    -- every table, sequence and function of the schema (or has the
    -- privileges of their owner). A non-owner would get only WARNINGs from
    -- GRANT and REVOKE, and `migrate` would succeed with nothing granted.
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
    ) AS owned
    WHERE NOT pg_catalog.pg_has_role(current_user, owned.owner, 'USAGE');
    IF table_list IS NOT NULL THEN
        RAISE EXCEPTION 'grants step: the migrate role % does not own (and has no privileges of the owner of) % in schema %',
            format('%I', current_user), table_list, format('%I', schema_name);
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
    -- `USAGE` on the schema needs its owner's privileges. A migrate role
    -- that only has CREATE on the schema (the README's minimum) cannot
    -- grant it; the runtime role then relies on PUBLIC's USAGE, which the
    -- verify step below requires.
    IF pg_catalog.pg_has_role(current_user,
        (SELECT nspowner FROM pg_catalog.pg_namespace WHERE oid = schema_oid), 'USAGE') THEN
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', schema_name, runtime_role);
    END IF;

    -- Step 4, limited: compare the runtime role's effective table and column
    -- privileges (inherited and PUBLIC ones included) with the table above,
    -- and roll back on any difference: INSERT, UPDATE and DELETE column by
    -- column must match, SELECT must be held where listed (an extra SELECT
    -- is a WARNING), and TRUNCATE, TRIGGER, REFERENCES and every sequence
    -- privilege must be absent; USAGE on the schema must be held. This is
    -- the part of R8's comparison that needs no server wiring; PR 3 of the
    -- proposal replaces it with R8's full comparison (the role checks and
    -- the warning about other roles that can write the tables).
    IF NOT pg_catalog.has_schema_privilege(runtime_role, schema_oid, 'USAGE') THEN
        differences := differences || format('USAGE on schema %I is not held', schema_name);
    END IF;
    FOR table_record IN
        SELECT c.oid, c.relname FROM pg_catalog.pg_class AS c
        WHERE c.relnamespace = schema_oid AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
        ORDER BY c.relname
    LOOP
        entry := expected -> table_record.relname;
        IF pg_catalog.has_table_privilege(runtime_role, table_record.oid, 'DELETE')
            <> (entry ->> 'delete')::boolean THEN
            differences := differences || format('DELETE on %I', table_record.relname);
        END IF;
        IF pg_catalog.has_table_privilege(runtime_role, table_record.oid, 'TRUNCATE, TRIGGER, REFERENCES') THEN
            differences := differences
                || format('TRUNCATE, TRIGGER or REFERENCES on %I', table_record.relname);
        END IF;
        FOR column_record IN
            SELECT a.attname FROM pg_catalog.pg_attribute AS a
            WHERE a.attrelid = table_record.oid AND a.attnum > 0 AND NOT a.attisdropped
            ORDER BY a.attnum
        LOOP
            IF pg_catalog.has_column_privilege(runtime_role, table_record.oid, column_record.attname, 'INSERT')
                <> (entry ->> 'insert')::boolean THEN
                differences := differences
                    || format('INSERT on %I.%I', table_record.relname, column_record.attname);
            END IF;
            IF pg_catalog.has_column_privilege(runtime_role, table_record.oid, column_record.attname, 'UPDATE')
                <> ((entry -> 'update') ? column_record.attname) THEN
                differences := differences
                    || format('UPDATE on %I.%I', table_record.relname, column_record.attname);
            END IF;
            IF pg_catalog.has_column_privilege(runtime_role, table_record.oid, column_record.attname, 'SELECT') THEN
                IF NOT (entry ->> 'select')::boolean THEN
                    extra_select := extra_select
                        || format('%I.%I', table_record.relname, column_record.attname);
                END IF;
            ELSIF (entry ->> 'select')::boolean THEN
                differences := differences
                    || format('SELECT on %I.%I', table_record.relname, column_record.attname);
            END IF;
            IF pg_catalog.has_column_privilege(runtime_role, table_record.oid, column_record.attname, 'REFERENCES') THEN
                differences := differences
                    || format('REFERENCES on %I.%I', table_record.relname, column_record.attname);
            END IF;
        END LOOP;
    END LOOP;
    FOR table_record IN
        SELECT c.oid, c.relname FROM pg_catalog.pg_class AS c
        WHERE c.relnamespace = schema_oid AND c.relkind = 'S'
        ORDER BY c.relname
    LOOP
        IF pg_catalog.has_sequence_privilege(runtime_role, table_record.oid, 'USAGE, SELECT, UPDATE') THEN
            differences := differences || format('a privilege on sequence %I', table_record.relname);
        END IF;
    END LOOP;
    IF cardinality(extra_select) > 0 THEN
        RAISE WARNING 'grants step: the runtime role % holds SELECT that the grants file does not list, on %',
            format('%I', runtime_role), array_to_string(extra_select, ', ');
    END IF;
    IF cardinality(differences) > 0 THEN
        RAISE EXCEPTION 'grants step: the runtime role''s privileges differ from the grants file after granting (held where not listed, or missing where listed; check other grantors, PUBLIC and the role''s memberships): %',
            array_to_string(differences, '; ');
    END IF;
END
$grants$;
