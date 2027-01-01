# Proposal: separate migrate and runtime database roles (T10.1 follow-up)

Status: Ruled (the user, 2026-11-27, relayed by the lead): R3, R4a's
refusal, R6, R7a and Q-roles as recommended, with R8. PRs 1, 2a, 2b, 3, 4
and 5 of the rollout (section 6) are implemented.
Drafted as a plan, revised 2026-11-26 after review. As drafted, this
text changed no code, no migration, no contract and no test, added no
dependency and served no endpoint; what PR 1 implemented, and where it
differs from the plan, is under "PR 1 as implemented", "PR 2b as built",
"PR 3 as implemented", "PR 4 as built" and "PR 5 as implemented" in section 6.
Each choice is labelled
**lead pick** (an implementation choice open to ordinary review) or, where
it was an open user question (it changes a deployment contract or a
ruling), **ruled by the user, 2026-11-27, as recommended**; the list is
under "Decisions requested". The review ran the proposal on a non-superuser
migrate role on PostgreSQL 15.20, 16.15 and 17.12: R1, R7, R9, R10 and F5
held, and its findings are applied below. This text's own claims were
checked by reading the SQL and the code; its author ran nothing against
PostgreSQL (see "Not verified"). Line numbers refer to this branch, `main`
at `1c467e9` merged.

T10.1 owns "a runtime database role that does not own the tables, separate
from the migration role (today one `SKYOAUTH_DATABASE_URL` serves both),
which is what makes the append-only triggers more than a tripwire"
([tasks](../skyoauth-tasks.md), T10.1). The migrations README says the same
under "Limits" (`service/migrations/README.md:2548-2556`): the guard triggers
are a tripwire, the table owner or a superuser can disable or drop them, and
"the real control is a runtime role that does not own the tables, together
with the pinned `search_path` of the guard functions".

## Today

- **One variable, read by `migrate` only.** `SKYOAUTH_DATABASE_URL`
  (`service/src/persistence/config.rs:8`) is read by
  `DatabaseConfig::from_env` (:279-326), and only `migrate` calls it
  (`service/src/main.rs:78-90`). The server opens no database connection:
  `serve()` binds `SKYOAUTH_ADDR` and serves `app()` (`main.rs:66-74`), which
  has `/healthz` only (`service/src/lib.rs:31-32`); the root `README.md`
  says "The server does not need a database yet". `AdminState` holds a pool
  (`service/src/admin_http/mod.rs:264-271`), but nothing serves the admin
  router before the rustls acceptor (S6, since folded into S7b, which built it). So "one URL serves both" is true
  of the deployment contract, not yet of a running server, and the split
  can land before the first slice that gives `serve()` a pool.
- **No grants.** No migration of `0001` to `0012` issues a `GRANT` or a
  `REVOKE`, and none creates a `SECURITY DEFINER` function. Every table,
  `_sqlx_migrations` included, is owned by the role that ran `migrate`. The
  README prescribes grants in prose ("What 0004 adds" :796-801, "What 0005
  adds" :1032-1038 and :1141-1154, :1284, "What 0010 adds" :2277-2304,
  "What 0011 adds" :2475-2490, "Follow-ups" :2668-2698), and the `0005`,
  `0010` and `0011` texts say their grants take effect once the migrate and
  runtime roles split.
- **No sequences.** IDs are random text (`service/src/ids.rs`); no table
  has a `serial` or identity column, so the runtime role needs no sequence
  privilege today.

## 1. The two roles

- **R1 (lead pick).** Two roles. The **migrate role** runs `migrate` and is
  the owner of every table and function, as today (root `README.md`: "the
  migration role must own it, or at least have `CREATE` on the `public`
  schema"); no separate `NOLOGIN` owner role. The **runtime role** owns
  nothing and holds exactly the privileges of section 4. It is a `NOLOGIN`
  group role that receives the grants; the server logs in as a member of it
  (`GRANT <runtime role> TO <login role>`), so a credential rotates by
  adding a new member without rerunning `migrate`. The login role must
  inherit the group's privileges (the `INHERIT` attribute, and on
  PostgreSQL 16 or later a membership granted `WITH INHERIT TRUE`): R8
  requires the privileges of section 4 of the role the queries run as
  (`current_user`), so a non-inheriting login is refused as lacking them.
  A non-inheriting login whose sessions start as the runtime role (a
  stored `ALTER ROLE <login> SET role = '<runtime role>'`) passes, and is
  equivalent for security: R8 checks the login's _R_, which contains the
  runtime role, and finds the privileges on the runtime role.
- **R2 (lead pick): the grants step.** The grants live in one embedded SQL
  file that is not a migration (sketched as
  `service/src/persistence/runtime_privileges.sql`, outside
  `service/migrations/`, which `sqlx::migrate!` reads). `migrate` applies
  it after the migrations, in one transaction, re-applied on every run so
  it converges: a corrected grant reaches an existing database without a
  new migration, and the migrations stay free of deployment role names. In
  that transaction, in order:
  1. `pg_advisory_xact_lock` on a dedicated key. sqlx releases its own session
     lock (`pg_advisory_lock`, key derived from the database name;
     sqlx-postgres 0.9.1 `src/migrate.rs:189-213`) when `run_direct` returns,
     so without it concurrent runs fail with `tuple concurrently updated`
     (`XX000`; the review saw about 24 of 60 runs per cluster). A dedicated
     key keeps the step independent of sqlx's private key derivation; a run
     that migrates while another grants converges on its own grants step.
  2. Check that the migrate role owns every table, sequence, function and
     type (domain, enum, range, standalone composite) of the schema (or is
     a member of their owner). A non-owner with some
     privilege gets only `WARNING`s from `GRANT` and `REVOKE`, and `migrate`
     would exit successfully with nothing granted.
  3. `REVOKE ALL` on `ALL TABLES IN SCHEMA` and `ALL SEQUENCES IN SCHEMA`
     from the runtime role and from `PUBLIC` (a `PUBLIC` grant survives a
     revoke from the role), then the grants of section 4 and `USAGE` on the
     schema. Every name is quoted with `format('%I', …)`; the schema is
     `current_schema()`.
  4. Verify the result with R8's role check for the runtime role, in the
     same transaction, and roll back on any refusal. Warn when another
     role holds `INSERT`, `UPDATE` or `DELETE` on the schema's tables: a
     renamed runtime role keeps its stale grants, which only the operator
     removes (`REVOKE` or `DROP ROLE`). Implemented by PR 3
     (`check_role`; see "PR 3 as implemented").

  Rejected: `GRANT`s inside the migrations to a fixed role name (a
  cluster-wide name hard-coded into checksummed files, a role that must
  exist at migrate time, and from the first tagged release a new migration
  for every privilege change).

## 2. Configuration

R3, R6 and R8 depend on each other and were for the user to decide
together: with R8 refusing an owner and no R6 opt-out, R3's single-URL
fallback leaves a server that refuses to start once R8 is wired. The user
ruled them together, as recommended (2026-11-27, relayed by the lead).

- **R3 (ruled by the user, 2026-11-27, as recommended): the variables.** Recommendation:
  - `SKYOAUTH_DATABASE_URL` keeps its name and becomes the runtime URL: the
    server, and the later bootstrap and recovery subcommands, use it.
  - `SKYOAUTH_DATABASE_MIGRATE_URL` (new) is read by `migrate` only.
  - `SKYOAUTH_DATABASE_RUNTIME_ROLE` (new) is read by `migrate` only, names
    the group role of R1, and is **required** whenever the migrate URL is
    set, with no default: with a default name, instance A's server could
    write instance B's database in the same cluster (reproduced in review).
  - Precedence: `migrate` uses `SKYOAUTH_DATABASE_MIGRATE_URL` when it is
    set and nonempty, and then applies the grants. When it is unset,
    `migrate` falls back to `SKYOAUTH_DATABASE_URL`, applies no grants and
    logs a WARN that the deployment has one role and the guards are a
    tripwire only. Today's documented command keeps working (but see the
    dependency above).
  - With the migrate URL set, `migrate` refuses before migrating when the
    runtime role does not exist, is the migrate role, or fails R8's role
    checks (superuser, `CREATEROLE`, membership in the migrate role).
- **R4 (lead pick): TLS, errors and `Debug`.** Both URLs go through the same
  `DatabaseConfig::from_lookup` path, with the variable name passed in
  instead of the constant at `config.rs:284`. Each gets the strict default
  on its own (`verify-full` for a remote host without `sslmode`, `PGSSLMODE`
  ignored, a WARN for a weaker explicit mode; `config.rs:485`); nothing
  written in one URL is inherited by the other. `ConfigError`'s messages
  hard-code `SKYOAUTH_DATABASE_URL` today (`config.rs:130-170`); they name
  the variable actually read, and still repeat nothing from the URL.
  `Debug` (`config.rs:345-358`) gains a `purpose` field (`migrate` or
  `runtime`) and still omits the password and the URL. The pool variables
  keep their meaning; `migrate` already runs on one dedicated connection
  (`service/src/persistence/mod.rs:94-104`).
- **R4a: the ambient `PG*` variables.** sqlx reads `PGHOSTADDR`,
  `PGPASSWORD`, `PGUSER`, `PGSSLROOTCERT`, `PGSSLCERT`, `PGSSLKEY`,
  `PGOPTIONS` and `PGAPPNAME` (with `PGHOST`, `PGPORT`, `PGDATABASE`) for
  any setting a URL omits (`config.rs:86-89`), so they apply to both
  URLs. One `PGHOSTADDR` redirects both, and it decides the "remote" TLS
  judgement of both (`from_lookup` falls back to it, `config.rs:279-326`).
  Lead pick: T10.1's "documented as still read" covers the two-URL case in
  the root README. Ruled by the user, 2026-11-27, as recommended (it amends
  T10.1's accepted behaviour): refuse `PGHOSTADDR` when both URLs are set.
  `migrate` refuses it (PR 1). The server does not (PR 5, after review):
  it reads only the runtime URL, so in the server's process one
  `PGHOSTADDR` can redirect only that connection, and the refusal would
  protect nothing.
- **R5 (lead pick): same-role detection is by privilege, not by URL.** Two
  URLs can name different login roles that share ownership through
  membership, and one role can be reached through two URLs, so comparing
  user names proves nothing. The server checks its own privileges in the
  database at start (R8) and refuses an owner. `migrate`'s refusals of R3
  catch the same mistake from the other side.
- **R6 (ruled by the user, 2026-11-27, as recommended): a development opt-out.** Whether the server
  may start as the owner, for local development, behind an explicit
  variable. The config has no development mode to key it on (the server's
  one variable today is `SKYOAUTH_ADDR`, `main.rs:68`). Recommendation: no
  opt-out. If convenience is wanted: the owner role only, never a
  superuser or `CREATEROLE` role, behind an explicitly insecure name (for
  example `SKYOAUTH_INSECURE_ALLOW_OWNER_ROLE=true`), with a WARN at every
  start, and never for the schema check.

## 3. Deployment, and what the server checks at start

- **R7 (no change; lead pick on the shape).** `migrate` stays an explicit
  step and the server never migrates on start; that is already the rule
  (`persistence/mod.rs:6-7`, `main.rs:76-77`) and this proposal does not
  reopen it. Deployments run it as an operator step or a pre-deploy job with
  the migrate URL, before the server rollout. The migrate URL must be a
  direct connection (the session advisory lock, `persistence/mod.rs:27-33`);
  the runtime URL may go through a pooler such as PgBouncer in transaction
  mode, since R8's probes and every write run inside transactions, provided
  the pooler tracks protocol-level named prepared statements (see the
  pooler paragraph under "PR 5 as implemented" below). The
  server's environment should not carry the migrate URL: the server logs a
  WARN when `SKYOAUTH_DATABASE_MIGRATE_URL` is set in its environment.
- **R7a (ruled by the user, 2026-11-27, as recommended): PostgreSQL 15 as the minimum.** R8 needs
  `has_parameter_privilege` (15 or later) and would refuse every default
  PostgreSQL 14 deployment, where `PUBLIC` has `CREATE` on `public`. The
  service states no minimum today (only the tests do, root
  `README.md:114`). Recommendation: 15.
- **R8 (lead pick; ruled by the user with R3 and R6, 2026-11-27, as recommended): the start checks.** Once, before serving, on one
  runtime connection, the server runs two checks and refuses to start on
  either failure, with a message that names the step to run or the
  privilege to remove:
  - **Schema.** The applied rows of `_sqlx_migrations` against the embedded
    `MIGRATOR`: an embedded version not applied or not successful, a
    checksum mismatch, or an applied version the binary does not know is a
    refusal, the same three conditions `migrate` refuses
    (`persistence/mod.rs:9-15`). Needs `SELECT` on `_sqlx_migrations`.
  - **Role.** Let _R_ be the login role and every role it is a member of
    (`pg_has_role(…, 'MEMBER')`, which also counts a membership without
    `INHERIT` that `SET ROLE` can still use). A refusal when any role in _R_
    is a superuser, has `CREATEROLE` (on 15 it can grant itself membership in
    the owner role), owns any table, sequence, function or type of the
    schema (PR 3 counts types: an owner of a domain can `DROP DOMAIN …
    CASCADE`, dropping every column of that type), owns
    the database (`pg_database.datdba`), or is a member of
    `pg_execute_server_program` or `pg_write_server_files` (and, on
    PostgreSQL 17 or later, `pg_maintain`); when the login has
    `CREATE` on the schema or `TRUNCATE`, `TRIGGER` or `REFERENCES` on any
    table (and, on 17 or later, `MAINTAIN`, which lets it `VACUUM`,
    `ANALYZE`, `REINDEX`, `CLUSTER`, `REFRESH MATERIALIZED VIEW` and `LOCK
    TABLE`; `has_table_privilege(…, 'MAINTAIN')` is an error before 17, so
    the check asks only then); when, column by column
    (`has_column_privilege`, since `has_table_privilege` is false when only
    column grants exist), it holds an `INSERT`, `UPDATE` or `DELETE` that section 4 does not list, or lacks one
    that it lists; when a `PUBLIC` grant gives it any of those; when any role
    in _R_ owns objects or holds privileges in another database of the cluster
    (`pg_shdepend` rows with another `dbid`); or when it may set
    `session_replication_role`, which turns off the foreign keys:
    `has_parameter_privilege` and a `SET LOCAL session_replication_role =
    replica` probe in a transaction that is rolled back. The probe runs as
    the connection's role only: `migrate` checks the runtime role, a
    `NOLOGIN` group role, from the migrate role's session, where it cannot
    be probed, so there `has_parameter_privilege` alone speaks for it. An
    extra `SELECT` is a WARN only. As implemented (PR 3), the grants file's
    own verify block is removed: `migrate` runs this role check
    (`check_role`) on the runtime role inside the grants transaction, as
    R2 step 4, and commits only when it passes; see "PR 3 as
    implemented" for what it adds to this text.

  The checks land as a library function (PR 3) and are wired by the
  first slice that gives `serve()` a pool (PR 5; see "PR 5 as
  implemented").

## 4. Runtime-role privileges

From the migrations and the code that writes each table. "Writers" are the
only callers in a normal build; "tests only" marks registry writers that
are `#[cfg_attr(not(feature = "test-support"), expect(dead_code))]`, whose
production callers are later slices. Every `UPDATE` column list includes
`revision` where the table has one. Every table gets `SELECT` except
`consumed_assertion` and `schema_info`. No table gets `TRUNCATE`, `TRIGGER`
or `REFERENCES` (foreign key checks run as the table owner, README
:1032-1034).

| Table                              | INSERT | UPDATE (columns)                                                                                                                    | DELETE | Writers (code)                                                                                                                     |
| ---------------------------------- | ------ | ----------------------------------------------------------------------------------------------------------------------------------- | ------ | ---------------------------------------------------------------------------------------------------------------------------------- |
| `_sqlx_migrations`                 | no     | none                                                                                                                                | no     | `migrate` only (migrate role); `SELECT` for R8                                                                                     |
| `schema_info`                      | no     | none                                                                                                                                | no     | none (no code reads it); no `SELECT` either                                                                                        |
| `tenant`                           | yes    | `name`, `status`                                                                                                                    | no     | `admin::workload` (`tenant.rs:43`, `:106-108`); locks `FOR SHARE` (`admin/workload.rs:284`), `FOR KEY SHARE` (`events.rs:521`)     |
| `principal`                        | yes    | `name`, `status`                                                                                                                    | no     | `admin::workload` (`tenant.rs:135`, `:202-204`)                                                                                    |
| `instance_security_policy`         | yes    | `widening_second_approver`; with the S8 mirror also `single_actor_mode`, `audit_sink_config_digest`, `audit_sink_validated_at` (F2) | no     | bootstrap (`bootstrap.rs:268`, lock `FOR UPDATE` :259); the toggle (`operation.rs:383-391`); locks `FOR SHARE`/`FOR NO KEY UPDATE` |
| `egress_allowlist_entry`           | yes    | `status`                                                                                                                            | no     | `admin::egress` (`instance.rs:107`, `:143-145`); locked `FOR SHARE` by `trust::source` (`source.rs:472`) and the `0011` guard (F1) |
| `audit_chain_head`                 | no     | `sequence`, `head_hash`                                                                                                             | no     | `registry::events` only (`events.rs:529` `FOR UPDATE`, `:542`)                                                                     |
| `audit_event`                      | yes    | **none**                                                                                                                            | **no** | `registry::events` only (`events.rs:536`); the `0005` guards read `id`, `tenant_id`; `verify_audit_chain` reads all (`:768`)       |
| `audit_sink_cursor`                | no     | `acked_sequence`, `acked_hash`, `config_digest`, `sink_identity`, `lease_owner`, `lease_expires_at`, `updated_at`                                     | no     | `audit_sink` forwarder only (D6b: `cursor.rs` acquire, advance, release); one row seeded by `0012`; guards `_no_delete`, `_no_truncate` and the monotonic `BEFORE UPDATE` trigger, which reads `audit_chain_head` (`SELECT`, no lock) |
| `resource_server`                  | yes    | `name`, `allowed_profiles`, `scopes`, `constraint_versions`, `status`                                                               | no     | `admin::workload` (`audience.rs:52`, `:106-108`; `admin/workload.rs:323`)                                                          |
| `audience_tenant_assignment`       | yes    | `allowed_profiles`, `allowed_scopes`, `constraint_versions`, `status`                                                               | no     | `admin::workload` (`audience.rs:129`, `:195-197`; `admin/workload.rs:327`); locked by the `0010` guard (F1)                        |
| `resource_server_checker`          | yes    | `public_mtls_identity`, `key_algorithm`, `status`                                                                                   | no     | `admin::workload` (`audience.rs:217`, `:268-270`, `:299`, `:333`)                                                                  |
| `resource_server_checker_tenant`   | yes    | none                                                                                                                                | yes    | `admin::workload` (`audience.rs:303`, `:339`)                                                                                      |
| `resource_action`                  | yes    | `required_scopes`, `accepted_profiles`, `required_resource_dimensions`, `live_check_required`, `stream_capable`, `max_stream_duration_seconds`, `max_session_lease_seconds`, `status`                             | no     | `admin::workload` (`audience.rs:361`, `:417-420`)                                                                                  |
| `trust_keyset`                     | yes    | `name`, `status`                                                                                                                    | no     | tests only (`trust.rs:48`, `:105`); locked `FOR NO KEY UPDATE` by `trust::keyset` (`keyset.rs:479`)                                |
| `trust_keyset_version`             | yes    | `status`                                                                                                                            | no     | `trust::keyset` only (`trust.rs:154`, `:316-318`)                                                                                  |
| `trust_source`                     | yes    | the 15 mutable columns of `trust.rs:443-449`, `name` to `status`                                                                    | no     | `trust::source` only (`trust.rs:356`, `:443-449`; lock `source.rs:463`)                                                            |
| `principal_binding`                | yes    | `name`, `profile`, `claim_match_policy`, `status`                                                                                   | yes    | `admin::workload` (S3c-1: create, update, disable and delete; the `0006` guard allows a delete of a disabled binding only, and the writer refuses a referenced one) |
| `service_identity`                 | yes    | `name`, `max_scopes`, `max_resource_constraints`, `status`                                                                          | no     | `admin::workload` (S3b: `create_service_principal`, `update_service_identity`, `disable_service_identity`; `grant.rs:282`, `:353-355`; list bumps `:76-125`)|
| `service_identity_resource_server` | yes    | none                                                                                                                                | yes    | `admin::workload` (S3b: `create_service_principal`, `add_`/`remove_service_identity_resource_server`; `grant.rs:286`, `list_add!`/`list_remove!`)|
| `service_grant`                    | yes    | `name`, `scopes`, `default_scopes`, `resource_constraints`, `max_ttl`, `valid_until`, `status`, `activation_state`                  | yes    | `admin::workload` (S3b: create, update, disable and delete; the `0006` guard allows a delete of a disabled, non-impersonation grant only, and the `0017` foreign key none of a grant a policy snapshot names); the `0004` check locks it, the `0009` guard reads `id`, `mode`, `xmin`                    |
| `service_grant_binding`            | yes    | lock-only `grant_id` (F5)                                                                                                           | yes    | `admin::workload` (S3b: `create_service_grant` inserts, `delete_service_grant` deletes, `grant.rs:485`); later list changes are S3c|
| `service_grant_resource_server`    | yes    | none                                                                                                                                | yes    | `admin::workload` (S3b: `create_service_grant` inserts, `delete_service_grant` deletes, `grant.rs:489`); later list changes are S3c|
| `admin_identity`                   | yes    | `status`                                                                                                                            | no     | bootstrap, recovery (`operator.rs:633`); `disable_admin_identity` (`:670`)                                                         |
| `admin_credential`                 | yes    | `status`, `revoked_at`                                                                                                              | no     | bootstrap, recovery (`operator.rs:691`, `recovery.rs:613`); `revoke_admin_credential` (`operator.rs:735`)                          |
| `admin_role_binding`               | yes    | `status`                                                                                                                            | no     | bootstrap (`operator.rs:761`); update tests only (`:602`, `:802`); locked `FOR SHARE` (`operation.rs:401`)                         |
| `recovery_state`                   | yes    | `recovery_key_algorithm`, `recovery_public_key`, `recovery_key_epoch` (the algorithm added by T13.11 PR 2)                          | no     | bootstrap (`bootstrap.rs:271`), restore (`recovery.rs:619`)                                                                        |
| `recovery_key_history`             | yes    | none (T13.11 PR 2; append-only)                                                                                                     | no     | bootstrap (epoch 1) and restore (each rotation), in the transaction that writes `recovery_state`; read by the issue and the restore |
| `administrative_operation`         | yes    | `consumed_at`, `revoked_at`, `revocation_operation_id`, `outcome`                                                                   | no     | `registry::operation` (`operation.rs:301`, `:362`, `:366`), recovery (`recovery.rs:570`, `:580`, `:626`)                           |
| `consumed_assertion`               | yes    | **none**                                                                                                                            | no     | `registry::assertion` only (`assertion.rs:147`, `:223`), no conflict target, so `INSERT` alone (README :1034-1039); no `SELECT`    |
| `issuer_key_version`               | yes    | `signing_state`, `status`, `revision`                                                                                               | no     | `admin::issuer_key` (added by `0013`, its rules by `0019`; enroll, promote, retire, disable)                                       |
| `application_origin`               | yes    | `security_status`, `security_reason`, `security_revision`                                                                           | no     | tests only (`persistence::human`, added by `0014`)                                                                                 |
| `oauth_client`                     | yes    | `status`                                                                                                                            | no     | tests only (`persistence::human`)                                                                                                  |
| `oauth_client_resource_server`     | yes    | none                                                                                                                                | no     | tests only (`persistence::human`: `create_oauth_client`)                                                                           |
| `human_access_policy`              | yes    | `status`                                                                                                                            | no     | tests only (`persistence::human`)                                                                                                  |
| `human_provider`                   | yes    | `status`                                                                                                                            | no     | tests only (`persistence::human`)                                                                                                  |
| `tenant_login_state`               | **no** | **none**                                                                                                                            | no     | none yet (the provider transition, T13.9, brings its grants); read by the live authentication read                                 |
| `human_authentication`             | yes    | `revoked_at`                                                                                                                        | no     | tests only (`persistence::human`)                                                                                                  |
| `browser_flow_binding`             | yes    | `consumed_at`                                                                                                                       | no     | tests only (`persistence::human`, added by `0015`)                                                                                 |
| `oidc_transaction`                 | yes    | `consumed_at`                                                                                                                       | no     | tests only (`persistence::human`)                                                                                                  |
| `session`                          | yes    | `last_seen_at`, `idle_expires_at`, `revoked_at`                                                                                     | no     | tests only (`persistence::human`)                                                                                                  |
| `oauth_authorization_request`      | yes    | `browser_flow_hash`, `principal_id`, `human_authentication_id`, `confirmation_status`, `approved_at`, `consumed_at`                 | no     | tests only (`persistence::human`, added by `0016`)                                                                                 |
| `oauth_authorization_code`         | yes    | `consumed_at`                                                                                                                       | no     | tests only (`persistence::human`)                                                                                                  |
| `cli_refresh_family`               | yes    | `absolute_expires_at`, `idle_timeout_seconds`, `idle_expires_at`, `current_generation`, `last_issued_at`, `revoked_at`              | no     | tests only (`persistence::human`); locked `FOR UPDATE` by the rotation                                                             |
| `cli_refresh_credential`           | yes    | `consumed_at`, the five `retry_` receipt columns, `encrypted_retry_response`, `retry_encryption_key_ref`                            | no     | tests only (`persistence::human`); locked `FOR UPDATE` by the rotation                                                             |
| `policy_revision`                  | yes    | none (no writer yet; the invalidation that sets `invalidated_at` once brings its grant)                                             | no     | none yet (added by `0017`; the issuance adapter writes or resolves it in its finalize transaction)                                 |
| `issuance_record`                  | **no** | `seal_sequence`, `delivered_at` (the sealer and the forwarder; a trigger of `0022` rules both)                                      | yes    | the [issuance log](issuance-log.md)'s sealer, forwarder and pruning (added by `0022`; the exchange role inserts, and nothing calls its writer yet; `0022` allows a delete only 30 days after `delivered_at`) |

**Must not hold.** `UPDATE`, `DELETE` or `TRUNCATE` on `audit_event`;
`INSERT`, `DELETE` or `TRUNCATE` on `audit_chain_head` and on
`audit_sink_cursor` (D6b; its one row is seeded by `0012`); `UPDATE` on
`consumed_assertion`; `DELETE` on any table that the `0001`, `0002` and
`0006` guards keep undeletable (every table above marked "no" except
`_sqlx_migrations`, `consumed_assertion` and `principal_binding`, whose
`0006` guards allow a delete under a condition; `service_grant` is granted
`DELETE` since S3b and `principal_binding` since S3c-1; F6); `UPDATE` on any column the `0002` to `0004` immutability guards
protect, except the lock-only grant of F5. The guards refuse most of these
anyway (`SK001`); the privileges make the refusal a `42501` that does not
depend on the triggers being enabled.

**Findings: where the code needs more, or the README promises more.**

- **F1. The lock-only column grants close nothing with one runtime role.**
  The README prescribes `UPDATE (id)` on `audience_tenant_assignment`
  (:2286-2301) and `egress_allowlist_entry` (:2478-2485), and
  `UPDATE (instance_id)` on `instance_security_policy` (:1148-1154), so that
  a list-row writer, a destination writer or a policy-row locker can lock
  but not change the row, and says each "takes effect once the migrate and
  runtime roles are split". It does not: the same runtime role runs
  `admin::workload`'s assignment update and disable (`UPDATE ... status`),
  `admin::egress`'s enable and disable (`UPDATE ... status`), and the
  toggle (`UPDATE ... widening_second_approver`). The test
  `a_table_level_update_lets_a_destination_writer_flip_an_entry`
  (`service/tests/schema_trust_source_egress_guard.rs:1340`) shows the
  path that stays open. Both sides of all three pairs are admin writers
  (the list-row writers, the trust source destination writers and the
  trust writes that take the policy row `FOR SHARE` on one side; the
  assignment, entry and toggle writers on the other), so an exchange role
  without the admin writers holds none of these grants and does not close
  F1 (Q-roles below). Only a role per admin writer would, and those share
  one process (D5); this text does not propose it. The README sentences
  are corrected either way ("Reconciliation").
- **F2. The mirror writes from the runtime role.** The S8 startup mirror
  (`docs/proposals/mirror-revision-rule.md`, O7) runs in the server, so the
  runtime role needs `UPDATE` on `single_actor_mode` and the sink columns.
  IR-053's "an online operator write MUST NOT change them" stays a service
  rule; the database cannot tell the mirror from an online write (`0002`
  comment at :129-134). Running the mirror as the migrate role would put
  the owner credential in the server, which R7 avoids.
- **F3. What a stolen runtime credential can still do.** With raw SQL and
  only section 4's privileges it can: enroll an operator and append a
  correctly chained audit event for it; set `widening_second_approver`
  false; set `single_actor_mode` true (granted for the mirror, F2); replace
  the recovery public key (it holds `UPDATE` on `recovery_public_key` and
  `recovery_key_epoch`, and the `0005` rotation guard only requires the
  epoch to advance with the key); and revoke every operator credential. In
  TM-16's terms (`docs/threat-model.md:945`, `:948`), compromising a
  replica that holds the runtime credential equals the "PostgreSQL write"
  row: it "can rewrite policy, role bindings, operator credentials and
  consumed state". What the split stops is rewriting or deleting history,
  disabling guards, shadowing the chain head and changing the schema.
- **F4. Row locks need `UPDATE` on a column.** Locks not in the README:
  `tenant` `FOR SHARE` and `FOR KEY SHARE`, `trust_keyset` and
  `trust_source` `FOR NO KEY UPDATE`, the operator rows and
  `recovery_state` `FOR SHARE`, bootstrap's policy `FOR UPDATE`. Each is
  covered by the table's own `UPDATE` columns above, so none needs a
  lock-only grant.
- **F5. `service_grant_binding` under `REPEATABLE READ`.** The `0004` check
  locks the grant's binding rows `FOR KEY SHARE` only above
  `READ COMMITTED` (`0004`:640-644; README :796-801). Every wired write
  runs at `READ COMMITTED` (`trust/write.rs:44-50`, `admin/mod.rs:13-15`,
  `operation/mod.rs:77`), but the registry list writers take any executor
  (lead pick: grant the lock-only `UPDATE (grant_id)`; every column of the
  row is immutable, `0004` `service_grant_binding_immutable`).
- **F6. Not granted until a writer exists.** `DELETE` on
  `consumed_assertion`: its `0006` guard
  (`consumed_assertion_delete_after_retention`) allows a delete only after
  `retain_until`, and pruning has no writer yet (README :1038). `SELECT` on
  it (the retired-version check, README :1283-1285). `DELETE` on
  `principal_binding` and `service_grant`, whose `0006` guards allow it for
  a disabled row (never for an impersonation grant) under ADR-008 item 3.
  Each is added to the grants file by the PR that adds its writer:
  `service_grant` by S3b, `principal_binding` by S3c-1. `DELETE` on
  `issuance_record` came with its pruning (M2 WP19, part 5d).
- **R9 (lead pick): grant the registry surface, tests-only writers
  included.** Least privilege would leave out the binding, service
  identity, grant and keyset writers that no production code calls yet.
  The pick grants them now: the runtime role is the role of the whole M1a
  registry, the tests run those writers as it (section 6), and the grants
  file is the one place to narrow later. `trust_keyset` and
  `admin_role_binding` would need lock-only grants without it.

**Q-roles (ruled by the user, 2026-11-27, as recommended): one runtime role or an exchange role and
an admin role.** Recommendation: one runtime role for M1a; the exchange
path gets its own role and pool in the M2 slice that wires it. The minimal
matrix, the reviewer's reading checked against
`service/src/persistence/registry/selection.rs` (:131-139),
`ceilings.rs` (:96-108), `predicate.rs` (no SQL) and `assertion.rs`:

| Role                              | Privileges                                                                                                                                                                                                                                                                                                                   |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Exchange (the readers that exist) | `SELECT` on `service_grant`, `service_grant_binding`, `service_grant_resource_server`, `principal_binding`, `trust_source`, `service_identity`, `service_identity_resource_server`, `resource_server`, `audience_tenant_assignment`, and `_sqlx_migrations` for R8; `INSERT` only on `consumed_assertion`, no `SELECT` on it |
| Exchange, likely added at M2      | `SELECT` on `trust_keyset`, `trust_keyset_version`, `egress_allowlist_entry` (fetch-time match), `tenant`, `principal`, `resource_action` (inferred; no exchange handler exists to confirm it)                                                                                                                               |
| Exchange, never                   | `UPDATE`, `DELETE`, `TRUNCATE`, `TRIGGER`, `REFERENCES`; no lock-only grant (`select_grant` and `load_scope_ceilings` take no row lock); no audit append unless M2 decides exchanges go into the hash chain                                                                                                                  |
| Admin                             | section 4 minus `consumed_assertion`                                                                                                                                                                                                                                                                                         |

What the split buys: an exchange compromise or SQL bug can no longer write
the registry, enrol operators, flip policy or append to the audit chain.
That is real isolation where token-issuing replicas deploy separately
(TM-16, `docs/threat-model.md:945`), and only protection against SQL-level
bugs when everything runs in one process. It does not close F1. Not
confirmed: the M2 rows, and whether the exchange handler will call
anything beyond `select_grant`, `load_scope_ceilings`, `consume_assertion`
and `consume_assertion_set`.

M2 WP6 (the finalize transaction; a departure from the matrix above, approved
by the owner on 2027-01-01): the exchange also writes the policy snapshot its
token signs. `exchange_privileges.sql` grants it `SELECT` on `policy_revision` and
`INSERT` on the columns of a snapshot only, so never `invalidated_at`,
`created_at` or `human_access_policy_id`; no `UPDATE` and no `DELETE`. The
"no lock-only grant" of the "never" row holds: the exchange takes advisory
locks, not row locks (the decision record, "Authority locks").

M2 WP19 part 5a (the [issuance log](issuance-log.md), accepted by the owner
on 2027-01-01): the exchange also inserts the issuance record of each token
in its finalize transaction. `exchange_privileges.sql` grants it `INSERT`
on the record's claim columns only (never `id`, `seal_sequence` or
`delivered_at`), `SELECT` on `id`, `issued_at` and `delivered_at` of the
records (the backlog bound and `RETURNING id`), and `SELECT` on
`audit_sink_config_digest` of `instance_security_policy` and no other
column of it (whether a sink is configured). A column read is listed as
`select_columns`, and the role check refuses a `SELECT` on any column of
such a table that the list does not name, as it refuses any extra
privilege of the exchange role. The runtime role selects the records and
updates `seal_sequence` and `delivered_at`; it inserts none and deletes
none until the pruning writer.

M2 WP6, the finalize core: before it records an issuance the exchange reads
whether its loaded signing key may still sign. `exchange_privileges.sql`
grants it `SELECT` on `kid`, `signing_state`, `status` and `valid_until` of
`issuer_key_version`, so neither the public key nor
`signing_key_reference`, and no `UPDATE`.

## 5. The guard functions' `search_path`

- **R10 (lead pick): no SQL change.** Every function the migrations create
  already pins `search_path` in its definition: the schema between
  `pg_catalog` and `pg_temp` for the chain functions of `0002` (:320-378),
  the `0004` binding-set check (:618-620) and the `0009` list guard
  (:133-135); `pg_catalog, pg_temp` for the others (`0002`, `0005`, `0006`,
  `0009`, `0010`:81-84, `0011`:96-99, and
  `skyoauth_audit_sink_cursor_monotonic()` of `0012`:85-89), the table
  readers among them naming their tables with the schema resolved at
  migrate time. The one exception is `skyoauth_reject_mutation()` of
  `0001`, which resolves no names and is unpinned by design (README
  :78-82). None is `SECURITY DEFINER`; `0005`, `0010`, `0011` and `0012`
  say `SECURITY INVOKER` explicitly. So there is no
  in-place amendment and no `ALTER FUNCTION ... SET search_path`.
- **The proof exists for a non-owner role.** The catalog test
  `assert_functions_pin_search_path` (`service/tests/schema_foundation.rs:196-259`)
  checks every function, and the shadow tests run as a non-superuser,
  non-owner login role: temporary tables named after the real ones in
  `audit_chain_guards_ignore_the_callers_search_path`
  (`schema_foundation.rs:1113`), the `jsonb` type shadow (:1234) and
  `grant_binding_check_ignores_the_callers_search_path`
  (`schema_trust_binding_grant.rs:2245`), and operators put ahead of
  `pg_catalog` (`schema_foundation.rs:1332`, `schema_operator.rs:2892`,
  `schema_registry_guards.rs:907`). Section 6 reruns the temporary-table
  shadow tests as the real runtime role and adds a catalog check that no
  function of the schema is `SECURITY DEFINER` (today only three files
  read `prosecdef`).
- **`TEMP` stays (lead pick).** The runtime role keeps `PUBLIC`'s default
  `TEMPORARY` privilege; the pin is the control. Revoking it is a
  deployment hardening that needs the database owner, documented as
  optional.

## 6. Tests and rollout

The coding session owns production code, migrations, code comments and the
root and migrations READMEs; the test session owns `service/tests/*`,
`tests/*`, the harnesses, CI and `docs/testing/conformance-layout.md`
(ownership as in the second-approver proposal's PR decomposition).

- **The existing privilege tests stay as they are.** Each proves the
  minimum one guard needs, with an ad-hoc login role:
  `grant_binding_check_needs_the_callers_privileges`
  (`schema_trust_binding_grant.rs:2155`),
  `list_row_writers_need_select_on_service_grant`
  (`schema_reserved_ids_and_dormant_grants.rs:1078`),
  `list_row_writers_need_select_and_update_on_the_assignment`
  (`schema_assignment_write_guard.rs:1322`),
  `destination_writers_need_select_and_update_on_the_entries` and
  `a_table_level_update_lets_a_destination_writer_flip_an_entry`
  (`schema_trust_source_egress_guard.rs:1279`, `:1340`),
  `proof_consumption_needs_only_insert` (`schema_operator.rs:2958`),
  `registry_consumption_needs_only_insert` (`registry_assertion.rs:1030`),
  `the_guards_read_with_the_writers_privileges` and
  `the_policy_row_lock_needs_the_prescribed_grant`
  (`schema_operation_approval_guard.rs:1308`, `:1438`), and A24's
  `INSERT`-only role (`tests/security/a24.rs:799`). They keep using
  `create_login_role` (`service/tests/common/mod.rs:128`,
  `tests/src/pg.rs:187`).
- **The harness.** Both harnesses (kept in step, as `tests/src/pg.rs:53-58`
  requires) give each test database its own runtime role,
  `<database>_runtime`, `NOLOGIN`: `TestDb::runtime_role()` creates it on
  first use, runs `check_runtime_role` and `apply_runtime_privileges` (as
  `migrate` does) on that database, and the role is dropped after the
  database. The template holds no runtime grants. (The first plan, one
  cluster-wide group role granted in the template, with the template
  digest covering the grants file, fails R8: the role holds privileges in
  every copy, so `check_role` refuses it with `OtherDatabase`; "PR 2b as
  built".) `TestDb::runtime_pool()` returns a pool of a fresh, inheriting
  login role that is a member of it. That needs `CREATEROLE` for the tests
  that use it, which CI's superuser has; the root `README.md` test-role
  table says so.
- **Tests the PRs commit to:**
  - completeness: every table of the schema is classified in the grants
    file (a table a later migration adds without an entry fails);
  - the runtime role's privileges equal section 4, column by column;
  - each writer of section 4 runs once as the runtime role, and the
    temporary-table shadow tests rerun as it;
  - concurrent `migrate` runs with the grants step all succeed (R2 step 1);
  - the grants step fails, and `migrate` exits non-zero, when the migrate
    role does not own the tables (R2 step 2), and a `PUBLIC` grant is gone
    after it;
  - R8 negatives, one each: superuser; `CREATEROLE`; membership in the
    owner with and without `INHERIT`; a column-only extra grant; a missing
    grant; a `PUBLIC` grant; `pg_execute_server_program` and
    `pg_write_server_files`; the database owner; a role with privileges in
    another database; `session_replication_role` settable; a pending, a
    changed and an unknown migration; a privilege held through a
    membership; a grant made by another grantor (the survivors S21 to S23
    and S25 to S27 of the review of PR 2a, #239);
  - `migrate` with two URLs, with the fallback, and without the runtime
    role variable (`service/tests/cli.rs`); the redaction tests for the new
    variable (`service/tests/redaction.rs`).
- **Rollout, each PR green on its own:**
  1. **coding:** the grants file and its step (R2), the `migrate` variables
     and refusals of R3, R4's error and `Debug` changes with their unit
     tests, the root README's variable table and deployment notes (R4a,
     R7), and the reconciliation below. Nothing changes unless
     `SKYOAUTH_DATABASE_MIGRATE_URL` is set, so no existing test moves.
  2. **test**, in two PRs:
     - **PR 2a:** the grants step's database tests
       (`service/tests/runtime_privileges.rs`, #239), with the roles each
       test creates and no harness change: the runtime role's privileges
       against the grants file's table, column by column; the revokes; the
       refusals and roll-backs of step 2 and the limited step 4; the
       ownership check over tables, functions and sequences; the advisory
       lock and concurrent `migrate` runs; `migrate` with the migrate URL,
       its refusals and its non-zero exit when the grants step fails; R3's
       refusals of `check_runtime_role`, members of a superuser role among
       them (the one test that needs a superuser, which CI's
       `SKYOAUTH_IT_REQUIRE_SUPERUSER` makes required); and `DELETE` on
       `service_grant`, through the registry's `delete_service_grant`
       (#235) run as the runtime role, with the guards, not a missing
       privilege, refusing an enabled and an impersonation grant.
     - **PR 2b**, right after PR 2a and before PR 4: the harness change
       above (both harnesses give each test database its own `NOLOGIN`
       runtime role, `<database>_runtime`, with the grants file applied to
       it in that database only; the template holds no runtime grants);
       `TestDb::runtime_pool()`; the root README test-role table for it;
       each writer of section 4 run once as the runtime role, which
       catches an entry of the grants file that loses an `UPDATE` column a
       writer needs (PR 2a's tests take their expectation from the same
       table, so such an entry passes them: the review's J01 and J06); the
       temporary-table shadow tests rerun as the runtime role; and a
       catalog check that no function of the current schema is
       `SECURITY DEFINER`.
       Tracked from the review of PR 2a: J04, an entry that gains an
       `UPDATE` column no writer needs (`actor_principal_kind` on
       `service_grant`), passes PR 2a's tests for the same reason; PR 2b
       adds a test that kills it (see "PR 2b as built").
  3. **coding (implemented; see "PR 3 as implemented"):** R8's checks as a
     library function, not wired to the server, with unit and database
     tests. The grants file's verify block (step 4) is removed: R2 step 4
     is `check_role` on the runtime role, run in the grants transaction
     before it commits. The `USAGE` assertion of
     `the_grants_step_rolls_back_when_the_runtime_role_lacks_usage_on_the_schema`,
     which PR 2a loosened to SQLSTATE `P0001` and a message that contains
     `USAGE`, is exact again: the refusal is `GrantsStepError::Refused`
     and the test asserts its whole message, which names only the missing
     `USAGE` and its fix.
  4. **test (built; see "PR 4 as built"):** R8's negatives. Refusal
     paths PR 3's tests do not reach, where a mutant that drops or narrows
     the path survives them:
     `TRUNCATE`, `TRIGGER` and `REFERENCES` by any route (no test grants
     them, directly, through `PUBLIC` or through a membership); a missing
     `DELETE` on a table the grants file lists it for; sequence privileges
     (no sequence exists; a test must create one); `CREATE` on the schema,
     and privileges in another database, held through a membership; the
     table-level extras (`DELETE` and the rest) held through a membership;
     and the `ROLE ALL` form of a stored `session_replication_role`
     setting. `CREATE` on the database through a membership, a role-wide
     and an upper-case stored setting, owned enums, ranges and composite
     types, and the probe's naming of the login are tested since the
     second review round of PR 3.
     Tracked from the review of PR 2a: R13, `apply_runtime_privileges`
     setting `skyoauth.runtime_role` for the session instead of the
     transaction, passes PR 2a's tests.
  5. **coding (implemented; see "PR 5 as implemented"), in the slice that
     gives `serve()` a pool:** the server reads the runtime URL and runs R8
     before binding. The R7 WARN is already wired in PR 1.

**PR 1 as implemented.** The grants file is
`service/src/persistence/runtime_privileges.sql`, embedded by
`persistence::runtime_privileges`; `migrate` passes the role name in the
transaction-local setting `skyoauth.runtime_role`, and the file holds the
section 4 table as one JSON literal that every step reads. Step 2 also
fails when a table of the schema has no entry, or an entry names no
table. Step 4 was limited until PR 3 replaced it with R8's role check: in
the same transaction it compared the runtime role's effective privileges
with the table (`INSERT`, `UPDATE` and `DELETE` column by column, `SELECT`
required where listed and a `WARNING` where not, no `TRUNCATE`,
`TRIGGER`, `REFERENCES` or sequence privilege, `USAGE` on the schema),
and did not warn about other roles that can write the tables.
`USAGE` on the schema was granted only when the migrate role had the
schema owner's privileges (PR 3: when it holds `USAGE WITH GRANT
OPTION`); otherwise the runtime role relies on `PUBLIC`'s, which step 4
requires. The R3 refusals apply to the runtime
role and every role it is a member of. `migrate` does not parse the
runtime URL. `PGHOSTADDR` is refused when it is set and nonempty, whatever
its value. The server's R7 WARN is wired now (it reads no database
configuration yet), and `main.rs`'s usage text names the new variables.
**Known window, closed in `migrate` by PR 3.** The PR 1 checks did not
catch a runtime role that can become an owner or reach the tables by other
routes. PR 3 closes them in `migrate` (`check_role` runs in the grants
transaction), each refused by a named violation: a non-inheriting member
of the table-owner role when the owner is not the migrate role
(`OwnsObjects`, through the owner); the database owner used as the
runtime role (`OwnsDatabase`); `CREATE` on the schema held through
`PUBLIC` or a stale grant (`CreateOnSchema`, naming `PUBLIC` or the
grantee); and membership in `pg_execute_server_program` or
`pg_write_server_files` (`ServerRole`). R3's ruled list is unchanged. The
server start check is wired by PR 5 (see "PR 5 as implemented").
The tests of PR 2 that need a runtime role are not part of it; it adds the
completeness test (an ignored database unit test that needs only
`CREATEDB`), the config unit tests, and the `cli.rs` and `redaction.rs`
tests without a database.

**PR 2b as built.** Test and harness code only; no production code,
migration or grants file change (the one change under `service/src` is a
unit test, in `runtime_privileges.rs`'s `#[cfg(test)]` module).

- *The harnesses* (`tests/src/pg.rs`, `service/tests/common/mod.rs`,
  kept in step) differ from the plan above: the runtime role is one per
  test database, not one cluster-wide group role. `TestDb::runtime_role()`
  creates `<database>_runtime`, `NOLOGIN`, on first use, applies the grants
  file to it in that database with `check_runtime_role` and
  `apply_runtime_privileges` (as `migrate` does), and the role is dropped
  after the database; `TestDb::runtime_pool()` returns a pool of a fresh
  login that inherits it. The template holds no runtime grants and its
  name does not cover the grants file. A shared group role failed R8
  (#247): granted in the template, it holds privileges in every copy, so
  `check_role` refuses it, and every login that inherits it, with
  `OtherDatabase` in the copies, their sibling databases and a rebuilt
  template. With one role per database, R8's `check_role` (#247's
  `start_checks.rs`, run on a scratch checkout of #247 with these
  harnesses) accepts each copy's role by name and each runtime login as
  `CurrentUser`, in two sibling copies and after the template was dropped
  and rebuilt, and still refuses a control role that holds a privilege in
  a sibling (`OtherDatabase`); the runtime-role tests pass there with
  #247's role check inside the grants transaction. The root `README.md`
  test-role table lists the tests that need `CREATEROLE` for it.
- *Each writer of section 4 once as the runtime role*, one test per
  writer family, named `*_runtime_role`: `admin_workload.rs` (its 20
  writes), `admin_service_grant.rs` (its 15), `admin_egress.rs`,
  `source_approval.rs` (direct, gated, approve, cancel, reject, and a
  restoration), `keyset_approval.rs` (the keyset and version writers, gated
  and not), `operation_approval.rs` (the toggle: approve, reject, cancel,
  single-actor), `registry_bootstrap.rs`, `registry_operator.rs` (role
  binding updates, credential revocation, identity disable, the operator
  lookup's locks), `registry_assertion.rs` (consumption, and `SELECT` on
  `consumed_assertion` refused) and `registry_trust.rs` (the tests-only
  binding writers and the grant list writers, the binding removal and a
  grant insert inside `REPEATABLE READ`, so that F5's lock-only
  `UPDATE (grant_id)` is needed).
- *The temporary-table shadow tests rerun as the runtime role*:
  `audit_chain_guards_ignore_the_runtime_roles_search_path` and
  `update_guards_ignore_a_temporary_jsonb_type_of_the_runtime_role`
  (`schema_foundation.rs`) and
  `grant_binding_check_ignores_the_runtime_roles_search_path`
  (`schema_trust_binding_grant.rs`), sharing the bodies of the ad-hoc
  role tests. The `jsonb` rerun differs: the runtime role holds no
  `UPDATE` on `secret_namespace`, so that update fails with `42501` before
  any guard; the permitted updates apply and an update without a revision
  bump is refused by the guards (`SK001`).
- *Catalog checks* (`runtime_privileges.rs`):
  `no_function_of_the_schema_is_security_definer`, and
  `the_harness_runtime_login_holds_exactly_the_grants_file` (also: the
  role is the database's own and reaches no other database); in the
  scenarios, `harness::pg_runtime_role` (each sibling copy's role reaches
  only its own database and no template, a fresh copy has no ACL entry
  that names a role but the owner, a second grants step changes nothing,
  the role is dropped with its database, and the runtime login inherits
  it and is named by no ACL entry anywhere in the cluster). "Names a
  role" covers the application schema (`current_schema()`: the schema, its
  tables, columns, sequences, functions and types, and default privileges)
  and the current database's own `CONNECT` and `TEMP`. It is read from
  `pg_shdepend` (`deptype` `a`, one row for each object and role an ACL
  names) joined with the ACL columns of the catalogs that hold one, read
  for that schema and that database, so a predefined role, which is pinned
  and has no `pg_shdepend` row, is found there too; a test creates a
  login and a predefined grantee of each kind and, with the old scan,
  misses four of eight. The ACL of the template the test's database was
  copied from is read directly, because PostgreSQL does not copy it into a
  clone and its dependency row has no database; the templates the cluster
  retains for other roles and migration sets are not read. Known limit: the `SECURITY DEFINER` check reads the functions of
  the current schema only; a function in another schema is not seen (R5
  covers the schema the migrations create).
- *J04*: `the_runtime_role_updates_only_columns_a_writer_sets`
  (`admin_service_grant.rs`) revokes each granted `UPDATE` column of
  `service_identity` and `service_grant` from the group in turn, runs that
  table's update writer as the runtime role, and requires `42501`; and
  requires the granted list to be the writer's. It kills J04. The other
  tables are covered by a pin: the grants file's privilege table is the
  only source that R8's role check (step 4) and the runtime-role tests
  compare the database with, so an entry that gained a column passed them all (the
  review of PR 2b reproduced this with `recovery_state.bootstrap_closed`
  and `admin_role_binding.role`, among other tables).
  `the_grants_file_updates_exactly_the_columns_of_section_4` (a unit test
  in `runtime_privileges.rs`, no database) holds section 4's `UPDATE`
  columns for all 31 tables, written out in the test, and compares each
  entry with them; widening an entry now takes a second edit. The two
  gains above and a column on an `UPDATE`-less table fail it.
- *Mutants*, each applied alone to the grants file and run against the
  PR 2b tests (as a superuser, PostgreSQL 16.15): of 145 one-step
  narrowings (each `UPDATE` column removed, each `SELECT`, `INSERT` and
  `DELETE` turned off), 141 fail a test, among them every `UPDATE` column
  of the J01 and J06 kind and F5's lock-only `grant_id` (failed only by
  the `REPEATABLE READ` steps of `registry_trust.rs`). Four survive, as
  expected: `UPDATE` on `single_actor_mode`, `audit_sink_config_digest` and
  `audit_sink_validated_at` of `instance_security_policy`, granted for
  F2's mirror, which has no writer yet; and `SELECT` on
  `_sqlx_migrations`, granted for R8, which nothing reads yet. J04 and the
  same mutant on `service_identity` fail the knockout test; a function of
  a migration switched to `SECURITY DEFINER` fails the catalog check; the
  service harness without its grants step fails each runtime-role test
  run against it. The sweep ran with the first, cluster-wide group role;
  the switch to one role per database changes the role's name, not what it
  holds in the test's database, and the J04 mutant, the harness mutant and
  a sample of the sweep were rerun with it, with the same results.
- *Remaining.* PR 3 (R8's checks as a library function) and PR 4 (R8's
  negatives, and R13) can use `runtime_pool` for their runtime role. The
  writers that do not exist yet (F2's mirror, `principal_binding` and
  `consumed_assertion` deletes) add their runtime-role test with their
  grant.

**PR 3 as implemented.** R8's checks are
`service/src/persistence/start_checks.rs`: `check_schema(conn)` and
`check_role(conn, subject)`, with `RoleSubject::CurrentUser` (the
server's login; also probes `session_replication_role`) or
`RoleSubject::Named` (the grants step). `check_role` returns a
`RoleReport`, whose `notices` are the warnings (the library's source
check in `service/tests/ungated_writes_private.rs` refuses the identifier
`warnings`), or `RoleCheckError::Violations`, every violation collected
and sorted; each message names the problem and the step or
privilege to remove with identifiers only. The catalog is read in one
statement, in a transaction (a savepoint inside a caller's transaction)
that is rolled back, with the grants file's `$expected$` table passed as
`jsonb`, so the file stays the one source of truth. Step 4 of the grants
file is gone: `apply_runtime_privileges` runs steps 1 to 3, then
`check_role` on the runtime role in the same transaction, rolls back on a
refusal (`GrantsStepError::Refused`, no longer SQLSTATE `P0001`) and
commits otherwise, logging the warnings. Where it goes beyond the text of
R8: a privilege the grants file does not list is refused when any role in
_R_ holds it, not only the login, since `SET ROLE` reaches a
non-inheriting membership; one it lists must be held by the role the
queries run as (`current_user`: the login itself, or the runtime role when
a stored `ALTER ROLE <login> SET role` starts the login's sessions as it);
a missing `SELECT` is refused as in PR 1's step 4; owning the schema
counts as owning its objects (its owner can drop them); owning another
database counts with privileges in one; a `PUBLIC` grant of a write
privilege is refused as such; a superuser's _R_ is itself and its
privileges are not compared. Step 2 of the grants file now also refuses a
migrate role without `USAGE` on the schema (no schema is then selected,
and the `REVOKE` would fail with a bare `42501`), and its ownership
message names the fix. `MAINTAIN` and `pg_maintain` are checked from
PostgreSQL 17 on. CI's PostgreSQL 17.12 executes the version-gated
`MAINTAIN` call on every role check; the refusal paths are exercised only
by `the_role_check_refuses_maintain_from_postgresql_17_on` and
`the_role_check_refuses_a_member_of_pg_maintain_from_postgresql_17_on`,
which run on 17 or later only (on 16.15, where this PR's runs were made,
they return at once).

From the review of PR 3, `check_role` also: builds _R_ and the refusals
for `RoleSubject::CurrentUser` from `session_user`, the login, since a
stored `ALTER ROLE login SET role = '<runtime>'` makes `current_user` the
runtime role while `SET ROLE NONE` returns to the login (the privileges
the grants file lists must still be held by `current_user`, the role the
queries run as); refuses a grants-file entry with no table in
`current_schema()` (`TablesMissing`: an empty `$user` schema first in the
`search_path` made both checks compare nothing), and `check_schema` reads
`_sqlx_migrations` only when that name resolves to the table of
`current_schema()`; refuses a `session_replication_role` other than
`origin` in the session (`CurrentUser`) or in a stored setting of the
role or the database (`Named`, from `pg_db_role_setting`), which a login
that may not set the parameter still runs with; counts the schema's types
(domains, enums, ranges, standalone composite types; not the row types of
tables or views, nor array types) as owned objects, as step 2 of the
grants file now does for the migrate role (an owner of
`skyoauth_scope_list` can `DROP DOMAIN … CASCADE`, which drops six
columns); and refuses `CREATE` on the current database held by a role in
_R_ or by `PUBLIC` (`CreateOnDatabase`; `CONNECT` and `TEMPORARY`, which
`PUBLIC` holds by default, are not refused).

Residual risks, and conditions for PR 5:

- The grants step's advisory lock is per database. Two first-time
  `migrate` runs on two databases of one cluster that name the same
  runtime role can both commit: each role check runs before the other's
  grants are visible. The next run of either, and PR 5's start check,
  refuse the role (`OtherDatabase`).
- Privileges on a database (`CONNECT`, `CREATE`, `TEMPORARY`) are a
  shared object's: their `pg_shdepend` row has `dbid` 0, which the
  other-database check's `dbid` match missed. It now also reads the ACL of
  every other database from `pg_database.datacl` (one shared catalog, so
  one query sees them all) and refuses a role in _R_ named there
  (`OtherDatabase`), so a `CONNECT` granted to the runtime role on another
  database is refused too. On the current database `CREATE` is refused
  (`CreateOnDatabase`, `has_database_privilege` over _R_); `CONNECT` and
  `TEMPORARY` there are legitimate, including a `CONNECT` the operator
  grants after revoking it from `PUBLIC`.
- `RoleSubject::Named`, which `migrate` uses, sees the stored
  `session_replication_role` settings of the runtime role and of the
  database, not those of the server's login (unknown to `migrate`) nor
  the cluster default (`postgresql.conf`, `ALTER SYSTEM`). Only
  `RoleSubject::CurrentUser`, which reads the session's value, refuses
  those. PR 5 must run `check_role` with `RoleSubject::CurrentUser` on a
  runtime connection at start. Its message could name the setting's
  origin from `pg_settings.source`; it names `ALTER ROLE … RESET` and the
  database's setting today.
- The checks compare `current_schema()` of the connection they run on.
  PR 5 should return or log the checked schema, and pin the runtime
  pool's `search_path` (or assert `current_schema()` in an after-connect
  hook), so that every pooled connection uses the schema that was
  checked.
- A harness runtime role shared across databases (one cluster-wide
  `NOLOGIN` role granted in the template database) holds privileges in
  every clone of the template and in their siblings, so R8 refuses it
  there with `OtherDatabase`. PR 2b's harness and PR 5's start check need
  a role per database, or a harness that runs the role check only where
  the role is used alone.

**PR 4 as built.** Test code only; no production code, migration or grants
file change. Twelve tests in `service/tests/start_checks.rs` and one in
`service/tests/runtime_privileges.rs`, each asserting the exact violations
(and, for one of each class, the whole message). "Through a membership"
is a role the runtime role is a member of without `INHERIT`
(`non_inheriting_member`, which asserts that `pg_has_role` gives `MEMBER`
but not `USAGE` and, from PostgreSQL 16 on, that the membership's
`inherit_option` is false): an inheriting one shows in the runtime role's
own `has_*_privilege`, so only a non-inheriting one shows that the check
looks at every role in _R_. Each route the grants step does not revoke is
also run through `apply_runtime_privileges`, which is refused.

- `truncate_trigger_and_references_are_refused_by_every_route`: on
  tables the grants file gives other privileges to and on `schema_info`,
  granted directly (`REFERENCES` also on one column only), to `PUBLIC`
  (also refused as `PublicGrant`) and through a membership.
- `a_delete_held_through_a_membership_is_refused`: an extra `DELETE`
  through a membership, and a listed `DELETE` held only by the member,
  which is `Missing` (the role the queries run as must hold it).
- `a_missing_delete_update_or_insert_is_refused_with_its_columns`: `DELETE`
  revoked on the five tables that list it, two `UPDATE` columns of `tenant`
  (reported in table order), and `INSERT` on `principal`.
- `sequence_privileges_and_ownership_are_refused`: a sequence the table
  owner creates, with `USAGE`, `SELECT` and `UPDATE` each alone, to the
  runtime role and to `PUBLIC`, and each alone through a membership, where
  the grants step is refused too; and the sequence given to the runtime
  role (`OwnsObjects` and the owner's privileges).
- `create_on_the_schema_through_a_membership_is_refused` (`via` names the
  member).
- `privileges_in_another_database_through_a_membership_are_refused`
  (through `non_inheriting_member`): `CONNECT`, `TEMPORARY` and `CREATE`
  on another database (its ACL), each alone, a table privilege there
  (`pg_shdepend`), and ownership of a database whose ACL was never set
  (`datdba` only: `ALTER DATABASE … OWNER` on a database with an ACL
  writes the new owner into it, which hid the ownership route in the
  first version of the test); each is refused by the check and by the
  grants step, which revokes nothing in another database.
- `the_role_check_refuses_a_role_that_does_not_exist`: exactly
  `NotFound`, with its message.
- `a_login_with_usage_on_no_schema_is_refused_as_no_schema`: `USAGE` on
  the migrations' schema revoked from `PUBLIC` and the runtime role in the
  test's database; the login's `current_schema()` is null and it is
  refused with exactly `NoSchema`, with its message.
- `column_level_public_grants_are_refused`: `UPDATE` of a listed column
  (only `PublicGrant`), of unlisted columns, and `REFERENCES`.
- `maintain_is_asked_only_from_postgresql_17_on`: before 17 it shows that
  `has_table_privilege(…, 'MAINTAIN')` is an error (`22023`) and that both
  checks pass, so the check never evaluates it; from 17 on (CI's 17.12
  only; not run locally) a `MAINTAIN` through a membership is refused, by
  the check and by the grants step.
- `a_stored_replica_setting_for_every_role_in_the_database_is_refused`:
  `ALTER ROLE ALL IN DATABASE <test database> SET` (the same
  `pg_db_role_setting` row as `ALTER DATABASE … SET`, scoped to the test's
  database and dropped with it), refused as `CurrentUser` through the
  session's value and by name as `DATABASE <database>`, each with its
  whole message (role, value and the `RESET` that removes it).
- `a_stored_replica_setting_for_every_role_everywhere_is_refused_by_name`
  (a superuser test): the bare `ALTER ROLE ALL SET` is cluster-wide, and
  committed it would be the default of every new session of every
  concurrent test and the role check would refuse every role by name, so
  it is made in a transaction that is never committed, and `check_role`
  (`Named`) runs inside it, where the row is visible; the whole message
  is asserted. A second session reads the cluster-wide
  `session_replication_role` entries before, during and after it, and
  they must be equal: a cluster that already stores `origin` passes, and
  one that already stores another value (which the role check refuses,
  `local` too, so every grants step is refused there) fails before the
  test changes anything, reporting the stored value and naming the
  `RESET`. Its `CurrentUser` refusal,
  which needs a committed setting and a new session, is the session-value
  row the other stored-setting tests cover; it is not run in a shared
  cluster. The preset cases were run only in a throwaway cluster.
- R13, `the_grants_step_leaves_no_runtime_role_setting_on_its_connection`:
  on a pool of one connection (the backend is compared) whose session
  value of the setting is first set to `prior`, the value is still `prior`
  after a committed, a refused and a failed (`P0001`) grants step.
  `apply_runtime_privileges` sets it with `set_config(…, true)`,
  transaction-local, so the test passes; with `false`, or with the
  session value reset or emptied around the step, it fails.

*Mutants*, each applied alone to `start_checks.rs`, `runtime_privileges.rs`
or the grants file and run against the lib unit tests and both files (as a
superuser, PostgreSQL 16.15): of 39, 38 fail a test. Killed only by the
new tests: `TRUNCATE`, `TRIGGER` or `REFERENCES` dropped from the
table-level comparison or from the `PUBLIC` table grants (the
`REFERENCES` one also by the unit pin of the `MAINTAIN` list),
`REFERENCES` asked with `has_table_privilege` (a column-only grant
missed), the table-level and the sequence comparison and `CREATE` on the
schema and other databases limited to the checked role, `CREATE`'s `via`
list ignoring members, the table-level `Missing` dropped, a listed
privilege accepted from any role in _R_, missing `UPDATE` columns ignored,
sequences never asked, narrowed to `USAGE`, or not counted as owned,
ownership of another database dropped, the `UPDATE` and `REFERENCES`
column `PUBLIC` grants ignored, the bare `ROLE ALL` setting ignored or
mislabelled, and R13's `set_config(…, false)`, a `RESET` of the setting
after the commit and an empty session value set before the transaction,
the `not_found` and the `no_schema` rows dropped (each survived the whole
suite before), and the stored-setting message without its role or its
value (each survived before). Controls, already killed by PR 3's tests
too: a missing `INSERT` ignored, the other database's ACL route dropped,
the session value ignored, `MAINTAIN` always asked (every check fails on
16), and the grants step accepting a refusal made only of
`OtherDatabase` violations (PR 3's
`the_grants_step_refuses_a_role_with_privileges_in_another_database`);
with only one of its grants-step assertions kept, the other-database
test kills it through each route alone (`CONNECT`, `TEMPORARY`,
`CREATE`, the table privilege and the ownership), and with none it
passes. A fixture mutant that grants `non_inheriting_member`'s membership
`WITH INHERIT TRUE`, or without `NOINHERIT`, fails its assertion. The one survivor, as expected on 16:
`MAINTAIN` never asked, killed on 17 only by the `MAINTAIN` tests. The two
bare `ROLE ALL` mutants survive without a superuser, where that test
returns with a notice. The PR 2b survivor that dropped `GRANT USAGE ON
SCHEMA` from the grants file (with or without its guard) is killed by
PR 3's `a_migrate_role_with_the_grant_option_grants_usage_on_the_schema`
and `the_grants_step_rolls_back_when_the_runtime_role_lacks_usage_on_the_schema`
(no lib unit test reads it), so PR 4 adds no test for it.

**PR 5 as implemented.** `serve()` (`service/src/main.rs`) installs its
signal handlers first (SIGTERM and SIGINT, both registered before
anything else runs), logs the R7 WARN, reads `DatabaseConfig::from_env()`
(`SKYOAUTH_DATABASE_URL`, purpose `runtime`, R4's errors, `Debug` and
strict TLS) and opens the runtime pool with `persistence::open_runtime`
(`service/src/persistence/start_checks.rs`), a constructor of its own:
`persistence::connect`, which `migrate` uses, is unchanged. It then runs
`RuntimePool::check`: on one connection of the pool, in one transaction
that is rolled back (the role check's own transaction becomes a savepoint
in it, so a pooler in transaction mode cannot split the checks across
server connections), `check_schema`, then `check_role` with
`RoleSubject::CurrentUser`. It returns a `StartReport`: the checked
schema (`current_schema()`, quoted as an identifier where needed, for
display) and the role check's `notices`. The server logs each notice as
a WARN line and the schema in its `start checks passed` line, then binds,
serves with the pool open (the app takes no state yet) and closes the
pool after the graceful shutdown. A missing or invalid runtime URL, a
failed connection (`cannot connect to the database of
SKYOAUTH_DATABASE_URL: …`) and either check's refusal are errors: `serve`
returns `Err`, `main` logs it (`the server refuses to start: …` for the
connection and the checks, with the checks' messages, which carry
identifiers only, and for a check the schema it checked, since a
`search_path` that selects another schema than `migrate` ran on is not
fixed by running `migrate`) and exits 1, before the listener is bound.
`persistence::connect_runtime` runs both steps for callers that need no
signal handling (the tests).

Both start steps race the stop signal: a SIGTERM or SIGINT while the
server connects or runs the checks makes it close its pool and exit 0
without binding. Before review the handlers were installed after the
checks, so a signal during the start was fatal, or lost when the server
runs as PID 1 (which has no default action for SIGTERM), and the checks
had no deadline: a check waiting on a lock (a `migrate` holding
`_sqlx_migrations`) waited for it. The whole check must now finish
within the configured acquire timeout
(`SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS`), else the start is refused
(`the start checks did not finish within N s …`). The checked connection
is closed, not returned to the pool, when the check fails, times out or
is interrupted, so closing the pool does not wait for a query still
running.

The checked session is kept by an after-connect hook of the runtime pool,
not by pinning `search_path`: the hook reads `current_schema()`,
`current_user` and `session_replication_role` of every new connection.
The first connection's values (those of the connection `open_runtime`
opens to verify the pool, which the checks then check) are pinned, and a
later connection is refused when its schema or its role differs, compared
on the unquoted names (`quote_ident` depends on `quote_all_identifiers`,
which a role setting can change per session), or when its
`session_replication_role` is not `origin` (sqlx closes it and logs
`error returned from after_connect` with a message naming the
difference; the acquire that needed it times out). The hook does not
refuse the first connection for its `session_replication_role`, so that
the pool opens and the checks can say why: the check transaction reads
the session right after `BEGIN`, refuses it unless it is the pinned one
with `session_replication_role` `origin` (the same `SessionMoved`
message, before the schema and role checks run), and names the schema
it read in a refusal. The checks run in a savepoint of the check
transaction, rolled back after them, so that a check that fails in the
database (SQLSTATE 42501 on a `_sqlx_migrations` that a schema created
ahead of the checked one holds, say) does not abort the transaction. At
the end of the check transaction the session is read again, after a
refusal of the checks too, and must still be the pinned one, else
`SessionMoved` replaces the checks' result (kept after review: the hook
reads it at connect time, before the checks, so only this read catches a
change during them, such as a schema created ahead of the checked one in
the `search_path`, which the role check would otherwise report as a
schema missing the grants file's tables). That read resolves the schema
anew: it reads `current_schema()` through a join with
`pg_catalog.pg_namespace` in the same statement, because inside a
transaction a statement that only calls `current_schema()` takes in no
catalog change other sessions committed, and would return the schema as
of the checks' last catalog access (checked on PostgreSQL 16, below).
Opening `pg_namespace` takes them in, when the statement is parsed, and
when it runs again prepared by locking `pg_namespace`, which takes in
nothing if the transaction holds that lock already; it holds none then,
since the read after `BEGIN` opens no relation and the checks' locks go
with their savepoint. The hook sets nothing: through
a pooler in transaction mode, which R7 allows for the runtime
URL, a session-level `SET search_path` would apply to whichever server
connection ran it and could leak to the pooler's other clients, while the
assertion only reads.

What it does not cover: the checks run once, at start, and the hook once
per new connection. A connection already open whose `search_path`
resolves differently later (a schema created ahead of the checked one,
such as one named after the login) selects the new schema from its next
statement that opens a relation on, inside an open transaction too, and
nothing compares it then (checked on PostgreSQL 16, with the schema
created by another session while a transaction was open: a following
`SELECT current_schema()` alone still returned the old schema, a
statement that read `pg_catalog.pg_class` already saw the new one, even
in its own `current_schema()` call, and so did every statement after it;
the invalidation is taken in when a relation is opened and locked, and
at the start of each transaction); behind a
transaction-mode pooler, the server connection a later transaction lands
on is not the one the hook read (all of them share the role's and the
database's stored settings). A later `ALTER ROLE`, `ALTER DATABASE` or
`ALTER SYSTEM`, a grant or revoke after the checks, or a failover to
another server reaches the pool's recycled and new connections unchecked,
except for what the hook compares (schema, role, `session_replication_role`):
the server is not re-checked until it restarts.

Behind a pooler in transaction mode, the supported setup is a pooler that
tracks protocol-level named prepared statements (reportedly PgBouncer
1.21 or later with `max_prepared_statements` above 0; not confirmed here,
no PgBouncer was tested). sqlx 0.9 (`sqlx-core` `query.rs` and
`executor.rs`, `sqlx-postgres` `connection/executor.rs`) runs every
`query`, `query_as` and `query_scalar` as a prepared statement, with or
without bound parameters, since they always carry an argument list; only
`raw_sql` and a plain `&str`, which carry none, use the simple protocol.
The start checks' queries and the hook's session read are prepared. With
its default statement cache sqlx names each statement `sqlx_s_<n>`,
numbered per client connection, and binds it again in later transactions
without a new `Parse`; a pooler that does not track the names sends such
a transaction to a server connection that never prepared it (`prepared
statement "sqlx_s_1" does not exist`, SQLSTATE 26000) or prepares a name
another client connection already prepared there (`… already exists`,
42P05), so queries fail depending on the server connection the pooler
picks. `statement-cache-capacity=0` is not a verified alternative and may
be unreliable outside a transaction: sqlx then uses the unnamed
statement, prepared for each query in a round trip ended by its own
`Sync` before the `Bind`, and the hook's read runs outside any
transaction on every new connection, where a pooler in transaction mode
may send the `Bind` to another server connection, which lacks the
statement. Inside the check transaction both stay on one server
connection.

After a hook refusal the server keeps running: the refused connection is
logged, the acquire that needed it times out, and `/healthz` still answers
200. That is acceptable while the app takes no state and no route uses
the pool; the slice that gives the app state from the pool must fail
closed on such a refusal or reflect it in its readiness.

Tests (`service/tests/serve_start.rs`, with helpers in
`service/tests/runtime_server/mod.rs`, which use the test harness's
`TestDb::runtime_role`, `runtime_login` and `create_login_role` of PR 2b):
the happy start (a migrated database whose runtime role holds the grants
file's privileges, the server logged in as an inheriting member: no WARN,
`schema=public`, `/healthz` answers, a session of the login is open while
serving, SIGTERM exits 0); a login whose sessions start as the runtime
role (`ALTER ROLE login NOINHERIT … SET role`), which starts only because
the check is of the session (`CurrentUser`), not of the login by name;
a WARN line for a role-check notice (an extra `SELECT` granted to the
runtime role); the refusals, each exit code 1 with no `listening` line
(an unmigrated schema, with the schema check's message and the checked
schema; the owner of the tables, migrated with `SKYOAUTH_DATABASE_URL`
alone, refused by the role check as an owner with `CREATE` on the schema;
a missing or empty `SKYOAUTH_DATABASE_URL`; an invalid one, printing none
of it; a refused connection, naming the variable and printing neither the
URL nor its password); `PGHOSTADDR` with both URLs, which the server does
not refuse; a SIGTERM while the server connects to a listener that never
answers (no database needed: exit 0, no `listening` line); with an
`ACCESS EXCLUSIVE` lock held on `_sqlx_migrations`, a SIGTERM during the
checks (exit 0 within seconds, no `listening` line,
and the waiting query inside the check transaction, read from
`pg_locks`) and the checks' timeout; and the hook (a connection opened
after `ALTER ROLE … SET search_path` puts another schema first is refused
while the open one keeps working, and a new pool refuses to start on that
schema, naming it; one after `SET quote_all_identifiers = on` is
accepted; one after `SET role` to the runtime role, or `SET
session_replication_role = replica`, is refused); and the check
transaction's own reads (a login whose sessions start with a stored
`session_replication_role = replica` is refused with `SessionMoved`
before the schema check, which would wait on a held lock on
`_sqlx_migrations`; a schema named after the login, created while the
schema check waits on that lock, is refused with `SessionMoved` by the
read at the end, not reported by the role check, and so is one that also
holds a `_sqlx_migrations` the login may not read, which makes the
waiting schema check fail with SQLSTATE 42501 in its savepoint; the same
schema created between `open_runtime` and `RuntimePool::check`, its table
locked, is refused by the read after `BEGIN` before any check waits on
it; a `replica` setting pinned by the first connection, reset and that
connection terminated, is refused on a new `origin` connection with the
pinned value; a check that fails in the database with the session
unchanged keeps its own error; and a session that moves during checks
that then pass: a second schema, migrated and granted under another
name, renamed after the login while the schema check waits on the lock,
is refused with `SessionMoved` by the read at the end, and a new start
on that schema passes, so the refusal is the move, not the checks; added
with the audit sink's D6c). Unit tests
of the helper that builds a login's URL cover a base URL whose query
carries `user` and `password`, and one without a host (a socket
directory in `?host=`). A database unit test in `start_checks.rs`
(`the_read_at_the_end_of_the_checks_resolves_the_schema_again`) covers
the read at the end on its own: a schema created ahead of the pinned one
by another session after a read of `pg_namespace` in a rolled-back
savepoint, with the read's statement already prepared on the connection,
is the schema it finds; with `current_schema()` alone it finds the old
one. That unit test is the only test of the end read's call site
choice: it tests `read_session_again` itself, and the server tests above
do not tell it from `read_session`, so a mutant that makes
`check_session` call `read_session` at the end survives them; a change to
that call site needs this unit test, or a server test that tells the two
reads apart, kept with it. Each test creates a
runtime role of its own database, as the last residual risk above
requires. The server tests of `cli.rs` and `shutdown.rs` were adapted:
the R7 WARN test now runs the server without a database, with a
deadline, and expects the WARN, then exit 1 on the missing runtime URL;
the SIGTERM test starts the server on a migrated database as a runtime
login, so it is a database test (`#[ignore]`, `CREATEROLE`). No test
starts the server as PID 1: the signal test shows that a signal during
the checks is handled, not that it would otherwise be lost.

## Neighbouring note: S6 trust-anchor enforcement

Not part of the role split; recorded here at the lead's request. The
requirement comes from the test session; which of its two forms S6 takes
is not picked here.

**Since then** (a pointer, not a rewrite): S6 is folded into S7b (ruled by
the lead, 2026-12-12; [the S7 note](s7-admin-listener.md), 2(g)7 and 7.4).
The anchor duty below is done at the HTTP edge by S7a-3's third part:
`AdminPeer` carries the trust anchor references the client's chain
verified under, and `AdminPeer::check_anchor` requires the credential's
`trust_anchor_ref` to be one of them before the operator is authenticated
or authorized (the S7 note, 2(e), items 7 and 12). The chain verification
against the configured CA bundles and the check of the presented key at
the handshake (item 1) are S7b's, planned and not built (S7b-3):
`from_peer_spki` still has no caller outside the tests. The text below
describes `main` at `1c467e9`, the code references included.

D5 rules that "the certificate chain anchor must equal the credential's
`trust_anchor_ref`" (tasks §13, "D5 admin transport"). Nothing enforces it yet:

- `AdminPeer` (`service/src/admin_http/peer.rs:31-33`) holds only
  `public_identity`; its one production constructor,
  `from_peer_spki` (:52), takes the SPKI DER alone. Its docs (:39-44)
  state the anchor duty but give it no carrier.
- The merged read path compares only the key: the handler passes
  `peer.public_identity()` (`service/src/admin_http/operations.rs:113`) to
  `authorize_reader` (`service/src/operation/read.rs:241`), whose lookups
  are `AUTHORIZE_OPERATOR` and `AUTHENTICATE_OPERATOR`, both
  `c.public_identity = $1` (`service/src/persistence/registry/operator.rs:555-565`).
  `trust_anchor_ref` is stored (`operator.rs:691`) and never compared; the
  registry says it does not check the anchor (`operator.rs:148-152`).

So the S6 acceptor must verify the chain against the credential's
`trust_anchor_ref` before it builds an `AdminPeer`, or `AdminPeer` must grow
an anchor field that the lookups compare with `c.trust_anchor_ref`.

- **Lead picks for the split:** S5 owns enrolment and the credential state
  (`public_identity`, `trust_anchor_ref`, status); S6 owns the handshake and
  the chain verification against the trust anchor; S7 owns the
  canonicalization of the presented key (tasks §13, "Canonical public
  identity"). Folded since (see above): S7a-3 did the anchor comparison at
  the edge; the chain verification and the canonicalization at the
  handshake are S7b's (the S7 note, 2(e) item 1), planned.

## Risks and open items

- **Shared clusters.** Roles are cluster-wide. Without R3's required role
  variable, two instances in one cluster would share a default runtime
  role, and instance A's server could write instance B's database (the
  review reproduced it). The required variable and R8's other-database
  check close the default case; two instances configured with the same
  name are still refused only by R8.
- **Unknown applied version.** R8 refuses an applied migration the binary
  does not know, so an old replica restarting after a new `migrate` does
  not start. Acceptable before the first tagged release (no upgrade path);
  to revisit with the upgrade contract.
- **Stale grants.** A renamed runtime role keeps its grants until the
  operator revokes them. `migrate` warns about them since PR 3.
- **Sequences.** None today; the revoke already covers
  `ALL SEQUENCES IN SCHEMA`, and a migration that adds one needs its grant
  in the grants file (the completeness test catches a missing table, not a
  missing sequence grant; the sequence grant is reviewed with it).
- **F1, F2, F3** are limits of one runtime role, not bugs; the README text
  must stop promising more.
- **Not verified.** This text's author ran nothing against PostgreSQL. The
  review's runs on 15.20, 16.15 and 17.12 are the evidence for R1, R7, R9,
  R10, F5 and for the failures R2 and R8 now handle (the lock race, the
  silent non-owner grants, the escalation paths, the default role name,
  the harness race). The privilege rules used (row locks need `UPDATE` on a
  column, `RETURNING` needs `SELECT`, foreign key checks run as the owner)
  are the README's and are pinned by the existing tests only for the cases
  they cover. The writer lists come from reading `service/src` (the
  `#[cfg(test)]` modules left out); a statement built at run time from
  another table name would have been missed (none was found: the two
  dynamic `UPDATE`s, `admin/workload.rs:321-329`, pick from two fixed
  strings). The R8 catalog probes (`pg_shdepend`, the `SET LOCAL` probe,
  the `MEMBER` lookup on 15 and on 16 or later) were designs for PR 3 when
  this text was written; PR 3's tests ran them on 16.15 locally. CI's
  17.12 executes the version-gated `MAINTAIN` call, and the `MAINTAIN` and
  `pg_maintain` refusal tests, added with the review of PR 3, and the
  refusal half of PR 4's `maintain_is_asked_only_from_postgresql_17_on`,
  run on 17 or later only (PR 4's runs were on 16.15).

## What this does not do

This proposal, as first written, changed no code, migration, test or
contract; PR 1 implements the grants file, `migrate`'s steps and the R7
WARN (see "PR 1 as implemented"). It adds no new dependency and no
endpoint. It does not change the rule that the server never
migrates (R7), does not add row-level security, does not move the S8 mirror
(F2), and does not split the runtime role further now (Q-roles).

## Decisions requested

- **R1 (lead pick):** migrate role owns everything; runtime role is a
  `NOLOGIN` group role, the server logs in as an inheriting member.
- **R2 (lead pick):** grants in one embedded, re-applied SQL file, under a
  transaction-level advisory lock, after an ownership check, revoking from
  `PUBLIC` too, and verified before commit.
- **R3 (ruled by the user, 2026-11-27, as recommended):** recommended: `SKYOAUTH_DATABASE_URL` stays
  the runtime URL; `SKYOAUTH_DATABASE_MIGRATE_URL` is new;
  `SKYOAUTH_DATABASE_RUNTIME_ROLE` is required with the migrate URL, no
  default; fallback to `SKYOAUTH_DATABASE_URL` without grants. Decided
  with R6 and R8.
- **R4 (lead pick):** same parsing and strict TLS per URL, errors name the
  variable, `Debug` gains `purpose`.
- **R4a:** the two-URL case documented (lead pick); refuse `PGHOSTADDR`
  when both URLs are set (ruled by the user, 2026-11-27, as recommended).
  `migrate` refuses it; the server, which reads only the runtime URL, does
  not (PR 5; see R4a in section 2).
- **R5 (lead pick):** same-role detection by privilege in the database.
- **R6 (ruled by the user, 2026-11-27, as recommended):** recommended: no development opt-out; if
  one is wanted, owner only, never superuser or `CREATEROLE`, an
  explicitly insecure name and a WARN at every start.
- **R7 (lead pick):** `migrate` as an operator step or pre-deploy job on a
  direct connection; the runtime URL may be pooled; the server warns when
  it sees the migrate URL.
- **R7a (ruled by the user, 2026-11-27, as recommended):** PostgreSQL 15 as the minimum; recommended.
- **R8 (lead pick; ruled by the user with R3 and R6, 2026-11-27, as recommended):** the server refuses to start on pending or unknown
  migrations and on an over- or under-privileged role, with the escalation
  checks of section 3.
- **R9 (lead pick):** grant the full registry surface, tests-only writers
  included.
- **R10 (lead pick):** no SQL change for the pin; prove it as the real
  runtime role; keep `TEMP`.
- **F5 (lead pick):** lock-only `UPDATE (grant_id)` on
  `service_grant_binding`.
- **Q-roles (ruled by the user, 2026-11-27, as recommended):** recommended: one runtime role for
  M1a, an exchange role and pool in the M2 slice that wires the exchange
  (matrix in section 4); it does not close F1.
- **S5/S6/S7 split (lead picks):** see the neighbouring note.

## Reconciliation

PR 1 changes these statements (the migration comments are frozen, so their
errata go into the README, as its "Frozen comments" items do):

- migrations README: "Limits" (:2548-2556); the grant sentences at
  :1150-1154, :2296-2301 and :2480-2485, which say the lock-only closures
  take effect once the roles split (F1); the runtime-role follow-up at
  :2668-2698;
- `0010`:66-72 and `0011`:86-91, which prescribe `UPDATE (id)` as the
  closure: an erratum in "What 0010 adds" and "What 0011 adds";
- `service/src/persistence/registry/operation.rs:83-87`, which gives the
  proposal's `UPDATE (instance_id)` as the policy-row grant: say that the
  runtime role holds `UPDATE (widening_second_approver)` anyway (F1);
- `docs/proposals/second-approver-gated-writes.md:1090-1095`, "the grant
  takes effect once the migrate and runtime roles split": point here;
- the root `README.md` variable table and migration notes (R3, R4a, R7,
  R7a).

PR 5 updated the `persistence` module docs (`persistence/mod.rs:6-7`)
and `main.rs`'s usage text (first updated in PR 1). The `0002` comment at :129-134 stays true (F2).
