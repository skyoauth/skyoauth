# skyoauth

[![CI](https://github.com/skyoauth/skyoauth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/skyoauth/skyoauth/actions/workflows/ci.yml?query=branch%3Amain)
[![Rust tests](https://github.com/skyoauth/skyoauth/raw/badges/main/rust-tests.svg)](https://github.com/skyoauth/skyoauth/actions/workflows/ci.yml?query=branch%3Amain)
[![Rust coverage](https://github.com/skyoauth/skyoauth/raw/badges/main/rust-coverage.svg)](https://github.com/skyoauth/skyoauth/actions/workflows/ci.yml?query=branch%3Amain)
[![TypeScript tests](https://github.com/skyoauth/skyoauth/raw/badges/main/typescript-tests.svg)](https://github.com/skyoauth/skyoauth/actions/workflows/ci.yml?query=branch%3Amain)
[![TypeScript coverage](https://github.com/skyoauth/skyoauth/raw/badges/main/typescript-coverage.svg)](https://github.com/skyoauth/skyoauth/actions/workflows/ci.yml?query=branch%3Amain)

| Path                  | Description                                                        |
| --------------------- | ------------------------------------------------------------------ |
| `service/`            | Rust service (`skyoauth-service`, axum + tokio)                    |
| `service/migrations/` | Versioned PostgreSQL migrations (sqlx, embedded)                   |
| `operator/`           | Workstation operator library and CLI (`skyoauth-operator`)         |
| `clients/typescript`  | TypeScript client library (`@skyoauth/client`)                     |

## Service

```bash
cargo fmt --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --exclude skyoauth-scenarios --all-features
cargo coverage
SKYOAUTH_DATABASE_URL=postgres://login:password@host:5432/skyoauth \
SKYOAUTH_LOCAL_SOCKET="$XDG_RUNTIME_DIR/skyoauth.sock" \
  cargo run -p skyoauth-service   # listens on $SKYOAUTH_ADDR (default 127.0.0.1:8080)
```

The server also serves the deployment-local socket of the operator's
online commands (`bootstrap`, `status`, `issue-challenge`, `preview` and
`restore`), at `SKYOAUTH_LOCAL_SOCKET` (default
`/run/skyoauth/local.sock`, a directory that rarely exists on a
workstation, so a development run names one of its own, such as
`$XDG_RUNTIME_DIR`, mode 0700); it refuses to start when it cannot bind it.

The HTTP listener at `SKYOAUTH_ADDR` closes a connection whose request head
is not read within 60 seconds, an idle keep-alive connection included, so
a gateway in front of it keeps its upstream idle timeout below 60 seconds.
At a SIGTERM or Ctrl-C it stops accepting, gives the requests in flight 10
seconds to be answered and then aborts what is still open. A request body
is at most 64 KiB (a longer declared one is answered 413) and must arrive
within 10 seconds of its first read; a handler that does not answer within
30 seconds is answered 503; a response that is not written out within 10
seconds (a client that does not read) drops its connection. It serves at
most 512 connections at once; past them, 16 more serve one request each,
answering only `/healthz` (any other request is 503 with `Retry-After:
1`), and a connection past those is closed at once. A gateway therefore
keeps its connections to one instance, summed over the gateway's replicas,
at 512 or fewer. The 16 extra connections keep a probe answered under
load, not against a client that deliberately holds them too.

The same listener serves `GET /.well-known/jwks.json`, the public keys that
verify access tokens, read from the database at each request and marked
`Cache-Control: public, max-age=300, must-revalidate`: a cache in front of
the service must not keep it longer, or serve it stale, or a disabled key
stays trusted. It is answered 503 when the keys cannot be read, or when eight
reads run already. Rate limiting is the gateway's.

The reads have a pool of their own, of two connections, so each replica may
open `SKYOAUTH_DATABASE_MAX_CONNECTIONS` plus two: size PostgreSQL's
`max_connections`, and a pooler's limits, for that.

The 300 seconds count from this service, caches on the way included: the
420 seconds a new key waits before it signs, and the time a disabled key
stays trusted, assume it. A verifier keeps the keys only for what is left of
the answer's freshness (`max-age` less `Age`). One that keeps them for a
duration of its own, as Envoy does, fetches them with no cache in between
and keeps them for 300 seconds at most.

A replica with `SKYOAUTH_SIGNING_KEY_DIR` set to the absolute path of a
directory of mounted keys is a token-issuing replica; one without it reads no
signing key (U3 and "Process roles" of the
[M2 decision record](docs/proposals/m2-decision-record.md#processes-keys-and-channels)).
At start it loads the active issuer key from the file its
`signing_key_reference` names, so a promotion takes effect at the next start.
A standby's file need not be mounted. A key file is one unencrypted PKCS#8
`PRIVATE KEY` PEM section, on P-256 (`ES256`) or P-384 (`ES384`), of at most
4096 bytes. To rotate, mount the new key's file on every token-issuing
replica, enroll it, promote it once its `activate_after` has passed, then
restart those replicas; a replica holds the key it loaded until it restarts.
When the active key does not load, or is past its `valid_until`, the server
logs the alert `issuer_key.signing_key_unavailable` and serves all the same;
when its row cannot be read, the server refuses to start.

A token-issuing replica serves the workload token exchange at
`POST /oauth/token` on its public listener
([public API](docs/contracts/public-api.md), section 2.1), for reusable
proofs of `uploaded_jwks` and `oidc_discovery` trust sources only so far. It
needs `SKYOAUTH_ISSUER_URL`, an `https` URL with no query or fragment, which the
tokens carry verbatim as `iss`; the server refuses to start without it. Set
the same value on every token-issuing replica. A replica whose key did not
load answers 503. The same replicas serve the authorization server metadata
([RFC 8414](https://datatracker.ietf.org/doc/html/rfc8414)) at
`GET /.well-known/oauth-authorization-server`.

The keys of an `oidc_discovery` source are fetched from its issuer, and only
from URLs that enabled entries of the egress allowlist name. The issuer's
certificate must chain to a CA of `SKYOAUTH_EGRESS_CA_FILE`: **without that
file no certificate is trusted**, so no such source's proof is accepted (503).
Issuers with private or loopback addresses are reached only inside the
networks of `SKYOAUTH_EGRESS_PRIVATE_NETWORKS`. A JWK Set's RSA keys are used
only where they name their `alg`.

Issuance needs an [audit sink](#audit-sink): every token is recorded for
delivery to it, and while the instance holds no sink the route answers 503.
A replica started with no sink, or with a sink configuration it cannot
build, clears the sink's digest for the whole instance, which **stops
issuance on every replica** until a start writes a sink again. Give every
replica the same sink configuration.

A token-issuing replica also connects as a separate **exchange role**, with
`SKYOAUTH_DATABASE_EXCHANGE_URL` (its pool size is
`SKYOAUTH_DATABASE_EXCHANGE_MAX_CONNECTIONS`, default 10), and refuses to
start without it. Create a `NOLOGIN` group role for it, separate from the
runtime role, and a login that is its member; `migrate` grants it its
privileges when `SKYOAUTH_DATABASE_EXCHANGE_ROLE` names it. The start checks
hold the login to exactly those privileges
(`service/src/persistence/exchange_privileges.sql`), an extra `SELECT`
included, and require the database of `SKYOAUTH_DATABASE_URL`, its primary,
with the same current schema. Set `SKYOAUTH_DATABASE_EXCHANGE_ROLE` on every
server, those that issue no token included: without it their start warns that
the exchange role can insert into `consumed_assertion`, `policy_revision`
and `issuance_record`, and revoking that breaks the replicas that issue. After an
upgrade, run `migrate` with `SKYOAUTH_DATABASE_EXCHANGE_ROLE` set before you
start the new token-issuing replicas. The start checks compare the exchange
role with its own version's privileges, so an old replica that restarts after
that `migrate` may refuse the changed grants: replace the old replicas.

`cargo coverage` is an alias (in `.cargo/config.toml`) for `cargo llvm-cov`
that fails if line coverage is below 85%. It needs `cargo install
cargo-llvm-cov` and `rustup component add llvm-tools-preview`. Plain
`cargo coverage` skips the `#[ignore]`d PostgreSQL tests (see below), so it
reports less than CI, which runs them. To measure what CI measures, point
`SKYOAUTH_IT_DATABASE_URL` at a test server and pass `--include-ignored` to
the test binaries:

```bash
SKYOAUTH_IT_DATABASE_URL=postgres://ci_pg_user:ci_pg_secret_1@localhost:5432/ci_pg_db_1 \
  cargo coverage -- --include-ignored
```

### Verified core

`core/` (`skyoauth-core`) holds scope resolution, binding selection and the
required predicates, verified with Verus
([AIP-0001](docs/aip-0001-verus.md)). It also holds the decisions that approve
a pending `service_grant_create`: a distinct approver and an open, verified
operation, each dependency step in the service's lock order, and the written
row and its audit records to commit. No production caller uses it yet.
Ordinary `cargo` builds and tests it without the verifier. The CI job
`verus-proof` runs the proof gate and is required through `CI passed`. The
gate also runs locally (Linux x86_64,
7 to 17 minutes on 4 cores, most of it building Verus and the proof):

```bash
bash scripts/ci/verus-gate.sh
```

It builds Verus `0.2026.12.20.7c69201` (which the crate's `vstd` pin
belongs to) from source with its Rust and Z3 versions
(`scripts/ci/verus-pins.env`), verifies `vstd` and the crate, the crate with
no assumed proofs and a total public API (`--no-cheating -V
check-api-safety`), and checks that every executable body of the ordinary
build is verified and that the trusted items are those in
`core/trusted-items.txt`; then it runs its negative tests. Before it builds
anything it checks that the crate is a lib alone, without build script or
features, whose dependencies are the pinned ones. The crate's sources may
use only the attributes, macros and imports that
`scripts/ci/verus-gate/check.py` allows: no cfg but on the ghost imports
listed in `core/ghost-imports.txt`. With Verus installed, the proof alone
is:

```bash
cargo verus verify --locked -p skyoauth-core --fwd-verus-args-to roots -- --no-cheating -V check-api-safety
```

The flags after `--` reach the crate alone, since Verus refuses to build
`vstd` with `--no-cheating`. A rerun over unchanged sources verifies nothing and still exits 0: check for
the `verification results::` lines.

### Database migrations

The server requires `SKYOAUTH_DATABASE_URL`, the runtime URL, and never
migrates on start: before it binds its listener it runs the start checks
described below on that URL and refuses to start (exit code 1) unless the
schema is migrated and the role passes them. Migrations are an explicit
deploy step, run as an operator step or a pre-deploy job before the server
rollout. A deployment has two database
roles ([runtime-role proposal](docs/proposals/runtime-role-split.md)): the
migrate role, which runs `migrate` and owns every table and function, and
the runtime role, a `NOLOGIN` group role that owns nothing and that
`migrate` grants exactly the privileges the service needs:

```bash
SKYOAUTH_DATABASE_MIGRATE_URL=postgres://migrator:password@host:5432/skyoauth \
SKYOAUTH_DATABASE_RUNTIME_ROLE=skyoauth_runtime \
  cargo run -p skyoauth-service -- migrate
```

Without `SKYOAUTH_DATABASE_MIGRATE_URL`, `migrate` falls back to
`SKYOAUTH_DATABASE_URL`, grants nothing and logs a WARN that the deployment
has one role, so the append-only guard triggers are a tripwire only (the
table owner can disable them):

```bash
SKYOAUTH_DATABASE_URL=postgres://user:password@host:5432/skyoauth \
  cargo run -p skyoauth-service -- migrate
```

| Variable                                 | Meaning                                                                                                                                                            |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `SKYOAUTH_DATABASE_URL`                  | The runtime URL (`postgres://` or `postgresql://`), required by the server; `migrate` uses it only when `SKYOAUTH_DATABASE_MIGRATE_URL` is unset                   |
| `SKYOAUTH_DATABASE_MIGRATE_URL`          | The migrate role's URL, read by `migrate` only; when set and nonempty, `migrate` uses it and applies the runtime role's grants                                     |
| `SKYOAUTH_DATABASE_RUNTIME_ROLE`         | The runtime group role, read by `migrate` only; required, with no default, whenever `SKYOAUTH_DATABASE_MIGRATE_URL` is set                                         |
| `SKYOAUTH_DATABASE_EXCHANGE_URL`         | The exchange role's URL, read by the server only, and required by it when `SKYOAUTH_SIGNING_KEY_DIR` is set |
| `SKYOAUTH_ISSUER_URL`                    | The instance's issuer URL, the tokens' `iss`: `https`, no query or fragment, no `[` or `]` in its path; required by the server when `SKYOAUTH_SIGNING_KEY_DIR` is set |
| `SKYOAUTH_EGRESS_CA_FILE`                | A PEM file of the CA certificates that `oidc_discovery` issuers' certificates must chain to, the only trust anchors; unset, no such issuer is trusted. Read at start by token-issuing replicas |
| `SKYOAUTH_EGRESS_PRIVATE_NETWORKS`       | Comma-separated `address/prefix` networks inside the private or loopback ranges that issuers may be reached in; unset, public addresses only. Read at start by token-issuing replicas |
| `SKYOAUTH_DATABASE_EXCHANGE_ROLE`        | The exchange group role; `migrate` grants it the exchange privileges when `SKYOAUTH_DATABASE_MIGRATE_URL` is set, and the server takes the inserts its exchange privileges list as expected |
| `SKYOAUTH_DATABASE_EXCHANGE_MAX_CONNECTIONS` | Size of the exchange pool, 1 to 100, default 10 |
| `SKYOAUTH_DATABASE_MAX_CONNECTIONS`      | Pool size, 1 to 100, default 10                                                                                                                                    |
| `SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS` | Connection wait, 1 to 300 seconds, default 10                                                                                                                      |
| `SKYOAUTH_LOCAL_SOCKET`                  | The deployment-local socket's path, read by the server only: absolute, naming the socket (not a directory), at most 107 bytes; unset or empty is `/run/skyoauth/local.sock` |

- PostgreSQL 15 or later is required.
- The database must use the `UTF8` encoding, and the migration role must own
  it, or at least have `CREATE` on the `public` schema.
- The runtime role is created by the operator, once per instance, with a
  name of its own: roles are cluster-wide, and two instances in one cluster
  must not share one. The server logs in as a member of it
  (`GRANT skyoauth_runtime TO <login role>`) that inherits its privileges
  (the `INHERIT` attribute and, on PostgreSQL 16 or later, a membership
  granted `WITH INHERIT TRUE`), so a credential rotates by adding a member
  without rerunning `migrate`. Before migrating, `migrate` refuses a runtime
  role that does not exist, is the migrate role, is a superuser, has
  `CREATEROLE`, or is a member of the migrate role (or of a superuser or
  `CREATEROLE` role).
- With the migrate URL set, `migrate` re-applies the runtime role's grants
  after the migrations on every run, in one transaction
  (`service/src/persistence/runtime_privileges.sql`): it revokes every
  privilege on the schema's tables and sequences from the runtime role and
  from `PUBLIC`, grants the role its privileges, and grants `USAGE` on the
  schema when the migrate role holds `USAGE WITH GRANT OPTION` on it (the
  schema's owner does; otherwise the runtime role relies on `PUBLIC`'s
  `USAGE`). It then runs the role check of the server's start checks on
  the runtime role, in the same transaction. It fails, exits non-zero and
  grants nothing when the migrate role has no `USAGE` on the schema, when
  it does not own (or have the privileges of the owner of) every table,
  sequence, function and type (domain, enum, range or composite type) of
  the schema, when a table has no entry in the grants file, or when the
  role check refuses the runtime role: its
  privileges differ from the grants file column by column (a grant made by
  another grantor, held through `PUBLIC` or through a membership, survives
  the revoke), it lacks `USAGE` on the schema or `EXECUTE` on
  `skyoauth_is_signature_algorithm_policy(text)`, or it, or a role it is a
  member of with or without `INHERIT`, is a superuser, has `CREATEROLE`,
  owns the schema, an object of it (types included) or the database, has
  `CREATE` on the schema or on the database (directly, through `PUBLIC` or
  a stale grant), is a member of
  `pg_execute_server_program`, `pg_write_server_files` or (PostgreSQL 17 or
  later) `pg_maintain`, holds `TRUNCATE`, `TRIGGER`, `REFERENCES`, (17 or
  later) `MAINTAIN` or a sequence privilege, owns objects or holds
  privileges in another database of the cluster, or may set
  `session_replication_role`, or a stored setting of the role or of the
  database (`ALTER ROLE … SET`, `ALTER DATABASE … SET`) gives its sessions
  a `session_replication_role` other than `origin`. An extra `SELECT` is a WARN only, and so is
  another role that holds `INSERT`, `UPDATE` or `DELETE` on the tables (the
  known exchange role's `INSERT` into `consumed_assertion`,
  `policy_revision` and `issuance_record` excepted): a
  renamed runtime or former exchange role keeps its old grants until the
  operator removes them (`REVOKE` or `DROP ROLE`).
- The application schema must hold only skyoauth's objects. An extension
  such as `pgcrypto` or `pg_stat_statements` installed in that schema makes
  `migrate` refuse (R2 step 2), because the schema's objects are not all
  owned by the migrate role or have no entry in the grants file.
- The routes by which a runtime role could become an owner, which the
  first version of these checks missed (a non-inheriting member of the
  table-owner role when the owner is not the migrate role, the database
  owner used as the runtime role, `CREATE` on the schema through `PUBLIC`
  or a stale grant, membership in `pg_execute_server_program` or
  `pg_write_server_files`), are refused by `migrate`'s role check.
- The server runs the start checks once, before it binds, on one connection
  of `SKYOAUTH_DATABASE_URL`: the schema check (every embedded migration
  applied and successful, with its checksum, and no applied migration the
  binary does not know; otherwise it names the step to run, such as
  `skyoauth-service migrate`) and the role check above, run on its own
  login (the session's role, whose `session_replication_role` it also
  probes). Either refusal, or a missing or invalid
  `SKYOAUTH_DATABASE_URL`, logs an error that names the variable, the step
  to run or the privilege or role to remove, and exits 1 without
  listening or binding the deployment-local socket; the role check's
  warnings are logged as WARN lines. The
  checks run in one transaction, so a pooler in transaction mode keeps
  them on one server connection, and must finish within
  `SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS` (a check that waits on a lock,
  such as one a running `migrate` holds, is refused when it runs out). A
  SIGTERM or Ctrl-C while the server connects or runs the checks stops it
  at once, exit code 0, without listening; the handlers are installed
  first, so the signal is not lost when the server runs as PID 1. The
  checks look at the login's current schema (the first usable schema of
  its `search_path`), which the server logs (`start checks passed`,
  `schema=`) and names in a refusal (a `search_path` that selects another
  schema than `migrate` ran on is not fixed by running `migrate`). Every
  later connection of the server's pool must select the same schema, run
  as the same role (`current_user`) and have `session_replication_role`
  `origin`; one that does not is refused and logged. The checked
  connection's session is read when the check transaction begins (one
  whose `session_replication_role` is not `origin` is refused there) and
  again at its end, after a refused check too (the checks run in a
  savepoint, so one that fails in the database leaves the transaction
  usable): a session that changed during the checks, such as a schema
  created ahead of the checked one, is refused. These are checked
  once per connection: a setting, grant or failover that changes things
  later is caught only by what a new connection compares. So the server
  starts only on a migrated schema, as a login of the runtime role, never
  as the migrate role, a table owner or a superuser.
- `SKYOAUTH_LOCAL_SOCKET` is read before the server connects: a value that
  is not absolute, names a directory or is longer than 107 bytes is
  refused there, exit 1. After the start checks pass, the server logs the
  path (INFO) and binds the socket, before the HTTP listener; it refuses
  to start, exit 1, when the socket's directory is missing, is a symbolic
  link, is owned by a user other than the service's and root, or is
  writable by its group or others (sticky or not, as the operator's client
  refuses it: give the socket a directory of its own, owned by the
  service's user or root, mode 0755 or narrower); when a directory above
  it is writable by its group or others without the sticky bit, or is
  owned by a user other than root and the service's; when the path holds
  anything but a socket of the service's user (a file, a directory, a
  symbolic link, another user's socket, each left in place), or the lock
  path beside it anything but its lock file; or when another process
  holds or listens on the socket. A socket left by a server that stopped
  uncleanly is replaced. The lock file beside it (`local.sock.lock`) is
  kept. When the HTTP listener cannot bind, the socket is removed before
  the server exits. At a SIGTERM or Ctrl-C the socket is removed and its
  open requests are given up to 10 seconds to finish before the pool
  closes; a stop while the socket is being bound exits 0 without serving.
- Runners serialize on a session-level advisory lock, so `migrate` needs a
  direct connection, not a transaction-pooling proxy such as PgBouncer in
  transaction mode. A `migrate` run waits at most 60 seconds for any one
  lock (the runners' lock, or a table or row another session holds) and
  then fails; run it again once that session is done.
  The supported way to put the runtime URL behind such a pooler is a
  pooler that tracks protocol-level named prepared statements (reportedly
  PgBouncer 1.21 or later with `max_prepared_statements` above 0; not
  confirmed here, no PgBouncer was tested). sqlx 0.9 runs every query made
  with `query`, `query_as` or `query_scalar` as a prepared statement, with
  or without bound parameters (only `raw_sql` and a plain `&str` use the
  simple protocol), the start checks' and the pool's after-connect read
  included. With its default statement cache sqlx names each statement
  (`sqlx_s_1`, `sqlx_s_2`, …, numbered per client connection) and binds it
  again in later transactions without preparing it again, so a pooler
  that does not track the names makes queries fail by the server
  connection a transaction lands on: `prepared statement "sqlx_s_1" does
  not exist` (SQLSTATE 26000) on one that never prepared it, `prepared
  statement "sqlx_s_1" already exists` (42P05) on one where another client
  connection prepared that name. `statement-cache-capacity=0` in the URL
  is not a verified alternative and may be unreliable: sqlx then prepares
  the unnamed statement for each query, but sends its `Parse` and its
  `Bind` in two round trips, each ended by `Sync`, and outside a
  transaction (the after-connect read of every new connection runs outside
  one) a pooler in transaction mode may send the `Bind` to another server
  connection, which lacks the statement. The server's environment
  should not carry the migrate URL: the server logs a WARN at start when
  `SKYOAUTH_DATABASE_MIGRATE_URL` is set there.
- The single-role fallback is for `migrate` only: the server refuses to
  start as the table owner, with no opt-out, so a deployment of one role
  can migrate but not serve.
- TLS is strict by default. A URL without `sslmode` gets `verify-full` for a
  remote host and sqlx's `prefer` for `localhost`, a loopback address or a Unix
  socket; the ambient `PGSSLMODE` variable is ignored. An explicit `sslmode`
  in the URL is used as written, and a mode weaker than `verify-full` for a
  remote host logs a WARN. A host is remote by its `hostaddr` when one is set
  (sqlx dials that address), else by its name. sqlx's `sslmode=allow` is
  plaintext only; it never negotiates TLS. The server certificate is checked
  against the public (webpki) roots, so a private CA needs
  `sslrootcert=/path/ca.pem` in the URL. Under `verify-ca` and `verify-full`
  the server needs a leaf certificate issued by a CA: the self-signed
  `CA:TRUE` certificate from a default `openssl req -x509` fails with
  `CaUsedAsEndEntity`. Other `PG*` variables (`PGHOST`, `PGUSER`,
  `PGSSLROOTCERT` and so on) are still read for settings the URL omits; put
  what matters in the URL. The database TLS is sqlx's `rustls` client with
  the `aws-lc-rs` provider; it offers X25519MLKEM768 first, then X25519
  (sqlx builds the configuration itself, so the service turns on rustls's
  `prefer-post-quantum` feature to set that order).
- The migrate URL and the runtime URL are checked and get this TLS default
  each on its own: nothing written in one is inherited by the other, and
  errors name the variable that was read. The ambient `PG*` variables
  (`PGHOSTADDR`, `PGPASSWORD`, `PGUSER`, `PGSSLROOTCERT`, `PGSSLCERT`,
  `PGSSLKEY`, `PGOPTIONS`, `PGAPPNAME`, `PGHOST`, `PGPORT`, `PGDATABASE`)
  apply to both alike. `PGHOSTADDR` would redirect both connections and
  decide the "remote" judgement of both, so `migrate` refuses it when both
  `SKYOAUTH_DATABASE_MIGRATE_URL` and `SKYOAUTH_DATABASE_URL` are set; put
  `hostaddr` in each URL that needs one. The server refuses it only when it
  also connects with `SKYOAUTH_DATABASE_EXCHANGE_URL`: without that it
  reads one URL, and the refusal would protect nothing.
- The URL is checked before sqlx reads it and rejected, with an error that
  repeats none of it, if it has an unencoded `@`, `/`, `?` or `#` in the user
  name or password, an unencoded `@` or `/` in the database name, an unencoded
  `@` or a second `?` in the query, a `#` fragment, a `?` in the user or
  database name, or a query key sqlx does not act on (sqlx would log that key
  with its value). The accepted keys are `sslmode`, `ssl-mode`, `sslrootcert`,
  `ssl-root-cert`, `ssl-ca`, `sslcert`, `ssl-cert`, `sslkey`, `ssl-key`,
  `statement-cache-capacity`, `host`, `hostaddr`, `port`, `dbname`, `user`,
  `password`, `application_name`, `options` and `options[NAME]`, so libpq
  parameters that sqlx ignores (`connect_timeout`, `channel_binding`,
  `target_session_attrs`, `keepalives` and so on) now fail at startup.
  Percent-encode reserved characters in values too: an unencoded `&` in a
  query `password` followed by a supported key (`?password=a&user=b`) cannot
  be detected.
- Database upgrades are supported only between tagged public releases,
  starting with the first tagged release (the first beta); the migration
  mechanism (the runner, its checksum refusal and the tested "Upgrade
  precondition" queries) is provided and tested now. Before that release
  there is no upgrade path: an existing migration may be amended in place,
  and `migrate` refuses a database that applied its earlier text (the
  checksum differs), so recreate that database. The forward-only rule
  applies from the first tagged release.
- Conventions for writing migrations, and the limits of the append-only
  triggers, are in [`service/migrations/README.md`](service/migrations/README.md).

Tests that need PostgreSQL are `#[ignore]`d. To run them, point
`SKYOAUTH_IT_DATABASE_URL` at a server whose role may create databases and
roles (each test creates and drops its own database, always `UTF8`, so the
server's locale must be a UTF-8 one or C/POSIX; the privileges each test needs
are in the table below) and include ignored tests:

```bash
export SKYOAUTH_IT_DATABASE_URL=postgres://ci_pg_user:ci_pg_secret_1@localhost:5432/ci_pg_db_1
cargo nextest run --workspace --exclude skyoauth-scenarios --all-features --run-ignored all
# or: cargo test --workspace --exclude skyoauth-scenarios --all-features -- --include-ignored
# conformance scenarios of the `pg` environment (never ignored, need the variable):
cargo test -p skyoauth-scenarios --test pg
```

Some tests need more than `CREATEDB`. A superuser has every privilege below,
and CI connects as the service container's superuser; a role that is not one
needs each privilege its tests need (PostgreSQL 15 or later), and skips the
tests that need a superuser themselves (the last row):

| Test role privilege                                         | Needed by                                       |
| ----------------------------------------------------------- | ----------------------------------------------- |
| `CREATEDB`                                                  | every database test                             |
| `CREATEROLE`                                                | the tests that create roles: in `service/tests`, the search-path tests, `runtime_privileges.rs` (login roles, and also `NOLOGIN` roles and a `CREATEROLE` role) and every test that runs as the runtime role (`TestDb::runtime_role`, `runtime_login` and `runtime_pool`), `policy_mirror.rs` among them, `exchange_role.rs`, which also creates an exchange role, and `serve_start.rs`, `serve_audit_sink.rs`, `serve_policy_mirror.rs`, `serve_local_socket.rs` and `shutdown.rs`, which start the server as a `runtime_login`; in the `pg` scenarios, A24 (`a24_neg_store_failure_never_consumes`), A25 (`a25_neg_store_failure_is_not_a_miss`), the A48 tests that start the server's startup mirror on the runtime pool (`security::a48`, every test whose fixture is `Policy::Mirrored`), the A48 grant chain over TLS (`security::a48_grants_tls`), the A48 chains from an empty installation (`security::a48_chain`, `security::a48_chain_policy` and `security::a48_chain_workload`) and the server binary's start (`security::a48_server_start`), `demo::m1a_1`, `demo::m1a_2`, `demo::m1a_4`, `demo::m1a_5` and `demo::m1a_6`, which start the startup mirror and the servers on runtime pools, and the harness's teardown and runtime role tests. The runtime role is one per test database, `<database>_runtime`, `NOLOGIN`, with the grants file applied to it in that database only and dropped with it; the runtime pool's login inherits it |
| `GRANT SET ON PARAMETER session_replication_role TO <role>` | the replica-role tests in `service/tests` (`migrations.rs` and the `schema_*.rs` files), which `SET session_replication_role` and fail with SQLSTATE 42501 without it, and `the_role_check_refuses_a_stored_replica_session_replication_role`, `a_role_wide_stored_replica_setting_is_refused_whatever_its_case` and `a_stored_replica_setting_for_every_role_in_the_database_is_refused` in `service/tests/start_checks.rs`, which store the setting with `ALTER ROLE … SET`, `ALTER ROLE ALL IN DATABASE … SET` and `ALTER DATABASE … SET`, and `the_runtime_pool_refuses_a_connection_with_a_replica_replication_role`, `the_start_checks_refuse_a_session_with_a_replica_replication_role` and `the_start_checks_refuse_a_pinned_replica_session_on_an_origin_connection` in `service/tests/serve_start.rs`, which store it with `ALTER ROLE … SET`; of the `pg` scenarios only `a53_neg_the_database_refuses_to_store_an_active_record` in `tests/security/a53.rs` and `a53_pos_dormant_record_unchanged_across_a_forward_migration` in `tests/security/a53_migration.rs` need it |
| `GRANT pg_signal_backend TO <role>`                         | the `pg` scenarios: each drops its database with `DROP DATABASE … WITH (FORCE)`, which may terminate only backends of roles whose privileges the role has, unless it is in `pg_signal_backend`; a backend of another role still connected (an autovacuum worker, or a session of a test's login role) otherwise makes the drop fail with SQLSTATE 42501, which the harness retries for 5 seconds before it fails the test. In `service/tests`, the tests that hold a pool of a login role they create, the runtime-role tests (`TestDb::runtime_pool`), some of `runtime_privileges.rs` and `start_checks.rs`, and the tests of `serve_start.rs`, `serve_audit_sink.rs`, `serve_policy_mirror.rs`, `serve_local_socket.rs` and `shutdown.rs` whose server, a subprocess, holds a pool of one among them: one that fails can leave that role's sessions open, and a role that is not a superuser then cannot drop the database without `pg_signal_backend`, so the database is left behind; and `the_start_checks_refuse_a_pinned_replica_session_on_an_origin_connection` in `serve_start.rs`, which terminates its login's session with `pg_terminate_backend` and fails without it |
| superuser                                                   | seven tests: `the_runtime_role_check_refuses_members_of_a_superuser_role` in `service/tests/runtime_privileges.rs`, which creates a `SUPERUSER` role, and six in `service/tests/start_checks.rs`: `the_grants_step_refuses_members_of_the_server_file_and_program_roles` (grants `pg_execute_server_program` and `pg_write_server_files`), `the_role_check_refuses_a_role_that_may_set_session_replication_role` and `the_probe_refusal_names_the_login_and_the_role_it_ran_as` (grant `SET` on the parameter to another role), `the_role_check_refuses_a_superuser_and_a_member_of_one` (creates a `SUPERUSER` role), `a_stored_replica_setting_for_every_role_everywhere_is_refused_by_name` (stores `ALTER ROLE ALL SET session_replication_role`, for every database, in a transaction it never commits) and `the_role_check_refuses_a_member_of_pg_maintain_from_postgresql_17_on` (grants `pg_maintain`; on PostgreSQL 16 or earlier it returns before it asks, so there only six need one); as a role that is not a superuser each prints a notice and passes (nextest and libtest capture a passing test's output, so the notice shows only with nextest's `--no-capture` or `--success-output`, or libtest's `--nocapture` or `--show-output`), or fails when `SKYOAUTH_IT_REQUIRE_SUPERUSER` is set to a non-empty value, as CI sets it |

### Instance security policy at start

| Variable                                             | Meaning                                                                                                                                                                                                                                                                     |
| ---------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SKYOAUTH_SINGLE_ACTOR_MODE`                         | A security-posture switch: `true` lets one `security_admin` make the gated writes alone, with no second approver. Exactly `true` or `false`; unset or empty is `false`.                                                                                                     |
| `SKYOAUTH_SIGNATURE_ALGORITHMS`                      | The signature algorithm policy: a comma-separated list of `key=state`, for example `p256=flagged,rsa2048=refused`. The keys are `ed25519`, `p256`, `p384`, `p521`, `rsa2048` and `rsa`; the states `allowed`, `flagged`, `refused` and `blocked`. Unset or empty: every key `allowed`. |
| `SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING` | Set only for the one start that widens the policy (a key `refused` in the row and flagged, allowed or not named in the variable above, or a key `blocked` in the row and in any other state in the variable): exactly `<event>;<from>;<to>`, the value a refused start prints. Remove it after that start. |

`single_actor_mode`, the audit sink and the signature algorithm policy are
deployment configuration, read only online (IR-053;
[signature algorithm policy proposal](docs/proposals/signature-algorithm-policy.md)).
The policy row mirrors them, and a change takes effect at the next start:

- After its start checks and its listener's bind, and before it serves,
  the server writes them into the instance security policy row, as the
  runtime role, in one transaction. A `SKYOAUTH_ADDR` that is not an
  address (a value that is not UTF-8 included, refused without repeating
  it), or one the server cannot listen on (in use, say), stops the start
  with exit 1 before anything is written. If there is no row yet,
  it creates one at revision 1, with a new `instance_id`, and bootstrap
  later adopts that row. If the row
  differs, the server updates only the differing columns:
  `single_actor_mode`, the sink digest, the sink's validation time,
  which a changed digest clears, and `signature_algorithm_policy`. It
  keeps the row's revision, so a pending toggle stays approvable. Each
  change is an audit event: `create`, `change_sink`, `mirror` or
  `change_algorithms` (`instance_security_policy.*`, actor `system`, in
  that order). The server never writes `widening_second_approver`.
- A `refused` key is refused for new use: an operator enrollment or
  credential add, a checker create, rotation or re-enable, a keyset
  version upload or re-enable, a trust source create that names it or an update that adds it (a name
  already stored stays; `RS256` and `PS256` only when both `rsa` and
  `rsa2048` are refused), the
  approval of a pending one of these, bootstrap, and a recovery
  challenge's issue and restore. What is already in use keeps working.
- A `blocked` key is refused for new use exactly as a `refused` one is.
  In addition, an operator credential on it no longer authenticates:
  every admin request it makes is 401 `unauthenticated`, the answer to a
  disabled credential, also on a connection opened before the start that
  blocked it, and the server logs a WARN `signature_algorithm.blocked`
  naming the credential's ID. The TLS handshake itself still completes.
  A pending operation that credential requested cannot be approved (409
  `conflict`, as for a disabled requester) until its key is no longer
  blocked. Checkers and keyset versions on a blocked key are not refused
  yet: their verification is not built. Each start logs one WARN
  `signature_algorithm.blocked` per blocked key, with the number of
  enabled keyset versions, operator credentials and checkers on it; a
  count that fails or runs out of time is a WARN under that alert too,
  and the per-key WARN then comes without its numbers.
- Before a start that blocks a key, upgrade every replica to a build that
  enforces `blocked`: an older build checks only a credential's anchor,
  so a credential on the blocked key still signs in on a replica that
  runs it. Then confirm that an instance `security_admin` can sign in
  with a credential on a key that stays usable. Do not rely on the
  start's counts for this: they are logged only after the mirror has
  committed the block, and they count enabled operator credentials
  whatever their role.
- Blocking the key of every `security_admin` credential is allowed and
  locks every `security_admin` out. After bootstrap, a start that leaves
  no `security_admin` with an enabled credential on a key that is not
  blocked logs a WARN `signature_algorithm.security_admin_lockout` that
  names the lockout and the ways out (a check that fails or runs out of
  time is a WARN too, never a refusal). A recovery restore with a
  replacement key on an allowed algorithm always ends it (the recovery
  key itself is outside the policy); the restore revokes every operator
  credential and enrolls the replacement as an instance `security_admin`.
  A start whose `SKYOAUTH_SIGNATURE_ALGORITHMS` moves the key out of
  `blocked`, with the acknowledgement that start prints (below), ends it
  only if an active instance `security_admin` (enabled identity and role
  binding) still has an enabled credential on that key, which then signs
  in again. With no active `security_admin` left at all, the restore is
  the only way out.
- Online, an operator disable, credential revocation or role binding
  disable (and its dry run) that would leave no `security_admin` with an
  enabled credential on a key that is not blocked is refused (409
  `conflict`), so only a start can cause that lockout. The requester is
  itself such a `security_admin` (one on a blocked key gets 401), so the
  refusal applies to every online request, except one whose own key a
  start blocks while the request runs.
- A `flagged` key is accepted. An applied write that takes one into use,
  other than bootstrap, also appends a `<entity>.use_flagged_algorithm`
  audit event, and each start logs one WARN `signature_algorithm.flagged`
  per flagged key, with the number of enabled keyset versions that hold a
  key of it.
- `ed25519` not `allowed`
  logs a WARN that the recovery key is exempt; it stays Ed25519. The
  recovery key stays outside the policy: no key names it.
- `SKYOAUTH_SIGNATURE_ALGORITHMS` with an unknown key or state, a key
  named twice, white space or any other syntax stops the start: exit 1,
  an error naming the variable, never its value. So does a policy that
  refuses both `ed25519` and `p256`, or every key; `blocked` counts as
  `refused` here.
- A start that widens the policy against the row (a key `refused` there
  and flagged, allowed or not named in the variable, or a key `blocked`
  there and in any other state, `refused` included) stops with exit 1 and
  writes nothing, unless `SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING`
  is exactly the value the refusal prints: the ID of the latest
  `change_algorithms` event (`initial` before the first), the row's policy
  and the configured one, separated by `;`. That value passes one start
  only. A narrowing needs none. While the variable is set, each start logs
  a WARN saying whether it matched or was ignored.
- A sink configuration that is absent, partial or invalid is written as
  no sink: no digest and no validation time. So one start with no sink,
  or with a sink configuration it cannot build (an unreadable CA file
  included), stops off-host forwarding for every replica: each replica
  that still runs with a sink logs `audit_sink.not_mirrored` and forwards
  nothing until a start writes its sink again.
- Each start logs one line about the row. INFO when the server created it
  or it matched. WARN `policy_mirror.changed` when the server changed it;
  the line names the changed columns, never a value of the sink. With
  replicas, the last one to start wins, so start every replica with the
  same configuration. A replica that runs with another sink logs
  `audit_sink.digest_mismatch` and forwards nothing.
- Turning `SKYOAUTH_SINGLE_ACTOR_MODE` on weakens the second approver
  gate for the whole instance, for every replica, from that start on.
  Keep it `false` unless the instance has one operator.
- Any value of `SKYOAUTH_SINGLE_ACTOR_MODE` but `true`, `false` or empty
  (`TRUE` and `1` included) stops the start: exit 1, an error naming the
  variable, never its value.
- A write that fails also stops the start, with exit 1 and nothing
  served, and so does one that waits longer than
  `SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS` for a statement or twice that
  in all. Such a wait comes from a lock on the policy row, held for
  example by a toggle in flight, or from a lock on the audit chain head.
  The write is a few milliseconds otherwise.

### Audit sink

The external audit sink is a syslog-over-TLS receiver, set in deployment
configuration ([audit sink proposal](docs/proposals/audit-sink-forwarder.md)).
The configuration, its digest, its startup validation and the forwarder
are implemented (`skyoauth_service::audit_sink`), and the server reads
these variables after its start checks:

- No variable set: one warning-level alert, `audit_sink.not_configured`
  (`no audit sink is configured`), and the server serves as before; no event
  is forwarded.
- A partial or invalid configuration (below) never stops the server: it
  starts and serves as usual, forwards nothing, and raises
  `audit_sink.config_invalid` (error), naming the variable, never its
  value, at start and then once a minute. The environment does not change
  while the server runs: correct the configuration and restart.
- A configuration that parses: the server starts a background task and
  binds its listener without waiting for it. The task validates the sink
  (below); a failed validation raises `audit_sink.validate_failed` with
  its step, forwards nothing and is tried again after a backoff (1 second
  doubled per failure up to 60, jittered), and never stops the server.
  Once a validation passes, the task forwards the audit events on the
  server's runtime pool. No periodic validation follows a pass.
- The forwarder forwards nothing unless the instance security policy row
  holds this configuration's digest (`audit_sink_config_digest`). The
  server's start writes that digest before the task starts (see "Instance
  security policy at start"). A row without a digest logs
  `audit_sink.not_mirrored` once a minute. A row with another digest,
  written by a replica started with another configuration, logs
  `audit_sink.digest_mismatch`.
- The task records each validation result in the policy row, in its own
  short transaction. A pass writes the validation time
  (`audit_sink_validated_at`) if the row still holds this digest and no
  time. A failure clears a stored time for an unchanged digest, which
  logs `audit_sink.validation_cleared` (WARN); the sink then reads as not
  configured until a validation passes. Each write appends an
  `instance_security_policy.change_sink` audit event with outcome
  `validated` or `validation_cleared`; the start's own `change_sink`
  events read `success`.
- A sink is its endpoint (host and port) and effective server name. A
  restart with other TLS material at the same two, such as a renewed CA or
  client certificate, is no sink change: the forwarder keeps its position,
  delivers the backlog and needs no `SKYOAUTH_AUDIT_SINK_PREVIOUS_*`. To
  renew, replace the files on every replica before restarting any, keeping
  the endpoint and server name. If the sink is also to move, renew first,
  let the forwarder catch up, then move (two restarts).
- A restart with another sink hands the forwarder's cursor over to it:
  the new sink's stream starts with the earliest
  `instance_security_policy.change_sink` event with outcome `success`
  not yet sent, which may be an earlier renewal's (more events, never
  fewer), and the events before it are not sent to the new sink. The
  handover is logged at INFO, or at WARN with their count (`skipped`): always
  when the previous set is for a sink the cursor was not under, and otherwise
  when events are skipped and no drain completed through the change event,
  even if the previous sink confirmed all of them. `skipped` counts every event
  the new sink does not get, those a partial drain delivered to the previous
  one included; the drain-failure line's `through` is the last the previous
  sink confirmed. With no such event the forwarder
  refuses and logs `audit_sink.sink_changed`. When the
  `SKYOAUTH_AUDIT_SINK_PREVIOUS_*` variables (below) give the sink the
  cursor was under, the forwarder first sends it the events it had not
  confirmed, through that change event: best effort, at most 30 seconds,
  and the handover goes on if it fails (`audit_sink.previous_drain_failed`,
  error). A partial or invalid previous set logs
  `audit_sink.previous_config_invalid` (error, naming the variable) and
  nothing is drained; one for another sink is not drained either (the
  handover line is a WARN then). Remove the previous set after the
  handover.
- The forwarder that holds the cursor's lease sends the sink a heartbeat
  every 60 seconds, the first a minute after forwarding starts: an RFC
  5424 message with MSGID `heartbeat` (the event frames have `audit`)
  whose message is `{"head_hash":"<hex>","head_sequence":N}`, the
  database chain's head (`head_hash` is `null` at sequence 0). A
  heartbeat the sink does not confirm is a failed delivery, as a batch is.
- A stop signal (SIGTERM or Ctrl-C) ends the task with the listener: a
  validation or a batch in progress is dropped (the cursor moves only
  after a confirmed batch, so delivery stays at least once), and the
  forwarder releases its cursor lease, within 10 seconds,
  before the server closes its database pool; the server waits at most
  15 seconds for the task.
- The sink's status is not part of `/healthz` yet.

| Variable                               | Meaning                                                                                                                                       |
| -------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `SKYOAUTH_AUDIT_SINK_ENDPOINT`         | `host:port`: a DNS name, an IPv4 address or a bracketed IPv6 address (`[::1]:6514`); the port is required, 1 to 65535                         |
| `SKYOAUTH_AUDIT_SINK_CA_FILE`          | A PEM file of the CA certificates that sign the sink's certificate, at least one; the only trust anchors (no system roots)                    |
| `SKYOAUTH_AUDIT_SINK_SERVER_NAME`      | The name the sink's certificate must carry, a DNS name or an IP address; defaults to the endpoint's host (an IP address then needs an IP SAN) |
| `SKYOAUTH_AUDIT_SINK_CLIENT_CERT_FILE` | Optional mutual TLS: a PEM file of the client certificate chain, leaf first; set with the key file or not at all                              |
| `SKYOAUTH_AUDIT_SINK_CLIENT_KEY_FILE`  | Optional mutual TLS: a PEM file holding exactly one private key (PKCS#8, SEC 1 or PKCS#1); set with the certificate file or not at all        |
| `SKYOAUTH_AUDIT_SINK_PREVIOUS_*`       | Optional, for a sink change: `ENDPOINT`, `CA_FILE`, `SERVER_NAME`, `CLIENT_CERT_FILE` and `CLIENT_KEY_FILE` of the previous sink, by the same rules; read only when a sink is configured |

- An empty variable counts as unset. No variable at all means no sink is
  configured. A partial configuration (the endpoint without the CA file, a
  CA file, server name or client file without the endpoint, one client file
  without the other) is an error. There is no plaintext fallback. Errors
  name the variable, never its value. The file variables are native paths
  and need not be UTF-8; an endpoint or server name that is not valid
  UTF-8 is an error, never taken as unset.
- Each file must be a regular file (a symbolic link to one is followed) of
  at most 1 MiB: a FIFO, a device, a directory, an unreadable, empty or
  larger file is an error.
- A certificate file holds only `CERTIFICATE` sections, at least one: a
  line with `-----BEGIN` that does not start a `CERTIFICATE` section is an
  error, a `TRUSTED CERTIFICATE` or `ENCRYPTED PRIVATE KEY` section among
  them (the PEM parser would skip such a section silently; the
  configuration refuses it). The key file holds exactly one section, a
  `PRIVATE KEY` (PKCS#8), `EC PRIVATE KEY` (SEC 1) or `RSA PRIVATE KEY`
  (PKCS#1) one; an encrypted key is refused. Every certificate of the
  client certificate file, the leaf and each intermediate, must parse as
  an X.509 certificate (as `rustls`'s certificate checks parse one), so a
  malformed intermediate is refused before the digest is computed.
- The client key may be RSA of 2048 to 8192 bits (PKCS#8 or PKCS#1), ECDSA
  on P-256, P-384 or P-521 (PKCS#8 or SEC 1) or Ed25519 (PKCS#8), the kinds
  the `aws-lc-rs` provider signs with, and the supported kinds. Any other
  kind that the provider does not load (Ed448, ECDSA on another curve, RSA
  outside 2048 to 8192 bits) is refused as an unsupported key, and so is a
  key that does not match the client certificate. P-521 and RSA above 4096 bits came with the move from the
  `ring` provider to `aws-lc-rs`
  ([plan](docs/proposals/aws-lc-rs-migration-plan.md), PR 1); TLS is
  outside the signature algorithm policy. The supported kinds are the ones
  listed above. The sink does not restrict beyond what the provider loads
  and verifies, so the provider also loads ML-DSA-44, -65 and -87 client
  keys and its verifier has ML-DSA signature schemes for a peer
  certificate: that is an unadvertised consequence of the provider, in both
  directions (the client key and the sink's certificate), not a supported
  kind, with no fixture or test here (tracked in the tasks: refuse or pin
  ML-DSA client keys).
- The endpoint's host is not an unspecified address: `0.0.0.0`, `[::]` and
  `[::ffff:0.0.0.0]` are refused. A DNS name, in the endpoint or the server
  name, is ASCII: a U-label (a name with non-ASCII characters) is refused;
  write its A-label (`xn--` form) instead. A trailing dot and an IPv6 zone
  are refused too.
- A validation error leaves the sink unvalidated: it raises an alert and
  never stops the service, so emergency disable and standby promotion are
  never refused. A configuration error (a partial or invalid
  configuration) does not stop the start either, as above. Failing the
  start on either is an option for the user, not chosen here (see the
  [proposal](docs/proposals/audit-sink-forwarder.md), open questions 4
  and 5).
- Validation connects with TLS 1.2 or 1.3, checks the certificate against
  the CA file and the server name, sends no event, and runs the
  `close_notify` exchange: we send our `close_notify` and keep the TCP
  connection open for writing; the sink must answer with its own
  `close_notify` before it sees our FIN (a sink that waits for our FIN
  first fails as `peer_silent`); only then do we half-close, and the sink
  must end the connection with a FIN, sending nothing after its
  `close_notify`, not even in the same segment (`drain`). Resolve, connect and
  handshake have 10 seconds together, the exchange another 10, so a
  validation can take up to 20 seconds. The resolved addresses are tried in
  order, one at a time, each within its share of what remains of the 10
  seconds (the remaining time divided by the addresses left), so an address
  that never answers cannot use it all. A failure reports only its step
  (`resolve`, `connect`, `handshake`, `certificate_untrusted`,
  `certificate_name`, `certificate_expired`, `protocol`, `peer_alert`,
  `write`, `drain`, `peer_silent`, `timeout`).
- The sink's certificate must use a key the `aws-lc-rs` provider verifies
  (the supported ones: RSA, ECDSA on P-256, P-384 or P-521, Ed25519; the
  verifier also has ML-DSA schemes, not a supported kind, see above); a P-521 sink certificate
  validates (a test fixture holds one, and so does a P-521 client key).
- The client offers the key exchange groups X25519MLKEM768 (the hybrid
  post-quantum group, preferred), X25519, P-256 and P-384, in that order,
  with key shares for X25519MLKEM768 and X25519, so a sink with X25519 but
  without the hybrid group completes a fresh handshake without a retry when
  it selects X25519; a sink that supports X25519 but prefers P-256 can
  still ask for a P-256 share and cost a retry. `rustls` remembers the group a server negotiated and
  may offer only that share on a reconnect to the same name, so a
  reconnect to another backend behind that name that supports neither the
  remembered group may need a retry. TLS 1.2 uses the classical groups
  only.
- The configuration digest covers the endpoint, the effective server name
  and the SHA-256 of each CA and client certificate, not the file paths or
  the key: a rotated certificate changes it.
- The forwarder sends each audit event as one RFC 5424 message,
  `<110>1 TIMESTAMP - skyoauth - audit - MSG`, in RFC 5425 octet-counted
  framing, at most 8 KiB per frame. MSG is the event's IR-056 envelope as
  JSON with its `hash` and `prev_hash` (lowercase hex) added. It sends a
  batch per TLS connection and counts the batch delivered only after the
  sink answered our `close_notify` with its own and closed cleanly, so a
  sink may receive an event more than once: it deduplicates by
  `(sequence, hash)` and alerts on a gap, a fork or a broken link (the
  proposal's "Receiver rules"). Its position is the table
  `audit_sink_cursor` (migration `0012`), and it forwards nothing unless
  the instance policy row holds this configuration's digest, which the
  server's start writes.

#### Issuance backlog bound

The signature issuance record ([issuance log
proposal](docs/proposals/issuance-log.md)) refuses issuance once the
undelivered records reach a bound, so that a sink outage cannot fill the
database. The server alerts `issuance_record.backlog_half_bound` at half of
it. Nothing issues tokens yet.

| Variable                                | Meaning                                                                                        |
| --------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `SKYOAUTH_ISSUANCE_MAX_BACKLOG_RECORDS` | The most undelivered records, the new one included: a whole number from 1, default 1000000     |
| `SKYOAUTH_ISSUANCE_MAX_BACKLOG_SECONDS` | The greatest age of the oldest undelivered record, in seconds: 1 to 31536000, default 86400    |

- An empty variable counts as unset. A value that is not such a number
  refuses the start, naming its variable, never the value.
- Set both the same on every replica: each checks and alerts by its own.
- The count is the span of the undelivered records' ids, so it includes the
  gaps left by issuances rolled back after their insert. The alert's
  `undelivered_records` can exceed the bound while few rows are stored; it
  clears once the rows below the gap are delivered.
- Replicas issuing at once can each take the last place, so the undelivered
  records can exceed the bound by fewer than the finalize transactions in
  flight. Size storage with room beyond it.
- A very small value refuses issuance while the sink is healthy: a record
  waits up to about 10 seconds to be sealed before it can be delivered, and
  counts until then.

### Admin listener

The admin listener serves the admin API (`/admin/v1/...`) over HTTP/1.1
on a private, mutual-TLS listener of its own, beside `SKYOAUTH_ADDR`
(S7b of the [admin listener proposal](docs/proposals/s7-admin-listener.md),
which holds the full specification). It is off unless
`SKYOAUTH_ADMIN_ADDR` is set: without it, the server logs one INFO line and
serves no admin API. A partial or invalid configuration refuses the start
(exit 1). The refusal names the variable and never repeats a value, a
file's path or content, or key or certificate material; it may name a
trust anchor reference from the trust anchors file.

| Variable                              | Meaning                                                                                                                                                                      |
| ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SKYOAUTH_ADMIN_ADDR`                 | `host:port`, resolved at start; every address it resolves to is bound. Unset or empty: no admin listener                                                                     |
| `SKYOAUTH_ADMIN_TLS_CERT_FILE`        | Required with the address: a PEM file of the listener's certificate chain, leaf first, `CERTIFICATE` sections only, at least one                                            |
| `SKYOAUTH_ADMIN_TLS_KEY_FILE`         | Required with the address: a PEM file of exactly one private key (PKCS#8, SEC 1 or PKCS#1): Ed25519, ECDSA P-256, P-384 or P-521, or RSA of 2048 to 8192 bits; it must match the chain's first certificate |
| `SKYOAUTH_ADMIN_TRUST_ANCHORS_FILE`   | Required with the address: a JSON object mapping each trust anchor reference (`trust_anchor_ref`: 1 to 2048 bytes, no space or control character) to the path of its client CA bundle, a PEM file of `CERTIFICATE` sections only, at least one; 1 to 16 references |
| `SKYOAUTH_ADMIN_MAX_CONNECTIONS`      | TCP connections at once, handshakes included: 1 to 1024, default 64                                                                                                          |
| `SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS`      | `lock_timeout` of every admin transaction: 1 to 60000, default 5000, at most the statement bound                                                                             |
| `SKYOAUTH_ADMIN_STATEMENT_TIMEOUT_MS` | `statement_timeout` of every admin transaction: 1 to 300000, default 30000; below 5000 it also needs `SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS` set to at most it                        |

- Without `SKYOAUTH_ADMIN_ADDR`, setting (to a non-empty value; an empty
  value counts as unset) `SKYOAUTH_ADMIN_TLS_CERT_FILE`,
  `SKYOAUTH_ADMIN_TLS_KEY_FILE`, `SKYOAUTH_ADMIN_TRUST_ANCHORS_FILE` or
  `SKYOAUTH_ADMIN_MAX_CONNECTIONS` refuses the start, naming
  `SKYOAUTH_ADMIN_ADDR`. The two timeouts are the exception: without the
  address they are not read at all, so even an invalid value is ignored
  and the server starts with the admin listener off. With the address,
  an invalid timeout refuses the start, naming its variable.
- Each file, the CA bundles included, is a non-empty regular file of at
  most 1 MiB.
- One wait may exceed the two timeouts: a write of an issuer key (enroll,
  promote, retire, disable) waits for the exchanges in progress under
  timeouts of at least 8 seconds, however low they are set, here or on the
  database role.
- A resolved admin address (of a port other than 0) may not be on the
  same port as an address the HTTP listener is bound to when the two
  addresses are the same (an IPv4-mapped IPv6 address read as IPv4) or
  either is a wildcard; the same rule holds between the admin addresses
  themselves. A wildcard address (`0.0.0.0`, `[::]`) is served with a
  WARN: the admin listener is for a private network only.
- No CA (subject and public key) may sit in two references' bundles.
  Advice, not a requirement:
  prefer client CAs with a P-256 or Ed25519 key. A client that knows an
  anchor's name can send a crafted chain at the intermediate cap (3)
  that costs a signature check against that anchor for each partial
  path, before it is authenticated. Measured in #398 (release build, 4
  vCPUs, 16 bundles each holding one anchor of the name, the chain at the
  cap; medians, not a bound): the handshake's pass costs a median of
  about 20 ms per call with P-256 anchors, 10 ms with Ed25519, 54 ms with
  P-384, 90 ms with P-521 and 77 ms with RSA-8192, and the pass after the
  handshake about the same again. These are medians of one measurement,
  not a latency ceiling: the earlier measurement's worst case per crafted
  handshake, both passes, was about 175 ms (P-521), and a slower or
  busier host costs more.
- With the admin listener configured, it needs a database pool of at
  least 3 connections: with `SKYOAUTH_DATABASE_MAX_CONNECTIONS` below 3
  the start is refused with a message that names that variable. Its
  requests in flight are capped at the pool's size less 2; a request
  over the cap is answered at once 503 `auth_unavailable` with
  `Retry-After: 1`, nothing of it started.
- The listener speaks TLS 1.3 only, with the key exchange groups
  X25519MLKEM768 and X25519 only (a client must offer one of them), and
  no session tickets or early data. Its only ALPN protocol is
  `http/1.1`: a client must offer it, and may offer others beside it
  (`h2` and `http/1.1`, say, negotiates `http/1.1`); a client that offers
  no ALPN, or a list without `http/1.1`, is not served.
- The client must present a certificate chain that verifies under one of
  the bundles. It may send at most 3 certificates after the leaf,
  including any it does not need: the verifier counts every certificate
  after the leaf toward the cap, used on the verified path or not. Only
  the leaf and the intermediates on the verified path are checked for
  `clientAuth`: each of them that has an extended key usage extension
  must list it. Its leaf's key must
  be Ed25519 or ECDSA P-256 (any other leaf key is refused at the
  handshake); the CAs of its chain may sign with Ed25519, ECDSA P-256,
  P-384 or P-521, or RSA (PKCS#1 or PSS) of 2048 to 8192 bits. ML-DSA is
  refused everywhere.
- After the handshake, an unknown path or method is answered 404 without
  any credential check. A request to an admin route that reaches
  authentication (a malformed path, query or body is answered 400 before
  the credential is looked up) needs an admin credential enrolled with the leaf's key whose `trust_anchor_ref` is a
  reference the chain verified under, and that is usable (enabled,
  unrevoked, of an enabled operator); otherwise it is answered 401. A
  usable credential without a role binding that grants the request is
  answered 403.

### Replay digest keys

A single-use proof is consumed by storing a keyed digest of it, an
HMAC-SHA-256 under a replay digest key whose version ID is stored with the
row (U4 of the [M2 decision record](docs/proposals/m2-decision-record.md#owner-decisions)).
The keys come from deployment configuration, are never stored in the
database or exported, and rotate at a restart under the drain rule of the
[migrations README](service/migrations/README.md) ("keep replay detection
across digest-key rotation with a drain deadline"). Nothing consumes a
single-use proof yet (M2 WP9), so the variable may be unset; the server then
logs one INFO line.

| Variable                    | Meaning                                                                                                                                  |
| --------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `SKYOAUTH_REPLAY_KEYS_FILE` | The absolute path of the keys' JSON file, read once at start, before the server connects. Unset or empty: no replay digest keys          |

The file is one JSON object:

```json
{
  "max_proof_ttl_seconds": 3600,
  "current": {"version": "r2", "key_file": "/run/skyoauth/replay/r2.key"},
  "retiring": [
    {"version": "r1", "key_file": "/run/skyoauth/replay/r1.key", "cutover_at": 1798761600}
  ]
}
```

- `current` is required; `max_proof_ttl_seconds` is optional, from 60 to
  86400, default 3600; `retiring` is optional, at most 7 keys (with the
  current key, the 8 rows one consumption may write). No other member is
  allowed, and no member may be given twice.
- A `version` is 1 to 64 characters of `A`-`Z`, `a`-`z`, `0`-`9`, `.`, `_`
  and `-`, unique in the file. A `key_file` is an absolute path to a
  regular file of 32 to 64 bytes: its raw bytes are the key, all of them,
  a trailing newline included. Create one with, for example,
  `(umask 077; head -c 32 /dev/urandom > r2.key)`. No two entries may hold
  the same key (bytes that differ only in trailing zeros are one key).
  `cutover_at` is a whole number of seconds since the Unix epoch, at most
  30 days ahead.
- A retiring key drains until `cutover_at + max_proof_ttl_seconds + 240`
  seconds (twice the clock-skew ceiling of 120 s, the skew a proof's `iat`
  may be ahead and the skew its `exp` may be behind, used until a skew
  setting exists). While it drains, a consumption also writes a row under it; from
  then on, nothing is. A drain that has already ended is a WARN naming the
  key's position in `retiring`, not a refusal: remove the key from the file.
- An invalid file or key file refuses the start (exit 1). The refusal names
  the variable and a key by its place (the current key, or its position in
  `retiring`), never a version, a path, a time or key material.

What the service cannot detect, and the deployment must keep:

- `cutover_at` must be no earlier than the stop of the last replica that
  wrote only the old key. A later value, one in the future included, is
  safe: it only lengthens the drain.
- Reusing a version ID with other key bytes, and dropping a retiring key
  from the file before its drain ends, are forbidden: the service cannot
  detect either, and either loses replay protection.
- A proof's lifetime is `exp − iat`, `iat` required; one longer than
  `max_proof_ttl_seconds` is to be refused (M2 WP9). Do not lower
  `max_proof_ttl_seconds` while a key drains, and cut over with a lower
  value only once the old value plus 240 s has passed since the last
  replica with the old value stopped: a proof it accepted could otherwise
  outlive the shorter drain.
- Every replica's files must agree (the same versions, key bytes,
  `cutover_at` and `max_proof_ttl_seconds`): keeping them so is the
  deployment's obligation.
- These keys are separate from the session and token hash keys
  (OQ-ADR003-1); do not reuse one key for both.

## Operator

`skyoauth-operator` is the workstation library and the command line of the
same name, whose offline commands check a recovery challenge, sign it with
the recovery key of a seed file into a new response file (`--out`), and check
the signed response, without a network or a socket. Run it as the seed
file's owner and never install it setuid or setgid. The first release
supports Linux only: macOS and Windows support is deferred to a later
release, not dropped (tasks §8, "Platforms of the first release", in
[docs/skyoauth-tasks.md](docs/skyoauth-tasks.md)), so the Windows notes
below describe the binary as built, not a supported platform. The commands, the
artifact formats, the seed file's rules (on Windows its protection is not
checked) and the exit codes are in
[the operator CLI proposal](docs/proposals/operator-cli-artifacts.md).
Those offline commands read no socket. Five online commands do: they talk
to the service over its deployment-local Unix socket, on the service's host
(not on Windows): `--service-uid` names the service's UID, and `--socket`
the socket's path, by default `/run/skyoauth/local.sock`, the service's
default. In a Kubernetes pod they run inside the service's container,
reached with `kubectl exec`, with the same two flags (the procedure is
section 7 of [the binding slice](docs/proposals/local-socket-binding.md#7-pod-access)).
`bootstrap`, `issue-challenge` (which writes the
challenge to a new `--out`) and `restore` write, each with one request
that is never repeated: a write whose outcome is unknown exits 5 with the
command that reconciles it (for `issue-challenge`, which cannot be
reconciled: issue again); `preview` and `status` only read and change
nothing. They are in
[the online commands proposal](docs/proposals/operator-cli-online.md).
One remote command (Unix only), `remote status`, reads the admin
listener's instance identity over mutual TLS (TLS 1.3 only, `--ca` alone
as trust, the client's `--cert` chain and its PKCS#8 `--key`, a key
matched with the first `--cert` certificate before any connection) and
compares it byte for byte with `--instance-id`. Its exit codes: 0 when
it matches; 2 for a usage error (a wait out of range, 51 to 1000000000
seconds, included), before any file is read; 3 when a credential file
cannot be read as required (its I/O, or its type, owner or permissions),
or the result cannot be written;
1 when a credential file's contents are refused (a key that is not the
first `--cert` certificate's included), for another instance or for an
error of the admin catalogue; 6 only for a failure of the exchange (the
connection, the handshake, the client's checks, a wait run out, a
malformed or uncatalogued response). Nothing is changed; it never exits
5. Thirty-six remote reads (Unix only), `remote operations list` and `get`,
`remote tenants list` and `get` (the instance's tenants, each one's name,
`secret_namespace`, status and the instance policy's two mirrors; a get's
`--tenant`), `remote principals list` and `get` (the workload and service
principals of a `--tenant`, each one's kind, name and status, never a
human principal; a get's `--principal`), `remote services list` and `get`
(the service identities of a `--tenant`, each one's name, `max_scopes`,
`max_resource_constraints`, audiences and status; a get's `--service`),
`remote bindings list` and `get` (the principal bindings of a `--tenant`,
each one's name, trust source, profile, `claim_match_policy`, workload
principal and status; a get's `--binding`),
`remote grants list` and `get` (the service grants of a `--tenant`, each
one's name, actor, target service, mode, scopes, default scopes, resource
constraints, `max_ttl`, `valid_until`, status, activation state, bindings,
audiences and revision; a get's `--grant`),
`remote issuer-keys list` and `get` (the instance's issuer keys, the keys
that sign its access tokens, retired and disabled ones too, each one's
algorithm, public key, the name of its private key's file, times,
signing state, status and revision; a get's `--kid`),
`remote resource-servers list` and `get` (the instance's resource servers;
a get's `--resource-server`), `remote tenant-assignments list` and `get`
(the tenant assignments of a `--resource-server`; a get's
`--assignment`), `remote actions list` and `get` (the actions of a
`--resource-server`; a get's `--action`), `remote checkers list` and
`get` (the checker identities of a `--resource-server`, each one's key
identity, algorithm and tenant set, never key material; a get's
`--checker`),
`remote trust-sources list` and `get`, `remote keysets list` and `get`,
`remote keyset-versions list`
and `get`, `remote egress-allowlist list` and `get`, `remote operators
list` and `get`, `remote credentials list` and `get` and `remote
operator-roles list` and `get`, make the same
connection and
instance check, then send their one `GET` on it: the instance's
operations, or a tenant's with `--tenant`, a tenant's trust sources,
a tenant's trust keysets (a get's `--keyset`; each keyset's name, status
and revision),
the versions of a tenant's keyset (`--tenant` and `--keyset`; each
version's fingerprint, window, status, provenance and revision, never its
keys), the entries of the instance's egress allowlist (a get's
`--entry`; each entry's purpose, exact destination, status and revision;
a list with `--tenant` reads the tenant's view of them instead, a tenant
`trust_admin`'s or `auditor`'s, without the revision),
the instance's operators (a get's `--operator`), an operator's
credentials (`--operator`, a get's `--credential`; each one's status and
revocation time, a get's also its public identity and trust anchor
reference, never key material) and the role bindings (a get's
`--binding`; each one's operator, role, tenant or `null`, status and
revision).
A list prints one page and its `next`, the `--after` of the following
page (`null` after the last); each response must be exactly its route's
shape, at most 1 MiB. Their exit codes are those of `remote status`.
Three remote decisions (Unix only), `remote operations approve`, `cancel`
and `reject`, read and print the operation for review on one connection
(an approve's `--request-digest` and `--expected-revision` must match it,
else exit 1 and the decision is not sent), then send the decision on a
second connection to the same server certificate: exit 0 applied, 1
refused, 6 the decision not sent, and 5 when it was sent and its outcome
is unknown (read the operation with `remote operations get` before
running it again). Three trust source writes (Unix only), `remote
trust-sources create`, `update` and `disable`, send the write on one
connection after the instance check (create and update the `--body`
file, a JSON object of at most 64 KiB checked for syntax only): exit 0
when it is applied, and exit 0 too when it is pending, not applied until
a distinct `security_admin` approves it; 1 refused, 6 not sent, 5 sent
with its outcome unknown (reconcile as the message says before running
it again). Two trust keyset writes (Unix only), `remote keysets create`
and `update`, write a tenant's keysets, the parents of their versions,
the same way, with no body file (create its `--name` and `--status`;
update a `--keyset`'s name and status, a full replace, at an
`--expected-revision`), with the same exit codes; there is no `disable`,
since the service serves no short disable of a keyset: an update with
`--status disabled` disables it. Every create, enabled or disabled, and
every re-enable (a disabled keyset updated to `enabled`) without
`--acknowledge-widening` is sent and the service's refusal reported
(exit 1); every other update is applied at once. Three keyset version writes (Unix only), `remote
keyset-versions create`, `enable` and `disable`, are sent the same way
(create the `--body` file, a JSON object of at most 128 KiB checked for
syntax only; enable and disable a `--version` at an
`--expected-revision`, with no body file), with the same exit codes; a
create or an enable without `--acknowledge-widening` is sent and the
service's refusal reported (exit 1), and a disable is never gated.
`remote instance-security-policy get` (Unix only) reads the instance
security policy as the other reads do, and `remote
instance-security-policy update` sets its `widening_second_approver`
(`--widening-second-approver true|false` at an `--expected-revision`,
with no body file) as a keyset version enable is sent, with the same
exit codes; setting it to `false` without `--acknowledge-widening` is
sent and the service's refusal reported (exit 1). Three egress allowlist
writes (Unix only), `remote egress-allowlist create`, `enable` and
`disable`, write the instance's allowlist with no `--tenant` and no body
file (create its `--purpose`, `--exact-destination` and `--status`;
enable and disable an `--entry` at an `--expected-revision`), with the
same exit codes; a create (a disabled one too) or an enable without
`--acknowledge-widening` is sent and the service's refusal reported (exit
1), and a disable is never gated. Three role binding writes (Unix only),
`remote operator-roles create`, `enable` and `disable`, write the role
bindings the same way, with no body file (create its `--operator`,
`--role` and optional `--tenant`, the binding's scope, the instance's
without it; enable and disable a `--binding` at an
`--expected-revision`), with the same exit codes; a create or an enable
without `--acknowledge-widening` is sent and the service's refusal
reported (exit 1), and a disable is never gated. Three resource server
writes (Unix only), `remote resource-servers create`, `update` and
`disable`, write the instance's resource servers (create and update the
`--body` file, a JSON object of at most 64 KiB checked for syntax only;
update and disable a `--resource-server` at an `--expected-revision`);
none is gated or takes `--acknowledge-widening`: exit 0 applied, 1
refused, 6 not sent, 5 sent with its outcome unknown. Three tenant
assignment writes (Unix only), `remote tenant-assignments create`,
`update` and `disable`, write the tenant assignments of a
`--resource-server` the same way (create and update the `--body` file:
a create's takes the `tenant_id`, an update's the four mutable members,
`allowed_profiles`, `allowed_scopes`, `constraint_versions` and `status`;
update and disable an `--assignment` at an `--expected-revision`), with
the same exit codes; none is gated or takes
`--acknowledge-widening`. Two action writes (Unix only), `remote actions
create` and `update`, write the actions of a `--resource-server` the same
way (create and update the `--body` file: a create's takes the
`action_name` and every member below, an update's the eight mutable
members, `required_scopes`, `accepted_profiles`,
`required_resource_dimensions`, `live_check_required`, `stream_capable`,
`max_stream_duration_seconds` (`null` for none),
`max_session_lease_seconds` and `status`; update an `--action` at an
`--expected-revision`), with the same exit codes; there is no `disable`,
since the service serves no short disable of an action: an update whose
body has the `status` `disabled` disables it, and that body must hold the
other seven members at their current values, as `remote actions get
--json` shows them (an update replaces all eight). The action bodies and
objects changed with these members, so upgrade the operator and the
service together. Four checker writes
(Unix only), `remote checkers create`, `update`, `tenants add` and
`tenants remove`, write the checker identities of a `--resource-server`
the same way, each body the command's own: a create sends the
`--public-key` file's key (read as an enrollment's) and `--status`; an
update of a `--checker` at an `--expected-revision` sends `--status` and
either a new `--public-key` (a rotation) or none (the key kept); `tenants
add` and `tenants remove` add a `--tenant` to the checker's tenant set or
remove it (a `DELETE`) at an `--expected-revision`. They have the same
exit codes; there is no `disable`, since the service serves no short
disable of a checker: an update with `--status disabled` and no
`--public-key` disables it. A key the service never takes (other than
an Ed25519 or uncompressed P-256 `SubjectPublicKeyInfo` with a valid
point) is still sent,
and a success to it is exit 5. Three tenant writes (Unix only), `remote
tenants create`, `update` and `disable`, write the instance's tenants the
same way, each body the command's own: a create sends `--name` and
`--status` (the tenant's ID and `secret_namespace` are the service's); an
update of a `--tenant` at an `--expected-revision` sends both (a full
replace); a disable sends `{"status":"disabled"}` with the revision. They
have the same exit codes; none is gated or takes `--acknowledge-widening`,
a disabled tenant takes only a write that keeps its name
(`tenant_disabled`), and since a name is neither unique nor fixed, an
unknown create is reconciled by reviewing the list with independent
confirmation, never by a name found or not. A create, or an update to
`disabled`, refuses a name that the widest update could not carry within
the service's 64 KiB body (exit 3, nothing sent), since the one way to
enable a disabled tenant is an update carrying its name. Three principal
writes (Unix only), `remote principals create`, `update` and `disable`,
write the principals of a `--tenant` the same way, each body the
command's own: a create sends `--name` and `--status` and makes a
workload principal (its ID is the service's); an update of a
`--principal` at an `--expected-revision` sends both (a full replace, of a
workload or a service principal); a disable sends
`{"status":"disabled"}` with the revision. They have the same exit codes;
none is gated or takes `--acknowledge-widening`. `--name` must be one the
service stores, 1 to 2048 bytes with no control character (else exit 2,
nothing sent); it is unique among the tenant's principals of one kind but
can be changed by an update, so after an unknown create a workload
principal of that name means the name is held (do not run it again), and
none is reconciled by reviewing the list with independent confirmation.
A disabled tenant takes no create, and of an update only one that keeps
the name and leaves the principal disabled (`tenant_disabled`). Five
service identity writes (Unix only), `remote services create`, `update`
and `disable`, and `remote services audiences add` and `audiences
remove`, write the service identities of a `--tenant` the same way, with
the same exit codes; none is gated or takes `--acknowledge-widening`. A
create sends the `--body` file (`name`, `max_scopes`,
`max_resource_constraints`, `resource_server_ids` and `status`, read as a
resource server's) and makes a service principal and its identity, one
ID, the service's; an update of a `--service` at an
`--expected-revision` sends its file (a full replace of all but the
audiences, or `{"status":"disabled"}` alone, the short disable); a
disable sends the short disable; `audiences add` and `audiences remove`
add or remove a `--resource-server` (a `DELETE`) at an
`--expected-revision`. A body the service refuses is still sent, and a
success to it is exit 5. There is no short enable: an update to
`enabled` enables a disabled service, and may change its name, scopes and
constraints at once. After an unknown
create, a service or a service principal of that name means the name is
held (do not run it again), and none is reconciled by reviewing the list
with independent confirmation. Four principal binding writes (Unix only),
`remote bindings create`, `update`, `disable` and `delete`, write the
principal bindings of a `--tenant` the same way, with the same exit
codes. A create sends the `--body` file (`name`, `trust_source_id`,
`profile`, `claim_match_policy`, `workload_principal_id` and `status`);
an update of a `--binding` at an `--expected-revision` sends its file (a
full replace of the name, profile, policy and status, or
`{"status":"disabled"}` alone, the short disable); a disable sends the
short disable; a delete sends `{"expected_revision":N}` (a `DELETE`).
Every create, delete and update but a disable-only one widens access:
without `--acknowledge-widening` the service refuses it
(`widening_not_acknowledged`); with it, the write is applied or left
pending for a distinct `security_admin`'s approval (a pending create's
plan must hold complete records of its trust source and workload
principal of the `--tenant`, else exit 5; a decision on a binding
operation needs its `--tenant`). A disable is applied at once and takes
no flag. A body the service refuses is still sent, and
a success to it is exit 5. A create has no idempotency key and a pending
create reads no name, so a repeat can queue a second operation or, once
the first binding's name has changed, make a second binding: a binding
or an operation found by the name is only a candidate. Eight service
grant writes (Unix only), `remote grants create`, `update`, `disable`
and `delete`, and `remote grants bindings add` and `remove` and `remote
grants audiences add` and `remove`, write the service grants of a
`--tenant` the same way, with the same exit codes. A create sends the
`--body` file (`name`, `actor_principal_id`, `target_service_id`, `mode`,
`scopes`, `default_scopes`, `resource_constraints`, `max_ttl`,
`valid_until`, `status`, `activation_state`, `allowed_binding_ids` and
`resource_server_ids`); an update of a `--grant` at an
`--expected-revision` sends its file (a full replace of the eight mutable
members, or `{"status":"disabled"}` alone, the short disable); a disable
sends the short disable; a delete sends `{"expected_revision":N}` (a
`DELETE`); `bindings add` and `audiences add` send the `--binding` or the
`--resource-server` with the revision, and the removals delete it from
the grant's list. Every create but a dormant impersonation grant's
(`impersonation`, `disabled`, `requires_reapproval`, applied at once),
every delete, every addition and every update but a disable-only one
widens access: without `--acknowledge-widening` the service refuses it;
with it, the write is applied or left pending for a distinct
`security_admin`'s approval (a pending plan must hold complete records of
the rows it names, else exit 5; a decision on a grant operation needs its
`--tenant`, and an approve checks the answer against the plan). A
disable and a removal are applied at once and take no flag. A body the
service refuses is still sent, and a success to it is exit 5. After an
unknown create, a grant of that name is only a candidate: its actor,
target and mode, both lists and every other member sent are compared,
and it is run again only with independent confirmation. Four issuer key
writes (Unix only), `remote issuer-keys enroll`, `promote`, `retire` and
`disable`, write the instance's issuer keys with no `--tenant` and no
body file, each body the command's own, with the same exit codes; none
is gated or takes `--acknowledge-widening`. An enrollment sends
`--algorithm` (`ES256` or `ES384`), the `--public-key` file's key (read
as a checker's), `--signing-key-reference` (the plain file name of the
private key on the service's host; a refused value is not echoed) and an optional
`--valid-until`, and makes an enabled standby key (its kid is the
service's); a promote, a retire and a disable of a `--kid` at an
`--expected-revision` make it the active key (retiring the key that
was), retire a standby key, or disable it. A key or a time the service
never takes is still sent, and a success to it is exit 5. The service
answers an enrollment's `conflict` for three causes it does not tell
apart (no audit sink set and validated, a failed audit forwarder, or the
public key held by a key already), so the message names each. After an
unknown enrollment, a key holding the public key means an enrollment of
it committed, since a public key is held by one key at most and never
changed or deleted. Two narrowings (Unix
only), `remote operators disable` (an `--operator`) and `remote
credentials revoke` (a `--credential` of an `--operator`), send exactly
`{"status":"disabled"}` the same way, with the same exit codes; neither
is ever gated nor acknowledged; a repeat the service refuses
(`stale_revision`) is followed by one read of the row (never a second
`PATCH`), reported already disabled or revoked (exit 0) or, if still
enabled, an unexpected state (exit 1); and one that would leave no
active instance `security_admin` is refused (`conflict`). Two widenings (Unix only), `remote operators enroll` (a new
operator and its first credential) and `remote credentials add` (a
credential of an `--operator`), send the `--public-key` file's key (DER
or one `PUBLIC KEY` PEM section, never a private key) and its
`--trust-anchor-ref` the same way, with the same exit codes; a
`--public-key` file that cannot be read or is not one public key is exit
3, nothing sent; either
without `--acknowledge-widening` is sent and the service's refusal
reported (exit 1), and no message shows the key, the file or the
reference. A flag's value may also be given as `--flag=VALUE`, the one
way to give a value that begins with `--`. Every S9b remote family is
built (the workload object families follow as S10b, of which
`resource-servers`, `tenant-assignments`, `actions`, `checkers`,
`tenants`, `principals`, `services`, `bindings` and `grants` are built);
S9b's are in
[the remote client proposal](docs/proposals/operator-cli-remote.md),
whose [overview](docs/proposals/operator-cli-remote.md#s9b-as-built-overview)
lists the commands, the exit codes they share and the open rows.

```bash
cargo test -p skyoauth-operator --all-features
cargo run -p skyoauth-operator -- --help
```

## TypeScript client

Requires Node.js 22.12 or later.

```bash
cd clients/typescript
npm ci
npm run format:check
npm run lint
npm run typecheck
npm test
npm run coverage   # fails if any coverage metric is below 85%
npm run build
```

Linting uses [oxlint](https://oxc.rs) with type-aware rules
(`oxlint-tsgolint`), configured in `clients/typescript/.oxlintrc.json`. It is
used instead of ESLint because `typescript-eslint` does not yet support
TypeScript 7.

## CI

GitHub Actions runs on pushes to `main` and on pull requests:

- Rust: formatting, clippy, tests, doctests and rustdoc on x86_64 and aarch64
  Linux; the coverage gate; and a `cargo check` on the minimum supported Rust
  version declared in `Cargo.toml`. The tests, the doctests and the coverage
  gate exclude the conformance scenario package `skyoauth-scenarios`
  (`tests/`), which only the `scenarios-*` jobs run. The coverage gate
  (`rust-coverage`, x86_64 Linux) runs `cargo coverage` with `-- --include-ignored` against the same
  pinned PostgreSQL 17 service container as `service-nextest`, so the
  PostgreSQL tests count toward it.
- Scenarios on PostgreSQL (`scenarios-pg`): `cargo nextest run -p
  skyoauth-scenarios --test pg --profile ci` runs the conformance scenario
  tests of the `pg` environment (Rust names `a<NN>_<pos|neg>_…`, see
  `docs/testing/conformance-layout.md` §1.2 and §3) against a PostgreSQL 17
  service container, reached through `SKYOAUTH_IT_DATABASE_URL`, and uploads
  the JUnit report for the leg `scenarios-pg/x86_64`. Scenario tests are not
  `#[ignore]`d: without the database they fail. To run them locally, set
  that variable to a role with `CREATEDB` and `CREATEROLE`, and, unless it
  is a superuser, membership in `pg_signal_backend` and `SET` on the
  `session_replication_role` parameter (the table above), and run
  `cargo test -p skyoauth-scenarios --test pg`.
- Service tests (nextest): `cargo nextest run --workspace --exclude
  skyoauth-scenarios --all-features --profile ci --run-ignored all` on x86_64 Linux, with the pinned cargo-nextest and the `ci`
  profile in `.config/nextest.toml` (no retries, no fail-fast). Its JUnit
  report (`target/nextest/ci/junit.xml`) is uploaded as a workflow artifact
  even when tests fail. nextest skips doctests; the Rust job runs them.
  The job then runs six selections again as root, with a second local
  user in `SKYOAUTH_IT_PEER_USER` (`--profile ci-root`, through
  `scripts/ci/root-transport-run.sh`), also when the first run failed:
  `skyoauth-service`'s `local_transport` integration tests and its
  `serve_local_socket` test
  `a_socket_directory_of_another_uid_refuses_the_start` (a socket
  directory, or a directory above it, of another UID refuses the start),
  the operator's `local_path` module and its CLI tests
  `cli::sign::seed_file_protection_on_unix` and
  `cli::remote::unix::a_key_file_of_another_owner_is_exit_3`, and the scenario harness's
  `socket_path_fixture` module, whose cross-UID and root-only checks only
  print a notice and pass without root and that user. The step fails unless every listed
  test ran and passed, the root-only tests the script names among them
  included, and on a notice that the peer user is missing or that
  root-only cases did not run; the job summary, also in the step log,
  gives the counts, the other notices and whether the runner user (not
  root) may create a user namespace. Its JUnit report
  (`target/nextest/ci-root/junit.xml`) is a separate artifact,
  `service-nextest-root-junit-N`, which exists only when that step got
  far enough to write the JUnit.
  DB-backed tests reach a PostgreSQL 17 service container, with the same
  pinned image as `scenarios-pg` and `rust-coverage`, through
  `SKYOAUTH_IT_DATABASE_URL`. They are `#[ignore]`d, so jobs without a
  database report them as ignored. The server runs its start checks on a
  database before it binds, so every test that starts it serving
  (`serve_start.rs`, `serve_audit_sink.rs`, `serve_policy_mirror.rs`,
  `serve_local_socket.rs`, `shutdown.rs`) is one of them: the aarch64 job and
  local runs without a database no longer start the server serving; they
  run only the server tests that need no database, which end in a refusal.
- TypeScript: formatting, lint, type check, tests and build on Node 22 and 24;
  and the coverage gate.
- A change that touches only documentation (Markdown files and `LICENSE`, as
  decided by `scripts/ci/docs-only.sh`) skips the build and test jobs.
- Docs consistency runs on every change, docs-only ones included, and
  `CI passed` requires it to pass (a skip does not count):
  `node scripts/ci/docs-check.mjs` cross-checks fences, HTML comments, task,
  ADR and conformance IDs, Mermaid task DAGs and links in `docs/`, and
  `node --test scripts/ci/docs-check.test.mjs` is its self-test. Errors fail
  the job. In CI, errors and warnings are also annotations. ADR numbering
  gaps in the tasks §11 table and ADR files without a table row are
  warning annotations that do not fail the job (locally the latter is an
  info note); ADRs never referenced by ID are one info summary line, listed
  with `--verbose`.
- Conformance registry also runs on every change, and `CI passed` requires it
  to pass: `node scripts/ci/check-conformance-registry.mjs` checks
  `tests/conformance/` (scenario and contract IDs and hashes against the
  specs, stages, legs, sub-IDs, fixtures and waivers), and confirms that the
  layout §2 scenario table equals the one rendered from
  `tests/conformance/scenarios.toml`, which is its source. The job also runs
  `node scripts/ci/gen-conformance-registry.mjs --check`, both
  self-tests, the self-tests of the badge scripts (`node --test
  scripts/ci/publish-badges.test.mjs
  scripts/ci/verify-badges-render.test.mjs`, without network access), the
  self-test of `scripts/ci/root-transport-run.sh` (`node --test
  scripts/ci/root-transport-run.test.mjs`), the check of the TLS test
  fixtures with its self-test (`node --test
  scripts/ci/check-tls-fixtures.test.mjs`: the committed
  `tests/conformance/fixtures/_tls/tls.test-key.json` against its documented
  properties, mutants of it and a fresh generation; it needs the `openssl`
  command line tool, OpenSSL 3, which the runner has preinstalled), and the
  self-test of the result reporter
  `scripts/ci/report-conformance.mjs`, which joins the registry with the
  JUnit artifacts of one commit into per-stage and per-milestone passed,
  failed, not run and planned results (no job runs the reporter itself
  yet). Its one dependency, `smol-toml`, is pinned in
  `scripts/ci/package.json` and installed with `npm ci --ignore-scripts`.
  A new artifact in `ci.yml` without a `leg` file needs an entry in the
  reporter's `NOT_CONFORMANCE` list, and a new layout job needs a
  `JOB_RUNNER` decision, or its self-test fails. See
  `tests/conformance/README.md`.
- Demo transcripts also run on every change, and `CI passed` requires them to
  pass: the pure self-tests of `scripts/demo` (the CI wiring included) and
  `node scripts/demo/transcript.mjs check` over the sample and every
  committed transcript under `tests/demo`. The check refuses known shapes and
  known values, also across line breaks and adjacent records: PEM headers,
  JWT-shaped strings, Bearer credentials, hex runs of 96 digits or more,
  base64url runs of 86 characters or more, and the values of the committed
  `*.test-key.json` fixtures: the recovery seeds, of the TLS keys each key's
  whole PEM text, each base64 body line of 8 or more characters, the joined
  body and the DER bytes as hex in either case and as base64url, and the
  encrypted key's password; and, per line, wall-clock values and control
  characters. It does not find a credential of another shape (a 64-digit
  hex key or seed that is not a fixture's, a short opaque token without the
  Bearer scheme, a password), nor a part of a key's DER, such as its
  private scalar or seed, in hex or base64, so golden transcripts still
  need review. A key's body line can hold public bytes (the public point of
  a P-256 key, an RSA key's modulus), so a message may call an excerpt of a
  public certificate or key a private key's value. The
  demo videos themselves are rendered by
  a separate workflow, `.github/workflows/demo.yml` (Chromium and ffmpeg),
  and kept only as run artifacts (`demo-videos-N`, and on a failure the raw
  recordings `demo-raw-recordings-N` for 3 days); it is not part of `CI
  passed`, so a demo failure never blocks a merge or a release. See
  `scripts/demo/README.md`.

Coverage reports are uploaded as workflow artifacts and summarized on the run
page. On pushes to `main`, CI generates separate Rust and TypeScript tests and
line-coverage badges as SVG files on the `badges` branch
(`scripts/ci/publish-badges.sh`, rendered by `scripts/ci/badge.sh`), so they
need no external service and render in a private repository too (only
`skyoauth/skyoauth` publishes and checks them; a fork does neither). Rust test
counts come from `service-nextest` (all workspace tests, including PostgreSQL
tests, but not the conformance scenario package) and Rust line coverage comes
from `rust-coverage` (the workspace tests under `cargo llvm-cov`, PostgreSQL tests included); TypeScript test
counts and line coverage come from `typescript-coverage`. When a suite fails
on `main`, CI publishes red failure
badges (`N failed` or `failing`) rather than leaving stale passing figures,
and a coverage badge is red whenever its gate failed, whatever percentage it
shows. Coverage percentages are truncated to one decimal, never rounded up
(84.96 % shows as 84.9 %). The publishing job checks that GitHub serves them
as images from the rendered README (`scripts/ci/verify-badges-render.sh`);
every pull request, and a docs-only push to `main`, which publishes nothing,
run the same check against the badges already published for `main`. On a pull
request, a badge fetch that still fails after curl's retries (a transport
error, 429 or 5xx) and a badge not yet published for `main` (404, as for a
badge the pull request adds or renames) are warnings, not failures.
If the rendered README itself cannot be fetched, the pull request passes with a
warning only when it leaves every README file GitHub could render (`README*` at
the top level, in `.github/` and in `docs/`, none of them a symbolic link) byte
for byte as on the base branch; a pull request that changes one fails, and is
checked in full by re-running the job once the GitHub API recovers. The
`CI passed` check is now required by the ruleset for the protected branches,
`main` included (set up by the user): it passes when
`Docs consistency` and `Conformance registry` passed and every other job
passed or was skipped.
Dependabot keeps actions, crates and npm packages up to date.

## License

Copyright Sky Computing LLC. Licensed under the Functional Source License,
Version 1.1, Apache License 2.0 Future License (`FSL-1.1-ALv2`). See `LICENSE`
for the full text.
