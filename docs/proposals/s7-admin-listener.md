# Proposal: S7, serving the admin router on a listener

## 1. Status and what this note is

Status: design note for the lead, 2026-12-12, written before any listener
code; revised the same day with the lead's rulings on its first version.
Docs only: no code, manifest, lock file, test, CI or contract change.
Labels: **ruled (lead, 2026-12-12)** is a ruling on this note; **ruled**
with another citation is a decision recorded elsewhere; **proposed** is a
choice of this note, still open; **(inferred)** is a reading no text
states; **(unverified)** is a claim not checked by running anything. Crate
facts were read in the local Cargo registry cache at the locked versions
(`axum` 0.8.9, `hyper` 1.12.0, `hyper-util` 0.1.21, `rustls` 0.23.46,
`tokio` 1.54.1), not compiled.

Revised again the same day (section 7, the S7b proposal, on the S7a-4
serve loop of PR #361): there **(pick)** is a choice proposed to the lead,
not decided; **(inferred)** as above; **(to verify)** is a claim the S7b
PR must check by building or running. **after #356** marked text that
held only once the provider switch (the [aws-lc-rs
plan](aws-lc-rs-migration-plan.md)'s PR 1, PR #356) had merged; #356
merged on 2026-12-13 (`8a26088`), so those markers now state the fact
(the service builds `aws-lc-rs` since #356), and where the text still
waits on later work they name that work instead (S7b-3, O13). The lead's rulings on section 7's
questions 8 to 15 (2026-12-12) are marked there **ruled (lead,
2026-12-12)** with the question's number; question 16 stays the
owner's.

What S7 is (**ruled**, tasks §13 "D5 admin transport"; design §14):
in-process rustls only; the peer identity is a typed request extension set
only by the rustls acceptor; the admin router is never merged into the
plaintext app (`127.0.0.1:8080`, API-001) and is served nowhere between S4
and S7; the chain anchor must equal the credential's `trust_anchor_ref`.
Today `admin_router()` (`service/src/admin_http/mod.rs`:1106) is named by
no binary: `main` serves only `app()` on `SKYOAUTH_ADDR` (`listen`,
`service/src/main.rs`:726-734), as `service/tests/admin_http_private.rs`
pins. The structure and the S7a/S7b split below are **ruled (lead,
2026-12-12)**.

State of S6 (inferred from a search, unverified): no server TLS code on
`main`. `ServerConfig` and `TlsAcceptor` appear only in the audit sink's
test acceptor (`service/src/audit_sink/test_acceptor.rs`) and
`service/tests/serve_audit_sink.rs`; `AdminPeer::from_peer_spki`
(`service/src/admin_http/peer.rs`) has no caller outside tests and
carries `expect(dead_code)`; `trust_anchor_ref` was format-checked and
compared nowhere ([runtime-role split](runtime-role-split.md),
"Neighbouring note: S6 trust-anchor enforcement"); since S7a-3's third
part the HTTP edge compares it with the peer's references (item 7, done),
and only the acceptor that supplies them is missing. S6 folds into S7b
(**ruled (lead, 2026-12-12)**; the doc edits that needs: 2(g)7, listed in
full in 7.4).

## 2. Scope of S7

**(a) Runtime sizing test** (**ruled** owner: tasks §13 "S4 write router:
open tasks", item (d)). `main` uses `#[tokio::main]` (main.rs:96), so
`max_blocking_threads` is tokio's default, 512. The blocking pool carries
Stage A (`VALIDATION_WORKERS`, 2) and the in-transaction parses
(`IN_TRANSACTION_WORKERS`, 2) of `service/src/trust/keyset.rs`:486-500,
plus sqlx's host lookups and file reads (keyset.rs module docs, "Cost").
The approve's `prepare_approval` parses a keyset create's projection on
the Stage A pool (`service/src/operation/approval.rs`:346-351, :404), so
approvals and uploads share Stage A's two permits. The unit test
`both_pools_fit_far_inside_the_blocking_pool` (keyset.rs:2232) leaves the
pin to the endpoint-wiring PR. **Proposed:** a library function
`server_runtime()` (explicit multi-thread `Builder`,
`max_blocking_threads(SERVER_MAX_BLOCKING_THREADS)`, 512 kept) that `main`
calls.

**(b) Configuration surface and the timeout bounds** (**ruled** need:
tasks §13 "S7 router hardening: admin write timeouts": `AdminState`
fields with defaults 5 s and 30 s, `service/src/admin_http/write.rs`
:64-69, configured from S7's listener configuration). The same bullet
records the defect: `set_config(..., true)` (write.rs:76-77) **replaces**
a stricter role or database setting "unless S7 takes the minimum".
**Proposed** variables (names follow `SKYOAUTH_ADDR`,
`SKYOAUTH_LOCAL_SOCKET`, `SKYOAUTH_AUDIT_SINK_*`):

| Variable | Meaning (proposed) | Default | Bounds (proposed) |
| --- | --- | --- | --- |
| `SKYOAUTH_ADMIN_ADDR` | bind address; unset: not served (one INFO line) | none (**ruled (lead, 2026-12-12)**) | resolves; not `SKYOAUTH_ADDR`'s address; WARN on a wildcard (10) |
| `SKYOAUTH_ADMIN_TLS_CERT_FILE`, `..._KEY_FILE` | server chain and key, PEM | required with the address | PEM read as `audit_sink/config.rs` reads it |
| `SKYOAUTH_ADMIN_TRUST_ANCHORS_FILE` | JSON object: each `trust_anchor_ref` to one CA bundle file (12) | required with the address | refs pass `is_valid_trust_anchor_ref`; no CA in two refs' bundles; advice (S7b-4): prefer P-256 or Ed25519 CA keys (pre-auth cost: measured medians, not a ceiling, 7.3 "Cost") |
| `SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS` | `lock_timeout` of writes and reads | 5000 | 1..=60000, at most the statement bound |
| `SKYOAUTH_ADMIN_STATEMENT_TIMEOUT_MS` | `statement_timeout` of writes and reads | 30000 | 1..=300000 |
| `SKYOAUTH_ADMIN_MAX_CONNECTIONS` | TCP connections at once, handshakes included | 64 | 1..=1024 (`local_transport/mod.rs`:645) |

Done in S7b-2 (parse only, nothing served; 7.5 item 3): the address, the
two TLS files, the trust anchors file and the connection limit are parsed
by `AdminListenerConfig::from_lookup`
(`service/src/admin_http/config/listener.rs`), the server key's kinds
checked by `admin_http/config/server_key.rs`. Readings taken where the
table is silent (the safest, to confirm): with `SKYOAUTH_ADMIN_ADDR`
unset, any other variable of this table but the two timeouts refuses the
start naming `SKYOAUTH_ADMIN_ADDR` (as the audit sink refuses a partial
configuration), so a connection limit or a file set alone is never
ignored silently, while the two timeouts set alone stay silently ignored
(**ruled (lead, 2026-12-12, review of PR 365)**: they bound the admin router's
transactions, not the listener, and `AdminTimeouts` reads them on its
own). As wired (S7b-4, `admin_listener` in `main.rs`), the variables
that refuse the start without the address are exactly
`SKYOAUTH_ADMIN_TLS_CERT_FILE`, `SKYOAUTH_ADMIN_TLS_KEY_FILE`,
`SKYOAUTH_ADMIN_TRUST_ANCHORS_FILE` and `SKYOAUTH_ADMIN_MAX_CONNECTIONS`;
`main` parses the two timeouts only once a listener is configured, so
without the address they are not read at all, an invalid value included,
and the server starts with the listener off, while with the address an
invalid timeout refuses the start naming its variable; "not `SKYOAUTH_ADDR`'s address" is any resolved admin
address on the same port (not 0) as one of the HTTP listener's resolved
addresses (the caller passes them) whose address is the same (an
IPv4-mapped IPv6 address read as IPv4) or either a wildcard of any
family (**ruled (lead, 2026-12-12)**: this strict reading stays; it
refuses some setups Linux would bind, such as HTTP on `0.0.0.0:8080` and
admin on `[::1]:8080`, because whether a wildcard of one family also takes
the other depends on `IPV6_V6ONLY` and the `bindv6only` sysctl, so a
conservative refusal is right for a security listener; an operator picks
distinct ports); the wildcard is a notice (`ListenerNotice`) the caller
logs as the WARN; the address is resolved with the system resolver, which
blocks. The trust anchors file's values are bundle file paths, taken as
given as the variables' paths are; a reference given twice in the JSON
object (even escaped differently) is refused, since a JSON map would keep
one silently.

Derived, not variables: the request deadline **D** = the pool's acquire
timeout (`SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS`, default 10 s,
`persistence/config.rs`:447) + the statement bound + 10 s, so D is 50 s
by default and at most 610 s, never below a configurable bound (**ruled
(lead, 2026-12-12)**: derived, no constant under configurable bounds); the
in-flight request cap (11). Done in S7a-4 (`admin_http/serve.rs`): D is
budgeted per route class, one phase per sequential pool acquisition with
its bounded transaction, D = phases × (acquire timeout + statement bound)
+ 10 s once (`request_deadline`, `DEADLINE_MARGIN`); the phases are read
from the handlers, and each route is registered with its class in the one
route table the router is built from (`registered`, `admin_http/mod.rs`),
which the serve loop's classifier (`route_class`) reads too, so the serve
loop keeps no second route list (review of #361; unit tests check the
classifier against a router of the same routes):

| Class | Routes | Phases | D by default | D at the maximum bounds |
| --- | --- | --- | --- | --- |
| read | every `GET` | 1 (`bounded_read`) | 50 s | 610 s |
| other write | cancels, rejects, the `PATCH`es, source and operator writes | 2 (the extractor's `authenticate`, `run_write`) | 90 s | 1210 s |
| keyset version create | `POST .../keysets/{keyset}/versions` | 2 (`authenticate`, `run_write`) | 90 s | 1210 s |
| approve | the two `.../approve` | 3 (`authenticate`, the approval reads, `run_write`) | 130 s | 1810 s |

The keyset create's and the approve's Stage A wait (a keyset create
plan's parse) has no bound of its own; it runs between the phases, so the
class's D bounds it and the 10 s covers the in-transaction wait (2 s).
`SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS` does not move D: a lock wait is part of a
statement, so the statement bound covers it. The class is that of the
route the router matches, an empty middle segment included
(`/admin/v1/tenants//trust-sources` is the trust sources read); a request
without a route (a 404 or 405, a route's `HEAD` included) takes the
longest D. Constants (proposed): handshake
timeout 10 s;
`hyper`'s `header_read_timeout` 10 s (3); connection lifetime 300 s,
closing only between requests (3); drain grace 10 s (ruled (lead,
2026-12-12, G2): a limit of its own, 100 ms to 60 s; the drain waits
min(grace, longest D); done in S7a-4; the local
transport's `SHUTDOWN_GRACE`, `local_transport/mod.rs`:731; that transport
has idle 10 s, deadline 30 s and transaction timeout 60 s, `Settings`,
:590-620, and no connection lifetime). A partial configuration refuses the
start, exit 1, naming the variable, never the value, before the server
connects, as `listen_addr` does (main.rs:705-723); the audit sink's "never
stops the server" (IR-053) is the sink's alone.

The minimum (proposed): one statement reads the session's values (role
and database defaults apply at session start) and sets the smaller, 0
meaning "none", still `is_local`:

```sql
SELECT set_config('lock_timeout',
         (CASE WHEN l.setting::bigint = 0 THEN $1
               ELSE least(l.setting::bigint, $1) END)::text || 'ms', true),
       set_config('statement_timeout',
         (CASE WHEN s.setting::bigint = 0 THEN $2
               ELSE least(s.setting::bigint, $2) END)::text || 'ms', true)
FROM pg_settings l, pg_settings s
WHERE l.name = 'lock_timeout' AND s.name = 'statement_timeout'
```

(unverified: `pg_settings.setting` in milliseconds for both on PostgreSQL
15, tasks §13 "Runtime database role".)

**(c) Bounding the reads outside a write's transaction** (**ruled** task:
the same bullet, "Not bounded, for S7 to bound the same way"). Read in
code before S7a-3 (the line numbers are of then): (1) `authenticate`
(write.rs:565-575), autocommit on the pool, in the
approve (`admin_http/approvals.rs`:118) and the keyset version create
(`admin_http/keysets.rs`:299); (2) `prepare_approval(&state.pool, ...)`
(approvals.rs:119; approval.rs:352); (3) every `GET`: before S7a-3,
`read_as` (now `admin_http/operations.rs`:206) ran `pool.begin()` then
`SET TRANSACTION`, and the operation library's `begin_read` did the same
under its pool-taking `read_operation` and `list_operations`; S7a-3
removed those three (the operation reads now run in the router's
transaction, see below). A read opens `BEGIN ISOLATION
LEVEL REPEATABLE READ, READ ONLY` and only then runs the minimum statement
(never `SET TRANSACTION` after a query, which PostgreSQL refuses) (**ruled
(lead, 2026-12-12)**); the bounded pre-transaction reads use one bounded
transaction each. `prepare_approval` is split so its reads end **before**
the Stage A parse. Both done by S7a-3's second part: `authenticate` runs
its credential lookup in a read transaction of its own (`bounded_read`,
the `GET`s' `BEGIN ... READ ONLY` and minimum statement) and commits it
before it returns, so neither the approve's reads nor a keyset version
create's `validate_upload` starts with it open; the approve runs
`prepare_approval`'s reads (the crate-private `read_approval_in`: the
approver's lookup, the operation's state, the digest and the plan) in a
second such transaction, `read_approval` in `admin_http/approvals.rs`,
commits it, and only then parses the plan (`ApprovalRead::prepare`, a
keyset create's projection on the Stage A pool), so no connection,
snapshot or table lock is held while that parse waits for a Stage A
worker. The public `prepare_approval(&PgPool, ...)` keeps its behaviour
for its library callers and tests: the same reads on one pooled
connection, autocommit, released before the parse. No admin route reads
on the pool outside a bounded transaction any more (`begin_bounded` is
the one use of `state.pool` in `admin_http`). Tests: the unit tests
`a_held_table_lock_bounds_the_reads_before_the_write` (an `ACCESS
EXCLUSIVE` lock of `admin_credential` holds the approve's and the keyset
create's credential check, one of `admin_role_binding` or
`administrative_operation` the approve's approval reads, each 503 with
`Retry-After: 1` within [200 ms, 2 s) by either bound) and
`the_reads_before_the_write_end_before_stage_a` (a pool of one
connection, Stage A's permits held: while the keyset create, the
library's `prepare_approval` and then the approve wait on Stage A, the
connection is free, at the session's own
settings, and no session of the database is in a transaction) of
`admin_http::write`. The operation reads take the caller's
transaction (done by S7a-3: the crate-private `read_operation_in` and
`list_operations_in`, which replace the pool-taking `read_operation` and
`list_operations`), so the edge's anchored check (e) runs in it; the library's
`authorize_reader` and `authorize_operator` are unchanged. A wait past a
bound maps through `from_registry` to 503 `auth_unavailable`,
`Retry-After: 1` (mod.rs:796), the operation reads included: verified,
`from_operation_read` passes `Registry` to `from_registry`
(`admin_http/error.rs`:559-568) and its unit test checks `57014`
(:865-871).

**Accepted residual: the setup statement's own wait** (**ruled (lead,
2026-12-12)**, from vicaya's review of the S7a-2 PR). The minimum
statement reads `pg_show_all_settings()` and so takes no relation lock of
the `pg_settings` view (a test pins that), but for a non-superuser the
function's visibility check of restricted settings can take an
`AccessShareLock` on `pg_auth_members` when the role-membership cache is
cold. Catalog maintenance holding a conflicting lock there (`VACUUM FULL`,
`REINDEX`, `LOCK TABLE` on a system catalog) is operator-induced and can
hold that first statement before either timeout applies when both session
timeouts are 0. It is outside the write timeouts, and outside a read's
(S7a-3: the same statement opens every read's transaction and, as its
first query, takes the read's snapshot; public-api API-162), and is
accepted: the
statement has no deadline of its own: the connection is already acquired
and the transaction begun, so the pool's timeouts no longer apply. For a
served request the request deadline D bounds only how long the client
waits for an answer; the backend and its pool connection stay occupied
until the lock clears. Reading only the two settings with `current_setting`
would avoid the lookup but needs time-unit parsing; the fail-closed `ms`
check is kept.

**(d) `admin_router()` extended with `.layer()` only** (**ruled**: tasks
§13 "S7 router hardening"; `finish`, mod.rs:1211). **Proposed** layers:
the request deadline (2) and the in-flight cap (11); no route added;
`HEAD`, the `Allow` removal and `Cache-Control: no-store` unchanged. The
peer is not a layer: see (e). As built in S7a-4, the request deadline is
not a router layer either: the serve loop's per-connection service runs
the router under the deadline of the request's route class, outside the
router (`admin_http/serve.rs`; a layer cannot see the class before the
router matches, and the answer past D goes through the router's own
response layer), so `admin_router()` is unchanged; the in-flight cap
(11), done in S7b-1, is not a layer either: the same per-connection
service takes its permit before the deadline starts (7.3).

**(e) The rustls acceptor and the peer** (**ruled**: D5; tasks §13
"Canonical public identity": Ed25519 and P-256 only, every other key
refused "at enrollment and at the handshake (the user, 2026-11-27, relayed
by the lead)"; `docs/contracts/identity-registry.md`:876-881).

- **Item 13, ruled (lead, 2026-12-12):** TLS 1.3 only on the admin
  listener (both ends are ours); the `tls12` feature stays for the audit
  sink's client. Client authentication mandatory; ALPN `http/1.1` only; no
  tickets, no stateful resumption, no early data; the provider's default
  suites. Owner-informational, not decided here: the `aws-lc-rs`
  provider's own order offers X25519MLKEM768 last, and first only in a
  build with `rustls`'s `prefer-post-quantum` (the service's direct
  `rustls` line turns it on for a workspace build; the listener's pin is
  in code, S7b-3) ([aws-lc-rs
  plan](aws-lc-rs-migration-plan.md), PR 1 "Behaviour that changes");
  TLS is outside the algorithm policy (U4,
  `docs/proposals/signature-algorithm-policy.md`). What the listener's
  group list can and cannot do is in 7.1 item 3 and question 16 (O13):
  a `rustls` server takes the first group in the client's order that it
  supports, so its own order does not make the hybrid group win. These meet "What S7
  must guarantee" in [the remote client proposal](operator-cli-remote.md).
- **Item 1, ruled (lead, 2026-12-12):** a refused key fails the handshake.
  S7 wraps `WebPkiClientVerifier`: after its chain check, the wrapper runs
  `canonical_public_identity` on the leaf's SPKI
  (`rustls::server::ParsedCertificate::subject_public_key_info()`, rustls
  `webpki/verify.rs`:129-133), synchronous and database-free; a refusal
  (P-384, RSA-2048, any other form) is a handshake error, so no HTTP byte
  is exchanged. After the handshake the acceptor builds the `AdminPeer` by
  `from_peer_spki` with the refs whose bundle the chain verifies under.
- **Item 12, ruled (lead, 2026-12-12):** a `trust_anchor_ref` names a CA
  **bundle** (for a rotation, old and new CA), so a rotation is not a flag
  day; no CA may sit in two refs' bundles. Reconciled with "a trust anchor
  reference is validated for format only, never resolved" (the lead,
  2026-12-04; identity-registry.md:325-328): the registry still stores the
  string as opaque and never resolves it; only the listener's deployment
  configuration names bundles, and the edge compares the stored string
  byte for byte with the configured names the chain verified under. If the
  lead reads that comparison as a resolution, it goes back to the lead.
  The edge's side is done (S7a-3, third part): `AdminPeer` carries the
  set of names (`from_peer_spki(spki_der, refs)`, the acceptor's
  constructor, still uncalled); the bundles, their configuration and the
  chain verification that yields the names are S7b's.
- **Item 7, ruled (lead, 2026-12-12):** one anchored check per request at
  the HTTP edge: in `run_write`'s transaction before its
  `authenticate_operator`, in `read_as` and the operation reads'
  transaction before they authorize, and at `prepare_approval`'s entry
  (and the keyset create's `authenticate`). The check reads the
  credential's `trust_anchor_ref` by `public_identity` and requires it to
  be one of the peer's refs; a mismatch is 401 `unauthenticated`, which is
  why `read_as` checks it **before** `authorize_operator` (which could
  answer 200 or 403). The library's `authorize_operator` is unchanged.
  Invariant: `admin_credential.public_identity` is `UNIQUE`
  (`service/migrations/0005_operator.sql`:127) and `trust_anchor_ref` is
  immutable (the `admin_credential_immutable` trigger, :438-442), so one check per request binds the credential every
  later statement of that request finds. **Done (S7a-3, third part):**
  `AdminPeer::check_anchor` (`service/src/admin_http/peer.rs`) reads
  `SELECT trust_anchor_ref FROM admin_credential WHERE public_identity =
  $1` in the request's transaction and compares it byte for byte with the
  peer's set (no case folding, trimming or prefix match; an empty set
  refuses every credential); a mismatch is 401 `unauthenticated`, the
  bytes of no peer; a missing row is refused the same way (review of PR
  360: in `run_write`'s `READ COMMITTED` transaction a credential
  committed between the check and `authenticate_operator` would otherwise
  be authenticated with its anchor never compared), so a missing and a
  mismatched credential answer alike, as an unknown one did before. It
  runs in `run_write`'s transaction before its
  `authenticate_operator`, in `read_as` before `authorize_operator`, in
  the operation reads' transaction before `read_operation_in` and
  `list_operations_in`, in `authenticate` (the credential check of every
  write with a body, run before the body is read, #604) and at the entry of
  the approve's approval
  reads (`read_approval`). Since the follow-up of the review of #360, every
  read path gets it from one place: `bounded_read(state, peer)`
  (`service/src/admin_http/operations.rs`) begins the bounded read
  transaction, runs the check in it and only then hands the transaction to
  its caller, so no read path calls `check_anchor` itself; `run_write`
  keeps its own call (its transaction is the write's, not a read's), and
  the source test
  `every_admin_transaction_begins_with_the_anchored_check`
  (`service/tests/admin_http_private.rs`) pins that these two are the only
  callers of `check_anchor` and the only callers of `begin_bounded`, the
  check after the begin in both (and in `run_write` before
  `authenticate_operator`, which
  `a_mismatched_anchor_is_401_before_the_write_reads_the_credential`
  checks from the store too). `AdminPeer` has two private fields, the
  identity and the set; the production constructor takes the set (a unit
  test pins the signature). The tests' fake acceptor keeps
  `with_admin_peer(request, id)`, whose peer is unchecked (an
  `Anchors::Unchecked` variant compiled only under `cfg(any(test, feature
  = "test-support"))`, so a build that ships cannot make one), and adds
  `with_admin_peer_anchored(request, id, &[refs])`. Tests (unit tests of
  `admin_http::write`, database): `a_mismatched_anchor_is_401_before_the_write`,
  `a_mismatched_anchor_is_401_before_every_read` (every `GET` route of the
  router, taken from the route registration, sixteen today,
  401 where a binding answers 403 or 200) and
  `a_mismatched_anchor_is_401_before_the_approval_and_the_upload` (the
  keyset create, a refused upload included, the approve, a reject, a
  cancel, and `authenticate` and `read_approval` each on their own),
  each with mismatched sets (empty, one byte changed, a case change, a
  prefix either way, several others), matching sets (alone or among
  others) and the unchecked peer, nothing written on a refusal. The first
  also covers an operator with two credentials under different anchors
  (each credential is checked against its own anchor, not the operator's
  others) and a malformed body from a mismatched peer (400). Added in the
  review of PR 360: `the_anchored_check_refuses_a_missing_credential`
  (`check_anchor` on its own, a missing row 401),
  `a_credential_committed_after_the_check_is_not_authenticated` (a
  credential under another anchor committed after the request's check
  has run, while `ACCESS EXCLUSIVE` on `admin_identity` holds
  `authenticate_operator`: 401, nothing written) and
  `a_held_table_lock_bounds_the_anchored_check` (a checked peer under a
  held lock on `admin_credential`: 503 `auth_unavailable` with
  `Retry-After: 1` within the bound at every site).
- **Item 6, ruled (lead, 2026-12-12):** no header, no `ConnectInfo`. A
  crate-private per-connection service holds the connection's `AdminPeer`
  and inserts a clone into each request's extensions before it calls the
  router. The `admin_http_private.rs` pin that no `admin_http` file names
  `remote_addr` or `ConnectInfo` (:283) stays unchanged; the per-source cap
  (11) keeps the source address inside the accept loop under another name
  and never in a request.

**(f) Lifecycle, limits, logging:**

- **Item 5, ruled (lead, 2026-12-12):** S7's own serve loop uses `hyper`'s
  `server::conn::http1::Builder` directly (HTTP/1.1 only at the build
  level), the router through `hyper_util::service::TowerToHyperService`,
  with `hyper_util::rt::TokioTimer`. **Item 3, ruled:** direct `hyper` and
  `hyper-util` edges are approved (both already locked, no new package, not
  trust-widening); no per-read idle timer: `hyper`'s own
  `header_read_timeout` bounds a slow head (it needs a timer,
  `common/time.rs`:73-86, which `axum::serve` never sets, `serve/mod.rs`
  :391; its timer starts when `hyper` polls for a request head,
  `proto/h1/conn.rs`:216-235, so it bounds an idle keep-alive as well,
  inferred and pinned by a test). The lifetime calls the connection's
  `graceful_shutdown`, so it closes only between requests. A connection
  that has sent no HTTP byte is idle there: `hyper`'s dispatcher closes a
  connection with no read or write yet at `graceful_shutdown`
  (`proto/h1/dispatch.rs`:91-100, `conn.rs`:200-204), so it closes at once
  at the stop and at its lifetime (pinned by socket tests). A first head
  partly read at the lifetime is not cut: finished within
  `header_read_timeout` it is answered with `Connection: close`, and
  otherwise that timeout closes the connection, with no byte. A body is
  not covered by `header_read_timeout`; S7b-1 adds the body read timeout
  (one deadline for the whole body, from its first read; 400
  `invalid_request` and `Connection: close` past it; 7.3).
- **Item 4, ruled:** connection tasks live in an S7-owned `JoinSet`. On
  stop: stop accepting, `graceful_shutdown` every connection, wait the
  drain grace (G2: 10 s by default; the wait is min(grace, longest D)),
  `abort_all` (a commit in flight is an unknown outcome the client
  reconciles, API-162), join, then `pool.close()`, as the [socket's
  shutdown](local-socket-binding.md#shutdown). Done in S7a-4 (lead ruling
  G2, 2026-12-12): the grace is its own limit (`ServeLimits`' drain
  grace: 10 s by default, 100 ms to 60 s, cut to the longest D if
  longer), not the longest D, and below a typical pod termination grace
  (30 s in Kubernetes), so the drain ends before the pod is killed. Idle
  connections, those that have sent no HTTP byte included, close at once;
  a request in flight may finish within the grace; at the grace the `JoinSet` is aborted and its connections are
  dropped unanswered: an aborted write is an unknown outcome (its
  transaction rolls back as its pool connection returns, or had already
  committed). A connection whose first request head was partly read when
  the drain began is not idle to `hyper`, which keeps serving it; the
  abort at the grace ends it too. `pool.close()` is S7b's.
- **Response writes, ruled (lead, 2026-12-12):** the request deadline D
  ends when the handler answers; the write of that answer is bounded on
  its own: each write phase of a connection (from the first write after
  the stream was last flushed to the flush of its last byte, so a whole
  response, or the close) must end within the response write timeout
  (`ServeLimits`, 10 s by default, 100 ms to 60 s), or the connection is
  dropped and its slot and `JoinSet` task freed, so a client that stops
  reading cannot hold a connection past its lifetime or the drain, where
  `graceful_shutdown` leaves only that write to wait for. Done in S7a-4.
- **HTTP/1.1 only, ruled (lead, 2026-12-12):** `hyper`'s HTTP/1 parser
  takes HTTP/1.0 too; the connection's service answers a request in any
  version but HTTP/1.1, before the peer or the router sees it, with 400
  `invalid_request` (the closed catalogue has no 505), `no-store` and
  `Connection: close`, and the connection closes. Done in S7a-4.
- **Request heads, ruled (lead, 2026-12-12):** a request head, start line
  included, is at most 64 KiB (`max_header_size`, besides the 64 KiB read
  buffer, which alone let heads of a few KiB more through): a larger one
  is answered by `hyper` itself, 431 with no body, and the connection
  closes. That answer comes before any request exists, from the transport,
  like `hyper`'s 400 for an unparsable head: it carries no `{"error"}`
  body, so the router's error catalogue stays closed. Done in S7a-4.
- **Item 11, ruled:** per-source cap on in-flight handshakes (proposed 4)
  and a handshake sub-budget (proposed a quarter of the connection limit);
  the accept task spawns each handshake under its timeout, so a slow
  handshake never blocks the accept. The in-flight request cap is below
  the pool size: `max(1, SKYOAUTH_DATABASE_MAX_CONNECTIONS - 2)` (proposed;
  8 by default), so the local socket, the mirror and the sink keep
  connections; a request over it waits at most the acquire timeout, then
  503 `auth_unavailable` with `Retry-After: 1` (nothing started).
  Superseded by the lead's ruling Q11 (7.3): no wait, the 503 at once;
  and over the per-source cap the stream is closed at once (Q10). Done in
  S7b-1 (`admin_http/serve.rs`, as 7.3 describes it): both handshake caps
  and the in-flight request cap, `ServeLimits` fields of 4 and 8 by
  default; the sub-budget derived from the connection limit.
- **Item 2, ruled:** the deadline D on a write answers 503
  `auth_unavailable` **without** `Retry-After` (outcome unknown, API-162):
  it promises no rollback. On a read it answers 503 with `Retry-After: 1`
  (proposed). D can still fire inside a write of many statements each under
  the bound, or in the approve's unbounded Stage A wait; the unknown-outcome
  answer is then the right one. Done in S7a-4: past its class's D a request
  answers 503 `{"error":"auth_unavailable"}` with `Cache-Control: no-store`,
  a read with `Retry-After: 1` and a write without it. So a write 503
  carries `Retry-After: 1` only when nothing was applied (a bound, a
  serialization failure, the validation pool busy, an unreadable policy,
  the full in-flight cap of 7.3) and none when the outcome is unknown;
  the remote client exits 1 for exactly one `Retry-After: 1` and 5 for
  anything else (lead, 2026-12-12; 7.3).
- **Item 10, ruled:** API-001 applies: the admin address is for a private
  network only, enforced by the deployment (T50.1, its NetworkPolicies); a
  wildcard bind (`0.0.0.0`, `[::]`) logs a WARN at start; no default
  address.
- **Order** (proposed): bind after the HTTP listener, before the policy
  mirror; serve after the mirror and the sink task's start, as the socket's
  decided order ([binding slice](local-socket-binding.md), "Order in
  `serve()`"); an early end stops the server as the HTTP listener's does
  (`Ended`, main.rs:464-472); an admin task that ends early (a panic)
  stops the server and exits 1, like the local socket's (the lead's default,
  2026-12-17, for the owner to confirm).
- **Limits** (proposed): `max_buf_size` set explicitly (64 KiB) to bound a
  request head; bodies are bounded on raw bytes after the peer check
  (write.rs:42-49).
- **Logging** (proposed): an INFO line with the bound address; handshake
  failures at DEBUG, a reason class only; never a certificate, key, file
  content, SNI or peer identity (as `AdminPeer`'s `Debug`).

**(g) Other S7-labelled items:**

1. **Item 14, ruled (lead, 2026-12-12):** precondition (3) of
   "Preconditions of S7 serving the admin router" (tasks §13 "S4 write
   router: open tasks", (f): `ca_bundle_ref` and `reviewer_credential_ref`
   not resolved within the tenant's `secret_namespace`) is **closed for
   serving**: with no resolver, nothing resolves a reference, so nothing
   resolves one across tenants. The resolver is a T11.8 and T23.2 gate, not
   an S7 gate. The tasks text said "(3) open"; S7a-1 made that edit.
2. The `FOR SHARE` starvation note (same bullet, (2)): stays a note.
3. `GET /admin/v1/instance-identity` (tasks §13 "Instance identity read"):
   done, on the admin router (`service/src/admin_http/identity.rs`, its
   own read table `IDENTITY_READ_ROUTES`, registered in the read class);
   the remote client sends it first on every connection.
4. Single-object `GET`s, item (l): done (#346).
5. **Item 9, ruled:** S7 fixes the remote client's wait defaults: its idle
   and total waits must exceed D. Proposed numbers, written into [the
   remote client proposal](operator-cli-remote.md), "Timeouts". Since
   S7a-4 D is per route class (2(b)), so are the idle waits (lead,
   2026-12-12): each class's D plus 10 s, a read 60 s, another write or a
   keyset version create 100 s, an approve 140 s at the default bounds; the
   single 60 s idle wait and 180 s total wait first proposed here are
   superseded. `--total-wait` defaults to 300 s (lead ruling,
   2026-12-12), derived for the longest command, an approve: 60 s for its
   preliminary reads and handshakes (the read class's idle wait), 140 s
   for the approve (its class's idle wait) and 100 s of margin for the two
   connections' resolution, connects and handshakes and slow preliminary
   reads. Before it sends any write the client checks that the total wait
   left is at least the write's class idle wait, and otherwise ends with
   exit 6, "not sent": it never sends a write it cannot wait out. A
   deployment that raises the bounds raises all of them. A 503 to a
   write is read by its `Retry-After` (lead, 2026-12-12): with exactly
   one `Retry-After: 1` nothing was applied, exit 1, "not applied, retry
   later"; without it, or with a duplicate or another value, the outcome
   is unknown, exit 5 and reconcile first; neither is replayed
   automatically (7.3).
6. `AdminState::new` keeps `DEFAULT_ALLOWED_ALGORITHMS` (OQ-TP-3).
7. **Item 15, ruled:** the doc edits folding S6 into S7b needs (made in
   S7b, listed here): tasks §13 "D5 admin transport" (:1033, "S6 is the
   handshake and chain library; S7 serves the listener") and the same
   phrase in design §14 (`docs/skyoauth-design.md`:806); tasks §13 "S4 write
   router: open tasks" (:1039, "(3) open", item 14 above: done by S7a-1);
   `docs/testing/conformance-layout.md`:210 (TEST); `docs/proposals/
   runtime-role-split.md`:1135-1138 (the lead's picks for the split);
   `docs/proposals/operator-cli-remote.md`:77-80, :106, :159, :205, :888 and
   its :270 ("TLS 1.3 and 1.2"); code comments `admin_http/mod.rs`:28 and
   the docs of `AdminPeer::from_peer_spki` in `peer.rs` ("Not yet called:
   the rustls acceptor is a later slice (S6)"). An `expect(dead_code)` on the listener while S7a-4 leaves
   it unused is accepted. A search for "S6" finds more places than these;
   the full list, with owners, is 7.4.

## 3. What must precede it: the TLS crate decision

**Ruled:** "Option A, one crypto provider" ([aws-lc-rs
plan](aws-lc-rs-migration-plan.md), ruling 1); its PR 1 switches every TLS
line at once and is shown to the owner before merge (plan D1). PR 1 was
approved (the owner, 2026-12-12 to start, 2026-12-13 to merge, relayed
by the lead) and merged as PR #356 (`8a26088`, 2026-12-13): the service
builds the `aws-lc-rs` provider since then, and `ring` is out of its
build graph (tasks §13 "TLS dependency"; `service/Cargo.toml`). The S7b
texts that were marked **after #356** state it as a fact (section 7).

| S7 part | Depends on the TLS stack? |
| --- | --- |
| (a) runtime builder, sizing test | no |
| (b) parsing, bounds, the minimum rule, D | no (PEM into rustls types is the only TLS part) |
| (c) bounded reads, `BEGIN ... READ ONLY`, the anchored check's SQL | no |
| (d) layers; (f) serve loop on `hyper`, `JoinSet`, caps, drain, logging | no |
| listener over a sealed accepted-stream trait, stub acceptor in tests | no |
| (e) `ServerConfig`, the verifier wrapper, bundles, ALPN, TLS 1.3 only | **yes** (provider defaults change in PR 1) |
| tests with a real TLS client and the `_tls` fixtures | **yes** |

**Split (ruled (lead, 2026-12-12)).** S7a is TLS-independent: everything
marked "no", with a typed-peer stub acceptor under `test-support` only;
`main` gets the runtime builder but serves **no** admin listener. S7b is
the rustls acceptor on `aws-lc-rs` after PR 1, S6 folded in, the
configuration read in `serve()`, and the real-TLS tests. Reasons: S7a's
risk is reviewable now without provider churn; nothing is served before
S7b.

## 4. Test plan

Database tests need `SKYOAUTH_IT_DATABASE_URL`, as
`service/tests/admin_http_write_timeouts.rs`; no name matches the scenario
pattern. Names are proposed.

**(a) Runtime sizing (item 16, ruled: arithmetic and a source check).**
Unit `the_server_runtime_pins_its_blocking_threads`:
`SERVER_MAX_BLOCKING_THREADS >= VALIDATION_WORKERS +
IN_TRANSACTION_WORKERS + 100 + BLOCKING_RESERVE` (100: the top of
`SKYOAUTH_DATABASE_MAX_CONNECTIONS`, `persistence/config.rs`:54, one host
lookup per concurrent connect in steady state, inferred; reserve 64: headroom,
not a guarantee, since sqlx can release a connection slot on a connect
timeout while the operating system's resolver still runs on the blocking
pool, so overlapping lookups can exceed one per slot; a hard reserve would
have to track outstanding lookups to completion), and a source check
that `main` builds `server_runtime()`. No saturation test (tokio's
`num_blocking_threads` needs `tokio_unstable`,
`runtime/metrics/runtime.rs`:249-276). Stage A sharing, a library unit
test in `operation::approval` (no database): with Stage A's two permits
held (a `cfg(test)` hook in `trust::keyset`), the approval's keyset parse
does not finish; once one is released it does, and an upload waits the
same way. Pass: each bound holds; a hang past `HANG` fails.

**(b) Configuration and timeouts.** Unit: an `effective_bound` table
(session 0 takes the configured; smaller session wins; larger loses;
clamp to 1..=`MAX_TIMEOUT_MILLIS`); D from the acquire and statement
bounds (50 s by default, never below either); the parser (unset gives 5000
and 30000; ends accepted; below, above, not a number, not UTF-8, lock above
statement refused, naming the variable, not the value). Database, each
test with **its own role** (created per test, granted the runtime
privileges, then `ALTER ROLE ... SET`; item 16), a fresh pool on it:

- `a_stricter_role_lock_timeout_wins`: role `lock_timeout` 150 ms, state
  5 s, a second session holds the tenant row `FOR UPDATE`: the short
  disable answers 503, `{"error":"auth_unavailable"}`, `Retry-After: 1`,
  after at least 150 ms and under 2 s; the source's `revision` and the
  audit event count unchanged.
- `a_looser_role_lock_timeout_is_capped` (role 60 s, state 200 ms) and
  `a_role_without_lock_timeout_takes_the_configured_one` (role 0, state
  200 ms): the same 503, at least 200 ms, under 5 s.
- The three for `statement_timeout` with a probe running `pg_sleep(1)`:
  role 300 ms beats state 30 s; role 60 s capped by state 300 ms; role 0
  takes state.
- `the_session_settings_survive_the_write`: pool of one connection; after
  a write `SHOW lock_timeout` and `SHOW statement_timeout` answer the
  role's values.

**(c) Reads.** A second session holds `LOCK TABLE admin_credential IN
ACCESS EXCLUSIVE MODE`, state lock 200 ms: every path of the read
tables (`ADMIN_ROUTES`, `KEYSET_READ_ROUTES`, `SOURCE_READ_ROUTES`,
`POLICY_READ_ROUTES`, `OPERATOR_READ_ROUTES`, and since the
instance-identity route `IDENTITY_READ_ROUTES`) answers 503
`auth_unavailable`, `Retry-After: 1`, within [200 ms, 2 s); the approve
and the keyset version create the same, writing nothing; after the holder
ends, the same requests answer as before; a read's transaction is
`REPEATABLE READ` and `READ ONLY` (`SHOW transaction_isolation` and
`transaction_read_only` inside it).

**(d) Layers.** `a_wrong_method_answers_no_allow_header` and
`a_routes_own_answers_carry_no_allow_header` against the router; through
the serve loop (its deadline is outside the router), a write held past D
answers 503 **without** `Retry-After`, a read 503 with `Retry-After: 1`,
both `Cache-Control: no-store`, no `Allow`.

**Peer identity only from the acceptor.** S7a, plain TCP, stub acceptor: a
connection without a peer answers 401 `unauthenticated` on every path and
method of the route tables, also with `X-Client-Cert`,
`X-Forwarded-Client-Cert`, `Authorization: Bearer <a JWT>`, a cookie, a
query and a body naming an enrolled identity; two keep-alive connections
with different peers, requests interleaved, each answered as its own
connection's peer (the policy `GET` 200 for an instance `security_admin`,
403 for a tenant `trust_admin`); a peer whose refs do not hold its
credential's `trust_anchor_ref` is 401 on a route where its binding would
otherwise give 200 or 403 (the anchor first). Source checks: `AdminPeer`
built only by `from_peer_spki` (called only from the acceptor module) and
`test-support`; the trait sealed (a dependent crate implementing it fails
to compile); `app()` merges nothing; the `remote_addr` and `ConnectInfo`
pin unchanged. S7b, a rustls client, the `_tls` fixtures, the clock fixed
as `audit_sink/test_acceptor.rs` does: no client certificate, a client
under a CA in no configured bundle, an expired client, `client_p384` and
`client_rsa2048` each fail the handshake with no HTTP byte (item 1);
`client_ed25519` and `client_p256` under the matching ref answer 200; a ref
whose bundle holds two CAs accepts a client of each; a CA in two refs'
bundles refuses the start; a TLS 1.2-only client and ALPN `h2` alone fail;
a second connection is a full handshake and no ticket is sent; every
response has `Content-Length`, no chunked `Transfer-Encoding`, no
`Content-Encoding`, and the connection stays open after a request without
`Connection: close`. Revised with the S7b proposal: 7.5 lists S7b's
tests by PR (the ML-DSA and refused-scheme cases added).

**(f) Lifecycle and limits.** S7a, stub: with limit N the (N+1)th
connection is closed at once, unanswered (ruled, lead, 2026-12-12), and a
new one is served once one of the N closes; past the per-source cap a
source's next handshake waits while another source's proceeds; a stalled
handshake closes at its bound and returns its permit; a head not finished
within `header_read_timeout` closes the connection, and so does an idle
keep-alive past it (pins the inferred timer start); **a handler slower than
that bound still answers** (item 3); at the lifetime an in-flight request
is answered and the connection closes after it; a connection that has
sent no HTTP byte closes at its lifetime with no byte, and its slot is
free; at the lifetime a partly read head finished within
`header_read_timeout` is answered (`Connection: close`) and one never
finished is closed at that timeout; on the drain an idle
connection, one that has sent no HTTP byte and one still in its handshake
close at once, a request in flight within the grace is
answered and one held past it is aborted at the grace (its connection
dropped unanswered, the drain ended within the grace plus the abort); a
client that never reads a large answer holds its connection only for the
response write timeout, past the lifetime too, and the slot is then free;
pipelined requests whose answers are never read free the slot at the
same bound; a connection whose request head was partly sent before the
drain is aborted at the grace, closing with no byte; a request with an
empty middle segment is held to its route's D (a read's 503 with
`Retry-After: 1`); a head over 64 KiB answers 431 and closes, one under
it is served; an HTTP/1.0 request answers 400 `invalid_request` and
closes its connection. (The in-flight cap's behaviour is S7b's: for S7b, Q10 and Q11 of 7.6 make the waits a refusal at once: the source's stream closed, the request answered 503 with `Retry-After: 1` immediately; 7.5.) S7b, the binary:
`SKYOAUTH_ADMIN_ADDR` in use exits 1 before the mirror writes; a partial
configuration exits 1 naming the variable only; unset logs one INFO line;
a wildcard address logs the WARN; on SIGTERM an in-flight request is
answered within the drain grace (G2: 10 s by default, the wait min(grace,
longest D)), one held past it is aborted (its task gone from the
`JoinSet`), the pool closes, exit 0; captured logs
(`service/tests/log_capture`) hold no certificate, key, file content or
identity.

**Files TEST would own** (listed, not edited; owner unverified where no
text names it):

- `service/tests/admin_http_private.rs`: "`main.rs` names neither" and
  `from_peer_spki`'s `expect(dead_code)` change with S7b; the "two places"
  check changes with S7a's stub; the `remote_addr` and `ConnectInfo` pin
  does not change (owner unverified).
- `service/tests/ungated_writes_private.rs`: the `tokio-rustls` pin, named
  protected in [the aws-lc-rs plan](aws-lc-rs-migration-plan.md), section
  7, and a pin of the new `hyper` and `hyper-util` lines (proposed).
- `service/tests/common/mod.rs`, `service/tests/runtime_server/mod.rs`
  (`spawn_until_listening` waits for a "listening" line a second listener
  would also print), `service/tests/shutdown.rs`,
  `service/tests/serve_start.rs` (owner unverified).
- `tests/security/a22_wire.rs`, `tests/security/a49_wire.rs`,
  `tests/conformance/scenarios.toml`, `docs/testing/conformance-layout.md`.
- `tests/conformance/fixtures/_tls/tls.test-key.json` and
  `scripts/ci/gen-tls-fixtures.mjs`: to add an expired client certificate,
  a client certificate under `unrelated_ca` (none exists: the fixture has
  only `server_unrelated_ca` under it) and a second client CA for the
  bundle and mismatch cases.

## 5. Questions for the lead, and the rulings

Resolved by the lead's rulings (2026-12-12), recorded above: the split
(section 3); S6 folded into S7b (2(g)7); Q5, the header timeout, by item 3
(direct `hyper` and `hyper-util` edges, the lead's call; not the aws-lc-rs
plan's ruling 3, which governs that plan's provider PRs); Q10, a refused
key, by item 1 (the handshake fails; no 401 per request); Q12, the
deadline, by item 2 (no rollback promised); items 4-16 as marked in
section 2 and 4. Still open, each with a recommendation:

1. **Unset `SKYOAUTH_ADMIN_ADDR`: not served, or refuse?** Recommended:
   not served, one INFO line (the socket stays the bootstrap and recovery
   path); a partial configuration refuses.
2. **Separate read bounds?** Recommended: no, the same two values.
3. **The same override elsewhere** (`local_transport/ops.rs`:47,
   `persistence/registry/mirror.rs`:223, the audit sink cursor).
   Recommended: out of S7, a follow-up note.
4. **The instance-identity route** (2(g)3). Recommended: its own small
   S4-family PR before S7b. Done (2(g)3).
5. **The plaintext app has no header timeout or connection cap either**
   (`axum::serve`). Recommended: a follow-up, not S7.
6. **A read's deadline answer:** 503 with `Retry-After: 1` (proposed in
   2(f)), or the write's unknown-outcome answer for every route?
   Recommended: `Retry-After: 1` for reads, since a read writes nothing.
7. **Prefer X25519MLKEM768 on the admin listener after PR 1?** For the
   owner, informational (item 13); recommended: decide with PR 1.
   Default accepted with PR 1 (#356; see question 16, O13, in 7.6):
   the listener enables X25519MLKEM768 and X25519 and does not refuse a
   classical client that offers X25519; hybrid-only stays open. The
   refusal of a NIST-only client (P-256 and P-384 only) that follows
   from the two-group list is the lead's default for the owner to
   confirm: the owner's O11-13 default did not name NIST-only clients.

Questions 8 to 16, on S7b, are in 7.6: 8 to 15 ruled by the lead
(2026-12-12), 16 the owner's.

## 6. Rollout: order of PRs and size

1. **S7a-1, runtime builder and sizing tests** (small).
2. **S7a-2, the minimum statement in `run_write`, the parser and D**
   (medium; not yet read by `serve()`).
3. **S7a-3, bounded reads and the anchored check** (large: `BEGIN ...
   READ ONLY` in `read_as`, the operation reads on the caller's
   transaction, bounded `authenticate`, the `prepare_approval` split, the
   check in `run_write`, `read_as`, the operation reads and the approve).
   First part done: every `GET` reads in a bounded transaction (`BEGIN
   ... READ ONLY`, then `run_write`'s minimum statement, shared as
   `begin_bounded`), the operation reads in it through the crate-private
   `read_operation_in` and `list_operations_in`, which return the fetched
   rows so that the caller commits before the records are built; the
   pool-taking `read_operation` and `list_operations` and their unbounded
   `begin_read` are removed, so no `GET` reads outside a bounded
   transaction. The
   bounds apply from the end of the setup statement on: that `SELECT` can
   itself wait (the accepted residual above, as for a write) and, as the
   transaction's first query, takes the read's snapshot before the first
   binding lookup (public-api API-162). Second part done: the bounded
   `authenticate` (its own read transaction, committed before the handler
   goes on) and the `prepare_approval` split (the approve's reads in a
   second one, committed before the Stage A parse), so no admin route
   reads outside a bounded transaction (2(c)). Third part done: the
   anchored check (2(e), item 7) at every entry of a request: `run_write`,
   `read_as`, the operation reads, `authenticate` and the approval reads;
   `AdminPeer` carries the peer's trust anchor references (item 12, the
   edge's side). S7a-3 is complete.
4. **S7a-4, the serve loop** (large: the direct `hyper` and `hyper-util`
   edges, the sealed trait, the per-connection peer service, `JoinSet`,
   caps, header timeout, lifetime, the deadline (outside the router, 2(d))
   and the in-flight cap, drain,
   the stub acceptor; source checks amended by TEST; `expect(dead_code)`
   on the unused listener). The approve now takes three sequential pool
   acquisitions (`authenticate`, the approval reads, the write) plus the
   Stage A wait, and D budgets one acquisition: S7a-4 must account for it
   (re-derive D or budget acquisitions per phase; 2(b), D). Done in
   `admin_http/serve.rs`: the sealed `Accepted` trait and a stub acceptor
   in the unit tests (no production implementor until S7b); per
   connection a `JoinSet` task whose service overwrites the peer extension
   on every request; the connection limit (a semaphore taken before the
   handshake, a connection over it closed at once), the handshake timeout,
   `header_read_timeout` 10 s (also the idle keep-alive bound), the
   requests-per-connection cap and the lifetime (both closing only between
   requests, `Connection: close` on the last answer), HTTP/1 only; D per
   route class (2(b), D; classified as the router matches, an empty
   middle segment included); the response write timeout, the 64 KiB head
   bound and HTTP/1.1 only (2(f)); the drain (stop accepting, idle connections closed at once,
   in-flight requests answered within the drain grace, then the
   `JoinSet` aborted; tested both ways, a request within the grace
   answered and one held past it aborted at the grace). The direct
   `hyper` (`http1`, `server`) and `hyper-util` (`service`, `tokio`)
   edges change only `Cargo.lock`'s edges. Not in S7a-4: the per-source
   handshake cap and the in-flight request cap (item 11): both are S7b
   work (or a named task row when S7b is cut), not dropped; done in S7b-1
   (7.3, 7.5). The Stage A
   wait has no bound of its own: only the class's deadline limits it
   (accepted, lead, 2026-12-12).
5. **Instance-identity route** (small). Done (2(g)3).
6. **PR 1 of the aws-lc-rs plan.** Done: merged as #356 (`8a26088`,
   2026-12-13), after the owner's go-ahead; the service builds
   `aws-lc-rs` (section 3).
7. **S7b, rustls acceptor and wiring, S6 folded in** (large: TLS 1.3-only
   `ServerConfig`, the verifier wrapper, bundles, configuration in
   `serve()`, the doc edits of 2(g)7, real-TLS tests, the fixtures TEST
   adds). The resolver (T11.8, T23.2) is not on this path (item 14).
   Proposed as several PRs in 7.5.

## 7. S7b: the rustls acceptor (proposal for the lead, 2026-12-12)

Docs only, checked against the S7a-4 serve loop as merged (PR #361;
`service/src/admin_http/serve.rs`: `serve`, `serve_router`,
`ServeLimits`, the sealed `Accepted`, `ConnectionService`,
`WriteBounded`, `RouteClass`, `Deadlines`) and on `AdminPeer`
(`service/src/admin_http/peer.rs`). Ruled inputs: section 3's split,
items 1, 6, 11, 12, 13 and 15 of section 2. The lead ruled questions 8
to 15 (2026-12-12; 7.6), marked **ruled (lead, 2026-12-12, Qn)** where
they apply; every other choice is still **(pick)**. The S7b code that
names the provider builds on `aws-lc-rs`, in the tree since #356
(section 3); 7.3's two caps do not need it, and the drain
grace (G2, Q9) is implemented in #361 (7.3).

### 7.1 The handshake

The acceptor's flow, in order:

1. **Accept and slot** (done in S7a-4, read in `serve_router`): the loop
   accepts, then takes a connection slot (`try_acquire_owned` on the
   semaphore of `ServeLimits`' `max_connections`) **before** any
   handshake work; with none free the stream is closed at once. Only then
   does it call the `handshake` argument and spawn `connection` into the
   `JoinSet`. Calling `handshake` only builds the future: for the TLS
   acceptor, `tokio_rustls::TlsAcceptor::accept` makes an `Accept` future
   and reads nothing until the task polls it (read in `tokio-rustls`
   0.26.6, `server.rs`; inferred that no byte is read before the poll).
   S7b adds, at the same place, the per-source cap and the handshake
   sub-budget (7.3). The source address is the second value of
   `listener.accept()`, which `serve_router` discards today; it stays in
   the loop under another name and never reaches a request (item 6).
2. **Handshake under its timeout** (done in S7a-4): `connection` runs the
   handshake future under `ServeLimits`' handshake timeout (10 s by
   default, 100 ms to 60 s) and returns at the stop. A failure, a refusal
   (the acceptor's `None`) or the timeout: no HTTP byte, the slot freed,
   one DEBUG line with a reason class only (2(f), Logging). The line of a
   failure or a refusal is the acceptor's, with its class (S7b-3's
   `AdminTls::handshake`); the loop logs only the timeout, so a refused
   handshake is never logged twice (S7b-3's
   `the_serve_loop_serves_the_verified_peer` and S7a-4's
   `a_stalled_handshake_closes_at_its_bound` count the lines).
3. **`ServerConfig`** (S7b-3; the provider is in the tree since #356): built once at start
   by `ServerConfig::builder_with_details(provider, clock)` with the
   listener's provider (below) and the acceptor's clock (the system
   clock in production, a fixed one in the tests; the acceptor computes
   the set of references at the same clock), `with_protocol_versions(&[&rustls::version::TLS13])` (item 13,
   ruled: TLS 1.3 only; the `tls12` feature stays for the audit sink's
   client), `with_client_cert_verifier` with 7.2's wrapper (client
   authentication mandatory), `with_single_cert` from
   `SKYOAUTH_ADMIN_TLS_CERT_FILE` and `..._KEY_FILE`; then `alpn_protocols`
   `[b"http/1.1"]`, `session_storage` `NoServerSessionStorage`,
   `send_tls13_tickets` 0, `max_early_data_size` 0 (no tickets, no
   stateful resumption, no early data: item 13). Whether the default
   `ticketer` produces no tickets and early data is off by default: (to
   verify) in the PR, by a test that no ticket is sent. The provider:
   `rustls::crypto::aws_lc_rs::default_provider()` with its
   default cipher suites (item 13) and 7.2's narrowed signature
   verification (7.2). Its key exchange groups (questions 7 and 16, O13;
   the default accepted by the owner with #356, 7.6): exactly
   X25519MLKEM768 and X25519, the hybrid group first in the listener's
   own list, and no other group (no P-256, P-384 or other NIST group:
   the decision below). That order does not decide the group: a
   `rustls` 0.23.46 server builds the candidate list in the
   **client's** order and takes the first group it also supports (read
   in `server/hs.rs`, `choose_suite_and_kx_group`: the loop over the
   client's groups, then the first supported one;
   `ignore_client_order` applies to cipher suites only). So, by the
   client's list:
   - **hybrid first** (X25519MLKEM768 before X25519): negotiates
     X25519MLKEM768;
   - **classical first** (X25519 listed before X25519MLKEM768, or
     X25519 without it): negotiates X25519, even when the client also
     lists the hybrid group second; it is not refused;
   - a client that lists a group outside the two first (P-256, say)
     and then one of the two gets that one, after a HelloRetryRequest
     if it sent no key share for it;
   - **classical NIST-only** (a client that omits **both**
     X25519MLKEM768 and X25519, such as one offering only P-256 and
     P-384): no group in common, the handshake is refused
     (`PeerIncompatible::NoKxGroupsInCommon`). Only such a client lacks
     a common group.

   S7b-3's test `the_client_order_picks_between_the_two_groups`
   (`service/src/admin_http/serve/tls.rs`) pins each case: a
   hybrid-first client gets X25519MLKEM768, `[X25519, X25519MLKEM768]`
   gets X25519, `[P-256, X25519]` gets X25519 after a
   HelloRetryRequest, and `[P-256, P-384]` is refused with
   `NoKxGroupsInCommon`.

   **NIST-only clients are refused** (the lead's default for the owner to
   confirm: the owner's O11-13 default did not name NIST-only clients;
   owner-visible, O13, 7.6 question 16). The admin listener serves operator clients
   only: the remote operator client (S9a) and other `rustls` clients on
   the `aws-lc-rs` defaults, which all offer X25519. This is about key
   exchange, not identities: the rule that every algorithm is allowed
   by default concerns enrolled identities (the signature algorithm
   policy) and does not apply to TLS groups (TLS is outside the policy,
   U4). It is a compatibility choice for the owner, reversible by adding
   P-256 and P-384 after the two groups (S7b-3's test changes with it).

   Moving the hybrid group first in the listener's list, as #356's
   `tls_provider` does for the audit sink's client
   (`service/src/audit_sink/config.rs`), changes nothing against a
   classical-first client. Only a hybrid-only listener (X25519MLKEM768
   alone) would: it would refuse every client that does not offer
   X25519MLKEM768 at all (X25519 without it, or NIST groups only), and
   a client listing X25519 first and the hybrid group second would then
   get X25519MLKEM768 after a HelloRetryRequest (inferred from the same
   code, not tested). Not decided (O13, 7.6).
4. **ALPN.** `rustls` refuses a client that offers ALPN without
   `http/1.1` (`NoApplicationProtocol` alert, read in `server/hs.rs`) and
   accepts a client that offers no ALPN at all. **Ruled (lead,
   2026-12-12, Q14):** the acceptor also closes a connection whose
   negotiated `alpn_protocol()` is not `http/1.1`, since both ends are
   ours and the remote client sends it ([remote
   client](operator-cli-remote.md), "What S7 must guarantee"); a client
   without ALPN is not served as HTTP/1.1.
5. **The peer.** After the handshake, from the `ServerConnection`
   (`TlsStream::get_ref`): `peer_certificates()`, the leaf first, then the
   intermediates the client sent (never empty when client authentication
   is mandatory: to verify); the leaf's SPKI by `ParsedCertificate`'s
   `subject_public_key_info()`; the set of references by 7.3's function on
   the same chain; then `AdminPeer::from_peer_spki(spki_der, refs)`. The
   verifier cannot hand the set over: it is shared by every connection
   and returns only `ClientCertVerified`, so the acceptor recomputes it
   (pick; same function, same `TimeProvider` as the `ServerConfig`, so a
   test's fixed clock governs both). An empty set (a certificate that
   expired between the two checks) or a `from_peer_spki` refusal (which
   7.2 makes unreachable; kept as the second check) closes the
   connection with `None`.
6. **What `Accepted` carries.** A `TlsAccepted` with the
   `tokio_rustls::server::TlsStream<TcpStream>` and the `AdminPeer`
   (identity and refs) only: never the certificate, the chain, the SNI or
   the source address (pick). It implements `sealed::Sealed` and
   `Accepted` (`type Io` the TLS stream; `peer()` a clone; `into_io()`),
   the one production implementor. The merged loop then takes it as it
   takes the stub's: `connection` wraps `into_io()` in `WriteBounded`
   (each write phase within `ServeLimits`' response write timeout, 10 s
   by default, 100 ms to 60 s, else the connection is dropped and its
   slot freed); `hyper` answers a request head over `MAX_BUF_SIZE` (64
   KiB) with 431 and closes; `ConnectionService::respond` answers a
   request that is not HTTP/1.1 with 400 `invalid_request` and
   `Connection: close`, before the peer or the router sees it. So ALPN
   (step 4) and the HTTP version are checked at two layers. Where
   (pick): a child module of
   `serve` (`admin_http/serve/tls.rs`), since the seal `serve::sealed` is
   private to `serve` and a child module may name it; `from_peer_spki`
   keeps `pub(in crate::admin_http)` and is called only there. The source
   check of `service/tests/admin_http_private.rs` then names that file
   (TEST; owner unverified).
7. **Wiring** (the last code PR, 7.5): `serve()` in `main` reads the
   configuration (2(b)), binds and serves in 2(f)'s order with the HTTP
   listener's shutdown signal; the `expect(dead_code)` on `mod serve`
   (`admin_http/mod.rs`), on `from_peer_spki` and on `Anchors::Verified`
   (`peer.rs`) go with it.

### 7.2 The verifier wrapper and the refused keys

**What the handshake refuses, by which rule.**

- **The leaf's key** (ruled: tasks §13 "Canonical public identity", the
  user, 2026-11-27, "refused at enrollment and at the handshake"; item
  1): every key but Ed25519 and ECDSA P-256 in their one form, by
  `canonical_public_identity_with_algorithm` (`service/src/identity.rs`;
  it refuses exactly what `canonical_public_identity` refuses and returns
  the identity with its `KeyAlgorithm`, `Ed25519` or `P256`) on the
  leaf's SPKI after the chain check. This check, not the schemes the
  CertificateRequest advertises, enforces the leaf rule (see
  `supported_verify_schemes()` below).
- **The signature algorithm policy** (`SKYOAUTH_SIGNATURE_ALGORITHMS`)
  refuses less at the handshake than "the keys the policy refuses":
  `refused` means refuse **new** use only (U2), and an enrolled
  credential on a `refused` key "keeps authenticating; flagged at each
  handshake" ([policy note](signature-algorithm-policy.md), section 4,
  "Existing objects"). Only `blocked` refuses an enrolled credential
  (same note, section 5; [crypto-agility](crypto-agility.md), section
  2). `blocked` is slice 4, built for operator credentials: the anchored
  credential check refuses every admin request of a credential on a
  `blocked` key, 401 `unauthenticated`, on a new connection and on an
  established one, and the handshake itself completes. The TLS alert at
  the handshake that this note first planned is deferred
  defence-in-depth, not built (the lead's ruling, slice 4).
  **Ruled (lead, 2026-12-12, Q8):** U2 stands: an enrolled credential on
  a `refused` key keeps authenticating; the leaf's key is refused by
  `canonical_public_identity` (above). So S7b's wrapper refuses nothing
  on the policy's account: it takes the process's policy as read at
  start (W1: a change applies at a restart) and leaves one place, keyed
  by the leaf's policy key (`KeyAlgorithm::policy_key()` of the algorithm
  `canonical_public_identity_with_algorithm` returned, `ed25519` or
  `p256`, without the database), where the deferred `blocked` alert
  would go (pick: the shape of that hook); it stays unused. The `flagged` WARN "once per
  credential per process" (the policy note's pick) needs the
  credential's ID, which a database-free handshake does not have.
  **Ruled (lead, 2026-12-12, Q15):** it is logged at the request's
  anchored check (`AdminPeer::check_anchor` reads the credential's
  row), not at the handshake.
- **TLS is outside the policy** (U4): the signature algorithms on the
  client's chain (a CA's signature on an intermediate or on the leaf) and
  the CertificateVerify scheme are TLS choices of this listener, not
  policy states.

**The wrapper** (pick), `AdminClientVerifier`, implementing
`rustls::server::danger::ClientCertVerifier`:

- **Inner verifiers:** one `WebPkiClientVerifier` per configured
  reference (7.3), each `builder_with_provider(bundle_roots, provider)`
  with the narrowed provider below, no CRLs, no `allow_unauthenticated`.
- `verify_client_cert(end_entity, intermediates, now)`: at most 3
  intermediates (`MAX_INTERMEDIATES`), else refused before any inner
  verifier is called (Cost, below); at least one
  inner verifier accepts the chain (else its error: no bundle is
  `UnknownIssuer`, alert `unknown_ca`; an expired leaf
  `certificate_expired`; a `webpki` budget error ends the loop at once,
  and ends the collection of the references after the handshake too).
  The inner verifiers check the chain for client authentication with
  `webpki`'s `KeyUsage::client_auth()`, which is required only if
  present: a certificate of the path (the leaf and each intermediate)
  that has an extended key usage extension must list `clientAuth` (a
  `serverAuth`-only leaf is refused, `InvalidPurposeContext`), and one
  with no extended key usage extension passes; requiring the extension
  is an open owner choice (tasks, "optionally require the `clientAuth`
  EKU"). Then `canonical_public_identity_with_algorithm`
  on the leaf's SPKI; a refusal is
  `CertificateError::ApplicationVerificationFailure` (alert
  `access_denied`, read in `rustls` `error.rs`; which alert is the
  slice's choice, policy note section 5) (pick).
- `supported_verify_schemes()`: the schemes of the approved families of
  Q12 (below), not only the two of the accepted leaf keys. `rustls`
  sends exactly this list as the CertificateRequest's
  `signature_algorithms` and sends no `signature_algorithms_cert` (read
  in `server/tls13.rs`, `emit_certificate_req_tls13`), so by RFC 8446
  section 4.2.3 the one list also governs the signatures in the client's
  certificates. Advertising only `ED25519` and `ECDSA_NISTP256_SHA256`
  (this note's first version) could stop a client from offering an
  allowed leaf whose issuer signs with RSA or P-384. So the list is
  `ED25519`, `ECDSA_NISTP256_SHA256`, `ECDSA_NISTP384_SHA384`,
  `ECDSA_NISTP521_SHA512`, `RSA_PSS_SHA256`, `RSA_PSS_SHA384`,
  `RSA_PSS_SHA512`, `RSA_PKCS1_SHA256`, `RSA_PKCS1_SHA384` and
  `RSA_PKCS1_SHA512` (**ruled (lead, 2026-12-12)**: the pick accepted;
  the narrowed mapping's schemes; the PKCS#1
  ones for certificate signatures only, since `rustls` refuses them in a
  TLS 1.3 CertificateVerify, `supported_in_tls13` in
  `webpki/verify.rs`, `verify_tls13_signature`). The leaf rule stays
  `canonical_public_identity_with_algorithm`'s (above); the
  CertificateVerify is checked against the leaf's key (`webpki` matches
  the algorithm to the SPKI), so once the leaf is Ed25519 or P-256 only
  `ED25519` and `ECDSA_NISTP256_SHA256` can verify, and the wrapper's
  `verify_tls13_signature` also refuses every other scheme before it
  delegates (pick, a second check); `verify_tls12_signature` refuses
  (unreachable with TLS 1.3 only). A client whose leaf key is P-384,
  P-521 or RSA (issuer algorithms only, Q12) therefore sends its
  certificate and is refused in
  `verify_client_cert` (to verify per client; the tests pin "the
  handshake fails, no HTTP byte", not the alert).
- `root_hint_subjects()`: empty (**ruled (lead, 2026-12-12, Q14)**): the
  remote client presents its one configured certificate, so the hints
  would only list the deployment's CA names to an unauthenticated peer.
- `client_auth_mandatory()` true. No CRLs (pick): a credential is revoked
  in the registry, which `authenticate_operator` reads per request; a CA
  leaves its bundle at a restart.

**The narrowed provider for the verifier** (S7b-3; the provider is the
service's since #356). With
`aws-lc-rs`, `rustls`' `SUPPORTED_SIG_ALGS` (`crypto/aws_lc_rs/mod.rs`)
lists ECDSA P-256, P-384 and P-521, Ed25519, RSA PKCS#1 and PSS of 2048
to 8192 bits, and **ML-DSA-44, -65 and -87** in both `all` (chain
signatures) and `mapping` (CertificateVerify). `WebPkiClientVerifier`
checks the chain against `all` and CertificateVerify against `mapping`
(read in `webpki/client_verifier.rs`, `webpki/verify.rs`). The options
were:

| | Chain signatures (`all`) | CertificateVerify (`mapping`) |
| --- | --- | --- |
| V1 (ruled, Q12) | the approved families, listed (below) | the same families' schemes (`supported_verify_schemes()` above) |
| V2 | ECDSA P-256 and P-384, Ed25519 only (no RSA or P-521 CA) | as V1 |
| V3 | the provider's, ML-DSA included, pinned by a test | the provider's, narrowed only by `supported_verify_schemes` |

**Ruled (lead, 2026-12-12, Q12; wording corrected the same day):**
until the owner decides otherwise, three sets, kept apart:
- **Leaf identity keys: Ed25519 and ECDSA P-256 only** (the user's
  standing ruling for enrolled identities), enforced by
  `canonical_public_identity_with_algorithm` in `verify_client_cert`;
  a P-384, P-521, RSA or ML-DSA leaf is refused.
- **Issuer chain algorithms** (the signatures in the client's chain and
  the CA keys that make them): the identity pair plus ECDSA P-384 and
  P-521 and RSA PKCS#1 and PSS of 2048 to 8192 bits, accepted as issuer
  algorithms only, never as a leaf's key.
- **The audit sink's kinds** (its own certificates and CAs, since
  #356) are a separate list, not identities; the listener's server key
  loader takes the same kinds (below).

ML-DSA, and every family outside these lists, is refused on the server
key and on the client's chain; consistent with #356's follow-up row
"refuse or pin ML-DSA client keys". The approved chain families are
**selected directly**, as an allowlist (review of PR #362): Ed25519;
ECDSA on P-256, P-384 and P-521; RSA PKCS#1 and PSS of 2048 to 8192
bits. Never "the provider's list less ML-DSA": that would admit a family
a later provider adds on a dependency upgrade. Today (`rustls` 0.23.46)
the provider's list less ML-DSA happens to hold the same families (read
in `crypto/aws_lc_rs/mod.rs`), but the selection does not rely on it.
The CA's algorithm stays the deployment's choice within the issuer
list (TLS is outside the policy).
How: a narrowed `WebPkiSupportedAlgorithms` holds `&'static` slices; the
algorithm values live in `rustls-webpki`, which `rustls` does not
re-export (to verify), so without a new direct edge they are taken from
the provider's table by an explicit match on each entry's
`public_key_alg_id()` and `signature_alg_id()` against the identifiers
of `rustls-pki-types` 1.16.0's `alg_id` (`ED25519`, `ECDSA_P256`,
`ECDSA_P384`, `ECDSA_P521`, `RSA_ENCRYPTION` with the ECDSA, RSA PKCS#1
and RSA PSS signature identifiers; the exact table, the RSA
"absent parameters" forms included, to verify in the PR) and on
`SignatureScheme` for the mapping, then leaked once per process (pick;
to verify that it builds). A unit test asserts the selected set equals
that list, and a second asserts every family in the provider's table is
either selected or on a named refused list (ML-DSA today), so it fails
when the provider's table gains a family and a reviewer decides (7.5,
S7b-3).

**ML-DSA as an unadvertised provider consequence** (of the provider
since #356; on the listener, S7b-3). #356
records it for the audit sink's client (its tasks row "Audit sink:
refuse or pin ML-DSA client keys", ruled by the lead, 2026-12-12: kept as
documented, not a supported kind, no code now; the row is in tasks §13
since #356 merged). On the listener it would appear three times: (1) the
server's own key, since `any_supported_type` of
`rustls::crypto::aws_lc_rs::sign` loads ML-DSA keys (`sign.rs`); (2)
ML-DSA signatures
on the client's chain; (3) an ML-DSA CertificateVerify. (3) is closed by
`supported_verify_schemes` and by the leaf-key check (an ML-DSA leaf
fails `canonical_public_identity`); (2) by V1 (ruled, Q12). For (1)
(**ruled (lead, 2026-12-12, Q12)**): the server key loader refuses at
start every kind but Ed25519, ECDSA P-256, P-384 and P-521 and RSA of
2048 to 8192 bits (the README's list for the sink since #356: the
audit sink's kinds for its own certificates, not identity kinds), ML-DSA
included, naming `SKYOAUTH_ADMIN_TLS_KEY_FILE`, never the value; not
pinned, refused. The listener's line joins #356's tasks row (or a row of
its own) when S7b lands; not edited here.

### 7.3 Trust anchor bundles, the caps and the drain test

**From configuration to bundles** (item 12, ruled: a reference names a CA
bundle; no CA in two references' bundles).
`SKYOAUTH_ADMIN_TRUST_ANCHORS_FILE` (2(b)) is one JSON object, reference
to bundle file. At start
(pick): at least one entry and at most 16; each reference passes
`is_valid_trust_anchor_ref`; each file holds one or more `CERTIFICATE`
PEM sections only, read as `audit_sink/config.rs`'s `certificates`
reads the CA file, each one a trust anchor (`RootCertStore::add`). **The
same root in two bundles** cannot happen at run time: the start refuses
it (ruled), exit 1, naming the variable and the two references (names,
not secrets; pick). "The same CA" (**ruled (lead, 2026-12-12, Q14)**):
the same subject and SPKI, which is what a `webpki` trust anchor is made
of, not the same DER, so a re-issued root with the old name and key
counts as the same CA. Inside one bundle the whole trust anchor counts
(review of PR 365): the same DER twice, or the same subject, SPKI and name
constraints twice, is deduplicated, not refused (pick); the same subject
and SPKI with different name constraints (or with and without them)
refuses the start naming the reference, never a certificate's content,
whatever the PEM order, since keeping either would drop or widen a
constraint silently. Across references the key stays subject and SPKI
(Q14).
Bundles are read once; a change is a restart (pick).

**From a verified chain to the set of references** (pick): one inner
verifier per reference; the set is every reference whose bundle's
verifier accepts the chain at `now`, one reference per bundle. With no
CA in two bundles a chain usually verifies under one reference; it can
verify under two through cross-certification (an intermediate the
client sends that chains to another bundle's root) (inferred).
**Ruled (lead, 2026-12-12, Q13):** the set then keeps both, and the
anchored check accepts a credential stored under either, as `AdminPeer`'s
set already allows; the handshake is not refused for it. The fixtures
hold a cross-certified chain so this case is always tested (7.5).

Cost: two verifier passes per handshake, each one path build per inner
verifier. The first is `verify_client_cert` during the handshake: it
tries the inner verifiers until one accepts, so at most N calls (all N
when the chain verifies under the last reference or under none). The
second is the acceptor's reference collection after the handshake
(7.1, step 5): every inner verifier, N calls. With N at most 16
references (the cap above), that is at most 16 + 16 = 32 verifier calls
per handshake, plus the one CertificateVerify signature check. They are
bounded by the handshake sub-budget and the per-source cap below, and
`webpki`'s path budget bounds each call: 200,000 path-build calls and
100 signature checks per call, per inner verifier, run synchronously on
the shared runtime. That budget alone is not enough (review of PR
#393, measured): a chain of 40 same-subject CA certificates and a leaf
cost about 65 ms of handshake CPU with 1 bundle and about 1 s with 16,
since each inner verifier spends its own budget and the bundle loop
went on after `webpki` returned `MaximumPathBuildCallsExceeded`. So
(S7b-3): `verify_client_cert` refuses a chain of more than 3
intermediates (`MAX_INTERMEDIATES`) before any inner verifier is called
(`Refusal::ChainTooLong`, one DEBUG line of class "client chain over
the intermediate cap"), and a `webpki` budget error (signature checks,
path-build calls or name-constraint comparisons; `rustls` passes them
on as `CertificateError::Other`, matched by `webpki`'s error text, of
which only the signature-check one is pinned by a real error: the
path-build budget cannot be reached at the cap, and the name-constraint
budget is spent only once a path's signatures verify up to a CA) ends
the bundle loop at once.

The cap was 4 until the second review of PR #393, which measured what a
chain at that cap costs. An attacker who knows a configured anchor's
subject name X sends a leaf issued by X and 4 crafted intermediates
whose subject and issuer are both X, each with its own key: `webpki`
builds every partial path (the leaf alone, then 4 + 4·3 + 4·3·2 +
4·3·2·1, 65 in all; it uses an intermediate once per path), and each
ends in one signature check against the anchor X, which fails: 65
signature checks per bundle, and with up to 16 bundles that hold an
anchor of that name, one each, about 1,040 per handshake. Measured per
call (release build, 4 vCPUs), for 16 bundles: 51 to 68 ms with a P-256
anchor key, 217 ms with P-384, 352 ms with P-521, 22 ms with RSA-2048
and 278 ms with RSA-8192; plus 16 to 322 ms for the collection of the
references after the handshake; 1.5 to 22 ms with the name in a single
bundle. For comparison: a normal verification costs 0.055 ms, a chain
whose names match no anchor 1.06 ms over 16 bundles, and a chain over
the cap 0 ms (refused before any bundle). With the cap at 3, a call
builds at most 16 partial paths (the leaf alone, then 3 + 3·2 + 3·2·1),
so the same attack costs at most 16 signature checks per bundle with
one anchor of the name, at most 256 over 16 bundles; a bundle with
several anchors of one name is still bounded by `webpki`'s 100 per call,
and reaching that budget ends the loop (a chain crafted at the cap
against 12 same-named anchors reaches it, as the unit test
`a_budget_error_ends_the_bundle_loop` does, and the loop then stops at
that bundle). The residual is bounded by bundles × 16 partial paths;
offloading the verification to `spawn_blocking` or limiting same-name
anchors across bundles is an S7b-4 decision after measurement (a task
row of `docs/skyoauth-tasks.md`); the configuration does not refuse
same-name anchors across bundles today. Measured at the cap of 3
(release build, 4 vCPUs, median of 25 calls; the ignored unit test
`a_measurement_of_the_pre_auth_cost`): the 256 checks over 16 bundles
cost 19 ms per call with a P-256 anchor key, 54 ms with P-384, 90 ms
with P-521, 5.4 ms with RSA-2048, 77 ms with RSA-8192 and 9.6 ms with
Ed25519 (one bundle, 16 checks: 0.34 to 5.5 ms; the reference
collection after the handshake: 4.8 to 81 ms; a normal verification
0.064 ms; a chain matching no anchor name 0.30 ms over 16 bundles).
S7b-4 (as built) keeps the verification on the runtime and does not
limit same-name anchors; it gives operators advice instead, in the docs
of `SKYOAUTH_ADMIN_TRUST_ANCHORS_FILE` (`admin_http/config/listener.rs`):
prefer P-256 or Ed25519 keys for the client CA anchors. It quotes the
medians above for the handshake's pass of a crafted chain at the cap
(release build, 4 vCPUs, 16 bundles each holding one anchor of the name,
the chain at the 3-intermediate cap): about 20 ms (P-256), 10 ms
(Ed25519), 54 ms (P-384), 90 ms (P-521) and 77 ms (RSA-8192) per call,
and the pass after the handshake about the same again. They are medians
of a measurement, not a latency ceiling: the earlier measurement's worst
case per crafted handshake, both passes, was about 175 ms (P-521), and a
slower or busier host costs more. Advice, not a requirement: every key
type the chain algorithms take is still accepted.

The collection of the references after the handshake stops at a budget
error as well (review of PR #393, second round), so
the bundles' order cannot change the outcome: with one bundle that
accepts a chain and one that runs out of its budget on it, the
handshake's pass stops at the budget error when that bundle comes first
and accepts when it comes second, but the collection meets the budget
error in both orders, and the connection is refused both ways
(`Refusal::OverBudget`, one DEBUG line of class "client chain over the
path-building budget"; the unit test
`a_budget_error_refuses_the_chain_in_either_order`). The fixtures' longest chain
sends 2 intermediates (the cross-certified one), and a deployment's
chain of a root, one or two issuing CAs and the leaf sends at most 2.
The collection after the handshake runs only on a chain that passed
the cap. The alternative, one verifier over the
union and the path's anchor, needs `webpki`'s `VerifiedPath`, which
`rustls` does not return (a direct `rustls-webpki` edge), and yields one
path, hence one reference.

**Per-source handshake cap** (item 11, ruled: proposed 4 in-flight
handshakes per source) and **handshake sub-budget** (proposed a quarter
of the connection limit, 16 by default), both in `serve_router`'s
accept arm after the connection slot (pick):

- A source is the peer's IPv4 address, the port ignored, an IPv4-mapped
  IPv6 address read as IPv4, and any other IPv6 address by its /64 prefix
  (ruled by the lead, 2026-12-17, as the lead's default for the owner to
  confirm; it replaces the /128 kept on 2026-12-12). Caveat: hosts that
  share a /64 share its 4 slots, the same caveat as SNAT or an L4
  balancer without PROXY protocol, behind which every client is one
  source and the per-source cap acts as a global cap of 4 handshakes in
  flight.
- A per-source count (a map from source to count behind a guard that
  the handshake's end drops, success, refusal, timeout or stop; an entry
  removed at zero, so the map holds only sources mid-handshake) and a
  second semaphore of `max(1, max_connections / 4)` permits, taken with
  `try_acquire_owned` beside the slot and released at the handshake's
  end, not the connection's.
- Over either: the stream is closed at once (**ruled (lead, 2026-12-12,
  Q10)**, for the per-source cap; the sub-budget the same, pick), as over
  the connection limit (`connections_over_the_limit_are_closed_at_once`).
  A waiting stream would hold a connection slot, so one source could fill
  the connection limit with waiting handshakes. Section 4(f)'s "a
  source's next handshake waits" is superseded: it is closed at once.
- Configuration, as built (lead, 2026-12-12, ratifying the deviation
  from this note's first text, "both are `ServeLimits` fields"): the
  per-source cap is a `ServeLimits` field with bounds and a `with_*`
  setter like the others, not a variable; the sub-budget is **derived**,
  `max(1, max_connections / 4)`, with no field and no setter of its own.

Done in S7b-1 (`admin_http/serve.rs`, as above): the per-source cap is a
`ServeLimits` field, `with_handshakes_per_source`, 4 by default, 1 to 64;
the sub-budget is derived from the connection limit
(`ServeLimits::handshake_budget`, `max(1, max_connections / 4)`, 16 by
default), not a field of its own (pick), so it follows the connection
limit and never exceeds it. A stream takes its slot, then its source's
count, then a sub-budget permit; the count and the permit are dropped
together when the handshake ends. One consequence: under a connection
limit below 8 the sub-budget is 1, so handshakes run one at a time.
Since the /64 ruling (2026-12-17) the counts are keyed by a `Source`
(`source_of`), an IPv4 address or the high 64 bits of an IPv6 address.

**In-flight request cap** (item 11, proposed `max(1,
SKYOAUTH_DATABASE_MAX_CONNECTIONS - 2)`, 8 by default). **Ruled (lead,
2026-12-12, Q11):** no queueing: neither of the two waits proposed
(before D or inside it) is taken. A request that finds the cap full
answers at once 503 `auth_unavailable` with `Retry-After: 1`. Nothing of
the request was started, so a **later retry by the operator** is safe
for every class, a write included (unlike a write past its D, item 2,
whose outcome is unknown). **The write 503s, ruled (lead, 2026-12-12):**
the server already tells them apart. With `Retry-After: 1` nothing was
applied, rolled back or never started: the full in-flight cap, a lock
or statement bound (`55P03`, `57014`), a serialization failure or
deadlock (API-162), the validation pool busy (`ValidationBusy`) and an
unreadable signature algorithm policy (`PolicyUnavailable`, both 503
with `Retry-After: 1` in `admin_http/error.rs`). Without `Retry-After`
the outcome is unknown: past the class's D (item 2), a `COMMIT` that
failed without an answer, an unavailable store; a write aborted at the
end of the drain gets no answer at all. The remote client exits 1, "not
applied, retry later", for the former and 5, reconcile first, for the
latter; it takes the former only from exactly one `Retry-After` field of
value `1`, and reads a duplicate field or any other value as the latter
(its response grammar, [remote client](operator-cli-remote.md), "HTTP"),
so the server sends the field once, with that value, on every such 503
(the S7b-1 cap test asserts one field). That is not an **automatic
replay**: it sends one write per
invocation and never retries one itself; the later run is the
operator's ([remote client](operator-cli-remote.md), "Timeouts", exit
codes and "Reconcile first"). This supersedes item 11's "waits at most
the acquire timeout" (2(f)).
Where (pick): a semaphore shared by every connection, created in
`serve_router`, taken with `try_acquire_owned` in
`ConnectionService::respond` after its HTTP/1.1 check, the peer and the
route class and before the deadline starts; when none is free, the 503
through
`response_headers`. The permit lives as long as the router call. The
cap adds no wait for the client: its waits (2(g)5, item 9) need to cover
only its class's D, and a full cap costs it one fast 503 with
`Retry-After: 1`: exit 1, after a read or a write, and the operator may
run the command again (ruled, above).

Done in S7b-1, where above: the cap is a `ServeLimits` field,
`with_requests_in_flight`, 8 by default, 1 to 1024; it is not derived
from `SKYOAUTH_DATABASE_MAX_CONNECTIONS` in this PR (the default is that
formula's value at the pool's default size), and the wiring of S7b-4 sets
it from the configuration if it should follow the pool. Done in S7b-4:
it follows the pool (`BoundAdminListener::serve`), and a pool of fewer
than 3 refuses the admin listener's start (7.6 item 11; both the lead's
defaults for the owner to confirm). The entry itself does not refuse
one: an embedding that serves on a pool of fewer than 3 gets a cap of 1
and one WARN line at the serve's start, with the pool's size and the
cap (`a_pool_below_3_is_served_with_one_warn`). The 503 is
answered by the serve loop itself (`in_flight_cap_full`), before the
router: the field is set with `insert`, so exactly once. The refusals are
logged in aggregate (lead, 2026-12-12): one WARN with their count at most
every 10 s (the first at once), never a line per request, so a flood of
requests cannot flood the log; a flood that stops inside an interval leaves
its last count unlogged until the next refusal. The 503 is the error
encoder's retryable one (`AdminHttpError::retry` of `auth_unavailable`,
`admin_http/error.rs`), so the field is written in one place; past D a
read's 503 is that same encoder's (`past_deadline`, from the follow-up
review of PR 364) and a write's stays the plain one, without the field.
The 503 adds `Connection:
close` when the request's body may not have been received whole (review
of PR 364, lead, 2026-12-12): its declared length is over 8 KiB, or it is
chunked (no length). `hyper`, answering a request whose body was not
read, drains the body only if it already holds the rest and otherwise
closes the connection after the answer, without the field; what it holds
is not observable from the body, so the rule is the declared length's
(the body's exact size hint, no header read). Tests:
`a_full_cap_closes_after_its_503_when_the_body_may_be_unread` (a 120 KiB
`POST` and a chunked one get exactly one `Retry-After: 1`, the 503 body,
`Connection: close` and the close; a `{}` body keeps its connection),
`under_a_full_cap_a_request_not_in_http_1_1_is_still_400` (the HTTP/1.1
check precedes the cap) and `the_permit_is_freed_past_the_deadline`.

**The body read timeout** (review of PR 364, lead ruling 2026-12-12: fixed
in S7b-1). `header_read_timeout` bounds the head only: a `POST` whose body
trickles in (one byte every 500 ms) held its in-flight permit for the
class's whole D, so a cap of 8 such requests refused every other request
of every peer until D (reproduced on the real `admin_router`). As built:
a `ServeLimits` field, `with_body_read_timeout`, 10 s by default, 100 ms to
60 s (the bounds of the other timeouts, pick; the class's D still bounds
the request, so a longer setting is cut by D). Semantics (pick): one
deadline for the **whole body**, from the first time the handler polls it
(not from the head's arrival, and not an idle bound per chunk, which a
steady trickle would never trip). Each request's body is wrapped
(`BodyReadBounded`); past the deadline every poll fails, so the router's
one body reader, `to_bytes` in `AdminWrite` (every admin write's
extractor, under its size bound), answers 400 `invalid_request` through
the error encoder before the handler runs; the permit is freed as the
router call ends, and the serve loop adds `Connection: close`, so the
connection closes. A body never polled (a `GET`'s, or one answered by the
full cap's 503) starts no deadline. Tests:
`a_trickling_body_frees_its_permit_at_the_body_read_timeout` (cap 1, a
300 ms bound, D 60 s: the trickle answers 400 with `Connection: close` at
the bound, its handler never called, and another request, refused with
the 503 meanwhile, is served right after) and
`a_body_arriving_faster_than_its_bound_is_cut_at_the_bound` (a byte every
100 ms against a 300 ms bound, 2 s in all: cut with the 400 and the close
within [300 ms, 700 ms), which a deadline restarted by each frame fails).

**The drain** (S7a-4 leftover; done). Before the ruling, the drain
waited for the `JoinSet` up to `Deadlines::longest()` (130 s by default,
1810 s at the bounds' maximum), not the 10 s grace of 2(b) and 2(f) item
4. Two options were put: G1, keep the longest D; G2, a grace of its own.

**Ruled (lead, 2026-12-12, Q9): G2, implemented in #361** (merged). As
merged in `serve.rs`: `ServeLimits`' `drain_grace`, 10 s by default
(the local transport's `SHUTDOWN_GRACE`), 100 ms to 60 s
(`with_drain_grace`); the drain waits for the `JoinSet` for the
effective grace, `min(drain_grace, Deadlines::longest())`, then
`abort_all` and joins what is left. An aborted request's connection is
dropped unanswered; for a write that is an unknown outcome (API-162, as
item 4 accepts): its transaction either rolls back as the pool
connection returns or had already committed. The default grace is below
a typical pod termination grace (30 s by default in Kubernetes), so the
drain ends before the platform kills the process (inferred for the
platform's default).

What the abort at the grace covers, besides a handler slower than it: a
connection's first request whose head was partly read at the stop.
`hyper`'s `graceful_shutdown` closes a connection at once only when it
has read and written nothing or is idle between requests (read in
`hyper` 1.12.0, `proto/h1/dispatch.rs` `disable_keep_alive` and
`proto/h1/conn.rs` `has_initial_read_write_state`), so that request is
still read and run after the stop; the abort at the grace ends it too
(the module docs, "The drain"). An answer stuck on a client that does
not read is no longer left to the drain: `WriteBounded` drops a
connection whose write phase exceeds the response write timeout (10 s by
default), at its lifetime and at the drain alike.

Tests, in #361: `the_drain_aborts_a_request_held_past_its_grace`,
`the_drain_aborts_a_partly_read_head_at_its_grace`,
`the_drain_answers_requests_in_flight_and_closes_idle_connections`,
`a_connection_that_sent_no_request_closes_at_once_on_stop`,
`a_stalled_response_write_frees_its_slot_at_its_bound` and
`pipelined_answers_never_read_free_their_slot_at_the_bound`. Left for
S7b-4: the binary test of 4(f), what a client sees on SIGTERM (an
in-flight request inside the grace answered, one past it unanswered and
its connection closed, the pool closed, exit 0).

### 7.4 Folding S6 into S7b: the doc edits

Item 15 (ruled) folds S6 into S7b; each "S6" below becomes S7b (or
"done" where S7a-3 did the work), made in S7b's PRs (7.5), not here.
Line numbers are those of `d52f44f` (`main` with #361). Found by a search for "S6" in
`docs/`, `service/` and `tests/`; owners as section 4 names them.

| File | Where | Change | Owner |
| --- | --- | --- | --- |
| `docs/skyoauth-tasks.md` | §13 "D5 admin transport" (:1033) | "(S6 is the handshake and chain library; S7 serves the listener)": S7b is the acceptor, its chain check and the wiring; S7a the serve loop | docs |
| `docs/skyoauth-tasks.md` | §13 "Signature algorithm policy slice 4" (:1044) | "after S6": after S7b | docs |
| `docs/skyoauth-design.md` | §14 (:806) | the same phrase as tasks D5 | docs |
| `docs/testing/conformance-layout.md` | :210 | "(S6: handshake and chain; S7: canonicalization; ...)" | TEST (protected) |
| `docs/proposals/runtime-role-split.md` | :41; "Neighbouring note: S6 trust-anchor enforcement" (:1110-1138, the lead's picks :1135-1138); :1226 | the anchor duty is done at the edge (S7a-3), the chain check and canonicalization in S7b (item 1); a pointer here rather than a rewrite (pick) | docs |
| `docs/proposals/operator-cli-remote.md` | :77-80, :106, :159, :205, :942; :270 ("The `ring` provider and TLS 1.3 and 1.2 only, as the service") | S7b; the listener is TLS 1.3 only (item 13); the provider is `aws-lc-rs` since #356, which rewrote much of this file (the lines named here are `d52f44f`'s; read it as merged) | docs |
| `docs/proposals/signature-algorithm-policy.md` | :144, :231, :292, :503, :513, :633, :812, :1015, :1016, :1018, :1024, :1328 | S7b; "which TLS alert": 7.2 | docs |
| `docs/proposals/crypto-agility.md` | :150, :151, :188, :190, :364 | S7b | docs |
| `docs/proposals/demo-walkthroughs.md` | :74-77, :333, :344-347, :1139 | S7b | docs |
| `docs/proposals/local-read-operation.md` | :85 | "S6/S7": S7b | docs |
| `docs/contracts/identity-registry.md` | :914 | "(S6 adds the ...)": S7b; wording only (pick: the lead's, as a contract file) | lead |
| `service/src/admin_http/mod.rs` | module docs, "Served nowhere (D5)" | "(S7; S6 is the handshake and chain library)": served by S7b's listener; with the wiring | code |
| `service/src/admin_http/peer.rs` | `AdminPeer::from_peer_spki` docs ("Not yet called: ... (S6)"); the `expect(dead_code)` reasons on it and on `Anchors::Verified` | caller named; guards removed with the wiring | code |
| `service/src/admin_http/serve.rs` | module docs ("Nothing serves it yet") | as served | code |
| `service/src/identity.rs` | module docs (:74, "slice, S6") | S7b | code |
| `tests/security/a22_wire.rs`, `tests/security/a49_wire.rs` | module docs (a22 :24, :28, :275; a49 :97, :521) | S7b | TEST (protected) |
| `tests/demo/m1a_6.rs` | module docs (:82) | S7b (done: rewritten with the wire journey, they name no S6) | TEST (owner unverified) |
| this note | section 1, 2(g)7 | S6 as history only | docs |

### 7.5 S7b as ordered PRs (for the lead)

Proposed (pick); "TEST" marks work on a protected path (`tests/security`,
`tests/conformance`, `tests/src`, `tests/harness`, `docs/testing`,
`.github`), which the test session makes. Each code PR keeps the S7a
tests green.

The drain grace (G2, ruled Q9) and its tests are done in #361 (merged,
7.3); no S7b PR carries a drain part.

1. **S7b-1, the caps** (code; TLS-independent, landed before #356; done,
   as 7.3 records). The
   per-source handshake cap (over it, the stream closed at once, Q10)
   with the handshake sub-budget of item 11, which sits at the same place
   in the accept arm (pick: in this PR), and the in-flight request cap
   (full: 503 `auth_unavailable` with `Retry-After: 1` at once, Q11), per
   7.3, in `serve.rs`. Unit tests with the stub acceptor over loopback: a
   source past its cap is closed at once while another source's
   handshake proceeds (two loopback source
   addresses, `127.0.0.1` and `127.0.0.2`: to verify on the CI runners);
   a handshake's end (success, refusal, timeout) frees its count and its
   sub-budget permit; past the sub-budget a new stream is closed; a
   request that finds the in-flight cap full answers at once 503
   `auth_unavailable` with exactly one `Retry-After: 1` field, a write
   too, nothing started
   (no store access, no audit event), and a request after a permit is
   freed is served. No protected path. As built, in `serve.rs`'s unit
   tests: `a_source_past_its_cap_is_closed_at_once_while_another_proceeds`
   (on Linux, where all of `127.0.0.0/8` is loopback, `127.0.0.2` must
   bind and a failure to fails the test; on another system its
   second-source part is skipped with a message),
   `a_handshakes_end_frees_its_count_and_its_budget`,
   `past_the_handshake_sub_budget_a_new_stream_is_closed_at_once`,
   `a_full_in_flight_cap_answers_503_at_once_and_starts_nothing` (its
   handlers count their calls: none while the cap is full; the held
   request signals its entry and is released by the test, no sleep),
   `a_full_cap_closes_after_its_503_when_the_body_may_be_unread`,
   `under_a_full_cap_a_request_not_in_http_1_1_is_still_400`,
   `the_permit_is_freed_past_the_deadline`,
   `a_trickling_body_frees_its_permit_at_the_body_read_timeout`,
   `a_body_arriving_faster_than_its_bound_is_cut_at_the_bound`,
   `a_source_is_the_peers_address_and_a_mapped_one_reads_as_ipv4`,
   `a_sources_entry_is_removed_when_its_last_handshake_ends` and the
   bounds in `the_limits_are_bounded`.
2. **TEST: the fixtures** (protected: `tests/conformance/fixtures/_tls`,
   `docs/testing/conformance-layout.md`; with
   `scripts/ci/gen-tls-fixtures.mjs`): besides #356's own additions
   (`client_p521`, `server_localhost_p521`, in the fixtures since #356), an expired client leaf, a
   client leaf under `unrelated_ca` (none today), a second client CA and
   a leaf under it (a reference whose bundle holds two CAs, and a
   mismatch case), a cross-certified chain (an intermediate certified by
   two configured CAs, so one client chain verifies under two
   references; required, not optional, so the Q13 test always runs),
   client CAs with an RSA key and with a P-384 key each issuing an
   Ed25519 and a P-256 leaf (for the positive interop test of S7b-3),
   and, for the refusals ruled by Q12, a client chain
   with an ML-DSA CA signature and an ML-DSA server key (whether the
   generator can make ML-DSA material: to verify).
3. **S7b-2, configuration** (code; landed before #356, so its key kind
   check uses no provider; loading the key with the provider is S7b-3's).
   `admin_http/config.rs` gains the address, the TLS files, the trust
   anchors file and the connection limit (2(b)); parse only, nothing
   served. Unit tests: each variable's table (unset, partial, bounds,
   naming the variable and never the value); a duplicate CA across two
   references refused, by subject and SPKI as well as by DER; a
   duplicate inside one bundle accepted (the same name constraints; with
   others refused, 7.3); an invalid reference; an empty
   bundle; a non-certificate PEM section; more than 16 references; the
   server key kinds of 7.2 (each listed kind loads; ML-DSA and any other
   kind refuse the start, naming the variable).
   Done in S7b-2 (2(b) records the readings taken), still called by
   nothing (`expect(dead_code)` on the two modules outside tests): the
   bundles are sorted by reference, each a `RootCertStore` of its CAs,
   each trust anchor once; "the same CA" is the same `webpki` trust anchor
   subject and SPKI (Q14), so the same DER and a re-issued root are both
   refused across two references, naming both; inside one bundle the same
   CA with other name constraints is refused naming the reference (7.3,
   review of PR 365). The server key's kind is read from
   its own DER, an allowlist (Ed25519, ECDSA P-256, P-384 and P-521, RSA
   `rsaEncryption` of 2048 to 8192 bits, in PKCS#8, SEC 1 with its curve,
   or PKCS#1; an RSA-PSS-only key is refused), with no provider: when
   S7b-2 landed the service still had `ring`, which loads no P-521 key
   (#356 merged after it). Deferred to S7b-3: loading the key with the listener's provider
   and checking it matches the chain's first certificate
   (`with_single_cert`), and the tests of a real P-521 and a real ML-DSA
   key, which need the fixtures of item 2 (today the P-521 and ML-DSA keys
   of the unit tests are DER built in the test, read by the kind check
   only). `ring` 0.17 refuses more of the list than P-521 (read in its
   0.17.14 source): an RSA signing key of more than 4096 bits (its
   `PRIVATE_KEY_PUBLIC_MODULUS_MAX_BITS`; the list goes to 8192), an RSA
   key whose public exponent is below 65537 (e = 3 among them), and an EC
   key without its public key (`ring` requires the `[1] publicKey` the RFC
   makes optional, and `rustls` turns SEC 1 into PKCS#8 for it). So the
   S7b-3 test that each listed kind loads needs a real RSA key above 4096
   bits (8192, the bound), loaded with the listener's provider
   (`aws-lc-rs`, the service's provider since #356), not `ring`'s. Also in S7b-3 (vicaya's
   finding; a row of tasks §13, "Admin listener: what S7b-2 left to
   S7b-3"): the kind check takes a PKCS#8 key of version 0 or 1 and then
   an optional `[0] attributes` and an optional primitive `[1] publicKey`
   whatever the version, so a version 0 envelope (RFC 5958's v1) with an
   outer `publicKey` is taken; RFC 5958 section 2 allows `publicKey` only
   in a v2 `OneAsymmetricKey` (version 1), so S7b-3 refuses it, with a
   negative test. The PEM reading is the audit
   sink's: `read_regular_file` and one shared decoder,
   `audit_sink::pem_certificates` and `pem_private_key` (`only_labels`
   with the sink's labels), each caller mapping the errors to its own
   variables (review of PR 365). Unit tests:
   `admin_http::config::listener::tests` (`an_unset_address_is_not_served`,
   `a_full_configuration_is_read`,
   `a_partial_configuration_names_the_missing_variable`,
   `the_address_resolves_and_is_not_the_http_listeners`,
   `a_wildcard_address_is_a_notice`, `the_connection_limit_is_bounded`,
   `the_server_files_are_read_as_the_audit_sinks`,
   `the_server_key_kinds_of_the_note`, `the_trust_anchors_file_is_checked`,
   `at_most_16_references`, `each_bundle_is_checked_naming_its_reference`,
   `a_ca_in_two_bundles_is_refused`, `a_ca_twice_in_one_bundle_counts_once`,
   `name_constraints_are_part_of_the_trust_anchor`,
   `the_shared_pem_rules_hold`,
   `the_files_are_read_from_the_file_system`) and
   `admin_http::config::server_key::tests`
   (`each_fixture_key_is_of_its_kind`, `each_listed_kind_is_taken`,
   `ml_dsa_and_every_other_kind_are_refused`, `each_form_is_read_whole`,
   `the_der_reader_is_strict`).
4. **S7b-3, the verifier and the acceptor** (code; after the fixtures
   of item 2; the provider is in the tree since #356). `admin_http/serve/tls.rs`: the narrowed provider, the inner
   verifiers, `AdminClientVerifier`, the `ServerConfig`, `TlsAccepted`,
   the set of references. Unit tests over loopback with an in-process
   `rustls` client and the fixed clock (as `audit_sink/test_acceptor.rs`):
   no client certificate, a client under no configured bundle, an
   expired client, `client_p384`, `client_rsa2048` and `client_p521`
   each fail the handshake with no HTTP byte (the leaf refused in
   `verify_client_cert` by `canonical_public_identity_with_algorithm`,
   not by the advertised schemes); the approved families (Q12, 7.2):
   a test that the selected verification algorithms and the
   `supported_verify_schemes` list equal the listed set exactly, and a
   test that every algorithm in the provider's table is either selected
   or on the named refused list (ML-DSA), so a dependency upgrade that
   adds a family fails it; no ML-DSA in the verifier's algorithms, and
   (with the fixture) a chain with an ML-DSA signature fails; the
   positive interop test: an Ed25519 and a P-256 leaf under the RSA
   issuer chain and under the P-384 issuer chain each complete the
   handshake and reach the router (P2-1 of the review of PR #362);
   `client_ed25519` and `client_p256` under their reference reach the
   router and carry that reference; a bundle of two CAs accepts a client
   of each; the cross-certified chain carries both references, and a
   credential stored under either one passes the anchored check (Q13;
   always run, the fixture is required); TLS 1.2-only, ALPN `h2`-only
   and no-ALPN clients fail (Q14); the key exchange (O13, 7.6 question
   16): a client that offers X25519 first, then X25519MLKEM768,
   completes the handshake on X25519, and a client that offers
   X25519MLKEM768 first completes it on X25519MLKEM768 (each asserted
   on the negotiated group, as `audit_sink/validate.rs` does for the
   sink), and a client offering only P-256 and P-384 is refused with
   `NoKxGroupsInCommon` (S7b-3's `the_client_order_picks_between_the_two_groups`,
   7.1 item 3);
   the CertificateRequest carries no CA names (Q14) and its
   `signature_algorithms` is exactly the full advertised list of 7.2, all
   10 schemes (ruled, Q12), in the issuer-chain handshakes above too.
   The server sends all 10: the verifier's `supported_verify_schemes`,
   which `rustls` puts unchanged in the CertificateRequest (a unit test
   asserts the verifier's list is the 10). The client's `rustls` then
   drops the three RSA PKCS#1 schemes (TLS 1.3 does not allow them for
   handshake signatures) before it calls the client's resolver, so the
   resolver sees 7 of the 10. The test client's certificate resolver
   records the `root_hint_subjects` and `sigschemes` passed to
   `ResolvesClientCert::resolve`, and the loopback tests assert there the
   empty CA hints and that filtered list of 7, which is the 10 less the
   three PKCS#1 schemes; no test records the CertificateRequest message
   itself. The
   single-certificate resolver the other tests use ignores the offered
   list, so an interop test alone would pass with a wrong list (review of
   PR #362, head 889f3ad); no ticket is sent, a
   second connection is a full handshake. Database tests through the real
   acceptor: a credential stored under reference A, a client verifying
   under B only, 401 on a route that would give 200 or 403; a `flagged`
   credential's WARN is logged at the anchored check, once per credential
   per process (Q15; in this PR if S7b builds that WARN, else in the
   policy slice that does). Still
   unwired: `expect(dead_code)` stays on `mod serve`. Source checks (TEST;
   `service/tests/admin_http_private.rs`, owner unverified):
   `from_peer_spki` called only from `serve/tls.rs`.

   Status (S7b-3, on its branch, unmerged):
   `admin_http/serve/tls.rs` has the provider (`aws-lc-rs`'s default
   cipher suites with the key exchange groups pinned to X25519MLKEM768
   and X25519, the `prefer-post-quantum` feature not relied on; the
   server takes the client's order, so classical clients are not refused
   and the hybrid group is not forced (a hybrid-only listener is an open
   owner choice); TLS 1.3
   only on the `ServerConfig`), the 19 chain verification algorithms of
   the families selected by an explicit match on their identifiers
   (`CHAIN_ALGORITHMS`; ML-DSA-44/65/87 on `REFUSED_ALGORITHMS`), the 10
   schemes of 7.2 (`VERIFY_SCHEMES`), one `webpki` verifier per
   reference, `AdminClientVerifier` (chain first, then the leaf by
   `canonical_public_identity_with_algorithm`, refused as
   `ApplicationVerificationFailure`; a CertificateVerify scheme other than
   Ed25519 or ECDSA P-256 SHA-256 refused before it is delegated),
   `AdminTls` (`with_single_cert`, so a key that does not match the
   chain's first certificate is the new
   `ListenerConfigError::ServerKeyMismatch`; `http/1.1` the one ALPN
   protocol, a connection without it closed; no session storage, tickets
   or early data) and `TlsAccepted`, whose peer is built by
   `from_peer_spki` from the leaf's SPKI and the non-empty set of
   references recomputed at the acceptor's time. The parse loads the
   server key with that provider (a listed kind it does not load is
   `UnsupportedServerKey`), and the kind check refuses a version 0 PKCS#8
   key with a `[1] publicKey` (item 3's deferrals). Done of the tests
   above: no client certificate, a client under no configured bundle, a
   leaf whose issuer did not sign it, a server leaf as a client's, an
   expired and a not yet valid client (by the acceptor's clock), an
   ML-DSA-44 chain signature (the fixture leaf re-encoded in the test),
   `client_p384`, `client_rsa2048`, `client_rsa8192`, `client_p521`, a key
   that does not match the leaf, TLS 1.2 only, ALPN `h2` only and no ALPN,
   each with its exact error and no HTTP byte (the dedicated
   `client_expired` and `client_unrelated_ca` fixtures among them); the
   selection and the provider's table; `client_ed25519` and `client_p256`
   accepted with their identity and reference (each reference asserted on
   the peer the acceptor built, which the anchored check reads), and
   through the serve loop, where a refused handshake logs one DEBUG line;
   a bundle of two CAs (`client_ca`, `client_ca_2`) accepting a
   client of each under its one reference; the cross-certified chain
   (`client_cross_leaf` with `client_cross_ca` and
   `client_cross_ca_by_b`) carrying both references, and one reference
   when one CA certificate is sent; an Ed25519 and a P-256 leaf under the
   RSA issuer chain and under the P-384 issuer chain accepted, with the
   same CertificateRequest; X25519MLKEM768 with a hybrid-first client and
   X25519 with a classical-first one (X25519 offered first), a client
   offering neither refused; the CertificateRequest's empty CA names, its
   10 schemes (the verifier's list) and the 7 of them the client's
   resolver sees once its `rustls` drops the PKCS#1 ones; no ticket;
   the server key's match, with real P-521 and RSA-8192 keys (an RSA-8192
   server key serves); the real ML-DSA fixtures (second round of the
   review of #393): `client_ed25519_mldsa_ca` under `client_ca_mldsa65`
   refused by the listener's verifier and in the handshake with the
   ML-DSA-65 identifier, while `aws-lc-rs`'s default provider's verifier
   accepts it (the positive control), the committed ML-DSA-65 server key
   with its own certificate (`server_localhost_mldsa65`) refusing the
   start with `UnsupportedServerKey`, and the ML-DSA-44, -65 and -87
   leaves under the client CA refused by the leaf rule; the re-encoded
   ML-DSA-44 chain signature stays as a second identifier. The P-384
   issuer chain's leaves are signed with ECDSA SHA-384 (asserted on the
   certificate) and accepted. Not yet: the database
   tests through the real acceptor, including the anchored check of a
   credential stored under either reference of the cross-certified chain
   (S7b-4, as `service/tests` integration tests); and the Q15 WARN (the
   policy slice). S7b-4 status: those database tests through the real
   acceptor (reference A against B, and the cross-certified chain under
   either reference) moved to the A22/A49 TLS stages (TEST,
   over `tests/harness/admin_tls.rs`, which drives the public entry
   `admin_http::AdminListener` in process), tracked in the tasks row
   "S7b-3 follow-ups for S7b-4 and the policy slice", (b); no S7b-4 PR
   carries them. The RSA size bound (review of #393): the pin of the 19
   pairs cannot see a key size, since no algorithm identifier carries
   one; the 2048 to 8192 bit bound is the provider's, whose table
   (`rustls`'s `SUPPORTED_SIG_ALGS`, `crypto/aws_lc_rs/mod.rs`) holds
   `webpki`'s `RSA_*_2048_8192_*` algorithms only (`aws-lc-rs` also has
   `RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY`, under the same
   identifiers). `the_rsa_key_size_bound_is_the_providers` pins it with
   fixed OpenSSL vectors (no RSA key outside 2048 to 8192 bits can be
   made or used in process): both selected SHA-256 PKCS#1 algorithms
   accept a 2048-bit key's signature and refuse a 1024-bit and an
   8200-bit one's, and (second review of #393) accept the 8192-bit
   `client_rsa8192` fixture key's signature, made in process with its
   private key, so a table capped below 8192 bits fails it too. Also
   done (review of #393): the cap on intermediates (4, then 3 after the
   second review's measurement) and the budget stop (7.2, Cost), the leaf rule called directly on the
   verifier, the acceptor's own clock, and the refusal kept after an
   `UnknownIssuer`.
5. **S7b-4, wiring and the S6 fold** (code and docs). `serve()` reads the
   configuration, binds, serves; the dead-code guards go; the doc and
   comment edits of 7.4 that are not TEST's. The wiring binds exactly
   `AdminListenerConfig::addrs()` (no address resolved again) and passes
   the HTTP listener's bound `local_addr`, not its configured address, to
   the overlap check of 2(b), so an HTTP port 0 is checked as bound (review
   of PR 365). Before binding all of them it checks the admin address list
   against itself: a name that resolves to several addresses, a wildcard
   among them (`wildcard.internal:9443` resolving to `10.0.0.5:9443` and
   `[::]:9443` in the unit tests), would otherwise fail at the second bind
   or overlap across families (a task row of `docs/skyoauth-tasks.md`).
   Binary tests (section 4(f)):
   the address in use exits 1 before the mirror writes; a partial
   configuration exits 1 naming the variable; unset logs one INFO line; a
   wildcard address logs the WARN; the SIGTERM drain at the grace of 7.3
   (G2); captured logs
   hold no certificate, key, file content or identity. TEST amends, in
   step: the `main.rs names neither` pin
   (`service/tests/admin_http_private.rs`), the "listening" wait of
   `service/tests/runtime_server/mod.rs` (owners unverified).
6. **TEST: scenario evidence** (protected; done in #400, which followed
   S7b-4: the `conformance-layout.md` stage wording of the S6 fold now
   names the real mTLS leg, and the stages over a real TLS connection are
   `tests/security/a22_tls.rs` and `a49_tls.rs`): `tests/security/a22_wire.rs`
   and `a49_wire.rs` (their S6 comments), `tests/conformance/scenarios.toml`,
   `docs/testing/conformance-layout.md` :210; the `hyper` and
   `hyper-util` line pin in `service/tests/ungated_writes_private.rs`
   (section 4; already a TEST row of tasks §13 "S7 router hardening",
   the follow-ups of S7a-4). No `.github`, `tests/src` or `tests/harness` change is
   expected (inferred; a TLS harness module for the `pg` target would be
   `tests/harness`, TEST's call).

The instance-identity route (section 6, step 5) is independent of these.

### 7.6 Questions, and the lead's rulings (2026-12-12)

8. **The policy at the handshake.** **Ruled (lead, 2026-12-12):**
   confirmed: U2 stands (an enrolled credential on a `refused` key keeps
   authenticating; only `blocked` ends a handshake, slice 4 not built);
   the leaf's key is refused by `canonical_public_identity` (in S7b
   through `canonical_public_identity_with_algorithm`, whose algorithm
   keys the hook); the wrapper refuses nothing on the policy's account
   now and leaves the hook (7.2).
9. **The drain's bound.** **Ruled (lead, 2026-12-12): G2**, a separate
   drain grace, configurable, 10 s by default, at most the longest D;
   after it the in-flight tasks are aborted, an aborted write being an
   unknown outcome; it covers the partly read head (7.3). Implemented in
   #361 (merged): `drain_grace`, effective `min(drain_grace, longest D)`.
10. **Over the per-source cap.** **Ruled (lead, 2026-12-12):** closed at
    once (7.3; 4(f)'s "waits" superseded).
11. **The in-flight cap.** **Ruled (lead, 2026-12-12):** no wait and no
    queue: a full cap answers 503 `auth_unavailable` with `Retry-After:
    1` at once; nothing was started, so a later retry by the operator is
    safe for writes too. A write 503 with `Retry-After: 1` (the full cap,
    a lock or statement bound, a serialization failure or deadlock, the
    validation pool busy, an unreadable policy; exactly one field of
    value `1`, a duplicate or another value counting as none) means not
    applied, and
    the remote client exits 1, "not applied, retry later"; a write 503
    without it (past D, a `COMMIT` without an answer, an unavailable
    store) is an unknown outcome, exit 5 (lead, 2026-12-12); the client
    never replays a write automatically; its waits need cover only the
    class's D (7.3).
    The cap's size is `max(1, pool max connections - 2)` (S7b-4b): the
    lead's default (2026-12-17) for the owner to confirm. With it, the
    server refuses to start the admin listener on a pool of fewer than 3
    connections (`SKYOAUTH_DATABASE_MAX_CONNECTIONS` of 1 or 2): exit 1
    naming that variable, before it connects, so nothing is bound and the
    mirror writes nothing, since a pool of 1 or 2 would leave the local
    socket's recovery path and the audit sink one connection or none
    (`main`'s check; the embedding entry's cap stays at least 1). Also the
    lead's default (2026-12-17) for the owner to confirm.
12. **ML-DSA and the chain algorithms on the listener.** **Ruled (lead,
    2026-12-12; wording corrected the same day):** leaf identity keys
    Ed25519 and ECDSA P-256 only; P-384, P-521 and RSA (2048 to 8192
    bits) accepted as issuer chain algorithms only; the audit sink's
    kinds (its own certificates and CAs) are a separate list, not
    identities. ML-DSA and every other family refused on the server key
    and on the client's chain until the owner decides; V1 for the chain
    (7.2), the families selected directly as an allowlist, never the
    provider's list less ML-DSA (review of PR #362); the advertised
    schemes, RSA PKCS#1 included for certificate signatures only, the
    pick accepted (7.2); consistent with #356's "refuse or pin ML-DSA
    client keys" row.
13. **A chain that verifies under two references.** **Ruled (lead,
    2026-12-12):** both kept in the set (7.3); the fixtures always hold a
    cross-certified chain to test it (7.5).
14. **Root hints, ALPN, "the same CA".** **Ruled (lead, 2026-12-12):** the
    picks: no root hints; a client without ALPN `http/1.1` refused; the
    same CA by subject and SPKI (7.1, 7.2, 7.3).
15. **The `flagged` WARN.** **Ruled (lead, 2026-12-12):** logged at the
    anchored check, with the credential's ID (7.2).
16. **The listener's key exchange groups** (the owner's; tracked as O13;
    question 7). **Accepted:** the owner answered "Go ahead with default
    for O11-13" on 2026-12-13 (recorded on #356), and X25519MLKEM768
    preferred is the owner's earlier ruling (relayed by the lead). What
    that default means, given that a `rustls` server follows the
    client's group order (7.1 item 3): the listener enables exactly
    X25519MLKEM768 and X25519, the hybrid group first in its own list
    (which only matters for completeness, not for what is negotiated); a
    client that offers the hybrid group first negotiates it (the remote
    operator client is meant to, S9a; [the client
    note](operator-cli-remote.md) leaves its order to S9a); a client that
    lists X25519 first negotiates X25519, even if it also lists the
    hybrid group second; the listener does **not** refuse classical
    clients that offer X25519. **The lead's default for the
    owner to confirm (the owner's O11-13 default did not name NIST-only
    clients; owner-visible):** classical NIST-only clients (offering neither
    X25519MLKEM768 nor X25519, such as P-256 and P-384 only) are
    refused, since the listener serves operator clients only, which
    offer X25519 (7.1 item 3). A key exchange choice, not an identity
    one: the "every algorithm allowed by default" rule is about enrolled
    identities. Reversible by adding the NIST groups. **Not decided:**
    hybrid-only (enabling X25519MLKEM768 alone), which would refuse every
    client that does not offer it. An explicit open choice for the
    owner; the default is not hybrid-only. S7b-3's test
    `the_client_order_picks_between_the_two_groups` pins the hybrid-first,
    classical-first and NIST-only outcomes (7.1 item 3, 7.5 item 4).

## Not verified

- Nothing was built or run but the docs checks; crate behaviour
  (`hyper`'s timer rule and timer start, `graceful_shutdown`,
  `ParsedCertificate`, `TowerToHyperService`, the tokio metrics gate) was
  read in the registry cache only.
- `pg_settings` units; the per-test role's grants through the existing
  harness. (`set_config` inside a `READ ONLY` transaction is allowed:
  verified by S7a-3's read tests, the runtime role's included.)
- That no S6 work is in flight elsewhere; the owners marked unverified.
- Section 7 (S7b): the `rustls` 0.23.46, `tokio-rustls` 0.26.6, `hyper`
  1.12.0 and `rustls-pki-types` 1.16.0 facts were read in the registry
  cache, the `aws-lc-rs` provider's tables included, not built against;
  #356's texts were read on its head branch before it merged; the
  2026-12-13 revision of the **after #356** markers checked the merged
  tree (`8a26088`) for the audit sink's `tls_provider()`, the tasks §13
  rows and the P-521 fixtures only. Every **(to verify)** there is open.
