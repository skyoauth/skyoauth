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
(**ruled (lead, 2026-12-12)**; the doc edits that needs: 2(g)7).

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
| `SKYOAUTH_ADMIN_TRUST_ANCHORS_FILE` | JSON object: each `trust_anchor_ref` to one CA bundle file (12) | required with the address | refs pass `is_valid_trust_anchor_ref`; no CA in two refs' bundles |
| `SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS` | `lock_timeout` of writes and reads | 5000 | 1..=60000, at most the statement bound |
| `SKYOAUTH_ADMIN_STATEMENT_TIMEOUT_MS` | `statement_timeout` of writes and reads | 30000 | 1..=300000 |
| `SKYOAUTH_ADMIN_MAX_CONNECTIONS` | TCP connections at once, handshakes included | 64 | 1..=1024 (`local_transport/mod.rs`:645) |

Derived, not variables: the request deadline **D** = the pool's acquire
timeout (`SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS`, default 10 s,
`persistence/config.rs`:447) + the statement bound + 10 s, so D is 50 s
by default and at most 610 s, never below a configurable bound (**ruled
(lead, 2026-12-12)**: derived, no constant under configurable bounds); the
in-flight request cap (11). Done in S7a-4 (`admin_http/serve.rs`): D is
budgeted per route class, one phase per sequential pool acquisition with
its bounded transaction, D = phases × (acquire timeout + statement bound)
+ 10 s once (`request_deadline`, `DEADLINE_MARGIN`); the phases are read
from the handlers, and one table keyed by route class holds every routed
method and path once (a unit test checks it against the router):

| Class | Routes | Phases | D by default | D at the maximum bounds |
| --- | --- | --- | --- | --- |
| read | every `GET` | 1 (`bounded_read`) | 50 s | 610 s |
| other write | cancels, rejects, the `PATCH`es, source and operator writes | 1 (`run_write` only) | 50 s | 610 s |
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
(11) is S7b's.

**(e) The rustls acceptor and the peer** (**ruled**: D5; tasks §13
"Canonical public identity": Ed25519 and P-256 only, every other key
refused "at enrollment and at the handshake (the user, 2026-11-27, relayed
by the lead)"; `docs/contracts/identity-registry.md`:876-881).

- **Item 13, ruled (lead, 2026-12-12):** TLS 1.3 only on the admin
  listener (both ends are ours); the `tls12` feature stays for the audit
  sink's client. Client authentication mandatory; ALPN `http/1.1` only; no
  tickets, no stateful resumption, no early data; the provider's default
  suites. Owner-informational, not decided here: after PR 1 the
  `aws-lc-rs` defaults offer X25519MLKEM768 last ([aws-lc-rs
  plan](aws-lc-rs-migration-plan.md), PR 1 "Behaviour that changes"); the
  listener could prefer it, since TLS is outside the algorithm policy (U4,
  `docs/proposals/signature-algorithm-policy.md`). These meet "What S7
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
  `list_operations_in`, in `authenticate` (the keyset create's and the
  approve's credential check) and at the entry of the approve's approval
  reads (`read_approval`). `AdminPeer` has two private fields, the
  identity and the set; the production constructor takes the set (a unit
  test pins the signature). The tests' fake acceptor keeps
  `with_admin_peer(request, id)`, whose peer is unchecked (an
  `Anchors::Unchecked` variant compiled only under `cfg(any(test, feature
  = "test-support"))`, so a build that ships cannot make one), and adds
  `with_admin_peer_anchored(request, id, &[refs])`. Tests (unit tests of
  `admin_http::write`, database): `a_mismatched_anchor_is_401_before_the_write`,
  `a_mismatched_anchor_is_401_before_every_read` (every read route, sixteen
  since the instance-identity read,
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
  otherwise that timeout closes the connection, with no byte.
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
- **Item 2, ruled:** the deadline D on a write answers 503
  `auth_unavailable` **without** `Retry-After` (outcome unknown, API-162):
  it promises no rollback. On a read it answers 503 with `Retry-After: 1`
  (proposed). D can still fire inside a write of many statements each under
  the bound, or in the approve's unbounded Stage A wait; the unknown-outcome
  answer is then the right one. Done in S7a-4: past its class's D a request
  answers 503 `{"error":"auth_unavailable"}` with `Cache-Control: no-store`,
  a read with `Retry-After: 1` and a write without it.
- **Item 10, ruled:** API-001 applies: the admin address is for a private
  network only, enforced by the deployment (T50.1, its NetworkPolicies); a
  wildcard bind (`0.0.0.0`, `[::]`) logs a WARN at start; no default
  address.
- **Order** (proposed): bind after the HTTP listener, before the policy
  mirror; serve after the mirror and the sink task's start, as the socket's
  decided order ([binding slice](local-socket-binding.md), "Order in
  `serve()`"); an early end stops the server as the HTTP listener's does
  (`Ended`, main.rs:464-472).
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
   own read table `IDENTITY_READ_ROUTES`, a read of the deadline table);
   the remote client sends it first on every connection.
4. Single-object `GET`s, item (l): done (#346).
5. **Item 9, ruled:** S7 fixes the remote client's wait defaults: its idle
   and total waits must exceed D. Proposed numbers, written into [the
   remote client proposal](operator-cli-remote.md), "Timeouts". Since
   S7a-4 D is per route class (2(b)), so are the idle waits (lead,
   2026-12-12): each class's D plus 10 s, a read or a write 60 s, a keyset
   version create 100 s, an approve 140 s at the default bounds; the
   single 60 s idle wait and 180 s total wait first proposed here are
   superseded. `--total-wait` defaults to 300 s (lead ruling,
   2026-12-12), derived for the longest command, an approve: 60 s for its
   preliminary reads and handshakes (the read class's idle wait), 140 s
   for the approve (its class's idle wait) and 100 s of margin for the two
   connections' resolution, connects and handshakes and slow preliminary
   reads. Before it sends any write the client checks that the total wait
   left is at least the write's class idle wait, and otherwise ends with
   exit 6, "not sent": it never sends a write it cannot wait out. A
   deployment that raises the bounds raises all of them.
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
   it unused is accepted.

## 3. What must precede it: the TLS crate decision

**Ruled:** "Option A, one crypto provider" ([aws-lc-rs
plan](aws-lc-rs-migration-plan.md), ruling 1); its PR 1 switches every TLS
line at once and is shown to the user before merge (plan D1). PR 1 is
**parked** until the user has seen it; today the service builds `ring`
(tasks §13 "TLS dependency"; `service/Cargo.toml`:34).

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
`Connection: close`.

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
finished is closed at that timeout; requests over the in-flight
cap wait, then 503 with `Retry-After: 1`; on the drain an idle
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
closes its connection. S7b, the binary:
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
   work (or a named task row when S7b is cut), not dropped. The Stage A
   wait has no bound of its own: only the class's deadline limits it
   (accepted, lead, 2026-12-12).
5. **Instance-identity route** (small). Done (2(g)3).
6. **PR 1 of the aws-lc-rs plan** (parked until the user has seen it).
7. **S7b, rustls acceptor and wiring, S6 folded in** (large: TLS 1.3-only
   `ServerConfig`, the verifier wrapper, bundles, configuration in
   `serve()`, the doc edits of 2(g)7, real-TLS tests, the fixtures TEST
   adds). The resolver (T11.8, T23.2) is not on this path (item 14).

## Not verified

- Nothing was built or run but the docs checks; crate behaviour
  (`hyper`'s timer rule and timer start, `graceful_shutdown`,
  `ParsedCertificate`, `TowerToHyperService`, the tokio metrics gate) was
  read in the registry cache only.
- `pg_settings` units; the per-test role's grants through the existing
  harness. (`set_config` inside a `READ ONLY` transaction is allowed:
  verified by S7a-3's read tests, the runtime role's included.)
- That no S6 work is in flight elsewhere; the owners marked unverified.
