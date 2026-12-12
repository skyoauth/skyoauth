# Proposal: S7, serving the admin router on a listener

## 1. Status and what this note is

Status: design note for the lead, 2026-12-12, written before any listener
code. Docs only: no code, manifest, lock file, test, CI or contract change.
**Nothing here is decided.** Labels: **ruled** cites where a decision of
the lead or the user is recorded; **proposed** is a choice of this note;
**(inferred)** is a reading no text states; **(unverified)** is a claim not
checked by running anything. Crate facts were read in the local Cargo
registry cache at the locked versions (`axum` 0.8.9, `hyper` 1.12.0,
`hyper-util` 0.1.21, `rustls` 0.23.46, `tokio` 1.54.1), not compiled.

What S7 is (**ruled**, tasks §13 "D5 admin transport"; design §14):
in-process rustls only; the peer identity is a typed request extension set
only by the rustls acceptor; the admin router is never merged into the
plaintext app (`127.0.0.1:8080`, API-001) and is served nowhere between S4
and S7; S6 is the handshake and chain library, S7 serves the listener; the
chain anchor must equal the credential's `trust_anchor_ref`. Today
`admin_router()` (`service/src/admin_http/mod.rs`:1066) is named by no
binary: `main` serves only `app()` on `SKYOAUTH_ADDR` (`listen`,
`service/src/main.rs`:726-734), as `service/tests/admin_http_private.rs`
pins.

State of S6 (inferred from a search, unverified): no server TLS code on
`main`. `ServerConfig` and `TlsAcceptor` appear only in the audit sink's
test acceptor (`service/src/audit_sink/test_acceptor.rs`) and
`service/tests/serve_audit_sink.rs`; `AdminPeer::from_peer_spki`
(`service/src/admin_http/peer.rs`:55) has no caller outside tests and
carries `expect(dead_code)`; `trust_anchor_ref` is format-checked and
compared nowhere ([runtime-role split](runtime-role-split.md),
"Neighbouring note: S6 trust-anchor enforcement").

## 2. Scope of S7

**(a) Runtime sizing test** (**ruled** owner: tasks §13 "S4 write router:
open tasks", item (d)). `main` uses `#[tokio::main]` (main.rs:96), so
`max_blocking_threads` is tokio's default, 512. The blocking pool carries
Stage A (`VALIDATION_WORKERS`, 2) and the in-transaction parses
(`IN_TRANSACTION_WORKERS`, 2) of `service/src/trust/keyset.rs`:486-500,
plus sqlx's host lookups and file reads (keyset.rs module docs, "Cost":
a runtime with `max_blocking_threads` "must leave room for both pools ...
and headroom"). The approve's `prepare_approval` parses a keyset create's
projection on the Stage A pool (`service/src/operation/approval.rs`
:346-351, :404), so approvals and uploads share Stage A's two permits. The
unit test `both_pools_fit_far_inside_the_blocking_pool` (keyset.rs:2232)
says the endpoint-wiring PR "owns the runtime builder and carries the test
that pins `max_blocking_threads`". **Proposed:** a library function
`server_runtime()` (explicit multi-thread `Builder`,
`max_blocking_threads(SERVER_MAX_BLOCKING_THREADS)`, 512 kept, so no
behaviour change) that `main` and the test both call.

**(b) Configuration surface and the write timeout bounds** (**ruled**
need: tasks §13 "S7 router hardening: admin write timeouts": the bounds are
`AdminState` fields with defaults `DEFAULT_LOCK_TIMEOUT` 5 s and
`DEFAULT_STATEMENT_TIMEOUT` 30 s, `service/src/admin_http/write.rs`:64-69,
"no configuration surface until S7's listener configuration"). The same
bullet records the defect: `set_config(..., true)` (write.rs:76-77)
**replaces** a stricter role or database setting, so the bounds are the
configured ones "unless S7 takes the minimum". **Proposed** variables
(names follow `SKYOAUTH_ADDR`, `SKYOAUTH_LOCAL_SOCKET`,
`SKYOAUTH_AUDIT_SINK_*`):

| Variable | Meaning (proposed) | Default | Bounds (proposed) |
| --- | --- | --- | --- |
| `SKYOAUTH_ADMIN_ADDR` | bind address; unset: not served (one INFO line) | none | resolves; not `SKYOAUTH_ADDR`'s address |
| `SKYOAUTH_ADMIN_TLS_CERT_FILE`, `..._KEY_FILE` | server chain and key, PEM | required with the address | PEM read as `audit_sink/config.rs` reads it |
| `SKYOAUTH_ADMIN_TRUST_ANCHORS_FILE` | JSON object: `trust_anchor_ref` to one CA PEM path | required with the address | refs pass `is_valid_trust_anchor_ref`; no CA under two refs |
| `SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS` | `lock_timeout` of writes and reads | 5000 | 1..=60000, at most the statement bound |
| `SKYOAUTH_ADMIN_STATEMENT_TIMEOUT_MS` | `statement_timeout` of writes and reads | 30000 | 1..=300000 |
| `SKYOAUTH_ADMIN_MAX_CONNECTIONS` | connections at once, handshakes included | 64 | 1..=1024 (`local_transport/mod.rs`:645) |

Constants, not variables (proposed): handshake timeout 10 s; per-read idle
timeout 10 s and connection lifetime 300 s (as the local transport's
`Settings`, `local_transport/mod.rs`:590-620); request deadline 60 s
(statement bound plus the pool's acquire timeout plus margin); drain grace
10 s (`SHUTDOWN_GRACE`, :731). A partial configuration (address without
files, an unreadable file, a bad value) refuses the start, exit 1, naming
the variable, never the value, before the server connects, as
`listen_addr` does (main.rs:705-723). The audit sink's "never stops the
server" (IR-053) is a ruling for the sink only and is not extended.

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
15, the ruled minimum, tasks §13 "Runtime database role".)

**(c) Bounding the reads outside a write's transaction** (**ruled** task:
the same bullet, "Not bounded, for S7 to bound the same way"). Read in
code: (1) `authenticate` (write.rs:472-483), autocommit on the pool, in the
approve (`admin_http/approvals.rs`:118) and the keyset version create
(`admin_http/keysets.rs`:294); (2) `prepare_approval(&state.pool, ...)`
(approvals.rs:119-127; approval.rs:352); (3) every `GET`: `read_as`
(`admin_http/operations.rs`:183-213: keyset, source, policy, operator
reads) and, separately, `begin_read` (`service/src/operation/read.rs`:337)
under `read_operation` and `list_operations`; the bullet names only
`read_as` (inferred: both need it). **Proposed:** one helper opens the
read's transaction and runs the minimum statement first; `read_as`,
`begin_read` and `authenticate` use it; `prepare_approval` is split so its
reads end **before** the Stage A parse (no snapshot or connection held
across about 0.18 s of parsing). This changes `crate::operation`
signatures (`&PgPool` today) and is S7a's largest change. A wait past a
bound maps through `from_registry` to 503 `auth_unavailable`,
`Retry-After: 1` (mod.rs:747); for the operation reads' error family the
mapping is unverified and pinned by a test.

**(d) `admin_router()` extended with `.layer()` only** (**ruled**: tasks
§13 "S7 router hardening": no route of its own, `route_layer` panics,
`has_routes` false, merged routes would miss the response layer; `finish`,
mod.rs:1167). **Proposed** layers: the per-connection peer (e) and the
request deadline (f); no route added; `HEAD`, the `Allow` removal and
`Cache-Control: no-store` unchanged.

**(e) The rustls acceptor** (**ruled**: D5; tasks §13 "Canonical public
identity": S7 calls `canonical_public_identity`, `service/src/identity.rs`;
Ed25519 and P-256 only). **Proposed:**

- `ServerConfig`: client authentication **mandatory**
  (`WebPkiClientVerifier` over the anchors' roots); TLS 1.3 and 1.2 (the
  ruled `tls12` feature); the provider's default suites and groups; ALPN
  `http/1.1` only; no tickets and no stateful resumption; no early data.
  These meet "What S7 must guarantee" (lead, 2026-12-03) in [the remote
  client proposal](operator-cli-remote.md): `Content-Length` on every
  response, HTTP/1.1 only, no `Content-Encoding`, keep-alive; and match its
  `Resumption::disabled()`.
- After the handshake, on the connection's task: the leaf's SPKI via
  `rustls::server::ParsedCertificate::subject_public_key_info()` (rustls
  `webpki/verify.rs`:129-133; no new crate) into `from_peer_spki`. The
  anchor: the chain is verified once per configured anchor (small N);
  `AdminPeer` grows a private `trust_anchor_refs`, and
  `authenticate_operator` and `authorize_operator` also compare
  `c.trust_anchor_ref = ANY(...)`. This is the second form the runtime-role
  note lists; it keeps the verifier synchronous and database-free.
- A key `canonical_public_identity` refuses (P-384, RSA): the connection
  has no peer, so every request is 401, as today.
- No CRL or OCSP: authority is the registry credential and its revocation
  (API-002); expiry is the verifier's.
- No header carries the peer: the listener's stream holds
  `Option<AdminPeer>`; a crate-private type implements
  `Connected<IncomingStream<'_, L>>` (axum `extract/connect_info.rs`:80;
  `IncomingStream::io()`, `serve/mod.rs`:437), and one
  `.layer(map_request(...))` moves it from `ConnectInfo` into the
  `AdminPeer` extension. No new dependency (inferred). Never in `app()`.

**(f) Lifecycle, limits, logging** (proposed unless cited):

- **Order:** bind after the HTTP listener, before the policy mirror;
  serve after the mirror and the sink task's start, as the socket's
  decided order ([binding slice](local-socket-binding.md), "Order in
  `serve()`"). A bind failure refuses the start before the mirror writes;
  an early end stops the server as the HTTP listener's does (`Ended`,
  main.rs:464-472).
- **Accept loop:** `axum::serve` awaits `Listener::accept` inline
  (`serve/mod.rs`:284-293), so a handshake there serializes all
  handshakes. The listener's own task accepts TCP, takes a connection
  permit, spawns the handshake under its timeout and hands finished streams
  to `accept` over a bounded channel; the permit is dropped with the
  stream.
- **Timeouts the stack lacks:** `axum::serve` builds `hyper_util`'s
  `auto::Builder` with no timer (`serve/mod.rs`:391), and `hyper` applies
  its default 30 s `header_read_timeout` only with one (`common/time.rs`
  :73-81). So nothing bounds a slow header, an idle keep-alive or the
  connection count today (the plaintext app included). The stream wrapper
  enforces idle and lifetime; a `.layer()` the deadline (503
  `auth_unavailable`, `Retry-After: 1`, the handler dropped and its
  transaction rolled back). Header size stays `hyper`'s default
  (unverified). Bodies are bounded on raw bytes after the peer check
  (write.rs:42-49: 64 KiB, uploads 128 KiB).
- **Drain:** `with_graceful_shutdown` waits for every connection without
  bound (`serve/mod.rs`:296-303). On stop: stop accepting, finish open
  requests within the grace, cut the rest (an unknown outcome the client
  reconciles, API-162), then `pool.close()`, as the [socket's
  shutdown](local-socket-binding.md#shutdown).
- **Logging:** an INFO line with the bound address; handshake failures at
  DEBUG, a reason class only; never a certificate, key, file content, SNI
  or peer identity (as `AdminPeer`'s `Debug`); 5xx keep their `Debug`-only
  line (write.rs `failed`).

**(g) Other S7-labelled items:**

1. Precondition (3) of "Preconditions of S7 serving the admin router"
   (tasks §13 "S4 write router: open tasks", (f)): `ca_bundle_ref` and
   `reviewer_credential_ref` are not resolved within the tenant's
   `secret_namespace`; contract set (lead, 2026-12-12), no code. Gates
   serving.
2. The `FOR SHARE` starvation note (same bullet, (2), and "admin write
   timeouts"): stays a note.
3. `GET /admin/v1/instance-identity` (tasks §13 "Instance identity read")
   has no route (a search of `service/src` finds none); the remote client
   sends it first on every connection, so a router served without it
   serves no client (inferred).
4. Single-object `GET`s, item (l): open, not a precondition.
5. The split in `docs/testing/conformance-layout.md`:210 (S6 handshake and
   chain, S7 canonicalization, S5 enrolment).
6. `AdminState::new` keeps `DEFAULT_ALLOWED_ALGORITHMS` (OQ-TP-3); S7 does
   not configure it (proposed).

## 3. What must precede it: the TLS crate decision

**Ruled:** "Option A, one crypto provider", `aws-lc-rs` replacing `ring` in
`rustls`, `tokio-rustls` and `sqlx` ([aws-lc-rs plan](aws-lc-rs-migration-plan.md),
ruling 1); its PR 1 switches every TLS line at once and is shown to the
user before merge (plan D1). PR 1 is **parked** until the user has seen
it; today the service builds `ring` (tasks §13 "TLS dependency";
`service/Cargo.toml`:34).

| S7 part | Depends on the TLS stack? |
| --- | --- |
| (a) runtime builder, sizing test | no |
| (b) parsing, bounds, the minimum rule | no (PEM into rustls types is the only TLS part) |
| (c) bounded pre-transaction reads and `GET`s | no |
| (d) `.layer()` composition, peer via `ConnectInfo` | no |
| (f) accept loop, limits, idle, lifetime, deadline, drain, logging | no |
| listener over an accepted-stream trait, stub acceptor in tests | no |
| `trust_anchor_ref` in `AdminPeer` and the lookups | no (SQL); yes (where the refs come from) |
| (e) `ServerConfig`, verifier, ALPN, resumption, suites, groups | **yes** (PR 1 adds X25519MLKEM768 and P-521, plan section 4) |
| tests with a real TLS client and the `_tls` fixtures | **yes** |

**Recommendation (proposed): split.** S7a is TLS-independent: a sealed
crate-private acceptor trait (an accepted stream plus `Option<AdminPeer>`),
everything marked "no", and a typed-peer stub acceptor under
`test-support` only; `main` gets the runtime builder but serves **no**
admin listener (no rustls acceptor exists, and D5 allows no other). S7b is
the rustls acceptor on `aws-lc-rs` after PR 1, the configuration read in
`serve()`, and the real-TLS tests. Reasons: S7a's risk (timeouts, drain,
the `operation` signature change) is reviewable now and does not churn
with the provider; S7b written on `ring` would be re-reviewed for PR 1's
behaviour changes and its tests rebased; nothing is served before S7b.
Cost: the stub is a second test-build `AdminPeer` source, which the source
checks must allow as they allow `with_admin_peer`.

## 4. Test plan

Database tests need `SKYOAUTH_IT_DATABASE_URL`, as
`service/tests/admin_http_write_timeouts.rs`; no name matches the scenario
pattern. Names are proposed.

**(a) Runtime sizing.** Unit: `the_server_runtime_pins_its_blocking_threads`
asserts `SERVER_MAX_BLOCKING_THREADS >= VALIDATION_WORKERS +
IN_TRANSACTION_WORKERS + 100 + BLOCKING_RESERVE` (100: the top of
`SKYOAUTH_DATABASE_MAX_CONNECTIONS`, `persistence/config.rs`:54, a host
lookup per concurrent connect, inferred; reserve 64), and a source check
that `main` builds `server_runtime()`. Tokio's `num_blocking_threads` needs
`tokio_unstable` (`runtime/metrics/runtime.rs`:249-276), so the behaviour
test counts with its own atomics:
`the_blocking_pool_keeps_headroom_with_both_pools_saturated` holds all
four permits with parked blocking tasks and parks
`SERVER_MAX_BLOCKING_THREADS - BLOCKING_RESERVE` more; within 2 s a
`spawn_blocking` probe, `lookup_host("localhost:0")` and a new pool
connection each complete. Database, `an_approve_shares_stage_a_with_uploads`:
with Stage A's two permits held, the approve of a pending keyset version
create answers only after one is released (200); a toggle approve and a
`GET` answer within 2 s meanwhile; a `cfg(test)` high-water counter in
`trust::keyset` never passes `VALIDATION_WORKERS` across 8 concurrent
approves and uploads. Pass: every bound holds; a hang past `HANG` fails.

**(b) Configuration and write timeouts.** Unit: an `effective_bound`
table (session 0 takes the configured; smaller session wins; larger
loses; clamp to 1..=`MAX_TIMEOUT_MILLIS`); the parser from a lookup (unset
gives 5000 and 30000; ends accepted; below, above, not a number, not
UTF-8, lock above statement refused, the message naming the variable and
not the value). Database (probe routes of `admin_http::write`'s unit tests
and a file beside `admin_http_write_timeouts.rs`), each after `ALTER ROLE
... SET` or `ALTER DATABASE ... SET` and a fresh pool:

- `a_stricter_role_lock_timeout_wins`: role `lock_timeout` 150 ms, state
  5 s, a second session holds the tenant row `FOR UPDATE`: the short
  disable answers 503, `{"error":"auth_unavailable"}`, `Retry-After: 1`,
  after at least 150 ms and under 2 s; the source's `revision` and the
  audit event count unchanged.
- `a_looser_role_lock_timeout_is_capped`: role 60 s, state 200 ms: the
  same 503, at least 200 ms, under 5 s. `..._role_without_lock_timeout_...`:
  role 0, state 200 ms: the same.
- The three for `statement_timeout`, a probe running `pg_sleep(1)`: role
  300 ms beats state 30 s (503 under 1 s); role 60 s capped by state
  300 ms; role 0 takes state.
- `the_session_settings_survive_the_write`: pool of one connection; after
  a write `SHOW lock_timeout` and `SHOW statement_timeout` answer the
  role's values.
- The seventeen-route test of `admin_http_write_timeouts.rs` keeps passing.

**(c) Reads.** Database, a second session holding `LOCK TABLE
admin_credential IN ACCESS EXCLUSIVE MODE`, state lock 200 ms: every path
of `ADMIN_ROUTES`, `KEYSET_READ_ROUTES`, `SOURCE_READ_ROUTES`,
`POLICY_READ_ROUTES` and `OPERATOR_READ_ROUTES` answers 503
`auth_unavailable`, `Retry-After: 1`, within [200 ms, 2 s); the approve and
the keyset version create answer the same and write nothing (the operation
pending, no version); after the holder ends, the same requests answer as
before; a stricter role setting wins for a read too.

**(d) Layers.** `a_wrong_method_answers_no_allow_header` and
`a_routes_own_answers_carry_no_allow_header` run against the router with
S7's layers; the deadline's 503 carries `Retry-After: 1`,
`Cache-Control: no-store` and no `Allow`.

**Peer identity only from the acceptor.** S7a, plain TCP, stub acceptor:
a connection without a peer answers 401 `unauthenticated` on every path and
method of the route tables, also with `X-Client-Cert`,
`X-Forwarded-Client-Cert`, `Authorization: Bearer <a JWT>`, a cookie, a
query and a body naming an enrolled identity; two keep-alive connections
with different peers, requests interleaved, each answered as its own
connection's peer (the policy `GET` 200 for an instance `security_admin`,
403 for a tenant `trust_admin`); a peer enrolled under another
`trust_anchor_ref` is 401. Source checks: `AdminPeer` built only by
`from_peer_spki` (called only from the acceptor module) and `test-support`;
the trait sealed (a dependent crate implementing it fails to compile);
`app()` merges nothing. S7b, a rustls client, the `_tls` fixtures, the
clock fixed as `audit_sink/test_acceptor.rs` does: no client certificate,
a client under `unrelated_ca` and an expired one fail the handshake with no
HTTP byte; `client_ed25519` and `client_p256` under the matching anchor
answer 200; `client_p384` and `client_rsa2048` handshake and answer 401;
ALPN `h2` alone fails, `http/1.1` is selected; a second connection is a
full handshake and no ticket is sent; every response has `Content-Length`,
no chunked `Transfer-Encoding`, no `Content-Encoding`, and the connection
stays open after a request without `Connection: close`.

**(f) Lifecycle and limits.** S7a, stub: with limit N the (N+1)th
connection gets no answer until one closes; a stalled handshake closes at
its bound and returns its permit; half a request line then silence closes
at the idle bound, a byte trickled under it closes at the lifetime bound; a
handler held past the deadline answers 503 and its transaction rolls back.
S7b, the binary: `SKYOAUTH_ADMIN_ADDR` in use exits 1 before the mirror
writes; a partial configuration exits 1 naming the variable only; unset
logs one INFO line and serves as today; on SIGTERM an in-flight request is
answered within the grace, one past it is cut, the pool closes, exit 0;
captured logs (`service/tests/log_capture`) hold no certificate, key, file
content or identity.

**Files TEST would own** (listed, not edited; owner unverified where no
text names it):

- `service/tests/admin_http_private.rs`: "`main.rs` names neither",
  `from_peer_spki`'s `expect(dead_code)` and the "two places" check change
  with S7a's stub and S7b's call (owner unverified).
- `service/tests/ungated_writes_private.rs` (the `tokio-rustls` pin) and
  `service/tests/common/mod.rs`: protected ([aws-lc-rs
  plan](aws-lc-rs-migration-plan.md), section 7).
- `service/tests/runtime_server/mod.rs` (`spawn_until_listening` waits for
  a "listening" line a second listener would also print),
  `service/tests/shutdown.rs`, `service/tests/serve_start.rs` (owner
  unverified).
- `tests/security/a22_wire.rs`, `tests/security/a49_wire.rs` (a verified
  peer, the mTLS leg open), `tests/conformance/scenarios.toml`,
  `docs/testing/conformance-layout.md`.
- `tests/conformance/fixtures/_tls/tls.test-key.json` and
  `scripts/ci/gen-tls-fixtures.mjs`: an expired client certificate and a
  client under a second client CA (anchor mismatch) are missing.

## 5. Risks and open questions for the lead

1. **Split S7 into S7a and S7b?** Recommended: yes (section 3).
2. **S6 or S7b for the anchor check?** Recommended: fold S6 into S7b (the
   handshake library has one caller), with the `trust_anchor_refs` form;
   its registry SQL lands in S7a.
3. **A map of anchors or one?** Recommended: the JSON map; one anchor
   makes a CA rotation a flag day.
4. **Unset `SKYOAUTH_ADMIN_ADDR`: not served, or refuse?** Recommended:
   not served, one INFO line (the socket stays the bootstrap and recovery
   path); a partial configuration refuses.
5. **Header read timeout via a direct `hyper-util` dependency** (no new
   locked package, inferred; a Cargo change for the lead and the owner's
   ruling 3) **or the stream wrapper?** Recommended: the wrapper in S7a;
   revisit if review finds the trickle bound weak.
6. **Separate read bounds?** Recommended: no, the same two values (the
   bullet says "the same way").
7. **The same override elsewhere** (`local_transport/ops.rs`:47,
   `persistence/registry/mirror.rs`:223, the audit sink cursor).
   Recommended: out of S7, a follow-up note.
8. **The instance-identity route** (2(g)3). Recommended: its own small
   S4-family PR before S7b.
9. **The resolver, precondition (3).** Recommended: it gates S7b, not S7a.
10. **A refused key: 401 per request or close?** Recommended: 401 (one
    rule: no peer, 401).
11. **The plaintext app's missing timeouts** (2(f)). Recommended: a
    follow-up, not S7.
12. **The deadline's 503 while the database still works:** the dropped
    handler's transaction rolls back when its connection returns
    (inferred from sqlx, unverified). Recommended: accept, with a test that
    nothing commits after the 503.

## 6. Rollout: order of PRs and size

1. **S7a-1, runtime builder and sizing tests** (small).
2. **S7a-2, the minimum statement in `run_write` and the parser** (medium;
   not yet read by `serve()`).
3. **S7a-3, bounded reads** (medium to large: the helper, `read_as`,
   `begin_read`, `authenticate`, the `prepare_approval` split).
4. **S7a-4, listener abstraction** (large: sealed trait, accept loop,
   limits, idle, lifetime, deadline, drain, `ConnectInfo` peer layer,
   anchor column in the lookups, stub acceptor; source checks amended by
   TEST).
5. **Instance-identity route** (small) and the resolver of precondition
   (3) (its own slices).
6. **PR 1 of the aws-lc-rs plan** (parked until the user has seen it).
7. **S7b, rustls acceptor and wiring** (large: `ServerConfig`, anchors,
   configuration in `serve()`, order and drain, real-TLS tests, the
   fixtures TEST adds).

## Not verified

- Nothing was built or run but the docs checks; crate behaviour (axum's
  accept loop and drain, hyper's timer rule, `ParsedCertificate`,
  `Connected`, the tokio metrics gate) was read in the registry cache only.
- `pg_settings` units, sqlx's rollback of a dropped transaction, hyper's
  default header limits, the mapping of `55P03` and `57014` for the
  operation reads' error family.
- That no S6 work is in flight elsewhere; the owners marked unverified.
