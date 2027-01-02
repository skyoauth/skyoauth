# M2 decision record

M2 is the workload exchange, the issuer and the bearer gateway (tasks §4).
This record fixes what its work packages build on: the owner's decisions, the
lead's settlement of the open questions that block a work package, the
requirements each proof covers and the core API. It changes no code. The
owner's decisions here are later than the
[design](../skyoauth-design.md), [task list](../skyoauth-tasks.md) and
[contracts](../contracts/README.md), and the work package that implements one
amends them. Where a lead decision or a summary here disagrees with those
documents, they win until the named amendment is made.

## Work packages

This record is work package 0. WPn here is Cn in the lead's plan; a `C` with two
digits means a compatibility invariant in these documents.

| ID | Content |
| --- | --- |
| WP1 | `policy_revision` table and grants; replay digest-key configuration |
| WP2 | Pure JWS/JWK verification |
| WP3 | Selected-source verifier for `uploaded_jwks` |
| WP4 | Core: V4 `check_signable`, V2 `decide_exchange` |
| WP5 | Signer, issuer JWKS, metadata, `/admin/v1/issuer-keys` |
| WP6 | `/oauth/token`, reusable path, with its finalize transaction |
| WP7 | Egress fetcher and `oidc_discovery` |
| WP8 | Core: V3 `finish_reusable` first (before WP6), then V1 and `finish_consumption` |
| WP9 | Single-use path: consumption, then the finalize transaction of WP6 |
| WP10 | Tenant secret resolver and TokenReview source |
| WP11 | ext_authz `Check`, for Envoy and minkgw |
| WP12 | Rust client library |
| WP13 | Core: V5 live check; `/internal/v1/policy/check` |
| WP14 | Export and import v1 |
| WP15 | Retire the service `policy::` resolvers, documentation, task ticks |
| WP16 | Algorithm registry in code and a policy text that can grow (before WP5) |
| WP17 | `blocked` for checkers, keyset versions, fetched keys and issuer keys (after WP3, WP7 and WP13) |
| WP18 | The procedure for adding an algorithm, and the token rotation test (after WP6) |
| WP19 | Issuance log: its own short proposal (before WP5) |
| WP20 | Process roles and the public key's life cycle (with WP5) |
| WP21 | Binding template fit and the GitHub workflow rule (before WP6) |
| WP22 | Readiness, metrics, and the JWKS and signer conformance checks |
| WP23 | minkgw gateway contract and end-to-end test (with WP11) |

The next free migration is `0019`.

## Owner decisions

The owner accepted the proposed defaults for U1 to U10 on 2026-12-29 (relayed
by the lead), and U11 the same day.

| ID | Decision |
| --- | --- |
| Gateways, 2026-12-29 | SkyOAuth is external auth for Envoy and for [minkgw](https://github.com/minkgw/minkgw), the owner's main integration target. A minkgw end-to-end test is required for the M2 gate, alongside Envoy. |
| U1 | Verus covers V1 to V5 (WP4, WP8, WP13). V6, inbound key and claim acceptance, only if the cumulative time ratio is at most 2 at WP9. The pilot's grant approval stays test-only. `verus-proof` becomes a required check at WP6. |
| U2, amended 2026-12-29 | Issued tokens are ES256, the default, or ES384, chosen by configuration. Inbound algorithms are frozen to `RS256`, `PS256`, `ES256`, `ES384`, `ES512` and `EdDSA` under the deployment's algorithm policy. Crypto agility is M2 scope (below); no post-quantum signature algorithm is enabled without a further decision. |
| U3 | The signer runs in process and reads the active private key from a deployment-mounted file named by `signing_key_reference`. A serving replica does not mount the standby private key; promotion is a redeploy. KMS and PKCS#11 come later (T50.3). |
| U4 | Replay digests are HMAC-SHA-256 under keys with versioned IDs from deployment configuration. Keys rotate at restart under the drain rule of the [migrations README](../../service/migrations/README.md). They are never stored in the database or exported. |
| U5 | Tenant secret references resolve to files at `<root>/<secret_namespace>/<ref>` (IR-034). The service holds no Kubernetes Secret read rights. |
| U6 | New dependencies: hyper client features and the `hyper-util` client for egress; `tonic` and `prost` for ext_authz, with generated code checked in so the build needs no `protoc`. No `reqwest` and no JWT crate. Each is added by the work package that needs it. |
| U7 | The reference backend is TypeScript (`connect-node` and `jose`) under `tests/`. |
| U8 | Live legs run a k3s stack inside the runner, with no persistent environment or secrets. `live-wif-negative` runs daily and on dispatch. |
| U9 | `skyoauth-client` stays `publish = false` through M2, with a consumer test from a `cargo package` tarball. The crates.io name is chosen at release. |
| U10 | One coding and one test session on M2, M1b as filler; revisited after WP9. |

The owner added, on 2026-12-29 (relayed by the lead): ES384 token signing and
crypto agility are M2 scope, "in case we need ML-DSA and friends"; and U11:
the `cryptoki` 0.12 crate, with `softhsm2` in CI for tests, for the PKCS#11
signer adapter of the remote client (not an M2 work package).

The owner approved, on 2027-01-01 (relayed by the lead), the exchange role's
`INSERT` of policy snapshot columns on `policy_revision`, a departure from
the Q-roles matrix ([runtime-role split](runtime-role-split.md), section 4).

Consequence of U3: from a standby promotion until the redeploy mounts the
promoted key, no replica can sign, and `/oauth/token` answers as unavailable
(OQ-ERR-7 below). Promotion itself is never refused (T20.2).

Stop rule (the owner, AIP-0001 step 5): each pull request records wall and
active time, proof edits, review findings and CI p95. The lead reports at WP6
and WP13, warns at 2 times the estimate without verification and stops to ask
the owner as the ratio nears 3.

## Lead decisions on open questions

Each is a lead decision that ordinary review can change. The contract that
holds the question is updated by the work package that implements the answer.

| Question | Decision | By |
| --- | --- | --- |
| OQ-API-5, policy check wire | JSON. 200 carries allow or deny, 503 unavailable; all `no-store` (ERR-051 to ERR-053). A checker that does not authenticate gets 401 (ERR-010). Field names are fixed by WP13. | WP13 |
| OQ-API-8, metadata | RFC 8414. Lists only implemented grants: token exchange and the private delegation URI; nothing implies two-token delegation. See "For the lead" below. | WP5 |
| OQ-ERR-7, store or verifier unavailable at `/oauth/token` | A store, a JWKS endpoint or TokenReview that cannot answer gives 503 with a bounded `Retry-After` and `no-store`, never `invalid_grant`, and a body that names no source or grant (ERR-020). The body's `error`, `temporarily_unavailable`, is an extension: RFC 6749 does not define it for the token endpoint. ERR-024 is the wire rule. A verifier's 503, unlike a store's, is reached only once the selected source and grant are found, enabled and belong together, so a verifier outage reveals that much (accepted). A suppressed key refetch (rate limit or negative cache) is `invalid_grant`, not 503 (ERR-020, ERR-024). | WP6, WP7, WP9, WP10 |
| OQ-ERR-9, bearer stream end | The backend ends the stream at `exp`, a gRPC stream with `UNAUTHENTICATED` (proposed), and the client gets a new token and reconnects (T26.6); Envoy `max_stream_duration` is the backstop. | WP11 |
| OQ-LT-11, cache values | Unknown-`kid` refetch at most once a minute per source; negative cache 60 s; discovery refresh at most 1 h; hard staleness at most 24 h. | WP7 |
| OQ-IR-11, repeated scope tokens | Deduplicated within one WIF `scope` value, as the core's sorted unique output already does; a duplicated request parameter and comparison v1 duplicates are still rejected (IR-060). | WP4 |
| OQ-TP-7, versions | `skyoauth_profile_version` and the constraints `version` are independent; both are 1. | WP5 |
| OQ-IR-6, export names | Export v1 uses the storage names of tasks §3. | WP14 |
| Standby key at a live check | A token verifying under a `standby` key is denied and alerted (TP-082). | WP13 |
| Test pins | Envoy Gateway v1.10.x, as design §13 cites, with its Envoy; a pinned k3s. | T1 |

## Authority locks

Lead decision (WP6). Overlapping `FOR SHARE` row locks can hold a writer off
without end, so continuous exchanges could delay a disable indefinitely
(A21). The finalize transaction therefore takes transaction-level advisory
locks and locks no row:

- an exchange takes the instance key and then its tenant's key, shared,
  before it reads its authority;
- a write of a tenant's rows takes that tenant's key exclusive, and a write
  of a resource server, an issuer key or a new tenant the instance key
  exclusive, before its first row lock on a table the exchange reads (a
  write of an issuer key stalls all issuance while it runs);
- PostgreSQL queues a later shared request behind a waiting exclusive one,
  so a writer waits only for the exchanges already admitted;
- the finalize transaction sets its own bounds: a client deadline of 4 s
  from `BEGIN` to `COMMIT`, `lock_timeout` 2 s, `statement_timeout` 3 s and
  `idle_in_transaction_session_timeout` 3 s, and a timeout is a retry. The
  authority read sets the three server bounds; the finalize core, a later
  part, keeps the deadline;
- a write of an issuer key waits for the instance key under timeouts of at
  least 8 s (the deadline, one statement still running at it and a second's
  margin), whatever the configured admin timeouts or a stricter role
  setting. That covers a client that gives up at its deadline, not a hung
  one: the write then answers 503, which is accepted, as it changes nothing.

The exchange role needs no `UPDATE` privilege. Migration `0021` enforces the
writers' side with triggers (migrations README, "What 0021 adds"), and
`0025` puts the same ones on `issuer_key_version` ("What 0025 adds").

What this costs, accepted:

1. The protection is cooperative: it holds because every writer takes the
   key, which the triggers enforce, not because PostgreSQL locks the rows.
2. Any role with `CONNECT` on the database, with or without a grant on a
   table, can take a key and so stall issuance or admin writes. The
   lock-only grants let only the exchange role stall a writer. The remedy
   is `pg_terminate_backend`.
3. Admin writes within one tenant run one at a time, and an admin write in a
   tenant stalls that tenant's issuance for as long as it holds the key.
4. A queued writer of an instance row holds every new exchange behind it
   until it gets the key or gives up.
5. Between `migrate` and the last admin replica's upgrade, an old writer's
   writes fail (`SK001`), and the binary cannot be rolled back, since an
   older one refuses a database with `0021`. Drain the old admin writers
   first.
6. Only the issuer key writes have the longer wait. Every other writer of
   an instance or tenant row, a trust source disable included, keeps the
   admin timeouts, and behind an exchange may answer a 503 to be retried.

For the pull request that wires the exchange:

- bound the whole finalize transaction, signing included, by the client
  deadline above, and treat `25P03` or a lost connection as "not issued";
- a policy snapshot row planted ahead of its exchange makes that exchange
  refused until one of the snapshot's dependencies changes;
- pin the `search_path` and the timing of `0021`'s triggers and functions
  in a test.

## Processes, keys and channels

Lead decisions on the audit issues
[#585](https://github.com/skyoauth/skyoauth/issues/585) to
[#592](https://github.com/skyoauth/skyoauth/issues/592) and
[#611](https://github.com/skyoauth/skyoauth/issues/611); points marked
(proposed) are this record's.

- **Process roles (#586; OQ-TM-10, design §3.1).** No process that serves
  `Check` may hold permission to sign public tokens. So the service runs in
  roles: a `Check`-serving replica mounts no signing key and refuses to start
  if it is configured with one; token-issuing replicas run apart from it
  (WP20).
- **Public key life cycle (#586).** The operator creates the key outside the
  service and mounts it; `signing_key_reference` names the mounted file, and
  only the token path calls the signer (proposed). A published key activates
  no sooner than the JWKS cache time of 300 s plus the skew. A `retired` key
  cannot become `active` again. A valid signature from a standby key is denied
  and alerted at a live check (TP-082). U2 settles OQ-TP-3 for access tokens;
  the algorithms of the internal keys stay open.
- **Issuance log (#585; WP19).** One audit event per issuance does not fit:
  one chain head would serialize every issuance and its envelope has no
  member for `kid`, `jti`, audience or subject. A short proposal settles the
  record, its delivery, tamper detection and what issuance does when logging
  fails, before WP5:
  [the issuance log proposal](issuance-log.md). The owner accepted it on
  2027-01-01 with every default of its "For the owner". Part 5a is
  implemented: the `issuance_record` table of migration `0022`, its trigger
  and grants, and the writer `record_issuance` that the finalize
  transaction of WP6 calls before it signs, which refuses with no
  configured sink, over the backlog bound (1,000,000 undelivered rows or
  24 hours, a parameter) and for a record whose frame could exceed 8 KiB.
  WP6 calls the writer. Part 5b, the sealing loop, part 5c, delivery, and
  part 5d, pruning and the half-bound alert, are implemented and come before
  the WP6 gate, and no production record is inserted until every forwarder
  older than part 5c has drained. The conditions the
  lead set for those parts are in the proposal's "Part 5a and the conditions
  of the later parts".
- **WP5 (lead decisions, 2026-12-30).** The WP19 proposal and WP16 come
  first, and WP8's `finish_reusable` lands before the signer, being the first
  thing that makes an `IssuancePermit`. The audiences of `SigningRules` are
  the enabled resource servers that allow `wif`, read from the registry
  independently of the permit. Signing keys are PKCS#8 files in one
  configured directory, and `signing_key_reference` is a plain file name in
  it. Operator CLI commands for issuer keys are a later pull request (built
  since: `remote issuer-keys list`, `get`, `enroll`, `promote`, `retire`
  and `disable`, [the remote CLI proposal](operator-cli-remote.md)). The
  signer library takes no `SigningRules`: WP6, its first caller, reads the
  audiences from the registry. The algorithm registry's issuer signing
  surface is added with issuer keys' `blocked` state (WP17).
- **WP5 5b, issuer keys (lead decisions, 2026-12-30).** The service
  generates the `kid`. An enrollment publishes the key and makes it a
  standby. Every step from standby to active is a promotion, the first key's
  included, so IR-053's "enrollment, activation and publication MUST be
  refused while no sink is configured" gates the enrollment (which is the
  publication), and "emergency disable and standby promotion MUST NOT be
  refused" covers every activation. A disabled key stays disabled. A key may
  be promoted no sooner than 420 s after it is published: the 300 s JWKS
  cache and the skew's ceiling of 120 s. The service sets `published_at`
  after the enrollment's policy lock and `activate_after` 450 s later; the
  database holds at least 420 s. The extra 30 s cover the time to the commit
  and are not an enforced bound: an admin write's lock and statement
  timeouts bound each statement, not the transaction, and do not bound a
  commit that waits for a synchronous standby. The JWKS (WP5 5c) must be
  served from committed rows with no server-side cache.
- **The `Check` channel and references (#590).** mTLS with a pinned client
  identity. Reviewer credentials, CA bundles, signing and digest keys are
  mounted files (U3 to U5).
- **Outbound calls (#589).** A cap on concurrent TokenReview, discovery and
  JWKS calls per trust source (WP7, WP10). Request rate limits by address and
  path, which design §4 asks of the token and JWKS endpoints, are the
  gateway's and are documented as a deployment requirement; minkgw has none
  today. A gateway cannot limit by proof, so the service limits reusable
  re-exchange per proof digest (WP6; ADR-016 item 5, design §5.3) (lead
  decision, 2026-12-29).
- **Bindings (#588; WP21).** A binding's template must fit its source before
  any exchange (ADR-016 item 4). A binding MAY pin `runner_environment`.
  Proposed: a source is a **GitHub source** when its `exact_issuer` is
  `https://token.actions.githubusercontent.com`, with or without a path (an
  enterprise slug), is `https://token.actions.<subdomain>.ghe.com`, with or
  without a slug (GHE.com), or ends in `/_services/token` (GitHub Enterprise
  Server, whose host the deployment chooses); these cover the issuers GitHub's
  [OIDC reference](https://docs.github.com/en/actions/reference/security/oidc)
  gives. `generic_production` is refused on such a source. On it a binding
  matches only a token that carries `job_workflow_ref`, and, when that differs
  from `workflow_ref`, only a binding that pins `job_workflow_ref` (V2, WP4).
  A missing claim is no match. That reference describes `job_workflow_ref` as
  the claim of jobs that use a reusable workflow, so if an ordinary job's
  token omits it, this rule refuses the job. So before WP4, real tokens of a
  `push` and a `pull_request` run of an ordinary job are checked for the
  claim and for its byte equality with `workflow_ref`, without logging the
  token. The rule also changes protected tests before WP4: `a37` expects a
  token without the claim to match, and `a02`'s push fixture omits it.
  WP4 precondition (a) passed: real `push` and `pull_request` tokens of an
  ordinary job carry `job_workflow_ref` byte-equal to `workflow_ref` (runs
  52685161194 and 52685165741).
- **Operations (#591; WP22).** Readiness and the metrics that IR-152 and the
  signer alarms of T20.2 need; A19 extended to the JWKS cache and removal
  rules and the signer's limits; a map from requirement IDs to tests.
- **Still open (#592).** OQ-ADR019-1, OQ-ADR019-2, OQ-ADR022-2 and OQ-GW-5
  are not settled here. WP11 settles OQ-ADR019-1 and OQ-GW-5 before its
  `Check` is built. OQ-ADR019-2 has since been answered by the metadata
  document (ADR-019).

## Gateways

M2's `Check` serves two consumers: Envoy Gateway and minkgw. minkgw
verifies no JWT, so what Envoy's `jwt_authn` cannot verify does not concern
it. Its [auth design](https://github.com/minkgw/minkgw/blob/03fcfac/docs/auth-design.md)
(sections 3.3, 4 and 5) is the consumer contract WP11 and WP23 meet:

- minkgw fails closed: no ready endpoint, a transport error, a malformed
  answer or a time-out (5000 ms by default) refuses the request with 500, 502
  or 504. `Check` answers well inside that time. Design §4 and §4.2 answer a
  failing auth-service transport with 503, and errors-retry §2 with the reason
  `auth_unavailable`; minkgw sends neither, which a minkgw change could fix.
  WP23 records this. A client (WP12) retries a gateway's 500, 502 or 504
  automatically only for a read the caller opted in, within the ERR-046 and
  ERR-047 budget, and never replays a mutation, idempotent or not (ERR-003,
  T21.9): it surfaces the failure as unavailable (proposed).
- It honours `headers_to_remove` and `append_action` for identity headers,
  ignores changes to `Host` and `:authority`, and takes no
  `dynamic_metadata`.
- A refusal is a `DeniedHttpResponse` with 401 or 403 (and `grpc-status`
  when set); `Authorization` must be among the headers minkgw forwards.
- It dials `Check` with TLS only when a `BackendTLSPolicy` targets the
  Service, with an optional client certificate. The SkyOAuth deployment
  requires both, since `Check` requires mTLS (proposed).
- minkgw's TLS policy can block P-256 and prefer `X25519MLKEM768`, so the
  `Check` listener accepts a P-384 or Ed25519 server key and offers
  `X25519MLKEM768`. Its client certificate is then an Ed25519 identity.

The gateway contract for minkgw
([#611](https://github.com/skyoauth/skyoauth/issues/611)) covers the bearer
`Check` path in M2: the refused targets of GW-002, every listener serving a
protected bearer route carrying the filter, and `Upgrade` refused. Its cookie and
route control rules are M3's.

The gate change is made in tasks (Gate M2) and the gateway contract's scope.
Protected files to change, by the test session with the lead's sign-off: the
M2 stages of A36 and the other `envoy-k3s` rows in
`tests/conformance/scenarios.toml`,
[the conformance layout](../testing/conformance-layout.md), the fixtures and
the CI jobs that pin a minkgw version.

## Crypto agility

The aim: an algorithm is a value that is stored, configured and compared, so
adding one needs code and tests but no change of a stored shape or of the
wire. What this section picks is proposed and open to the lead's review.

### What holds today

- `issuer_key_version.algorithm` and `trust_source.algorithms` hold any
  nonempty name; a stored public key may be up to 8192 bytes.
- The policy column's `CHECK` (`0002`) names each of six keys, and its reader
  requires exactly those six. A seventh key would need a migration, and an
  older replica could not read the row (the
  [crypto-agility spike](crypto-agility.md), section 3).
- `key_algorithm` of operator credentials and checkers admits `ed25519` and
  `p256`, the owner's identity ruling. Nothing here widens it.
- `blocked` is enforced for operator credentials only.

### WP16 to WP18

- **WP16.** One registry in code (the spike's option O4): for each algorithm
  its policy key, JWS name, surfaces, public key forms and sizes. Its rows are
  append-only: a released key's forms never change, split or merge, and a new
  key names only forms that no earlier release accepts; a drift test compares
  the registry with a snapshot of the released one. `0002` is amended in place
  (only while no release is tagged; afterwards a forward migration) so the
  policy column's `CHECK` names no key: it pins the syntax, the keys in
  strictly increasing byte order (so none twice) and the four states. A reader
  of the stored row still requires the six keys of the first release, reads a
  later key that is missing as `allowed` (the owner, 2026-12-12), ignores a
  key it does not know and keeps it when mirroring, and the start warns,
  naming the stored keys it does not enforce. The deployment's variable still
  refuses an unknown key.
- **WP17.** The rest of the policy's slice 4: a `blocked` key stops verifying
  on checkers, keyset versions and fetched keys. On issuer keys `refused`
  means no new key version on the algorithm (promotion of an existing standby
  is never refused), `flagged` warns at creation and promotion, and `blocked`
  stops signing, removes the key from the served JWKS and makes the live check
  and ext_authz deny its tokens; the start warns when the configured signing
  key is blocked (proposed).
- **WP18.** A documented procedure to add an algorithm and move tokens to it:
  register it, ship verifiers, publish a standby key, wait for
  `activate_after`, promote and redeploy, keep the old key published for the
  maximum issued TTL plus the skew after signing stops (TP-061), retire it.
  The test runs ES256 to ES384 and back, with a fresh JWKS read at a token's
  expiry and after the overlap.

ES384 changes WP4 (V4), WP5 (signer, JWKS, key admin, metadata), WP11, WP12
and WP13. The configured signing algorithm, ES256 unless set, must equal the
active key's, checked at every signature, or the signer is unavailable.

WP16 contradicts what is stamped for A65: its M1a stage is `implemented`, two
tests of `tests/security/a65.rs`, `service/tests/schema_foundation.rs`, the
policy mirror tests and the conformance layout pin the six-key `CHECK`. WP16
amends them and A65's text; the protected ones are the test session's, with
the lead's sign-off.

Contracts and documents each of these amends: token-profiles (TP-013,
OQ-TP-3, the issuer JWKS); identity-registry (IR-053); public-api (issuer
keys); the [signature algorithm policy](signature-algorithm-policy.md) (issuer
surface, slice 4, the policy text); the spike's questions 5 to 8; the
migrations README; the README's variables; tasks T20.

### What ML-DSA would still take

| Point | Known | Source |
| --- | --- | --- |
| Library | `aws-lc-rs` 1.19.0, the locked version, exports ML-DSA-44, -65 and -87 signing and verification from `signature`, outside its `unstable` module; no new dependency | the crate's source |
| Public key, signature (bytes) | 44: 1312, 2420. 65: 1952, 3309. 87: 2592, 4627 | `aws-lc-sys` 0.47.0 headers |
| Token signature, base64url (characters) | 44: 3227; 65: 4412; 87: 6170; today ES256 86, ES384 128 | computed |
| JOSE registration | `ML-DSA-44`, `-65` and `-87` are registered `alg` values, "Optional", with key type `AKP` and the members `pub` and `priv`; a Proposed Standard since May 2026. `priv` MUST be the 32-byte seed | [IANA JOSE registry](https://www.iana.org/assignments/jose/jose.xhtml), [RFC 9964](https://datatracker.ietf.org/doc/html/rfc9964) |
| Envoy header limit | 60 KiB by default, above any of these tokens; Envoy Gateway can set it, up to 8192 KiB | [Envoy](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/network/http_connection_manager/v3/http_connection_manager.proto), [Envoy Gateway](https://gateway.envoyproxy.io/docs/api/extension_types/) |
| Envoy `jwt_authn` | **No ML-DSA.** It lists ES256, ES384, ES512, HS256 to HS512, RS256 to RS512, PS256 to PS512 and EdDSA | [jwt_authn](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/jwt_authn_filter) |
| Other servers and clients on the path | Header limits and ML-DSA support of the backends' servers and JOSE libraries: not checked | none |

Cost, inferred: with WP16 to WP18 done, a registry row, the `AKP` form (parse
and serve), signer and verifier arms, the core's algorithm variant and its
proof, size limits and fixtures: about two or three pull requests. ext_authz
is SkyOAuth's own verifier, so the external limits are the backends' JOSE
libraries, header limits and, for bearer routes that rely on it, Envoy's
`jwt_authn`. Agility does not need
wider identity key types, so no question about them is raised.

## Proof map

Each theorem is an `ensures` clause, or a proof function over one, on the
named core function. Every function is total and specifies both directions:
it accepts exactly what the specification permits and names the refusal
otherwise, with its precedence (AIP-0001, "Four rules for the interfaces").
"Outside" is what the proof takes as given and tests must still show.

### V4: `check_signable` (WP4)

| Theorem: a `Signable` exists only if | Requirements |
| --- | --- |
| the protected `typ` is `skyoauth-access+jwt` and `alg` is the configured signing algorithm, `ES256` or `ES384` | TP-001, TP-012, U2 |
| the claims are those of an `IssuancePermit`, unchanged, and no refresh credential is part of them | TP-004, TP-044 |
| `iss` equals the configured issuer and `aud` is one registered audience | TP-031, TP-032 |
| `act` is present exactly for delegation, with `act.iss` equal to `iss` and `act.sub` the workload | TP-043, TP-046, T20.3 |
| `sub` is the workload (direct) or the grant's service (delegation) | T21.4 |
| the constraints are a version 1 `allowlist` with no empty dimension | TP-042, IR-121, IR-140 |
| `iat <= nbf < exp` and `exp - iat <= 300` | T20.2; the ordering is inferred |
| the scope list is nonempty, sorted and unique | TP-034, IR-061 |

Outside: the claim set is exact because `WifClaims` has no other member and
the signer adds two constants, `skyoauth_profile` `wif` and
`skyoauth_profile_version` 1 (TP-040); that it serializes those and nothing
else is shown by byte fixtures (TP-045, A30). Key custody, `kid` choice, the
issuance log and the signature itself are the signer's. Which principals the
claims name is V2's and V3's.

### V2: `decide_exchange` (WP4)

| Theorem | Requirements |
| --- | --- |
| An accepted decision names the tenant of the source and grant, both of it, and of the evidence, and takes no tenant, subject or mode from the request; evidence of another tenant than the source's is a proof refusal | IR-033, ADR-015 items 4 and 6 |
| Tenant, source, grant, actor, selected binding and, for delegation, service are enabled; the binding belongs to the source; the grant's mode matches the request's profile, its activation state is `not_required` and, where it has a `valid_until`, the second of `now` is before its second, so its last second already refuses; an impersonation grant never issues | T12.6, T12.7, IR-045, A25, A38 |
| The claims' `sub` is the grant's actor (direct) or its service (delegation), `act.sub` is the actor, and `jti` is `output_jti` | TP-043, T20.3, T21.4 |
| The selected binding is the least by ID of the grant's allowed bindings of its actor whose template fits the source and that match the evidence; none matching refuses | ADR-015 items 3 and 4, A50 |
| A binding's template fits the source: on a GitHub source only `github_production`, and on a `kubernetes_token_review` source or a `projected_service_account` assertion only `kubernetes_production`; the finalizer asks the same of the selected binding's rows | ADR-016 item 4, T12.2 |
| On a GitHub source a binding matches only evidence that carries `job_workflow_ref`, and, when that differs from `workflow_ref`, only if the binding pins it; whether the source is GitHub's is an input of the matcher, taken from its exact issuer; the rule applies to each binding before the least ID is chosen | ADR-016 items 3 and 4, T22.2 |
| The audience resolves to one enabled resource server with an active assignment to the tenant, in the grant's set and, for delegation, in the service's | IR-083, A43 |
| Scopes are exactly `resolve_scopes` of the request, the defaults and all ceilings | IR-062, IR-063, A26 |
| Issued constraints lie within the grant's and, for delegation, the service's; an unknown dimension, a missing required one or an empty intersection refuses | IR-120 to IR-123, IR-140, IR-141 |
| `exp` is at most `now + 300`, `now + max_ttl` and the grant's `valid_until`; a proof with an `exp` is unexpired at `now`, and a TokenReview result is at most 10 s old (proposed; WP10 adds it to lifetimes.md) | T20.2, T21.5 |
| `Reusable` only for a `reusable` source; `single_use` only for an eligible source with a nonempty verified `jti`, never falling back | ADR-016 items 5, 6 and 8, A23, A54 |
| Precedence: every source, grant, binding, proof and replay-eligibility refusal comes before an audience refusal, that before a scope refusal, and that before a constraints refusal | ERR-020, ERR-024 |

Outside: the precedence of request-shape errors and of proof verification over
all of these (the adapter's order, under test); that the authority was read
completely and by one tenant; signature, issuer and audience checks of the
proof (WP2, WP3).

### V1: consumption rows and receipt (WP8)

| Theorem | Requirements |
| --- | --- |
| The current key version's row has `retain_until = proof_exp + skew` | ADR-016 item 7, lifetimes §9 |
| A retiring version has a row exactly when `consumed_at < drain_until`, with the lesser of that and `drain_until` | migrations README drain rule, A35 |
| Every `retain_until` is after `consumed_at`; arithmetic that would overflow, or a proof already past, refuses | T21.8 |
| A receipt matches exactly when the attempt and the set of rows equal those pending, whatever their order; a missing, extra, repeated or altered row refuses | T21.6, A24 |

Outside: the digests, atomicity across replicas, the commit, and that rows
survive restore.

### V3: finalizers (WP8)

| Theorem | Requirements |
| --- | --- |
| A permit requires the candidate's identities and revision vector to equal the current authority's | A21, T12.6 |
| Every eligibility and audience rule of V2 that reads a row or the time holds again at `final_now` (the binding match against the evidence and the scope and constraint rules rest on unchanged revisions), and no proof, grant or proposed token is expired then | A21 |
| The source is at the revision the evidence was verified under; an uploaded key's parent and exact version are enabled and in their validity interval at `final_now`; a TokenReview result is at most 10 s old then (proposed, as in V2) | T12.6, T24.2, A04, A21 |
| The permit's `sub`, `act.sub` and `jti` are the candidate's, on both paths | TP-043, T21.4 |
| The snapshot matches the decision's tenant, profile, resource server, dependencies, binding, grant, scopes and constraints and is not invalidated; its ID is the signed `skyoauth_policy_revision` | TP-035, tasks §3 "Policy revisions" |
| `finish_consumption` also requires a matching receipt (V1) | T21.6 |
| The token's expiry is the candidate's, never later | T20.2 |

Outside: the locks, their order and writer progress (two-connection tests), the
time sample, and that the permit is used once inside the transaction.

WP8 obligation: before finalization, on the reusable and the single-use path
alike, V2's `ProofFacts` must carry what the verifier read for an uploaded
key (`service/src/verifier.rs`): the keyset ID and its revision and the key
version's revision and fingerprint, which `SourceEvidence` holds, and the
validity interval (`effective_at`, `expires_at`) of the version row it
selected, which `SourceEvidence` did not hold before WP8, besides the version
ID `ProofFacts` carried then. A version ID alone cannot show that the
version was not revised in place between the decision and the finalizer, so
V3's check of the exact version is made against those values. Met for the
reusable path in WP8: `ProofFacts` carries them, `SourceEvidence` holds the
selected version's window, and `finish_reusable` checks the keyset and
version rows against them. The single-use path (`finish_consumption`) is
still to come.

WP6 obligation: the core's `VerifiedEvidence` named its source and no tenant.
The pull request that adds the adapter from `SourceEvidence` also carries the
verifying tenant in `VerifiedEvidence`, so that the core refuses, before either
path, evidence whose tenant is not the source row's (lead decision, rather than
a check left to the adapter), with a test of that refusal. Met:
`VerifiedEvidence` carries the tenant the verifier read with the source
(`SourceEvidence::tenant_id`, through the service's adapter), V2's proof rule
refuses evidence of another tenant before the reusable and the single-use
path part, and an accepted decision names the evidence's tenant; the core's
`evidence_of_another_tenant_is_refused_before_either_path` tests it. The
caller's duty stated in `skyoauth_core::finish` is gone.

The core holds a Kubernetes source to the `kubernetes_production` template,
but template fit and matching do not show how a claim's value was produced,
and `to_core` passes every top-level string claim through. Normalizing a
Kubernetes source's evidence to the claims that template names is its
adapter's job (T23.3 for TokenReview, T23.6 for projected service account
tokens), and no such source may issue before that.

Follow-up, for the work package that adds the first production caller of the
service's `match_binding`: tighten `EligibleBindings`
(`service/src/policy/matching.rs`). `on_source` accepts whatever issuer and
bindings its caller pairs, and `DerefMut` lets the bindings be changed while
the GitHub flag taken from the issuer stays.

### V5: live check (WP13)

| Theorem | Requirements |
| --- | --- |
| Allow only for a checker of the token's audience whose tenant set holds the token's tenant | API-070, T26.1, A31 |
| Unknown action or resource, a profile the action or registration does not accept, or a missing required scope or dimension denies | API-072, IR-104, IR-110, A45 |
| A superseded or invalidated revision, or a disabled or expired dependency, denies | TP-080, A21 |
| A standby signing key denies and asks for an alert | TP-082 |
| A `blocked` issuer algorithm denies | U2, crypto agility |
| Any unavailable read gives unavailable, never allow and never a deny that reads as revocation | API-074, ERR-030 |

Outside: checker mTLS, token signature verification, and that reads are current.

## Core API

The types are the core's: byte strings of one kind per identity (`opaque`),
`Claim`, `Binding`, `ScopeToken`, `ScopeRequest` and `ScopeCeilings` as they
are today, and `Microseconds`. Constructors of results are private, so an
adapter cannot make a `Signable`, `Candidate`, `Pending` or `IssuancePermit`
of its own, nor change the claims a permit holds.
The signatures are the shape; WP4, WP8 and WP13 may add members that a theorem
needs, and say so in their pull request.

```rust
// WP4, V4. The signer takes a `Signable` and nothing else.
pub fn check_signable(permit: IssuancePermit, rules: &SigningRules)
    -> Result<Signable, Unsignable>;

pub struct WifClaims { // built by the core; members read-only
    pub typ: Vec<u8>, pub alg: Vec<u8>,
    pub iss: Issuer, pub sub: PrincipalId, pub aud: Audience,
    pub act: Option<Actor>, // { iss, sub }
    pub iat: Seconds, pub nbf: Seconds, pub exp: Seconds, pub jti: Jti,
    pub scope: Vec<ScopeToken>,
    pub tenant: TenantId, pub grant: GrantId, pub mode: ExchangeMode,
    pub policy_revision: PolicyRevisionId,
    pub constraints: Allowlist, // version 1
}
pub struct SigningRules {
    pub issuer: Issuer,
    pub audiences: Vec<Audience>,
    pub algorithm: SigningAlgorithm, // Es256 | Es384; no other value exists
}

// WP4, V2.
pub fn decide_exchange(
    request: &ExchangeRequest,     // mode, source, grant, audience, scope
    evidence: &VerifiedEvidence,   // source, its revision, claims, and either
                                   // a verified token (exp, jti, uploaded key
                                   // version if any) or a TokenReview result
                                   // (reviewed_at; no exp, reusable only)
    authority: &Authority,         // rows as read, absent ones `None`
    now: Microseconds,
    output_jti: Jti,
    replay: &ReplayFacts,          // skew, key versions, digests, drains
) -> Decision;

pub enum Decision {
    Refused(Refusal),
    Reusable(Candidate),
    NeedsConsumption(Pending),
}
pub enum Refusal {
    Grant(GrantRefusal), // one `invalid_grant` on the wire
    Target,              // `invalid_target`
    Scope,               // `invalid_scope`
    Constraints,         // not issuable for the audience; WP6 assigns its wire error
    Malformed,           // input the decision is not defined on
}

// WP8, V1 and V3.
pub fn finish_reusable(
    candidate: Candidate,
    current: &Authority,
    snapshot: &PolicySnapshot,
    final_now: Microseconds,
    issuer: &Issuer,               // from configuration
    algorithm: &SigningAlgorithm,  // the active signing key's
) -> Result<IssuancePermit, FinishRefusal>;

pub fn finish_consumption(
    pending: Pending,
    receipt: &Receipt, // attempt and the rows submitted, after commit
    current: &Authority,
    snapshot: &PolicySnapshot,
    final_now: Microseconds,
    issuer: &Issuer,
    algorithm: &SigningAlgorithm,
) -> Result<IssuancePermit, FinishRefusal>;

impl Pending {
    pub fn rows(&self) -> &[ConsumptionRow];
}
impl IssuancePermit {
    pub fn claims(&self) -> &WifClaims; // read only
}

// WP13, V5.
pub fn decide_live_check(
    request: &CheckRequest, // action, resource dimensions
    checker: &Checker,      // the authenticated checker: audience, tenants
    token: &VerifiedToken,  // verified claims, the signing key's state and
                            // its algorithm's policy state
    facts: &Read<LiveFacts>, // Read::Unavailable when any read failed
    now: Microseconds,
) -> CheckDecision; // Allow { revision } | Deny(reason) | Unavailable
```

`decide_exchange` returns the dependencies to snapshot with the candidate; the
adapter writes or resolves the `PolicyRevision` inside the finalize
transaction and passes it back as `PolicySnapshot`. Consumption commits before
that transaction begins, so a refusal at the end can burn a proof.

A `PolicySnapshot` holds the revision's ID, tenant, profile, resource server,
dependency revisions, binding, grant, human policy, effective scopes,
effective constraints and invalidated flag. A WIF permit requires one that is
not invalidated, has no human policy and matches the decision exactly.

Amended in WP8: the finalizer also takes the permit's `iss` and `alg`. The
caller takes the issuer from configuration and the algorithm from the active
signing key, never from the request. The signer checks both again
(`check_signable` takes the configured issuer and signs with the checked
`alg`), so a wrong value is refused, not signed. `typ` is the constant
`skyoauth-access+jwt`.

## For the lead

Found while writing this; each needs a decision before the work package named.

1. **Constraint schemas (WP1 and WP4): decided** (lead, 2026-12-29). IR-141
   has dimensions defined per resource server by versioned schemas, and
   nothing gave `constraint_versions` a meaning. In M2
   `ResourceServer.constraint_versions` is a list of schemas,
   `[{"version":1,"dimensions":{"projects":{"required":true}}}]`, and
   `AudienceTenantAssignment.constraint_versions` lists the version numbers it
   admits, `[1]`; both must hold version 1. A dimension's value is a nonempty
   set of nonempty strings; `version` and `authorization` are not dimension
   names. The column already holds an array, so no migration is needed; WP1
   makes the writers check the form. Issuance takes the grant's dimensions,
   intersects each one the service's `max_resource_constraints` also names,
   adds those only the service names, and refuses an unknown dimension, a
   missing required one or an empty intersection (IR-121, IR-140, IR-141).

   WP1 also keeps every enabled action's `required_resource_dimensions` a
   subset of its server's schema dimensions: the action writer refuses a name
   the schema lacks, enabling an action checks it again, and a server revision
   refuses to drop a dimension an enabled action requires.
   Both writers lock the resource-server row for that check, so neither can
   pass it against the other's old state.

   Tests that hold a value the new form refuses (`[]`, or `[1]` or `[{"v":1}]`
   on a resource server), found by search; WP1 confirms which of them reach a
   writer and updates them:
   - `service/tests/`: `admin_grant_list_set`,
     `admin_http_audience_tenant_assignments`, `admin_http_dry_run`,
     `admin_http_resource_servers`, `admin_http_write_timeouts`,
     `admin_http_writes`, `admin_jsonb_fallback`, `admin_principal_binding`,
     `admin_service_grant`, `admin_workload`, `binding_approval`,
     `grant_approval`, `grant_list_set_approval`, `registry`, `registry_trust`,
     `schema_assignment_write_guard`;
   - `tests/security/` (protected): `a22_binary_dry_run`,
     `a22_tls_write_refusals`, `a26`, `a29`, `a43`, `a43_admin`, `a43_wire`,
     `a43_wire_recheck`, `a48_chain_workload`, `a48_grants_fixture`, `a49`,
     `a49_services`, `a49_workload_instance`, `a49_workload_wire`, `a65`,
     `a65_served`, `grant_fixture`, `selection_fixture`;
   - `tests/demo/` (protected): `m1a_1`, `m1a_2`, `m1a_2_denials`, `m1a_3`;
   - unit tests under `service/src/admin_http/` and
     `service/src/operation/grant_plan.rs`.
   Names in `required_resource_dimensions` that a schema must then define are
   in `admin_http_dry_run`, `admin_http_resource_actions`, `admin_workload`,
   `registry` and `tests/security/a49`.
2. **RFC 8414 with no authorization endpoint (WP5): decided.** A stated
   deviation (lead, 2026-12-29):
   [RFC 8414](https://datatracker.ietf.org/doc/html/rfc8414) makes
   `response_types_supported` "REQUIRED" and says "Claims with zero elements
   MUST be omitted from the response", and M2 implements no response type, so
   both cannot be met. M2 publishes `"response_types_supported": []`; the
   deviation ends when M3 or M4 adds `code`. The default for
   `token_endpoint_auth_methods_supported` is `client_secret_basic`, so M2
   publishes `["none"]`. A second deviation of the same kind:
   `response_modes_supported` is omitted, although its default,
   `["query", "fragment"]`, names modes of an authorization endpoint that M2
   does not have.
