# M2 decision record

M2 is the workload exchange, the issuer and the bearer gateway (tasks §4).
This record fixes what its work packages build on: the owner's decisions, the
lead's settlement of the open questions that block a work package, the
requirements each proof covers and the core API. It changes no code. Where it
and the [design](../skyoauth-design.md), [task list](../skyoauth-tasks.md) or
[contracts](../contracts/README.md) disagree, they win and this record is
corrected.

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
| WP6 | `/oauth/token`, reusable path |
| WP7 | Egress fetcher and `oidc_discovery` |
| WP8 | Core: V1 consumption and receipt, V3 finalizers |
| WP9 | Single-use path and finalize transaction |
| WP10 | Tenant secret resolver and TokenReview source |
| WP11 | ext_authz |
| WP12 | Rust client library |
| WP13 | Core: V5 live check; `/internal/v1/policy/check` |
| WP14 | Export and import v1 |
| WP15 | Retire the service `policy::` resolvers, documentation, task ticks |
| WP16 | Algorithm registry in code and a policy text that can grow (before WP5) |
| WP17 | `blocked` for checkers, keyset versions, fetched keys and issuer keys (after WP3, WP7 and WP13) |
| WP18 | The procedure for adding an algorithm, and the token rotation test (after WP6) |

The next free migration is `0017`.

## Owner decisions

The owner accepted the proposed defaults for U1 to U10 on 2026-12-29 (relayed
by the lead), and U11 the same day.

| ID | Decision |
| --- | --- |
| U1 | Verus covers V1 to V5 (WP4, WP8, WP13). V6, inbound key and claim acceptance, only if the cumulative time ratio is at most 2 at WP9. The pilot's grant approval stays test-only. `verus-proof` becomes a required check at WP6. |
| U2, amended 2026-12-29 | Issued tokens are ES256, the default, or ES384, chosen by configuration. Inbound algorithms are frozen to `RS256`, `PS256`, `ES256`, `ES384`, `ES512` and `EdDSA` under the deployment's algorithm policy. Crypto agility is M2 scope (below); no post-quantum algorithm is enabled without a further decision. |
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
| OQ-ERR-7, store unavailable at `/oauth/token` | 503 with a bounded `Retry-After` and `no-store`, never `invalid_grant`. The body's `error` is `temporarily_unavailable` (inferred). | WP9 |
| OQ-ERR-9, bearer stream end | The backend closes the stream at `exp`; Envoy `max_stream_duration` is the backstop. | WP11 |
| OQ-LT-11, cache values | Unknown-`kid` refetch at most once a minute per source; negative cache 60 s; discovery refresh at most 1 h; hard staleness at most 24 h. | WP7 |
| OQ-IR-11, repeated scope tokens | Deduplicated, as the core's sorted unique output already does. | WP4 |
| OQ-TP-7, versions | `skyoauth_profile_version` and the constraints `version` are independent; both are 1. | WP5 |
| OQ-IR-6, export names | Export v1 uses the storage names of tasks §3. | WP14 |
| Standby key at a live check | A token verifying under a `standby` key is denied and alerted (TP-082). | WP13 |
| Test pins | Envoy Gateway v1.10.x, as design §13 cites, with its Envoy; a pinned k3s. | T1 |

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
  its policy key, JWS name, surfaces, public key forms and sizes. `0002` is
  amended in place so the policy column's `CHECK` pins the syntax (`key=state`
  in the four states) and no longer the keys; readers ignore a key they do not
  know, the mirror keeps it, and a known key missing from the text reads as
  `allowed` (the owner's introduction state, 2026-12-12). The price: the
  database no longer rejects a misspelt key, so the code does.
- **WP17.** The rest of the policy's slice 4: a `blocked` key stops verifying
  on checkers, keyset versions and fetched keys. A blocked issuer algorithm
  stops signing, leaves the served JWKS, and the live check denies its tokens.
- **WP18.** A documented procedure to add an algorithm and move tokens to it:
  register it, ship verifiers, publish a standby key, wait for
  `activate_after`, promote and redeploy, keep the old key published until its
  last token has expired, retire it. The test runs ES256 to ES384 and back.

ES384 changes WP4 (V4), WP5 (signer, JWKS, key admin, metadata), WP12 and
WP13. The configured signing algorithm, ES256 unless set, must equal the
active key's, or the signer is unavailable.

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
proof, size limits and fixtures: about two or three pull requests. On top of
that comes the gateway: `jwt_authn` cannot verify ML-DSA, so those tokens
would be verified through ext_authz or wait for Envoy. Agility does not need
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
| the profile is `wif` with version 1, and no refresh credential is part of it | TP-004, TP-040, TP-044 |
| `iss` equals the configured issuer and `aud` is one registered audience | TP-031, TP-032 |
| `act` is present exactly for delegation, with `act.iss` equal to `iss` and `act.sub` the workload | TP-043, TP-046, T20.3 |
| `sub` is the workload (direct) or the grant's service (delegation) | T21.4 |
| the constraints are a version 1 `allowlist` with no empty dimension | TP-042, IR-121, IR-140 |
| `iat <= nbf < exp` and `exp - iat <= 300` | T20.2; the ordering is inferred |
| the scope list is nonempty, sorted and unique | TP-034, IR-061 |

Outside: the claim set is exact because `WifClaims` has no other member; that
the signer serializes those members and nothing else is shown by byte
fixtures (TP-045, A30). Key custody, `kid` choice, the sink record and the
signature itself are the signer's.

### V2: `decide_exchange` (WP4)

| Theorem | Requirements |
| --- | --- |
| An accepted decision names the tenant of the source and grant, both of it, and takes no tenant, subject or mode from the request | IR-033, ADR-015 items 4 and 6 |
| Tenant, source, grant, actor, selected binding and, for delegation, service are enabled; the grant's mode matches the request's profile, it is approved and before `valid_until`; an impersonation grant never issues | T12.6, T12.7, IR-045, A25, A38 |
| The selected binding is the least by ID of the grant's allowed bindings of its actor that match the evidence; none matching refuses | ADR-015 items 3 and 4, A50 |
| The audience resolves to one enabled resource server with an active assignment to the tenant, in the grant's set and, for delegation, in the service's | IR-083, A43 |
| Scopes are exactly `resolve_scopes` of the request, the defaults and all ceilings | IR-062, IR-063, A26 |
| Issued constraints lie within the grant's and, for delegation, the service's | IR-120 to IR-123 |
| `exp` is at most `now + 300`, `now + max_ttl` and the grant's `valid_until`, and the proof is unexpired at `now` | T20.2, T21.5 |
| `Reusable` only for a `reusable` source; `single_use` only for an eligible source with a nonempty verified `jti`, never falling back | ADR-016 items 5, 6 and 8, A23, A54 |
| Precedence: every source, grant, binding, proof and replay-eligibility refusal comes before an audience refusal, and that before a scope refusal | ERR-020, ERR-024 |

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
| Every eligibility and audience rule of V2 holds again at `final_now`, and no proof, grant or proposed token is expired then | A21 |
| The snapshot matches the decision's tenant, profile, resource server, dependencies, binding, grant, scopes and constraints and is not invalidated; its ID is the signed `skyoauth_policy_revision` | TP-035, tasks §3 "Policy revisions" |
| `finish_consumption` also requires a matching receipt (V1) | T21.6 |
| The token's expiry is the candidate's, never later | T20.2 |

Outside: the locks, their order and writer progress (two-connection tests), the
time sample, and that the permit is used once inside the transaction.

### V5: live check (WP13)

| Theorem | Requirements |
| --- | --- |
| Allow only for a checker of the token's audience whose tenant set holds the token's tenant | API-070, T26.1, A31 |
| Unknown action or resource, a profile the action or registration does not accept, or a missing required scope or dimension denies | API-072, IR-104, IR-110, A45 |
| A superseded or invalidated revision, or a disabled or expired dependency, denies | TP-080, A21 |
| A standby signing key denies and asks for an alert | TP-082 |
| Any unavailable read gives unavailable, never allow and never a deny that reads as revocation | API-074, ERR-030 |

Outside: checker mTLS, token signature verification, and that reads are current.

## Core API

The types are the core's: byte strings of one kind per identity (`opaque`),
`Claim`, `Binding`, `ScopeToken`, `ScopeRequest` and `ScopeCeilings` as they
are today, and `Microseconds`. Constructors of results are private, so an
adapter cannot make a `Signable`, `Pending` or `IssuancePermit` of its own.
The signatures are the shape; WP4, WP8 and WP13 may add members that a theorem
needs, and say so in their pull request.

```rust
// WP4, V4. The signer takes a `Signable` and nothing else.
pub fn check_signable(claims: WifClaims, rules: &SigningRules)
    -> Result<Signable, Unsignable>;

pub struct WifClaims {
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
    evidence: &VerifiedEvidence,   // source, its revision, claims, proof exp,
                                   // jti, uploaded key version if any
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
    Malformed,           // input the decision is not defined on
}

// WP8, V1 and V3.
pub fn finish_reusable(
    candidate: Candidate,
    current: &Authority,
    snapshot: &PolicySnapshot,
    final_now: Microseconds,
) -> Result<IssuancePermit, FinishRefusal>;

pub fn finish_consumption(
    pending: Pending,
    receipt: &Receipt, // attempt and the rows submitted, after commit
    current: &Authority,
    snapshot: &PolicySnapshot,
    final_now: Microseconds,
) -> Result<IssuancePermit, FinishRefusal>;

impl Pending {
    pub fn rows(&self) -> &[ConsumptionRow];
}
impl IssuancePermit {
    pub fn claims(self) -> WifClaims; // then `check_signable`
}

// WP13, V5.
pub fn decide_live_check(
    request: &CheckRequest, // action, resource dimensions
    token: &VerifiedToken,  // verified claims and the signing key's state
    facts: &Read<LiveFacts>, // Read::Unavailable when any read failed
    now: Microseconds,
) -> CheckDecision; // Allow { revision } | Deny(reason) | Unavailable
```

`decide_exchange` returns the dependencies to snapshot with the candidate; the
adapter writes or resolves the `PolicyRevision` inside the finalize
transaction and passes it back as `PolicySnapshot`. Consumption commits before
that transaction begins, so a refusal at the end can burn a proof.

## For the lead

Found while writing this; each needs a decision before the work package named.

1. **Constraint schemas are not defined (WP4).** IR-141 has dimensions defined
   per resource server by the versioned schemas listed in
   `constraint_versions`, but that column holds any JSON and nothing gives a
   member a meaning. Proposed for M2: the core treats constraints as version 1
   maps from dimension name to a nonempty set of strings, checks no dimension
   name against a schema, and issues the grant's map, each dimension the
   service's `max_resource_constraints` also names intersected with it, a
   dimension only the service names added, and an empty intersection refused.
   This does not meet IR-140's "unknown field denies" at issuance; a backend
   still denies a dimension it does not know.
2. **RFC 8414 with no authorization endpoint (WP5): decided.** A stated
   deviation (lead, 2026-12-29):
   [RFC 8414](https://datatracker.ietf.org/doc/html/rfc8414) makes
   `response_types_supported` "REQUIRED" and says "Claims with zero elements
   MUST be omitted from the response", and M2 implements no response type, so
   both cannot be met. M2 publishes `"response_types_supported": []`; the
   deviation ends when M3 or M4 adds `code`. The default for
   `token_endpoint_auth_methods_supported` is `client_secret_basic`, so M2
   publishes `["none"]`.
