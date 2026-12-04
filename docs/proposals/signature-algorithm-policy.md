# Proposal: a per-algorithm signature policy (allowed, flagged, refused)

Status: draft for the lead, 2026-12-04; the decision-shaped questions for
the user are in [Questions](#questions) (U1 to U8). This text changes no
code, no contract and no test registry. It answers the user's request,
relayed by the lead on 2026-12-04: "Given the new NSA advisory asking
people to move off P-256, we need to add a feature to flag P-256
(including ed25519 and friends) and optionally disable/refuse key sets
based on P-256." The advisory is user-supplied and unverified by us: it is
cited here only as "the advisory the user cited"; nothing below states its
content, number or date, and no research was done to characterise it.
Labels: **(pick)** a choice made here that no source fixes;
**(inferred)** a reading of the sources that no text states; **(not
verified)** a claim not read in the code or contracts, or not checked by
running anything. Line numbers refer to `main` at `39feb25`.

## Who decided what

- **User rulings this proposal touches and does not change:**
  - "Canonical public identity" (the user, 2026-11-27, relayed by the lead;
    tasks :1028; [design](../skyoauth-design.md) :808; identity-registry
    §7.3, :757-779): enrolled public identities accept exactly Ed25519
    (parameters absent, 32-octet key) and ECDSA P-256 (`id-ecPublicKey`,
    `prime256v1`, 65-octet uncompressed point), "every other algorithm and
    form is refused, at enrollment and at the handshake".
  - Key validity (ADR-013 item 7, `docs/adr/ADR-013-operator-trust-provisioning.md`
    :72-76; the user, 2026-11-24, applied to every enrolled key by the
    lead, 2026-11-27): Ed25519 keys canonical, decodable and not of small
    order; P-256 points below the field prime and on the curve.
  - `ed25519-dalek` 3.0.0, `default-features = false`
    ([recovery-verified-response](recovery-verified-response.md) :423-439;
    `service/Cargo.toml`:24-26; `operator/Cargo.toml`:21-26, with
    `zeroize`, tasks :1042; `Cargo.lock`:290-293).
  - Hand-written point arithmetic, no elliptic-curve crate (the user,
    2026-11-22; `service/src/jwk/mod.rs`:144-149).
  - IR-053 (deployment configuration is read-only online, "applied at
    restart and recorded in an audit event at startup") and the toggle-off
    ruling (the user, 2026-11-24: turning `widening_second_approver` off
    "MUST carry `acknowledge_widening`, whatever the current value, with or
    without a second approver and under `single_actor_mode` too",
    identity-registry :489-493; public-api API-156, :520).
  - D3 widening rule (tasks :1034): "A write is widening if it can make
    some request succeed that failed before."
  - Pre-beta migration exception (the user, 2026-11-23;
    `service/migrations/README.md`:30-37): no tag exists (`git tag` is
    empty), so a migration may be amended in place.
- **Lead decisions it builds on:** the [mirror rule](mirror-revision-rule.md)
  (O1 to O7, and "S8 implemented"); the provisional keyset algorithm set
  (`service/src/jwk/key.rs`:80-90, lead decision 2026-11-21; the set is
  OQ-TP-3, open); D25, a keyset plan's algorithms intersected with the
  approver's current set at approval (`service/src/operation/approval.rs`
  :312-316, :373-381).
- **Everything else is proposed here**, each choice marked.

## 1. Inventory: where a signature algorithm is accepted, stored or served

### The algorithm sets in force

The lead's framing, "Ed25519 and ECDSA P-256 only", is the user's ruling
for **enrolled public identities** (operator mTLS credentials and
checkers) only. The code has four different sets:

| Surface | Accepted today | Authority |
| --- | --- | --- |
| Enrolled mTLS identities (operator credentials, checkers, the admin peer) | Ed25519, ECDSA P-256, one DER form each | user ruling, 2026-11-27 (tasks :1028) |
| Recovery key | Ed25519 only, raw 32 bytes | lead pick, 2026-11-21, provisional (identity-registry :275-281, :623-626) |
| Uploaded JWK keysets | `RS256`, `PS256`, `ES256` (P-256), `ES384`, `ES512`, `EdDSA` (Ed25519) | provisional lead decision; OQ-TP-3 open (`key.rs`:80-90; token-profiles :365-367) |
| Audit sink TLS client | client keys P-256, P-384, Ed25519, RSA; server certificates whatever `rustls`' `ring` provider verifies | no algorithm rule (`service/src/audit_sink/config.rs`:55, :145, :333-335) |

### Surface by surface

1. **Operator credential enrollment through the deployment-local
   socket** (bootstrap, and the replacement credential of a restore):
   `credential_identity` derives the identity from the request's DER
   (`service/src/local_transport/ops.rs`:103-106) with
   `canonical_public_identity` (`service/src/identity.rs`:268), whose
   algorithm check is `check_accepted_key` (:545-576) and whose refusal is
   `IdentityError::UnsupportedKey`, "the public key is not an accepted
   Ed25519 or P-256 key" (:233). The wire answers `invalid_request` for any
   key refusal (`service/src/local_transport/mod.rs`:479).
2. **Checker enrollment and key rotation:** `create_resource_server_checker`
   (`service/src/admin/workload.rs`:1104-1111) and
   `update_resource_server_checker` (:1169-1180) call the same function.
   Not served: the admin router exposes no write
   (`service/src/admin_http/mod.rs`:32-39).
3. **The admin handshake:** `AdminPeer::from_peer_spki`
   (`service/src/admin_http/peer.rs`:39-58) derives the peer identity the
   same way; not yet called (no rustls acceptor until S6, :45-47).
4. **Online operator credential writers:** take the identity string from
   their caller (identity-registry :774-779); not served.
5. **Recovery key** (bootstrap, the restore plan's new key at issue and
   at restore, and the current key at verification):
   `recovery_key` (`service/src/persistence/registry/recovery.rs`
   :1290-1302: 32 bytes, decodes, canonical re-encoding, `is_weak`), called
   at :1467 and in `verify_signature` (:1307-1319, `verify_strict`); module
   docs :84-97. The operator side repeats the checks
   (`operator/src/recovery/key.rs`:70-84) and signs and verifies with
   Ed25519 (`operator/src/recovery/sign.rs`:381-400).
6. **Uploaded JWK keysets:** `parse_jwk`
   (`service/src/jwk/key.rs`:646-746) accepts `kty` `RSA`, `EC`, `OKP`;
   curves P-256, P-384, P-521 and Ed25519 (`jwk/mod.rs`:78-134); the
   algorithm must be in an `allowed` parameter (`key.rs`:715-731,
   `JwkError::AlgorithmNotAllowed`, :422-423). The write path takes
   `allowed` from its caller (`service/src/trust/keyset.rs`:778-786,
   `validate_upload`; :1013-1034, `check_create_request`), records it in a
   gated create's plan (`service/src/operation/keyset_plan.rs`:24, :42,
   :75-77) and the approval intersects it with the approver's current set
   (`approval.rs`:312-316, :373-381). No production caller passes a set:
   the writer is wired to no endpoint (`jwk/mod.rs`:9-10).
7. **Trust source `algorithms` allowlist:** a list of non-empty strings
   (`service/migrations/0004_trust_binding_grant.sql`:214-218, :250-253;
   the domain, `0003_resource_servers.sql`:42-44). The writer checks only
   emptiness (`service/src/trust/source.rs`:794-803); no name is parsed
   against `Algorithm::from_name`. Not served.
8. **Token verification (T11.7):** not built; its key cache is to be built
   from `validate_keyset(&stored, &KNOWN_ALGORITHMS)` per version
   (`trust/keyset.rs`:236-238; `jwk/mod.rs`:291-298); `live_keys`
   (`service/src/jwk/overlap.rs`:156) has no algorithm filter.
9. **Issuance, signing and served JWKS:** none in the code. The model has
   `IssuerKeyVersion(kid, algorithm, …)` and
   `InternalAssertionKeyVersion` (tasks :386-391); `/.well-known/jwks.json`
   is M2 (public-api :85, API-042 :224) and `/internal/v1/assertion-jwks`
   M3 (:324). No `service/src` match for issuer keys or a served JWKS
   (searched).
10. **Storage:** `admin_credential.public_identity`
    (`service/migrations/0005_operator.sql`:127) and
    `resource_server_checker.public_mtls_identity` (`0003`:148) hold only
    `spki-sha256:<hex>`: **the algorithm of an enrolled key is not
    stored**, and cannot be derived from the hash. `recovery_state.recovery_public_key`
    is `bytea` of 1 to 8192 bytes (`0005`:200-202), Ed25519 by service rule
    only. A keyset version stores its projection
    (`trust_keyset_version.public_jwks`, `0004`:112-117), from which each
    key's algorithm is derivable (`PublicJwk::algorithm`, `key.rs`:316-318).
11. **Audit:** the envelope has no free detail member
    (`service/src/persistence/registry/events.rs`:294-311; IR-056,
    identity-registry :554-559); actions are a closed list
    (`event_actions.rs`, e.g. :94-98, :136-145). No event records an
    algorithm.
12. **Admin API:** four operation reads only, served nowhere
    (`admin_http/mod.rs`:14-39, :282-297).
    `/admin/v1/instance-security-policy` exists in the contract
    (public-api :449) and is not routed.
13. **Operator CLI:** `bootstrap --credential-spki FILE` sends the DER
    (`operator/src/bin/skyoauth-operator/args.rs`:37,
    `cmd_bootstrap.rs`:44); the operator's identity helper computes the
    hash without an algorithm check (`operator/src/identity.rs`:7-14). The
    remote mTLS client (S9) is proposed, not built: Ed25519 and P-256
    client keys only ([operator-cli-remote](operator-cli-remote.md)
    :236-248; `docs/testing/conformance-layout.md`:108-109).
14. **Audit sink TLS:** see the table above; the tests load P-256 (PKCS#8
    and SEC 1), Ed25519, P-384 and RSA client keys (`config.rs`:868-878)
    and validate against an Ed25519 server key
    (`service/src/audit_sink/validate.rs`:681). Which signature schemes the
    `ring` provider's default verifies: not verified.
15. **Database TLS** (`sqlx` with `tls-rustls`, `service/Cargo.toml`:29):
    not examined (not verified).

### Surprises

- **S1. The trust source allowlist accepts any string** (item 7):
  `["none"]`, `["HS256"]` or a misspelling is stored. ADR-005 item 8 and
  design §5.4 reject `alg=none` and weak substitution; the gap is harmless
  only while no verifier reads the list. Independent of this proposal
  (slice 0).
- **S2. Re-enabling a keyset version ignores the allowed set:**
  `submit_enable_version` takes none (`trust/keyset.rs`:1510-1516) and
  re-parses with `KNOWN_ALGORITHMS` (:790-794), so once a caller narrows
  the set, a disabled version with an algorithm outside it can be enabled
  again. Today the six known and the six allowed coincide, so it is latent.
- **S3. Enrolled identities do not record their algorithm** (item 10), so
  no listing of "credentials on P-256" is possible from the database.
- **S4. The algorithm sets differ by surface** (table above): flagging
  "P-256" means `ES256` keyset keys and P-256 identities; the audit sink's
  TLS is governed by nothing.

## 2. The policy

### Keys: per key algorithm, one vocabulary (pick)

| Policy key | SPKI identity | JWK keyset | Recovery key |
| --- | --- | --- | --- |
| `ed25519` | `id-Ed25519` | `OKP`/`Ed25519`, `EdDSA` | raw 32 bytes |
| `p256` | `id-ecPublicKey` + `prime256v1` | `EC`/`P-256`, `ES256` | — |
| `p384` | — (refused by the ruling) | `EC`/`P-384`, `ES384` | — |
| `p521` | — | `EC`/`P-521`, `ES512` | — |
| `rsa` | — | `RSA`, `RS256` and `PS256` | — |

A key names a key algorithm, not a JWS name, because the user's words
name curves and the identity surfaces have no JWS name (pick). The policy
**only narrows** each surface's built-in set: `p384 = allowed` does not
make an identity accept P-384, and nothing here touches the ruling's
"every other algorithm and form is refused". Ed25519 is not P-256: they are
different curves and signature schemes, so each has its own key; the
mechanism is generic and the user's "ed25519 and friends" is a decision
(U3), not a reading.

### States

- **allowed:** as today.
- **flagged:** accepted, and warned: in the write's response, an audit
  event, a WARN log line, a metric (once an exporter exists) and the
  status listing (section 4).
- **refused:** new use refused with a typed error (section 5): a new
  enrollment, a checker key rotation to it, a keyset version create or
  re-enable carrying it, an approval of a pending create carrying it, a
  trust source create or update naming it. Existing objects: section 2,
  "Existing objects".

Proposed defaults (pick, until the user rules): every key `allowed`,
`p256` included (U1). No default is `flagged`, so a deployment that sets
nothing sees no change, and no existing test or demo golden changes
(inferred).

### Existing objects, tokens in flight, verification

| Object | `refused`, recommended default: refuse new only | Optional stricter state, `blocked` (U2) |
| --- | --- | --- |
| Enabled keyset versions with such keys | stay enabled and verify; listed as flagged; re-enable after a disable is refused (fixes S2) | the verifier drops those keys from `live_keys` at once; a version left with none verifies nothing (T11.7, not built) |
| Pending keyset creates | refused at approval: the policy's non-refused set is the approver's `allowed`, intersected by D25 (`approval.rs`:373-381), `ApprovalError::Keyset` | same |
| Operator credentials, checkers | keep authenticating; flagged at each handshake (S6 sees the SPKI) | refused at the handshake: an operator on that key is locked out until a restore enrols an allowed replacement |
| Recovery key | Ed25519 only: `ed25519` may be at most `flagged` (below) | not available for `ed25519` |
| Upstream tokens in flight (exchange, M2) | verified while their key is live | refused at verification |
| Tokens SkyOAuth issues | none issued today; the issuer key algorithm is OQ-TP-3 | — |

Recommended: `refused` means refuse-new only, and `blocked` is not built
until the user asks for it (U2) and until S6 and T11.7 exist (slice 4).
Reason: refusing to verify an existing credential is an outage for its
holder, and for the only `security_admin` it forces break-glass recovery;
the rotation path (section 6) moves objects off a refused algorithm
without one.

### Nothing usable: validated at start

Refusing every algorithm a surface accepts leaves nothing usable, so the
start refuses (exit 1, naming the variable, before the database, as
`SKYOAUTH_SINGLE_ACTOR_MODE` is refused, `service/src/persistence/config.rs`
:693-715) any policy where (pick):

- `ed25519` and `p256` are both `refused`: no operator credential or
  checker could be enrolled, bootstrap included;
- `ed25519` is `refused`: the recovery key is Ed25519 only, so bootstrap
  and break-glass recovery would be impossible (inferred: it stays so
  until another recovery algorithm is ruled);
- all five keys are `refused`: no keyset key could be uploaded (the D25
  intersection would be empty, `approval.rs`:366-370).

`flagged` counts as usable.

## 3. Where the setting lives

### Deployment configuration, mirrored (pick)

- **Variable** `SKYOAUTH_SIGNATURE_ALGORITHMS` (pick): a comma-separated
  list of `key=state`, e.g. `p256=flagged`. Unset or empty: every key
  `allowed`. An unknown key or state, a repeated key, whitespace or any
  other syntax refuses the start, naming the variable, never echoing the
  value (as `single_actor_mode_from_lookup`, `config.rs`:706-715). Read
  with `SKYOAUTH_SINGLE_ACTOR_MODE`, before any connection
  (`service/src/main.rs`:140-141).
- **The row:** a new mirrored column of `instance_security_policy`,
  `signature_algorithm_policy text NOT NULL`, holding the canonical text
  (every key, sorted, `key=state` joined by commas; pick: text, not jsonb,
  since the `0002` revision guard refuses a nullable jsonb column and does
  not see key-order changes in jsonb, `0002_foundation.sql`:164-180). It
  is named in the trigger's mirrored arguments (`0002`:242-246), so a
  mirror write keeps the revision (O1) and a combined write is refused
  (O2). Pre-beta, `0002` is amended in place, as the first S8 PR did.
- **The write:** `mirror::sync` (`service/src/persistence/registry/mirror.rs`,
  module docs :17-45) compares it with the other mirrored columns, in the
  same transaction, before the server serves.
- **Audit:** one new action, `instance_security_policy.change_algorithms`
  (pick, O3's one event per concern), actor `system`, `object_id` the
  `instance_id`, previous and new revision equal. Like `mirror`, it cannot
  say what changed (no detail member, IR-056); the WARN
  `policy_mirror.changed` line names the column and, since a policy is not
  secret, the old and new canonical text (pick).
- **Replicas:** the last start wins (O7(b)); replicas with different
  values flip the row at every start, each change audited.

### Widening needs an acknowledgement

A key that moves toward `allowed` (`refused` to `flagged` or `allowed`,
`flagged` to `allowed`) is a widening (D3: it can make a request succeed
that failed before); toward `refused` is a narrowing, applied at the next
start without acknowledgement. The two precedents conflict: a deployment
setting that weakens a gate needs no acknowledgement today
(`SKYOAUTH_SINGLE_ACTOR_MODE`, `README.md`:307-309), while the online
toggle-off ruling needs `acknowledge_widening` (identity-registry
:489-493). Options:

| Option | Widening | Actor in the audit event | Cost |
| --- | --- | --- | --- |
| **W1** (recommended now, pick) | a start whose configuration widens a key against the row is refused (exit 1, before the mirror writes) unless `SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING` lists that key; a listed key that is not widened is logged and ignored | `system`: the service cannot know who restarted it | small; no endpoint needed |
| W2 | the policy is an operator-owned column, written by a PATCH like the toggle: narrowing applied at once, widening with `acknowledge_widening` and, while `widening_second_approver` is on, a second `security_admin` (IR-052's closed list amended) | the operator | the write endpoint (after S6), a contract change; not "mirrored" |
| W3 | both: the deployment sets a floor (mirrored); operators may narrow further online, and widen back to the floor only with `acknowledge_widening` | `system` for the floor, the operator online | W1 plus W2 |

W1 meets "deployment policy, mirrored, widening acknowledged" but not "an
audited operator action": the acknowledgement is a deployment variable,
and the event's actor is `system` (U5).

### Deployment-wide, not per tenant (pick)

The identity surfaces and the recovery key are instance-scope. Per-tenant
narrowing for keysets already has a place: the trust source `algorithms`
allowlist (design §5.4, :395), once slice 0 validates it; the effective
set of a source is its allowlist intersected with the deployment policy
(inferred). A per-tenant policy object is not proposed (U4).

## 4. Flagged: where the warning shows

- **Write responses** (pick): the 2xx body of a write that accepted a
  flagged key gains `"warnings": [{"code": "signature_algorithm_flagged",
  "algorithm": "p256"}]`. A contract change to public-api for each write
  that takes a key; the local socket's replies too (bootstrap, restore):
  a new optional member of the wire fixture
  `tests/conformance/fixtures/_wire/local_transport.v1.json` (inferred:
  a version bump of the fixture is the lead's call).
- **Audit:** one extra event in the write's transaction, after its own,
  action `signature_algorithm.flagged_use` (pick), `object_id` the new
  object (credential, checker, keyset version), the write's tenant,
  outcome `success`. It cannot name the algorithm (IR-056); the object's
  row or the listing does.
- **Logs:** WARN `signature_algorithm.flagged` naming the surface, the
  object's ID and the key (not secret), at each accepting write; at a
  handshake, once per credential per process (pick); at start, one WARN
  per flagged key with the count of objects on it.
- **Metrics:** none can be built: the service exports no metrics
  ([mirror proposal](mirror-revision-rule.md), "Logs and the metric").
  Names reserved (pick): `skyoauth_signature_algorithm_state{algorithm}`,
  `skyoauth_signature_algorithm_objects{algorithm,kind}`,
  `skyoauth_signature_algorithm_flagged_use_total{algorithm,surface}` (U6).
- **Status listing** (pick): `GET /admin/v1/signature-algorithms`,
  instance `security_admin`: the policy, and per key the IDs of enabled
  keyset versions, credentials and checkers on it, in bounded pages; and
  `signature_algorithms` as a read-only member of
  `GET /admin/v1/instance-security-policy` (public-api :449). Credentials
  and checkers need a stored algorithm first (S3): a column `key_algorithm`
  (`ed25519` or `p256`) on `admin_credential` and
  `resource_server_checker`, written at enrollment from the DER, immutable
  for a credential and rewritten with a checker's key rotation (pick).
  Keyset versions derive theirs from the stored projection.

## 5. Refused: the typed errors

Order (pick): every structural and validity check first, as today, then
the policy, so a malformed or weak key keeps its existing error and the
policy never relaxes a ruling.

| Surface | Refusal | Status (pick) |
| --- | --- | --- |
| Identity (checker writes, future operator writes, handshake) | a new `AdminWriteError` variant, `AlgorithmRefused`; `canonical_public_identity` stays as it is, the policy is a separate step on the derived algorithm | 400 `algorithm_refused`, a new code (errors-retry and public-api change) |
| Local socket bootstrap and restore | `invalid_request`, as every key refusal is (`local_transport/mod.rs`:479), plus a WARN naming the reason | unchanged wire (pick: the code set is closed and the operator maps it to exits) |
| Keyset create, approval, re-enable | `JwkError::AlgorithmNotAllowed` (exists, `key.rs`:422-423) inside `KeysetWriteError::Upload` | as mapped today (`admin_http/error.rs`:319-322) |
| Trust source | a new `SourceWriteError` variant for an unknown or refused name (slices 0 and 2) | 400 |

## 6. Interactions

- **The identity ruling:** narrowing inside it; refusing `p256` for
  identities is the user's own choice through the deployment, but the
  ruling's text ("accept only Ed25519 and ECDSA P-256") then needs a
  sentence that a deployment policy may refuse either (identity-registry
  §7.3, tasks :1028; a contract the user confirmed, so U-gated).
- **Weak and non-canonical keys:** unchanged and checked first; the policy
  adds no key check and no dependency. `ed25519-dalek` 3.0.0 and the
  no-elliptic-curve-crate ruling are untouched.
- **OQ-TP-3:** the policy is not its answer; it intersects whatever set
  OQ-TP-3 fixes for keysets and for SkyOAuth's own issuer keys.
- **Key rotation**, the way off a refused algorithm without an outage:
  keysets, disable the old version and create the replacement with the
  same `kid` (`trust/keyset.rs`:239-246); a checker, rotate its key
  (`workload.rs`:1169-1180); an operator credential, enrol a new one and
  disable the old (not served); the recovery key rotates at each restore,
  Ed25519 only. Under `refused` the old object keeps working until it is
  disabled; under `blocked` it stops at once.
- **The mirror rule:** a fourth mirrored column; O1 to O7 apply unchanged.
- **D25:** the policy's non-refused set becomes the `allowed` the keyset
  endpoints pass, so a narrowing between request and approval refuses the
  approval with no new code.

### Demo journeys ([demo walkthroughs](demo-walkthroughs.md) :65-78)

Under the defaults nothing changes. With `p256 = flagged`: M1a-4 (the
gated keyset version) uses a P-256 JWK in A48
(`tests/security/a48.rs`:1378-1404), so its transcript gains the warning
and the `signature_algorithm.flagged_use` event; M1a-7 (the audit trail)
gains the new actions. M1a-1, M1a-5 and M1a-6 use Ed25519 test keys
(`tests/security/a32.rs`:49, `tests/security/a22_wire.rs`:30,
`tests/harness/wire_fixture_keys.rs`:20-22, `tests/demo/m1a_6.rs`:128),
so `p256` does not touch them; flagging `ed25519` would add warnings and
events to them, and the goldens `tests/demo/golden/m1a/m1a-6.jsonl` and
`m1a-9.jsonl` would change if their journeys enrol a key (inferred; no
algorithm text is in them today). M2-4 (issuer rotation) waits for
OQ-TP-3. A demo of the feature itself fits M1a-4 or M1a-7 (pick: M1a-7).

### Conformance scenarios

Not edited here (`docs/testing/`, `tests/conformance/` untouched).
Affected rows: A04 (keyset lifecycle: re-enable under a narrowed set),
A05 (upload rejection: `AlgorithmNotAllowed` by policy, the source
allowlist names), A22 (operator credential at enrollment and handshake),
A32 (bootstrap with a refused credential key; recovery stays Ed25519),
A48 (gated keyset approval after a narrowing), A64 (the remote client's key
forms), A03 (verifier selection, `blocked` only), A19 and A62 (issuer and
internal keys, once built). Under the defaults no existing test changes
(inferred).

New cases, each positive and negative: the variable's parse and the
nothing-usable refusals; the mirror (column, event, revision kept, an
unacknowledged widening refused before any write); refusal at each surface;
the flagged response member, event and log line; re-enable and approval
after a narrowing. Registering them needs either a new scenario row in
tasks §8 (a task and an ID the lead assigns) or a declared required sub-ID
range under A05 or A22, which only A58 has today
(`docs/testing/conformance-layout.md`:350): a test-session decision.

## 7. Slices, sizes and gates

| Slice | What | Size (inferred) | Gate |
| --- | --- | --- | --- |
| 0 | Trust source `algorithms` names parsed against the known JWS names, `none` and `HS*` refused (S1) | 40 lines of code, 80 of tests | lead |
| 1 | Policy type, variable, start validation, mirrored column, `change_algorithms` event, start WARN summary; no surface effect | 250 code, 400 tests, `0002` amended | user: U1, U5 |
| 2 | Enforcement at enrollment: identity writers and local socket, keyset create, approval and re-enable (fixes S2), trust sources; typed errors; `flagged_use` event and WARN | 300 code, 600 tests | user: U2, U3 |
| 3 | `key_algorithm` columns, the listing endpoint, the response `warnings` member | 200 code, 300 tests; after the S4 write router and S6 | lead (contracts) |
| 4 | `blocked`: handshake refusal (after S6), verifier filter (after T11.7) | 150 code, 300 tests | user: U2 |
| 5 | Metrics | 50 code once an exporter exists | user: U6 |
| 6 | Contract and docs reconciliation (below) | docs | user for identity-registry §7.3 |
| W2/W3 | Operator-attributed widening | 250 code, 400 tests, after S6 | user: U5 |

Order: 0 any time; 1, then 2; 3 and 4 when their dependencies land. No
new dependency in any slice.

## Questions

For the user (U), decision-shaped:

1. **U1. Default state of P-256:** allowed (recommended until you rule),
   flagged, or refused?
2. **U2. What refused means for existing objects:** refuse new only
   (recommended), or also stop verifying existing credentials, keysets
   and tokens in flight (`blocked`)?
3. **U3. Ed25519:** your request groups it with P-256. Should `ed25519`
   be flagged too? It cannot be refused while recovery is Ed25519 only.
4. **U4. Scope:** deployment-wide (recommended), or a per-tenant policy as
   well?
5. **U5. Widening:** a start-time acknowledgement variable, audited as
   `system` (W1, recommended now), or an operator-attributed online write
   (W2 or W3)?
6. **U6. Metrics:** logs and audit only until an exporter exists
   (recommended), or build an exporter for this?
7. **U7. TLS:** limit the policy to enrolled keys and keysets
   (recommended), or also cover the audit sink's TLS keys and certificates
   (and the database's)?
8. **U8. The advisory:** does the advisory the user cited name curves or
   key sizes beyond P-256 that the defaults should flag (`p384`, `p521`,
   `rsa`)? We have not read it.

For the lead: L1, slice 0 now, ahead of the user's answers? L2, keep
`invalid_request` on the local socket or add a code? L3, a stored
`key_algorithm` column or a derived one at read? L4, the conformance ID or
sub-ID range for the new cases.

## Reconciliation

Implementation PRs would change (not edited here): tasks §13, a new entry
for the policy and a note on "Canonical public identity" (:1028);
identity-registry §7.3 (:757-779) and IR-053 (the mirrored column list);
public-api :449 (the read-only member), a row for
`/admin/v1/signature-algorithms`, the `warnings` member and API-156 (if
W2); `docs/contracts/errors-retry.md` (`algorithm_refused`);
`service/src/persistence/registry/event_actions.rs` (two actions);
`README.md` "Instance security policy at start" (:271-312) and the
variable table; `service/src/jwk/mod.rs` "Follow-ups" (:266-267, the
allowed set's source); the [mirror proposal](mirror-revision-rule.md)'s
column table (section 2); `docs/testing/conformance-layout.md` section 2
and the registry (test session).

## Not verified

- Nothing was built or run but the docs check.
- The content, number and date of the advisory the user cited: not read,
  not researched.
- Which signature schemes `rustls`' `ring` default provider verifies for
  the audit sink, and what `sqlx`'s `tls-rustls` accepts.
- That no golden transcript changes under `p256 = flagged`: from reading
  the journeys, not run.
- The sizes in section 7: estimates from the size of comparable modules.
