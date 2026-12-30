# Proposal: a per-algorithm signature policy (allowed, flagged, refused)

Status: draft for the lead, 2026-12-04, revised twice after review; slice
0 (#274), slice 1a (#285) and slice 1b (#303) are implemented. The user ruled U1 to U6 on 2026-12-04
(relayed by the lead): see [Questions](#questions), where each is marked
Decided, and the text below applies them; slices 1 to 3 and 2a are
unblocked. Slice 4 (`blocked`), deferred by U2, is promoted to release
scope (the owner, 2026-12-12, relayed by the lead;
[crypto agility](crypto-agility.md) question 1, O2): its vocabulary is
done (the `0002` `CHECK` admits `blocked`, merged), and its enforcement
is implemented for the one kind of existing key the service checks
today, operator credentials: the state is parsed, refuses new use as
`refused` does, counts as `refused` for nothing-usable, needs W1 to be
left, and refuses every admin request of a credential on it (401
`unauthenticated`, the lead's ruling, section 5). Not built: the
handshake TLS alert (deferred defence-in-depth, the lead's ruling) and
the checker and keyset filters, which wait for T11.7 and T11.2 (slice
table, row 4). Slice 5 stays deferred (section 7). U7, on the
recovery key's move off Ed25519, is decided by the owner's rulings of
2026-12-11 and 2026-12-12 but for the lead's encoding picks; the lead's
questions are L1 to L8. This
text changes no code, no contract and no test registry. It answers the user's request,
relayed by the lead on 2026-12-04: "Given the new NSA advisory asking
people to move off P-256, we need to add a feature to flag P-256
(including ed25519 and friends) and optionally disable/refuse key sets
based on P-256." The advisory is user-supplied and unverified by us: it is
cited here only as "the advisory the user cited"; nothing below states its
content, number or date, and no research was done to characterise it.
Labels: **(pick)** a choice made here that no source fixes;
**(inferred)** a reading of the sources that no text states; **(not
verified)** a claim not read in the code or contracts, or not checked by
running anything. Line numbers refer to `main` at `3faff46`; the first
draft cited `39feb25`, and every citation was read again at `3faff46`.
The citations into identity-registry, `service/migrations/README.md`,
`service/src/identity.rs` and `recovery.rs` were read again and re-pinned
at `main` `1debeea`, after the credential-state PR and the IR-053
amendment moved their lines; the citations into
[operator-cli-remote](operator-cli-remote.md) follow this PR's edit of
it. The citations into `service/src/local_transport/mod.rs` were read
again and re-pinned at `main` `452b20c`, after the restore issue took the
replacement key's DER (#287) and moved their lines. The citation into
`service/src/admin_http/peer.rs` was read again and re-pinned at `main`
`6e54ddb`, after the anchored check at the admin edge (#360) gave
`from_peer_spki` the trust anchor references and moved its lines.

## Who decided what

- **User rulings this proposal touches and does not change:**
  - "Canonical public identity" (the user, 2026-11-27, relayed by the lead;
    tasks :1028; [design](../skyoauth-design.md) :808; identity-registry
    §7.3, :776-785): enrolled public identities accept exactly Ed25519
    (parameters absent, 32-octet key) and ECDSA P-256 (`id-ecPublicKey`,
    `prime256v1`, 65-octet uncompressed point), "every other algorithm and
    form is refused, at enrollment and at the handshake".
  - The recovery check (ADR-013 item 7,
    `docs/adr/ADR-013-operator-trust-provisioning.md` :72-76, ratified
    directionally): the recovery signature is "Ed25519 via
    `ed25519-dalek`"; small-order keys refused at verify, and small-order,
    non-canonical and undecodable keys at every enrollment point (the user,
    2026-11-24). The raw 32-byte encoding is a lead pick (2026-11-21,
    provisional; identity-registry :639-641).
  - Key validity (ADR-013 item 7; the user, 2026-11-24, applied to every
    enrolled key by the lead, 2026-11-27): Ed25519 keys canonical,
    decodable and not of small order; P-256 points below the field prime
    and on the curve.
  - Common rejections (ADR-005 item 8, `docs/adr/ADR-005-wif-adapters.md`
    :91-92): `alg=none` and weak algorithm substitution are rejected
    already; this proposal adds no ruling there.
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
    identity-registry :492-496; public-api API-156, :520).
  - D3 widening rule (tasks :1034): "A write is widening if it can make
    some request succeed that failed before."
  - Pre-beta migration exception (the user, 2026-11-23;
    `service/migrations/README.md`:30-37): no tag exists (`git tag` is
    empty), so a migration may be amended in place.
- **User rulings on this proposal** (the user, 2026-12-04, relayed by the
  lead; [Questions](#questions)): U1, the defaults stay every key
  `allowed`, `p256` flaggable, and a 2048-bit RSA key is flaggable on its
  own (the `rsa2048` key, section 2); the recovery key stays exempt and
  Ed25519 for the first alpha release and must eventually move to ML-DSA
  or a hybrid scheme (tasks T13.11; when and how is U7, decided on
  2026-12-11 and 2026-12-12 but for the lead's encoding picks); refusing
  an identity algorithm by deployment policy is allowed (slice 2a). U2,
  `refused` means refuse new only. U3, W1 as proposed. U4, TLS out of
  scope. U5, deployment-wide. U6, metrics: logs and audit only until an
  exporter exists (no `warnings` member on the wire is this document's
  pick, consistent with U6, section 4).
- **Lead decisions it builds on:** the [mirror rule](mirror-revision-rule.md)
  (O1 to O7, and "S8 implemented"); the provisional keyset algorithm set
  (`service/src/jwk/key.rs`:80-90, lead decision 2026-11-21; the set is
  OQ-TP-3, open); D25, a keyset create plan's algorithms intersected with
  the approver's current set at preparation
  (`service/src/operation/approval.rs`:312-318, :367-389).
- **The lead's requirements for this proposal** (the brief, 2026-12-04):
  the policy is "settable by deployment policy and mirrored/audited like
  the other deployment-policy settings", and "enabling an algorithm again
  is a widening and needs acknowledge_widening like the toggle rulings
  (find them) and is an audited operator action". Section 3 says which of
  these W1 meets.
- **Everything else is proposed here**, each choice marked.

## 1. Inventory: where a signature algorithm is accepted, stored or served

### The algorithm sets in force

The lead's framing, "Ed25519 and ECDSA P-256 only", is the user's ruling
for **enrolled public identities** (operator mTLS credentials and
checkers) only. The code has four different sets, and two trust source
kinds take theirs from elsewhere:

| Surface | Accepted today | Authority |
| --- | --- | --- |
| Enrolled mTLS identities (operator credentials, checkers, the admin peer) | Ed25519, ECDSA P-256, one DER form each | user ruling, 2026-11-27 (tasks :1028) |
| Recovery key | Ed25519 only, raw 32 bytes | ADR-013 item 7 ("Ed25519 via `ed25519-dalek`", ratified directionally; key checks the user, 2026-11-24); the 32-byte encoding a lead pick, 2026-11-21, provisional (identity-registry :276-281, :639-641) |
| Uploaded JWK keysets (`uploaded_jwks` sources) | `RS256`, `PS256` (an RSA modulus of 2048 to 8192 bits, `key.rs`:36-40), `ES256` (P-256), `ES384`, `ES512`, `EdDSA` (Ed25519) | provisional lead decision; OQ-TP-3 open (`key.rs`:80-90; token-profiles :365-367) |
| `oidc_discovery` sources | the issuer's published keys, fetched and cached by T11.2/T11.8 (not built); the source's `algorithms` list must be present (`0004`:250-253) | the same open set (inferred) |
| `kubernetes_token_review` sources | no local signature check: the cluster's TokenReview API verifies; no `algorithms` member (`0004`:250-253) | design §5.4 |
| Audit sink TLS client | client keys P-256, P-384, Ed25519, RSA; server certificates whatever `rustls`' `ring` provider verifies | no algorithm rule (`service/src/audit_sink/config.rs`:55, :145, :333-335) |

### Surface by surface

1. **Operator credential enrollment through the deployment-local
   socket** (bootstrap, and the replacement credential of a restore):
   the transport checks the request's DER (`credential_key`,
   `service/src/local_transport/ops.rs`:103-106) and the registry derives
   the identity with `canonical_public_identity` (`service/src/identity.rs`
   :272), whose algorithm check is `check_accepted_key` (:556-581) and
   whose refusal is `IdentityError::UnsupportedKey`, "the public key is not
   an accepted Ed25519 or P-256 key" (:237). The wire answers
   `invalid_request` for any key refusal (`local_transport/mod.rs`:501).
   `issue_recovery_challenge` takes the DER (`ChallengeIssue`) and adds the
   derived identity to the closed eight-member plan (:271-278); `restore`
   enrolls the plan's identity, "never the request's" (:292-294), so the
   registry's restore sees only `spki-sha256:<hex>`, never the key or its algorithm.
2. **Checker enrollment and key rotation:** `create_resource_server_checker`
   (`service/src/admin/workload.rs`:1104-1111) and
   `update_resource_server_checker` (:1169-1180) call the same function.
   An update without a key keeps the stored identity and may change only
   the status, a re-enable included (:1160-1185).
   Not served: the admin router exposes no write
   (`service/src/admin_http/mod.rs`:32-39).
3. **The admin handshake:** `AdminPeer::from_peer_spki`
   (`service/src/admin_http/peer.rs`:83-114) derives the peer identity the
   same way; called by the rustls acceptor of S7b (into which S6 is
   folded), which the admin listener serves through since S7b-4.
4. **Online operator credential writers:** take the DER key and derive the
   identity (identity-registry §7.3 "Checkers", :790-794); not served.
5. **Recovery key** (bootstrap, the restore plan's new key at issue and
   at restore, and the current key at verification):
   `recovery_key` (`service/src/persistence/registry/recovery.rs`
   :1417-1429: 32 bytes, decodes, canonical re-encoding, `is_weak`), called
   at :1590 and in `verify_signature` (:1435-1446, `verify_strict`); module
   docs :84-97. The operator side repeats the checks
   (`operator/src/recovery/key.rs`:70-84) and signs and verifies with
   Ed25519 (`operator/src/recovery/sign.rs`:381-400).
6. **Uploaded JWK keysets:** `parse_jwk`
   (`service/src/jwk/key.rs`:646-746) accepts `kty` `RSA`, `EC`, `OKP`;
   curves P-256, P-384, P-521 and Ed25519 (`jwk/mod.rs`:78-134); the
   algorithm must be in an `allowed` parameter (`key.rs`:707-735): a named
   `alg` outside it is `JwkError::AlgorithmNotAllowed` (:423, :719-720); a
   missing `alg` on an EC or Ed25519 key whose curve's one algorithm is
   outside it is `JwkError::NoAllowedAlgorithm` (:427, :727-731); an RSA
   key needs `alg` whatever the set. The write path takes
   `allowed` from its caller (`service/src/trust/keyset.rs`:778-786,
   `validate_upload`; :1013-1034, `check_create_request`), records it in a
   gated create's plan (`service/src/operation/keyset_plan.rs`:24, :42,
   :75-77), and only a keyset **create**'s preparation intersects it with
   the approver's current set (`approval.rs`:352-358, :367-389).
   Overlapping live versions may share a `kid` only with the same
   algorithm (`service/src/jwk/overlap.rs`:173-178,
   `OverlapError::AlgorithmConflict`). No production caller passes a set:
   the writer is wired to no endpoint (`jwk/mod.rs`:8-10).
7. **Trust source `algorithms` allowlist:** a list of non-empty strings
   (`service/migrations/0004_trust_binding_grant.sql`:214-218, :250-253;
   the domain, `0003_resource_servers.sql`:42-44). The writer checks only
   emptiness (`service/src/trust/source.rs`:794-803); no name is parsed
   against `Algorithm::from_name`. An update checks only a changed member
   ("an unchanged member is never refused, also not by a syntax rule that
   tightened after it was stored", :100-104), and a disable-only update
   echoes every other member unchanged (:128-140). Not served.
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
    key's algorithm is derivable (`PublicJwk::algorithm`, `key.rs`:318-320).
11. **Audit:** the envelope has no free detail member
    (`service/src/persistence/registry/events.rs`:294-311; IR-056,
    identity-registry :586-591); actions are a closed list
    (`event_actions.rs`, e.g. :94-98, :136-145). No event records an
    algorithm.
12. **Admin API:** four operation reads only, served nowhere
    (`admin_http/mod.rs`:14-39, :282-297).
    `/admin/v1/instance-security-policy` exists in the contract
    (public-api :449); it was not routed when this was written, and is
    now on the admin router, which stays served nowhere until S7: its
    `PATCH` (S4-1, #283) and its `GET` (#335), both answering the
    six-member policy object.
13. **Operator CLI:** `bootstrap --credential-spki FILE` and
    `issue-challenge --credential-spki FILE` (the restore's replacement
    key) send the DER (`operator/src/bin/skyoauth-operator/args.rs`:42,
    :44, :297-299; `cmd_bootstrap.rs`:45); the operator's identity helper
    computes the hash without an algorithm check
    (`operator/src/identity.rs`:7-14). The reply parser is exact: "the
    members of the request's own success in their order, or the single
    `error` member ... Anything else is `UnknownOutcome::Malformed`"
    (`operator/src/local/wire.rs`:8-13). The remote mTLS client (S9) is
    proposed, not built: Ed25519 and P-256 client keys only
    ([operator-cli-remote](operator-cli-remote.md) :241-253;
    `docs/testing/conformance-layout.md`:108-109).
14. **Audit sink TLS:** see the table above; the tests load P-256 (PKCS#8
    and SEC 1), Ed25519, P-384 and RSA client keys (`config.rs`:868-878)
    and validate against an Ed25519 server key
    (`service/src/audit_sink/validate.rs`:681). Which signature schemes the
    `ring` provider's default verifies: not verified.
15. **Database TLS** (`sqlx` with `tls-rustls`, `service/Cargo.toml`:29):
    not examined (not verified).
16. **Future TLS surfaces, none built:** the admin listener's server key
    and the client certificate chain it verifies (S7b; design :806: the
    chain anchor must equal the credential's `trust_anchor_ref`); outbound
    TLS of the discovery, JWKS and TokenReview fetchers (T11.2, T11.8; the
    egress purposes `oidc_discovery`, `jwks`, `token_review`,
    `service/src/admin/mod.rs`:252); and, on every TLS surface, the key
    agreement groups, which are not signature algorithms (which groups the
    `ring` default offers: not verified).

### Where the RSA size is observable today

The `rsa2048` key (section 2) needs the modulus size of an RSA key. Read
in the code at `06eaed0`:

1. **Uploaded JWK keysets (`RS256`, `PS256`):** observable. `rsa`
   (`service/src/jwk/key.rs`:546-581) refuses a leading zero octet in `n`
   (:549-552), then measures it with `modulus_bits` (:539-544: the bit
   length of a big-endian integer, counted from the first non-zero bit of
   its first octet) and refuses fewer than `RSA_MIN_MODULUS_BITS` (2048,
   :37) or more than `RSA_MAX_MODULUS_BITS` (8192, :40) bits (:553-559).
   The parsed `PublicKey::Rsa { n, e }` (:189, built at :580) keeps `n`
   "without leading zero octets" (:187-188), and its `Debug` already
   prints `modulus_bits` (:232-235). The policy key cannot be read from
   the JWS algorithm: `RS256` and `PS256` name every size
   (`compatible_algorithms`, :215). A stored version keeps `n` in its
   projection (`service/src/jwk/projection.rs`:42-46), so the size of
   every stored key can be read again.
2. **Enrolled identities (operator credentials, checkers, the admin
   peer):** none. `check_accepted_key` (`service/src/identity.rs`
   :556-581) accepts only the Ed25519 and P-256 forms; any other
   algorithm identifier falls to `_ => false` (:574), and the module docs
   list "RSA under any identifier" among the refused (:50). No RSA key is
   enrolled, so there is no size to read.
3. **Audit sink TLS client key:** not observable. The key file may hold
   an `RSA PRIVATE KEY` (PKCS#1) or a PKCS#8 RSA key
   (`service/src/audit_sink/config.rs`:55, :144-145); `private_key`
   (:575-589) only checks the PEM labels and hands the DER to `rustls`
   (:352, :356), which loads it; the service never parses the modulus.
   Reading it would need new parsing, and TLS is out of the policy's
   scope (U4). The sink's server certificate and CA chain are verified
   inside `rustls` (:332-336), equally without the service seeing a key
   size.
4. **Token verification against a trust source (T11.7, not built):** the
   key cache is built from `validate_keyset(&stored, &KNOWN_ALGORITHMS)`
   per stored version (`service/src/trust/keyset.rs`:237, :789-794), the
   same parse as item 1, so the same `n` is in hand. An `oidc_discovery`
   source's fetched keys (T11.2, T11.8, not built) would pass the same
   parser (inferred).
5. **Elsewhere:** the recovery key is Ed25519 only (`recovery.rs`
   :1417-1429); the remote operator client (S9, proposed) takes Ed25519
   and P-256 client keys only; the database TLS (`sqlx`, `tls-rustls`) is
   not examined (item 15). No other `service/src` or `operator/src` code
   handles an RSA key (searched).

So slice 1's derivation reads, for a JWK of `kty` `RSA`, the bit length
of `n` as `modulus_bits` computes it (the parser has already refused a
leading zero octet, so counting from the first non-zero bit and counting
after stripping leading zero octets agree): exactly 2048 gives `rsa2048`,
any other accepted length (2049 to 8192) gives `rsa`.

### Findings

Labelled F1 to F6, since S4, S6, S8 and S9 name slices of other
proposals.

- **F1. The trust source allowlist accepts any string** (item 7):
  `["none"]`, `["HS256"]` or a misspelling is stored. ADR-005 item 8 and
  design §5.4 reject `alg=none` and weak substitution; the gap is harmless
  only while no verifier reads the list. Independent of this proposal
  (slice 0).
- **F2. Re-enabling a keyset version ignores the allowed set:**
  `submit_enable_version` takes none (`trust/keyset.rs`:1510-1516) and
  re-parses with `KNOWN_ALGORITHMS` (:788-794), so once a caller narrows
  the set, a disabled version with an algorithm outside it can be enabled
  again. Today the six known and the six allowed coincide, so it is latent.
- **F3. Enrolled identities do not record their algorithm** (item 10), so
  no listing of "credentials on P-256" is possible from the database, and
  a restore enrolls its replacement from the plan's hash alone
  (`recovery.rs`:2288-2296).
- **F4. The algorithm sets differ by surface** (table above): flagging
  "P-256" means `ES256` keyset keys and P-256 identities; the audit sink's
  TLS is governed by nothing.
- **F5. Only a keyset create's approval sees the approver's set:**
  `prepare_approval` passes `allowed` to the keyset create alone; a
  pending keyset enable, trust source create and trust source update
  prepare nothing (`approval.rs`:352-358) and apply without an algorithm
  check (`apply_enable`, :625-651; `apply_source_create`, :653-670;
  `apply_source_update`, :672-701). And the preparation runs "outside any
  transaction" (:304-318), so even the create's intersection is not
  re-read under the approve's lock (:481-529).
- **F6. A trust source update checks `algorithms` in full:** the
  "unchanged member is never refused" rule covers destinations only
  (`source.rs`:100-104; `check_update`, :1052-1066), while
  `check_update_request` runs `check_typed` on every member of every
  update, the whole `algorithms` list included (:862-876).

## 2. The policy

### Keys: per key algorithm, one vocabulary (pick)

| Policy key | SPKI identity | JWK keyset | Recovery key |
| --- | --- | --- | --- |
| `ed25519` | `id-Ed25519` | `OKP`/`Ed25519`, `EdDSA` | exempt |
| `p256` | `id-ecPublicKey` + `prime256v1` | `EC`/`P-256`, `ES256` | — |
| `p384` | — (refused by the ruling) | `EC`/`P-384`, `ES384` | — |
| `p521` | — | `EC`/`P-521`, `ES512` | — |
| `rsa` | — | `RSA` with a modulus of 2049 to 8192 bits, `RS256` and `PS256` | — |
| `rsa2048` | — | `RSA` with a modulus of exactly 2048 bits, `RS256` and `PS256` | — |

A key names a key algorithm, not a JWS name, because the user's words
name curves and the identity surfaces have no JWS name (pick). The policy
**only narrows** each surface's built-in set: `p384 = allowed` does not
make an identity accept P-384, and nothing here touches the ruling's
"every other algorithm and form is refused", except as slice 2a amends
it (U1). Ed25519 is not P-256: they are
different curves and signature schemes, so each has its own key; the
mechanism is generic, and each of the six keys can be set on its own
(pick; U1 names `p256` and `rsa2048`).

**RSA-2048 has its own key** (the user, 2026-12-04, U1): a deployment can
flag or refuse 2048-bit RSA keys alone, keeping larger ones. The accepted
moduli are 2048 to 8192 bits (`RSA_MIN_MODULUS_BITS` and
`RSA_MAX_MODULUS_BITS`, `key.rs`:36-40), so `rsa2048` is the smallest
accepted size and `rsa` every other one (pick). A key's policy key is derived
from the key, never from its `alg`: `RS256` and `PS256` name both
(section 1, "Where the RSA size is observable today"). For `kty` `RSA`
it is the bit length of `n`, computed as `jwk::key::modulus_bits`
computes it (`key.rs`:539-544, counted from the first non-zero bit of
`n`, whose leading zero octets the parser already refuses): exactly 2048
is `rsa2048`, anything else `rsa` (pick). For `EC` it is the curve, for `OKP`
`ed25519`. Only keysets carry RSA keys; no identity can (`identity.rs`
:574).

**The recovery key is exempt** (the user, 2026-12-04, U1, for the first
alpha release; TLS is likewise outside the policy, U4): ADR-013 item 7
fixes "Ed25519 via `ed25519-dalek`" for the recovery check, so the policy
cannot narrow it without changing that ruling; `ed25519 = flagged` or
`refused` applies to keysets and identities only, and the bootstrap
recovery key, the plan's `new_recovery_public_key` and the current key at
verification keep exactly today's checks (`recovery.rs`:1417-1429,
:1435-1446). A start WARN says so whenever `ed25519` is not `allowed`.
Ed25519 is accepted for the first alpha release; the recovery key must
eventually move to ML-DSA or a hybrid scheme (tasks T13.11). Since
2026-12-11 the scheme is a hybrid ML-DSA-87 + ECDSA P-384, due before the
first release, the first release that is not an alpha (the owner's
rulings of 2026-12-11 and 2026-12-12; U7). The
exemption stays, and is settled: the recovery key is exempt from the
policy before and after the move (the owner, 2026-12-12, relayed by the
lead; question 4 of
[the crypto-agility spike](crypto-agility.md#questions)).
`p384` names ordinary P-384 keys (keysets) only, not the P-384 half of
the recovery pair; under the owner's "blocking is at combo level", a
policy key for the pair would be the pair's own
([crypto agility](crypto-agility.md), section 3, "Hybrids").

### States

- **allowed:** as today.
- **flagged:** accepted, and warned: an audit event, a WARN log line, a
  metric (once an exporter exists) and the status listing (section 4);
  no response body changes.
- **refused:** new use refused with a typed error (section 5): a new
  enrollment (bootstrap; a restore's replacement, checked at issue and
  again at restore, section 5); a checker created with it or rotated to
  it; a re-enable of a checker or operator credential whose stored key is
  on it (`workload.rs`:1160-1185 re-enables with the stored identity; it
  needs the stored algorithm of section 4); a keyset version create or
  re-enable carrying it, at the request and again at approval; a trust
  source create naming it, or an update that **adds** it (section 2,
  "Per trust source kind"). Existing objects: below.

These three were the only states in slices 1 to 3 (the user, 2026-12-04,
U2: refuse new only). Slice 4 adds the fourth:

- **blocked:** `refused` (the same writers refuse new use with the same
  errors, events and approval behaviour), and existing objects on it stop
  being accepted. Promoted to release scope (the owner, 2026-12-12,
  relayed by the lead; [crypto-agility](crypto-agility.md) O2). Built for
  operator credentials, the only existing keys the service checks today:
  every admin request of a credential on a `blocked` key is refused,
  401 `unauthenticated` (section 5, "`blocked` on established
  connections"). Checkers and keyset versions on it keep their existing
  use until their verification is built (T11.7, T11.2); the start WARN
  counts them.

Before slice 4 the `0002` `CHECK` admitted `blocked` while the service
parsed it as an unknown state, so the variable naming it refused the start
and a stored row holding it read as no policy. Both texts now parse it.

Defaults (the user, 2026-12-04, U1): every key `allowed`, `p256` and
`rsa2048` included; a deployment flags `p256` or `rsa2048` by setting it
(section 3). No default is `flagged`, so a deployment that sets
nothing sees no behaviour change; the tests that pin the policy row's
columns still change (section 3, "Migration and inserts").

### Which value a request enforces (L3)

The **row**, not the process's variable (pick). Replicas can start with
different values and the last start wins (O7(b)), so a replica's
environment may be wider or narrower than the row every other replica
reads; enforcing the row gives one value per instance. The precedent is
`single_actor_mode`, which the gated writes read from the row
`FOR SHARE` after the operator rows (`service/src/admin/mod.rs`:346-347,
:761-762):

- an enrollment or trust write reads `signature_algorithm_policy` from
  the same `FOR SHARE` read of the row it already takes, or takes one
  (checker writes take none today: one is added, after the operator rows);
- `approve_operation` reads it again under its own lock, `FOR SHARE`
  after the operation row (step 4, `approval.rs`:481-497), in step 5 of
  the four trust kinds only, and checks the plan against it: the keys of
  a keyset create (whose preparation intersected an earlier read,
  outside any transaction, :304-318), the stored keys of a keyset enable,
  and the names a trust source create or update adds. A narrowing
  between preparation and approval is therefore refused, 409
  `not_approvable` (section 5; test: commit a narrowed row between
  `prepare_approval` and `approve_operation`; expect that response,
  nothing written). Not for the toggle: its step 5 already locks the row
  `FOR NO KEY UPDATE` (`lock_policy_at`, :528;
  `service/src/operation/toggle.rs`:67-79), and a `FOR SHARE` taken
  before it would be upgraded, so two concurrent toggle approvals could
  deadlock (`40P01`, retried). The README says a trust source approval
  "takes no policy row" (`service/migrations/README.md`:4008-4011); that
  sentence changes;
- the local socket: bootstrap reads the column from the row it already
  locks `FOR UPDATE` before its `0005` writes
  (`service/migrations/README.md`:3459-3460, :3488-3489), and always
  finds it, since both listeners accept only after the start's mirror
  has committed (`service/src/main.rs`:132-137, :214-216) and the mirror
  inserts a missing row with the configured value (`mirror.rs`:110-113);
  an issue reads it `FOR SHARE` after its `recovery_state` read (step 1,
  `recovery.rs`:103-111), and a restore after the operation row (step 3,
  :178-194), as the approve does. The README already places the policy
  row for gated keyset requests (:3890-3894) and gated trust source
  requests (:3998-4002); its `0005` order for the recovery transactions
  (credentials, `recovery_state`, the operation row; :2334-2337) gains
  it;
- the process's variable is used only by the mirror and the start
  checks.

### Per trust source kind: what enrollment and verification mean (L8)

| Kind | Enrollment (refused and blocked: refuse new) | Verification (`blocked` only; slice 4: not built, waits for T11.7 and T11.2) |
| --- | --- | --- |
| `uploaded_jwks` | a keyset version create or re-enable, and its approval; the source's `algorithms` names on create, and names an update **adds** | the T11.7 verifier's live keys, filtered |
| `oidc_discovery` | the source's `algorithms` names on create, and names an update adds; its keys are fetched, never enrolled | the fetcher's cache (T11.2, T11.8, not built): under `refused`, keys of a refused algorithm already cached stay until the cache's next refresh, and a refresh loads none (pick: a fetched key is new use); under `blocked`, dropped at once |
| `kubernetes_token_review` | nothing: no `algorithms` member (`0004`:250-253) | nothing: the cluster verifies; only its outbound TLS could be governed, and TLS is out of scope (U4) |

An update that echoes a stored name is never refused for it: a
disable-only update echoes every other member (`source.rs`:128-140), so
refusing an echoed name would block the disable that moves a tenant off
it. The source writer's own precedent covers destinations only
(:100-104, `check_update` :1052-1066), and `algorithms` passes
`check_typed` in full on every update (:862-876, F6), so both the name
parse of slice 0 and the policy check go into `check_update`, after the
stored row is read, and compare against the stored list; `check_typed`
keeps only its emptiness checks. "Added" is the set difference of the new
list over the stored list (pick).

**RSA names** (pick): `RS256` and `PS256` verify keys of both `rsa` and
`rsa2048`, so a source's name is refused only when both keys are
`refused`. Under `rsa2048 = refused` alone the names stay accepted, and
the 2048-bit keys themselves are refused one by one: at a keyset version
create or re-enable and at its approval, and, for `oidc_discovery`, at
the fetcher's refresh (not built). The `allowed` set of JWS names that
`parse_jwk` takes cannot express a size, so this check reads each parsed
key's derived policy key after the parse (section 5).

### Existing objects, tokens in flight, verification

| Object | `refused`: refuse new only (U2, decided) | `blocked` (slice 4: built for operator credentials only) |
| --- | --- | --- |
| Enabled keyset versions with such keys | stay enabled and verify; listed as flagged; re-enable after a disable is refused, at the request and at approval (fixes F2) | the verifier drops those keys from `live_keys` at once; a version left with none verifies nothing (T11.7, not built) |
| Pending keyset creates and enables | refused at approval by the re-read under the approve's lock, 409 `not_approvable`; D25's preparation-time intersection alone is not enough (F5) | same |
| Pending trust source creates and updates | refused at approval when the plan adds a refused name, 409 `not_approvable` (F5) | same |
| Operator credentials, checkers | keep authenticating; flagged at each handshake (S7b sees the SPKI); a re-enable is refused | operator credentials (built): every admin request is refused, 401 `unauthenticated`, on a new connection and on an established one (section 5, "`blocked` on established connections"); the handshake itself completes, since the TLS alert is deferred defence-in-depth, not built. An operator whose credentials are all on blocked keys is locked out until a restore enrols an allowed replacement, or an acknowledged start moves the key out of `blocked` (the credentials on it then sign in again, if the operator's identity and role binding are still enabled); a start after bootstrap that leaves no `security_admin` who can sign in logs a WARN `signature_algorithm.security_admin_lockout` naming the restore, and the unblocking start as a way out only while an active `security_admin` still has an enabled credential on a blocked key (with none active, the restore is the only way out). Checkers (not built): their authentication waits for T11.7; until then a checker on a blocked key is not refused, and the start WARN counts it |
| Pending operations whose requester's credential is on that key | approved as before | refused at the approve as a disabled requester's is (the lead's ruling (d)): 409 `conflict`, nothing written, the operation stays pending, and a WARN `signature_algorithm.blocked` names the requester's credential (built) |
| Outstanding recovery challenges | rechecked at restore; one without a recorded algorithm is refused (section 5) | same |
| Recovery key | exempt | exempt |
| Upstream tokens in flight (exchange, M2) | verified while their key is live | refused at verification |
| Tokens SkyOAuth issues | none issued today; the issuer key algorithm is OQ-TP-3 | — |

Decided (the user, 2026-12-04, U2): `refused` means refuse-new only, and
`blocked` was not built, slice 4 deferred. Slice 4 is since promoted to
release scope (the owner, 2026-12-12, relayed by the lead) and built for
operator credentials; its checker and keyset enforcement needs T11.7 and
T11.2. `refused` keeps U2's meaning. Reason, as recommended: refusing to verify an existing
credential is an outage for its holder, and for the only `security_admin`
it forces break-glass recovery; the rotation path (section 6) moves
objects off a refused algorithm without one. The user's "disable" is an
operator disabling the objects the listing names, which works today.

### Nothing usable: validated at start

Refusing every algorithm a surface accepts leaves nothing usable, so the
start refuses (exit 1, naming the variable, before the database, as
`SKYOAUTH_SINGLE_ACTOR_MODE` is refused, `service/src/persistence/config.rs`
:693-715) any policy where (pick):

- `ed25519` and `p256` are both `refused`: no operator
  credential or checker could be enrolled, bootstrap and a restore's
  replacement included;
- all six keys are `refused`: no keyset key could be
  uploaded (the intersection would be empty, `approval.rs`:367-371).

Refusing `rsa2048` alone, or `rsa` alone, leaves the other RSA size
usable, so neither is a nothing-usable policy.

`flagged` counts as usable, and `blocked` counts as `refused` (slice 4).
The recovery key needs no rule: it is exempt.

## 3. Where the setting lives

### Deployment configuration, mirrored (pick)

- **Variable** `SKYOAUTH_SIGNATURE_ALGORITHMS` (pick): a comma-separated
  list of `key=state`, e.g. `p256=flagged` or
  `p256=flagged,rsa2048=refused`. Unset or empty: every key
  `allowed`. The states are `allowed`, `flagged` and `refused` (U2),
  and `blocked` (slice 4). An unknown key or state, a repeated key,
  whitespace or any other syntax refuses the start, naming the variable,
  never echoing the
  value (as `single_actor_mode_from_lookup`, `config.rs`:706-715). Read
  with `SKYOAUTH_SINGLE_ACTOR_MODE`, before any connection
  (`service/src/main.rs`:181-182).
- **The row:** a new mirrored column of `instance_security_policy`,
  `signature_algorithm_policy text NOT NULL DEFAULT
  'ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed'`,
  holding the canonical text (every key, sorted byte-wise, so `rsa`
  before `rsa2048`, `key=state` joined by commas). Text, not jsonb (pick), for one reason: the value is compared
  byte for byte in its canonical form, by `mirror::sync`, by W1's
  acknowledgement and in the log, and a text column stores exactly the
  bytes the service wrote, while jsonb stores a normalised value whose
  output text the service does not choose. A `NOT NULL` jsonb column
  would be allowed (`0002_foundation.sql`:174-176), and neither limit of
  the trigger's `to_jsonb()` diff reaches one: the first needs a value
  that can be NULL, the second concerns `json` values (:170-173). It is
  named in the trigger's mirrored arguments (`0002`:242-245), so a mirror
  write keeps the revision (O1) and a combined write is refused (O2).
  Pre-beta, `0002` is amended in place, as the first S8 PR did.
- **Fail closed on a bad value** (pick): a `CHECK` constraint on the
  column admits only the canonical form (the six keys in order, each
  with one of four stored states: `allowed`, `flagged`, `refused` and
  `blocked`). Since slice 4 the service parses all four (before it, a
  stored `blocked` was a value the reader could not parse). A reader that
  cannot parse the row's value (a constraint dropped by hand, say)
  treats it as no policy at all: the start refuses, and a request that reads it is refused as a
  missing row is (`PolicyUnavailable`), never read as all `allowed`.
- **Keys of another release** (built; replaces "the six keys in order" of
  the bullet above): the `CHECK` names no key. It admits entries
  `key=state`, each of the four states, with the keys in strictly
  increasing byte order, so a release that adds a key needs no migration.
  The reader requires the six first-release keys; a later key that is
  missing reads `allowed`; a key it does not know is not enforced, is named
  in a start WARN (`signature_algorithm.unknown_keys`) and is kept by every
  write of the column, in both texts of W1's acknowledgement too, so it
  never counts as widened. The setting still refuses an unknown key. A
  pre-beta database created from the earlier `0002` is recreated.
- **Migration and inserts:** in the served path the row always carries
  the configured value: the mirror inserts a missing row with it
  (`mirror.rs`:110-113, whose text a unit test pins, :591-594), and both
  listeners accept only after the mirror commits (`main.rs`:132-137,
  :214-216), so bootstrap's insert (`bootstrap.rs`:271-274,
  `instance_id` only) finds the row and adopts it. The all-allowed
  `DEFAULT` therefore matters only to inserts that name some columns
  outside that path: the test inserts (33 lines with the literal
  `INSERT INTO instance_security_policy` in the Rust sources under
  `service/` and `tests/`, 10 of them in
  `service/tests/schema_foundation.rs`, one of which is its `POLICY`
  constant, :25, reused there; the forwarder's at
  `service/src/audit_sink/forward.rs`:1326 is in its test module, :1028).
  Tests that pin the table's columns or the trigger's arguments change
  (`schema_foundation.rs`, `schema_registry_shape.rs`, `policy_mirror.rs`;
  inferred from the column names they name, not read in full).
- **The write:** `mirror::sync` (`service/src/persistence/registry/mirror.rs`,
  module docs :17-45) compares it with the other mirrored columns, in the
  same transaction, before the server serves.
- **Audit:** one new action, `instance_security_policy.change_algorithms`
  (pick, O3's one event per concern), actor `system`, `object_id` the
  `instance_id`, previous and new revision equal. Its `<resource>` is the
  audited entity, as IR-059 requires (identity-registry :645-649). Order
  (pick): after `change_sink` and `mirror`, which `sync` appends in that
  order today (`mirror.rs`:377-382); the mirror proposal's O3 gains the
  name and the order. Like `mirror`, it cannot say what changed (no
  detail member, IR-056); the WARN `policy_mirror.changed` line names the
  column and, since a policy is not secret, the old and new canonical
  text (pick).
- **Replicas:** the last start wins (O7(b)) for narrowings and for
  acknowledged widenings. Under W1 (below), a replica configured wider
  than the row refuses to start instead of flipping the row back, and
  its acknowledgement cannot be reused (it names one change event), so
  replicas with different values converge on the narrowest and the wider
  ones fail closed. Without W1 (no gate, or W2 alone), replicas with
  different values would flip the row at every start, each change
  audited.

### Widening needs an acknowledgement

By D3 ("can make some request succeed that failed before", tasks :1034),
a widening is a move out of `refused` toward a state that accepts more:
`refused` to `flagged` or `allowed`. A move out of `blocked` to any
other state, `refused` included, is a widening too, since existing
objects would be accepted again (slice 4, built); a move into `blocked`
is a narrowing. `flagged` to `allowed` is **not** a widening: `flagged` already
accepts every request `allowed` does; it removes a warning, not a
refusal. Every other move is a narrowing, applied at the next start
without acknowledgement.

The two precedents conflict: a deployment setting that weakens a gate
needs no acknowledgement today (`SKYOAUTH_SINGLE_ACTOR_MODE`,
`README.md`:337-339), while the online toggle-off ruling needs
`acknowledge_widening` (identity-registry :492-496). Options:

| Option | Widening | Actor in the audit event | Cost |
| --- | --- | --- | --- |
| **W1** (the user's ruling, 2026-12-04, U3) | a start whose configuration widens a key against the row is refused (exit 1, before the mirror writes) unless `SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING` names exactly this one transition (below); any other value is logged and ignored | `system`: the service cannot know who restarted it | small; no endpoint needed |
| W2 | the policy is an operator-owned column, written by a PATCH like the toggle: narrowing applied at once, widening with `acknowledge_widening` and, while `widening_second_approver` is on, a second `security_admin` (IR-052's closed list amended) | the operator | the write endpoint (after S7b), a contract change; not "mirrored" |
| W3 | both: the deployment sets a floor (mirrored); operators may narrow further online, and widen back to the floor only with `acknowledge_widening` | `system` for the floor, the operator online | W1 plus W2 |

W1, read against the mirror rule:

- **It departs from the mirror proposal.** That proposal holds that a
  mirror write is not gated: "D3's list of gated writes is closed and
  does not name a mirror write", and IR-053 applies deployment
  configuration "at restart" ([mirror proposal](mirror-revision-rule.md),
  "Clearing a sink is not a widening"). W1 gates one mirror
  write. It is a new rule for this column, not a reading of O1 to O7, so
  "O1 to O7 apply unchanged" holds for the revision and the events, not
  for whether the write happens: it needed the lead's decision (L4) and,
  since the toggle-off ruling is the user's, the user's (U3), who ruled
  W1 as proposed on 2026-12-04, which settles L4.
- **The acknowledgement names one transition, once** (the user,
  2026-12-04, U3). Its value
  is `<event>;<from>;<to>`: `<from>` the row's canonical text, `<to>` the
  configured canonical text, and `<event>` the ID of the instance's
  latest `instance_security_policy.change_algorithms` event, or `initial`
  while there is none. "Latest" is the highest `sequence`, which the one
  audit chain assigns without gaps or repeats (`audit_event.sequence`,
  `NOT NULL UNIQUE`, and the chain triggers of `0002`), never a
  timestamp, since replicas' clocks differ. The start compares all three,
  byte for byte, inside the mirror's transaction under its lock on the
  row (`mirror::sync_in` and its `check_widening`), against the row, the
  configuration and that event (the runtime role may read `audit_event`,
  `service/src/persistence/runtime_privileges.sql`; instance-scope
  events are found through the partial index
  `audit_event_instance_action_object_id_sequence_idx` on
  `(action, object_id, sequence DESC) WHERE tenant_id IS NULL`, `0002`).
  A refused start's error and its log line print the acknowledgement
  that would pass, `<event>;<from>;<to>`, since no served API reads audit
  events and the deployment has no other way to learn the event ID. The row text
  alone would not do: it would authorize any wider destination, and it
  would match again whenever the row came back to that text (a narrower
  replica narrows it back, and every wider replica still carrying the
  value widens it again at its next start, undoing, say, a narrowing
  made in incident response). The row's revision cannot count changes:
  a mirror write keeps it (O1; `skyoauth_check_policy_revision()` in
  `0002`). An event ID is never
  reused, and each committed change appends a new one, so an
  acknowledgement can pass exactly one start, and `initial` can match
  only before the first change. The deployment should still remove the
  variable after the rollout; while it is set, each start logs a WARN
  saying whether it matched.
- **Tests:** an acknowledgement for another destination (wider or
  narrower than the configured one) is refused; a second visit to the
  same text (A widened to B with an acknowledgement, narrowed back to A
  by another start, then a start configured B with the same value) is
  refused; two starts racing with the same value apply it once; a
  matching value with a narrowing configuration is ignored and logged.
- **Its benefit:** a stale replica whose configuration is wider than a
  narrowing applied elsewhere fails closed at its restart instead of
  silently undoing the narrowing for every replica.
- **Its limit:** the lead's brief asks for "an audited operator action";
  W1's acknowledgement is a deployment variable and its event's actor is
  `system` (U3). W2 or W3 would meet it; the user took W1 (U3, decided),
  so W2 and W3 are not built.
- **Its cost in a rolling restart:** a stale narrower replica that
  restarts mid-rollout narrows the row and appends a new
  `change_algorithms` event, so the wider replicas still to restart need
  a fresh acknowledgement (U3).

### Deployment-wide, not per tenant (the user, 2026-12-04, U5)

The identity surfaces are instance-scope, and the recovery key is
exempt. Per-tenant narrowing for keysets already has a place: the trust
source `algorithms` allowlist (design §5.4, :395), which slice 0
validates (#274); the effective set of a source is its allowlist intersected
with the deployment policy (inferred). No per-tenant policy object is
built (U5, decided).

## 4. Flagged: where the warning shows

No response body changes, on either transport; a flagged key is reported
by the audit event, the WARN line and the listing (pick, consistent with
U6, which the user ruled on metrics only, 2026-12-04: logs and audit
until an exporter exists; U6 does not rule out the listing of slice 3,
`GET /admin/v1/signature-algorithms`).

- **Admin write responses: no `warnings` member** (pick, consistent with
  U6; L6 stays open for the lead). The remote
  client (S9) parses admin bodies exactly: "A 2xx body with an unknown
  member, a missing member or another shape is malformed: after a write,
  exit 5" ([operator-cli-remote](operator-cli-remote.md) :421-439), with
  the shapes pinned by a planned `_wire/admin_http.v1.json`. A member
  added to a write's body would make every client built before it report
  a committed write as unknown. Adding one later needs that fixture's
  v2 and the client's shape change first, with a mixed-version test of
  the remote client, before S9 ships (L6).
- **Local socket replies: no `warnings` member** (pick, consistent with
  U6; L6). The
  operator's parser accepts exactly the success's members in their order
  (`operator/src/local/wire.rs`:8-13), so an added member makes a CLI of
  today report `UnknownOutcome::Malformed`: a committed bootstrap or
  restore would read as an unknown outcome (exit 5, `args.rs`:183-185),
  and an `issue-challenge` reply would hide the challenge `M` that
  break-glass needs, where "issue again" (:185) gets the same unreadable
  reply, so recovery would fail exactly when it is needed. The
  conformance layout's rule settles the form of any change: "A breaking
  wire change adds `*.v2.json` and keeps v1"
  (`docs/testing/conformance-layout.md`:119). So a v1 reply stays byte
  for byte today's whatever the policy says; a negotiated v2 carrying
  `warnings` is left for later (L6). Mixed-version test: with
  `p256 = flagged`, a CLI built from today's parser bootstraps with a
  P-256 key, issues a challenge for a P-256 replacement, reads `M`, signs
  it and restores, each reply parsed as today's, while the WARN lines and
  the restore's audit event are written.
- **Audit:** one extra event, outcome `success`, `object_id` the object
  that now uses the flagged key, the write's tenant. IR-059 makes
  `<resource>` the audited entity, so the action is
  `<entity>.use_flagged_algorithm` (pick): `admin_credential.`,
  `resource_server_checker.`, `trust_keyset_version.` and
  `trust_source.use_flagged_algorithm`; IR-059's list of inferred names
  gains them. It cannot name the algorithm (IR-056); the object's row or
  the listing does. When (pick):
  - a direct write: in its transaction, after its own event;
  - a gated write: at the approval, when the object is created or
    enabled, after the write's event (`approval.rs`:577-581; `ApprovalIds`,
    `service/src/operation/mod.rs`:424, gains one ID) and before the
    consume; the pending request writes none, since no object
    exists yet (its WARN line still says so);
  - bootstrap: none, the WARN line only. "Bootstrap is one event"
    (`service/src/persistence/registry/bootstrap.rs`:46-50, a provisional
    lead pick; migrations README :3475-3479) stays true; the bootstrapped
    credential appears in the listing and in the start WARN count (L5);
  - restore: after its two events, `admin_identity.restore` and
    `recovery_state.rotate_key`, which a lead ruling appends "LAST"
    (`recovery.rs`:233-245), so the ruling's text changes to "last but
    the flagged-use event" (L5);
  - an issue: none (no credential exists yet); the WARN line only.
- **Logs:** WARN `signature_algorithm.flagged` naming the surface, the
  object's ID and the key (not secret), at each accepting write; at a
  handshake, once per credential per process (pick); at start, one WARN
  per flagged key with the count of objects on it (which needs the
  `key_algorithm` columns below, so they come in slice 1).
- **Metrics:** none can be built: the service exports no metrics
  ([mirror proposal](mirror-revision-rule.md), "Logs and the metric").
  Names reserved (pick): `skyoauth_signature_algorithm_state{algorithm}`,
  `skyoauth_signature_algorithm_objects{algorithm,kind}`,
  `skyoauth_signature_algorithm_flagged_total{algorithm,surface}`. The
  user ruled logs and audit only until an exporter exists (2026-12-04,
  U6), so slice 5 stays deferred.
- **Status listing** (pick): `GET /admin/v1/signature-algorithms`,
  instance `security_admin`: the policy, and per key the IDs of enabled
  keyset versions, credentials and checkers on it, in bounded pages; and
  `signature_algorithms` as a read-only member of
  `GET /admin/v1/instance-security-policy` (public-api :449). Credentials
  and checkers need a stored algorithm first (F3: the hash cannot give
  it): a column `key_algorithm text NOT NULL` (`ed25519` or `p256`) on
  `admin_credential` and `resource_server_checker`, immutable for a
  credential and rewritten with a checker's key rotation (pick).
  Keyset versions derive theirs from the stored projection: the curve
  for `EC` and `OKP` keys, and for `RSA` keys the modulus size, `rsa2048`
  or `rsa` (section 2; `PublicJwk::algorithm`, `key.rs`:318-320, gives
  `RS256` or `PS256` for either size, so it does not suffice). Rows enrolled before the
  column: none survive pre-beta, the database is recreated
  (`service/migrations/README.md`:30-37).
- **Where `key_algorithm` comes from, at every enrollment** (all in
  slice 1): `canonical_public_identity` (`identity.rs`:272-280) already
  classifies the key in `check_accepted_key` (:556-581); a sibling
  returns the algorithm with the hash, and the existing function keeps
  its signature. Checker create and rotation: from the request's DER.
  Bootstrap: from the DER key, which `bootstrap_instance` takes and
  derives the identity from itself (identity-registry §7.3 "Checkers",
  :790-794). Restore: it enrolls from the plan's hash alone (`recovery.rs`:2288-2296), so the issue records the
  algorithm on the operation row and the restore copies it (section 5,
  "Restore").

## 5. Refused: the typed errors

Order (pick): every structural and validity check first, as today, then
the policy, so a malformed or weak key keeps its existing error and the
policy never relaxes a ruling.

| Surface | Refusal | Status (pick) |
| --- | --- | --- |
| Identity writes (checker create, rotation and re-enable; future operator writes) | a new `AdminWriteError` variant, `AlgorithmRefused`; `canonical_public_identity` stays as it is, the policy is a separate step on the derived algorithm | 400 `invalid_request`, mapped in `from_admin_write` beside `InvalidDestination` and `PublicKey` (`admin_http/error.rs`:299, :312); no new code (below) |
| An admin request of an operator credential (`blocked` only; slice 4, built) | the anchored credential check refuses it, on a new connection and on an established one alike (below), and logs WARN `signature_algorithm.blocked` with the credential's ID; the handshake completes: a TLS alert at the handshake is deferred defence-in-depth, not built (the lead's ruling) | 401 `unauthenticated`, byte for byte the answer to an anchor mismatch or a disabled credential (the lead's ruling, replacing this proposal's 403 `forbidden` pick) |
| A checker's connection (`blocked` only) | not built: checker authentication waits for T11.7 | — |
| Local socket bootstrap and `issue_challenge` | `invalid_request`, as every key refusal is (`local_transport/mod.rs`:501), plus a WARN naming the reason | unchanged v1 wire |
| Local socket restore | `RestoreError::NotRestorable` with a new reason (below) | `not_restorable`, as every reason is (`local_transport/mod.rs`:507, :522-523) |
| Keyset create and re-enable, direct or applied at approval | `JwkError::AlgorithmNotAllowed` (exists, `key.rs`:423) for a named `alg`; `JwkError::NoAllowedAlgorithm` (:427) for an EC or Ed25519 key without `alg`; for an RSA key whose `alg` stays allowed but whose size key (`rsa2048` or `rsa`, section 2) is refused, a new variant checked after the parse, `JwkError::RsaSizeRefused` (pick); inside `KeysetWriteError::Upload` | 400, as mapped today (`admin_http/error.rs`:319-322) |
| Keyset create or enable plan, at its approval | the same, inside `ApprovalError::Keyset` | 409 `not_approvable`, as `from_approval` maps `Upload` today (`admin_http/error.rs`:392-397, :419-424) |
| Trust source create, or update that adds a name, direct | a new variant, `SourceWriteError::AlgorithmName { member, reason }`, `reason` `Unknown` (slice 0) or `Refused` (slice 2); like `InvalidDestination`, it names the member, never the value | 400 `invalid_request` for both reasons, as `InvalidDestination` (`from_source_write`, :343-355, :346) |
| Trust source create or update plan, at its approval | the same variant inside `ApprovalError::Source` | 409 `not_approvable`: `from_approval`'s match names every other variant, "so that a new one fails the build" (:428), and the new one joins `InvalidDestination` in its `not_approvable` arm (:419-424) |

A direct write, and a gated write's request, refuse with 400: the
requester submitted the value. The approval of a stored plan refuses with
409 `not_approvable`: "the approver submitted none of them, and no retry
of the approve can succeed" (`admin_http/error.rs`:392-397). Test: after
a narrowing, approving a pending keyset create, keyset enable, trust
source create and trust source update each answers 409
`not_approvable`, writes nothing and leaves the operation pending.

**One code for a refused algorithm: `invalid_request`** (pick). Every
key or name refusal on a direct write is `invalid_request` today: a
keyset upload's `JwkError::AlgorithmNotAllowed` inside
`KeysetWriteError::Upload` (:319-322), and every `IdentityError`
(`from_identity`, :201-211). A new `algorithm_refused` code would split
one cause across two codes by surface (a P-256 keyset refused as
`invalid_request`, a P-256 checker key as `algorithm_refused`), and it
would add a value to `_wire/errors.v1.json` that a remote client built
before it reads as "a status or code outside `_wire/errors.v1.json`",
exit 5 (operator-cli-remote :435-439, :489). A refusal body is exactly
`{"error":"<code>"}` (:435-436), so the operator tells a policy refusal
apart by the server's WARN line, which names the surface, the algorithm
and the policy state, never the key. A distinct code, for every surface
at once, can come later with its own contract change if a client needs
to branch on it.

### `blocked` on established connections

Slice 4 is in release scope (the owner, 2026-12-12) and built for
operator credentials. A handshake-only refusal would not stop an
established connection: the remote client reads and writes on one
authenticated connection (operator-cli-remote :301-308). So the anchored
credential check (`AdminPeer::check_anchor`,
`service/src/admin_http/peer.rs`), which every admin read, write and dry
run runs first in its own transaction (an approval and a listing
included; a source scan in `service/tests/admin_http_private.rs` pins
the call sites), reads the credential's stored `key_algorithm` with the
policy row in the same statement and refuses a `blocked` one: 401
`unauthenticated`, the same bytes as an anchor mismatch, and a WARN
`signature_algorithm.blocked` naming the credential's ID. Established
connections are not torn down; their next request is refused. A missing
or unreadable policy row is 503 `auth_unavailable` with `Retry-After: 1`
for a checked peer, as the credential check's other store failures are.

The approve applies the same rule to the operation's requester: a
pending operation whose requester's credential is now on a `blocked` key
is refused as one whose requester was disabled (409 `conflict`, nothing
written, still pending), checked after the requester and approver rows
are locked.

Not built: the handshake TLS alert (deferred defence-in-depth, the lead's
ruling; the acceptor reads no policy), and the checker's refusal, which
waits for checker authentication (T11.7). Test (L7): block the
credential's algorithm between two requests of one peer; the second is
401.

### Restore: the replacement key's algorithm

The registry's restore enrolls the replacement from the plan's identity
hash alone (`recovery.rs`:2288-2296; section 1, item 1), and the plan is
closed at eight members, covered by the request digest and by the signed
message `M` (`recovery.rs`:66-72, :141-146; `local_transport/mod.rs`
:276-278), so the algorithm cannot be added to the plan without changing
what the recovery key signs and the pinned fixtures. Proposed (pick), all
in slice 1, since the restored credential's `key_algorithm` needs it
even with every key `allowed`:

- **At issue**, where the DER is in hand: derive the algorithm with the
  hash (section 4). From slice 2: refuse a refused one (`invalid_request`,
  WARN) and log a flagged one (WARN; no reply member, section 4).
- **Keep it on the operation row**, outside the plan and outside `M`: a
  new column `administrative_operation.credential_key_algorithm`, written
  by the issue's insert (`recovery.rs`:664-670) and named in the row's
  immutability trigger (`0005_operator.sql`:425-430), like
  `immutable_plan` and `challenge_hash`; `NULL` for every other operation
  kind.
- **At restore**, step 5 (which "takes the replacement from the consumed
  plan and checks it as the issue does", `recovery.rs`:197-204) reads the
  column from the locked operation row: `NULL` is always refused (slice
  1), and from slice 2 a refused algorithm is refused against the row's
  policy, read after the operation row (section 2). Either is
  `RestoreError::NotRestorable` with a new reason
  (`NotRestorableReason::KeyAlgorithm`, pick), `not_restorable` on the
  wire; the savepoint rollback writes nothing, and the operator issues a
  new challenge with an allowed key. The enrolled credential's
  `key_algorithm` is the column's value. This catches a narrowing applied
  by any start between issue and restore.
- **Preview** runs steps 2, 3 and 5 without locks (`recovery.rs`
  :256-259), so it runs the same check and reports the same refusal
  before the operator restores (pick; it reads the policy row without a
  lock, as it reads the rest).
- **Challenges without the column** are always refused: pre-beta, `0005`
  is amended in place and the database recreated, so none exist
  (`service/migrations/README.md`:30-37); after the first tag a migration
  that adds the column leaves it `NULL` on challenges issued before it,
  and those are refused, whatever the policy. The challenge TTL is at
  most 15 minutes (`local_transport/mod.rs`:278-280), so the cost is one
  re-issue.
- The new recovery key in the same plan is exempt (section 2).

## 6. Interactions

- **The identity ruling:** narrowing inside it; refusing `p256` or
  `ed25519` for identities is the user's own choice through the
  deployment, but the ruling's text (identity-registry §7.3, :776-781:
  "MUST accept only Ed25519 ... and ECDSA P-256"; design :808; tasks
  :1028) then needs a sentence that a deployment policy may refuse
  either. A contract the user confirmed, so the amendment was user-gated;
  the user authorised it with U1 (2026-12-04: refusing an identity
  algorithm by deployment policy is allowed), and it lands as slice 2a
  before slice 2 enforces any identity refusal.
- **Weak and non-canonical keys:** unchanged and checked first; the policy
  adds no key check and no dependency. `ed25519-dalek` 3.0.0 and the
  no-elliptic-curve-crate ruling are untouched.
- **OQ-TP-3:** the policy is not its answer; it intersects whatever set
  OQ-TP-3 fixes for keysets and for SkyOAuth's own issuer keys.
- **Key rotation**, the way off a refused algorithm without an outage:
  a keyset moves to another algorithm under a **fresh `kid`**,
  since two live versions may share a `kid` only with the same algorithm
  (`jwk/overlap.rs`:173-178); create the new version enabled beside the
  old, let the issuer switch, keep the old version enabled for the
  longest proof or token lifetime the source accepts plus clock skew,
  then disable it. The same-`kid` path (`trust/keyset.rs`:239-246,
  disable then create) leaves no overlap and fits a same-algorithm key
  replacement only. A checker rotates its key (`workload.rs`:1169-1180);
  an operator credential: enrol a new one, then disable the old (not
  served); the recovery key is exempt (its move to the hybrid
  ML-DSA-87 + ECDSA P-384 is T13.11; U7). An RSA keyset key moves from
  2048 bits to a larger modulus by the same fresh-`kid` path, or under the same `kid` and algorithm by the
  same-`kid` path. Under `refused` the old object
  keeps working until it is disabled, and cannot be re-enabled (under
  `blocked`, slice 4, an operator credential is refused at its next
  admin request, section 5; a checker or keyset key is not refused until
  T11.7 and T11.2 are built).
- **The mirror rule:** a fourth mirrored column. O1 to O7 hold for its
  revision and events (O3 gains `change_algorithms` and its order);
  W1's refusal before the write is new (section 3, L4).
- **D25:** covers a keyset create's preparation only. The re-read under
  the approve's lock (section 2) is new code, and covers the create, a
  keyset enable and the trust source writes (F5).

### Demo journeys ([demo walkthroughs](demo-walkthroughs.md) :66-79)

Under the defaults nothing changes in what a journey shows. With
`p256 = flagged`: M1a-4 (the gated keyset version) uses a P-256 JWK in
A48 (`tests/security/a48.rs`:1378-1404), so its run gains a WARN line and
the `trust_keyset_version.use_flagged_algorithm` event, its response
bodies unchanged (section 4); M1a-7 (the audit trail) gains the new
actions. M1a-8 (the replay primitive) also bootstraps
(`tests/demo/m1a_8.rs`:152-153, :399-418), with the first operator's
identity a hash string and no DER, so slice 1's new bootstrap parameter
(the algorithm) changes its setup code, though not what it shows. M1a-2,
M1a-4 and M1a-6 also enrol an operator with a P-256 certificate key
(`client_p256`: `tests/demo/m1a_2.rs`:82, `m1a_4.rs`:93, `m1a_6.rs`:100),
so under that setting their runs would likewise gain the WARN line and
`admin_credential.use_flagged_algorithm` at that enrolment (inferred). The
demos start with the default algorithms and assert only the two creation
events there, so a journey run under `p256 = flagged` would have to expect
the third. M1a-1 and M1a-5 use Ed25519 keys
(`tests/demo/installation.rs`:51-53, `tests/security/a32.rs`:49,
`tests/security/a22_wire.rs`:30,
`tests/harness/wire_fixture_keys.rs`:20-22), so `p256` does not touch
them. Flagging `ed25519` would add WARN lines and audit events to all of
these that use an Ed25519 key (the local socket replies stay v1, byte for
byte, section 4), and the goldens `tests/demo/golden/m1a/m1a-6.jsonl` and
`m1a-9.jsonl` would change if their journeys enrol a key (inferred; no
algorithm text is in them today). M2-4 (issuer rotation) waits for
OQ-TP-3. A demo of the feature itself fits M1a-4 or M1a-7 (pick: M1a-7).

### Conformance scenarios

Not edited here (`docs/testing/`, `tests/conformance/` untouched). The
test session has since registered the cases as their own row, A65 (tasks
§8), whose M1a stage is `implemented`; what that stage covers and what it
does not claim is in `docs/testing/conformance-layout.md`, "Signature
algorithm policy coverage (A65)". The notes on A04, A05, A22, A32, A48
and A64 point there. The lists below are the proposal's, not that claim.
Affected rows: A04 (keyset lifecycle: re-enable under a narrowed set),
A05 (upload rejection: `AlgorithmNotAllowed` by policy, a 2048-bit RSA
key refused under `rsa2048 = refused` while a larger one is accepted, the
source allowlist names), A22 (operator credential at enrollment and handshake),
A32 (bootstrap with a refused credential key; recovery stays Ed25519),
A48 (gated keyset approval after a narrowing), A64 (the remote client's key
forms), A03 (verifier selection, `blocked` only: slice 4, not built, waits for T11.7), A19 and A62 (issuer and
internal keys, once built). Under the defaults no behaviour changes, but
the tests that pin the policy row's columns do (section 3).

New cases, each positive and negative: the variable's parse and the
nothing-usable refusals; the mirror (column, event and its order,
revision kept); W1 (an unacknowledged widening refused before any write,
an acknowledgement for another destination refused, a second visit to
the same text refused, a race applying it once); `key_algorithm` written
at every enrollment, a restored credential's included; the RSA size
derivation at its boundary (a 2048-bit modulus is `rsa2048`, a 2049-bit
and a 3072-bit one are `rsa`), for an upload and for a stored version
read again, and `RS256` kept as a source name under `rsa2048 = refused`
alone; refusal at each
surface, the restore's recheck, a `NULL`-algorithm challenge always
refused and the preview reporting both; the echo rule (an unchanged
stored name kept, a disable-only update applied, an added one refused);
a checker re-enable under `refused`; the flagged event (and its place,
section 4; none at bootstrap) and log line, with every response body
unchanged; a narrowing committed between
`prepare_approval` and `approve_operation`, for a keyset create, a
keyset enable and a trust source create and update, answering 409
`not_approvable`; a block between two requests of one peer, for an
operator credential (slice 4, built), and for a checker once T11.7 is
built; and the local socket's mixed-version test (section 4).

## 7. Slices, sizes and gates

Every code slice changes its contracts and tests with its code; there is
no trailing reconciliation slice. The one docs-only slice, 2a, is a
contract amendment the user must approve before any code relies on it,
so it cannot ride with code.

| Slice | What | Size (inferred) | Gate |
| --- | --- | --- | --- |
| 0 | Trust source `algorithms` names parsed against the six known JWS names, an unknown name refused (F1), in `check_update` against the stored list and for every name of a create (F6). The six are provisional (OQ-TP-3, `key.rs`:80-90), so this narrowing is too; refusing `none` and `HS*` only enforces ADR-005 item 8. `SourceWriteError::AlgorithmName` with `Unknown`, mapped in `from_source_write` and `from_approval`. With the `0004`:214-216 comment | 60 lines of code, 120 of tests | lead; implemented (#274) |
| 1 | Policy type with its six keys, `rsa2048` and `rsa` included, variable, start validation, mirrored column with its `DEFAULT`, `change_algorithms` event, W1 with its bound acknowledgement; the derivation of a keyset key's policy key (the curve, or for `kty` `RSA` the bit length of `n` as `modulus_bits` computes it, `key.rs`:539-544: 2048 is `rsa2048`, else `rsa`; section 2), used by the start WARN count; `key_algorithm` on credentials and checkers, written at every enrollment: the algorithm returned with the hash, bootstrap's parameter, the issue's `administrative_operation.credential_key_algorithm` column, the restore copying it and refusing a `NULL` one (`not_restorable`); the start WARN count; no policy refusal anywhere. `runtime_privileges.sql`: the `UPDATE` column lists of `instance_security_policy` (:49) gain `signature_algorithm_policy`, for the mirror, and of `resource_server_checker` (:56) gain `key_algorithm`, since a rotation updates `public_mtls_identity` and its algorithm together; `admin_credential.key_algorithm` and `administrative_operation.credential_key_algorithm` are written by inserts only, covered by the table-level `INSERT` grants, and stay out of their `UPDATE` lists (:69, :72). With IR-053's and identity-registry's column lists, tasks §3, IR-059, the README, the recovery module docs, the mirror proposal's O3 and column table | 500 code, 800 tests, `0002`, `0003` and `0005` amended | lead; unblocked: U3 ruled W1 (2026-12-04) |
| 2a | The identity ruling's amendment: a deployment policy may refuse either accepted algorithm (identity-registry §7.3, design :808, tasks :1028). Docs only | docs | authorised by U1 (the user, 2026-12-04) |
| 2 | Enforcement, reading the row: identity writers and re-enables, the local socket (issue and restore), keyset create and re-enable at request and approval (F2, F5), the per-key RSA size check (`rsa2048` or `rsa`) after the parse, trust source writes with the added-name rule (an RSA name refused only when both RSA keys are); typed errors and their 400 `invalid_request` or 409 `not_approvable`, existing codes (public-api's per-route refusals); `use_flagged_algorithm` events (none at bootstrap) and WARN | 500 code, 900 tests | lead; unblocked (U1, U2); its identity refusals after 2a |
| 3 | The listing endpoint (after the S4 write router and S7b), listing `rsa2048` and `rsa` apart; no response body gains a member, on either transport (section 4; a pick consistent with U6, L6 open) | 200 code, 300 tests | lead (contracts); unblocked |
| 4 | `blocked`: handshake refusal and per-request refusal (after S7b), verifier and fetcher filter (after T11.7, T11.2) | 200 code, 400 tests | release scope: promoted (the owner, 2026-12-12, relayed by the lead; was deferred by U2). Vocabulary done (merged): the `0002` `CHECK` admits `blocked`. Built: the state in both parses, W1 and the nothing-usable rule, the writers' refusals (as `refused`), the per-request refusal of an operator credential (401, the lead's ruling), the approve's requester check and the start WARN counts. Not built: the handshake TLS alert (deferred defence-in-depth, the lead's ruling), and the checker refusal and the verifier and fetcher filters (after T11.7, T11.2) |
| 5 | Metrics | 50 code once an exporter exists | deferred: U6 ruled logs and audit only until an exporter exists (2026-12-04) |
| W2/W3 | Operator-attributed widening | 250 code, 400 tests, after S7b | not taken: U3 ruled W1 |

Order: 0 done (#274); 1; 2a before 2 refuses any identity key (2's
keyset and source parts need not wait); 3 when its dependencies land;
4 in release scope (the owner, 2026-12-12, relayed by the lead): built
for operator credentials (below); its other parts after their
dependency (T11.7 for the checker refusal and the verifier filter,
T11.2 for the fetcher filter); the handshake alert is deferred. Slices 1 to 3 and 2a are
unblocked by the user's rulings of 2026-12-04; slice 5 stays deferred,
on a metrics exporter. RSA-2048 is
inside slices 1 to 3: slice 1 derives it from the modulus, slice 2
enforces it, slice 3 lists it. No new dependency in any slice.

**Slice 1a implemented.** Slice 1 is built in two parts: 1a, everything
above but the `key_algorithm` columns and their writers, and 1b, those.
1a is `skyoauth_service::algorithm_policy` (the type, its parse and
canonical text, the widening and nothing-usable checks), the variables
in `persistence::config`, the `0002` column (amended in place, migrations
README "Signature algorithm policy"), W1 and the `change_algorithms` event
in `persistence::registry::mirror`, `PublicKey::policy_key` and the start
lines in `main.rs`. Its picks where this proposal leaves a detail open,
each (inferred): the canonical text sorts the keys byte-wise (`rsa`
before `rsa2048`); the `<event>` of W1 is the latest `change_algorithms`
event of the instance (`tenant_id` `NULL`, `object_id` the
`instance_id`) by `sequence`, read under the mirror's row lock; an
acknowledgement set when the mirror inserts the row is ignored (there is
nothing to widen), and so is one set when nothing widens, a narrowing
included; a stored text that is not canonical (its `CHECK` dropped)
refuses the start, never read as the default; the policy that refuses
every key is reported as such rather than as refusing `ed25519` and
`p256`; a configured value that is not UTF-8 is a syntax refusal; until
1b, the start WARN count counts enabled keyset versions only (every
tenant, a version once per key however many keys it holds, read in pages
of 100, so not one snapshot; a stored set that does not parse is counted
apart), and a count that fails or runs out of time is a WARN, never a
refusal; the WARN alerts are `signature_algorithm.flagged`,
`signature_algorithm.widening_acknowledged` and
`signature_algorithm.recovery_key_exempt`, and the WARN
`policy_mirror.changed` names the policy texts before and after.

**Slice 1b implemented** (#303). The `key_algorithm` columns and their writers:
`admin_credential.key_algorithm` (`0005`) and
`resource_server_checker.key_algorithm` (`0003`), `text NOT NULL`, and
`administrative_operation.credential_key_algorithm` (`0005`), nullable and
named in the row's immutability trigger, all amended in place (migrations
README). `identity::canonical_public_identity_with_algorithm` returns the
algorithm with the hash (`persistence::registry::KeyAlgorithm`), and
`canonical_public_identity` keeps its signature. Every enrollment writes
it: an operator credential's enroll and add and bootstrap from the DER
key; a checker's create and rotation from the request's DER, and a
status-only update keeps the stored value; the local socket's
`issue_challenge` records it on the operation row, outside the plan and
`M`; the restore reads it at step 5 from the locked row and enrolls the
credential with it, refusing a `NULL` with
`NotRestorableReason::KeyAlgorithm` (`not_restorable`), and the preview
refuses the same. No policy refusal anywhere: that is slice 2. Its picks,
each (inferred): every column has a canonical-text `CHECK` (`ed25519` or
`p256`), and the operation column a second `CHECK` allowing a value on an
`operator_restoration` row only; a recorded text that is not a value
(only with its `CHECK` dropped) is refused like a `NULL`; the preview
does not report the algorithm, since this document adds no member to its
reply; the test-only issue and bootstrap inputs, which take an identity
string and no key, record `ed25519`; the start WARN count adds enabled
operator credentials and enabled checkers per flagged key
(`count_identities_by_policy_key`, a separate count, so a WARN reports
either count when the other fails); no test-support setter writes a
challenge without the column (a test writes that row as the owner).

**Slices 2a and 2 implemented**, in one change: the lead relayed that
the user's U1 (2026-12-04) authorises 2a and asked for it in the same
change as slice 2, although the text above has 2a ride alone. 2a is the
identity-registry §7.3 bullet and IR-059's paragraph, design :808 and
tasks :1032. Slice 2 is `skyoauth_service::algorithm_enforcement` (the
state check, the WARN lines `signature_algorithm.flagged` and
`signature_algorithm.refused`) and its callers: the operator enroll and
credential add (`AdminWriteError::AlgorithmRefused`, 400
`invalid_request` at the request, and 409 `not_approvable` at the approve
of their S5c kinds `operator_enroll` and `operator_credential_add`, which
reads the policy row again after the operation row), the checker create, rotation and re-enable (the same),
bootstrap (`BootstrapError::AlgorithmRefused`, WARN only), the local
socket's issue (`ChallengeError::AlgorithmRefused`, `invalid_request`),
restore and preview (`NotRestorableReason::KeyAlgorithm`), the keyset
create and enable at the request (`JwkError::RsaSizeRefused` or
`AlgorithmNotAllowed`, 400) and the approval (409 `not_approvable`), and
the trust source create and update (`AlgorithmNameReason::Refused`, 400,
and 409 at the approval). Its picks where this proposal leaves a detail
open, each (inferred): the refusal WARN's alert is
`signature_algorithm.refused`, naming the surface and the key; a
flagged-use event has outcome `success`, no revisions and the write's
actor (the requester at an approval, the recovery key at a restore); an
approval's extra event ID comes from a separate entry point
(`approve_operation_with_flagged_event`, and the `_with_flagged_event`
keyset and source submits, and `restore_operator_with_flagged_event`),
which exist so a caller names that event, and the older entry points,
which bring none, draw it from the production generator when a flagged
key needs it, so their flagged writes apply with the event; the local
socket's restore draws its extra ID always, used only for a flagged key; a source name is flagged when any key it names is
flagged; a checker update re-checks the key at a rotation or a
`disabled` to `enabled` change only, and so does a keyset version enable
(an enable of an enabled version is no new use: neither refused nor
recorded); a disabled keyset version's create
is checked like an enabled one; a missing policy row is
`PolicyUnavailable` on the administrative paths and the store's not-found
on the local socket, and a stored value that is not canonical is
`PolicyUnavailable` (503) on the administrative writes that need the
policy, as a missing row, while a disable-only trust source update, which
needs none, still applies; the preview writes no flagged WARN, but a
refused algorithm logs its `signature_algorithm.refused` WARN there as at
the restore; the WARN of a direct
keyset write follows its event, and the other writes WARN in the
transaction before the event. No operator credential re-enable exists
yet, so none is checked; the handshake reads no policy (slice 4).

**Slice 4 implemented for operator credentials.** `AlgorithmState::Blocked`
is parsed by both texts (no migration: the `0002` `CHECK` admitted it;
`RESERVED_STATE` is gone); `AlgorithmState::refuses_new_use` is true for
`refused` and `blocked`, and every writer of slice 2 refuses through it,
so a `blocked` key gets the same errors, approval refusals and WARN
`signature_algorithm.refused` (its `state` field `blocked`) as a
`refused` one; the local socket's bootstrap, issue, restore and preview
refuse it by that path. W1: a move out of `blocked` to any other state,
`refused` included, needs the acknowledgement; a move into it does not.
Nothing-usable counts `blocked` as `refused`. Per request:
`AdminPeer::check_anchor` reads the credential's `key_algorithm` and the
policy row in one statement and refuses a `blocked` key, 401
`unauthenticated`, with a WARN `signature_algorithm.blocked` (surface
`admin_request`, the credential's ID and the key); a missing or
unreadable row is 503 `auth_unavailable` for a checked peer (the
test-only unchecked peer skips the check, as it skips the anchor). At the
approve, after the requester and approver rows are locked (step 3), the
requester's credential is read against the row: a `blocked` key is
`ApprovalError::RequesterNotAuthorized`, as a disabled requester is (409
`conflict`), with a WARN `signature_algorithm.blocked` (surface
`approval_requester`); this read takes no lock on the policy row, since a
`FOR SHARE` there, before the operation row, would break the `0005`
order and the toggle's later `FOR NO KEY UPDATE`. A policy that cannot
be read there is `ApprovalError::PolicyUnavailable` (503
`auth_unavailable`), returned after the operation row's checks, so a
mismatched echo stays `EchoMismatch` as A65 pins. The last-admin check
of the narrowing operator writes (identity disable, credential
revocation, role binding disable, and their dry runs; none is gated, so
no approve repeats it) counts only a `security_admin` whose credential's
key is not `blocked` (the lead's ruling, 2026-12-28): the write reads the
policy row without a lock before its write (the startup mirror is its
only writer of the column, and a block it commits meanwhile leaves what a
mirror alone may leave; a lock there would be held across the target's
update against a toggle approve's later `FOR NO KEY UPDATE`), an
unreadable or missing row being `PolicyUnavailable` (503
`auth_unavailable`), and whether a usable one exists; after the write
the locked check runs with the blocked keys left out, and refuses with
`LastSecurityAdmin` (409 `conflict`) only if a usable one existed
before. Online the requester is itself a usable one (`check_anchor`
refuses a blocked key), so that pass is met only by a request whose own
key a start blocks between its sign-in and the write's read of the
policy. The start WARN counts
run when a key is flagged or blocked, and each blocked key gets one WARN
`signature_algorithm.blocked` (surface `start`) with its enabled keyset
versions, operator credentials and checkers. A count that fails or runs
out of time is one WARN per state that holds a key, under that state's
alert (so a policy with a flagged and a blocked key tells both), and so
is the line of unreadable keyset versions; each blocked key's WARN comes
even when both counts failed, without the numbers, while the flagged
keys' lines then do not. After them, when a key is
blocked, bootstrap is closed and no `security_admin` is usable as the
last-admin check counts (`registry::security_admin_lockout`, one bounded
read-only statement after the mirror's commit), the start logs one WARN
`signature_algorithm.security_admin_lockout` naming the lockout and the
ways out: a restore with an allowed replacement key always, and a start
that moves the key out of `blocked` with the acknowledgement it prints
only if an active `security_admin` still has an enabled credential on
that key (the WARN states that condition rather than telling the two
cases apart; with no active `security_admin` at all, as a library write may
leave it when none was usable, only the restore helps). A
check that fails or runs out of time is a WARN of the same alert, never
a refusal (the lead's review, 2026-12-28). Not built: the handshake
TLS alert (deferred defence-in-depth, the lead's ruling), and the
checker refusal and keyset filters (T11.7, T11.2), so checkers and
keyset versions on a blocked key keep their existing use.

## Questions

For the user (U), decision-shaped:

1. **U1. Defaults, per algorithm.** **Decided** (the user, 2026-12-04,
   relayed by the lead): every key `allowed` by default, `p256`
   flaggable per deployment; 2048-bit RSA flaggable on its own, as the
   `rsa2048` key, apart from `rsa`, every other accepted size (section
   2). The recovery key stays exempt and Ed25519 for the first alpha
   release, and must eventually move to ML-DSA or a hybrid scheme (tasks
   T13.11; U7). Refusing an identity algorithm by deployment policy is
   allowed, which authorises slice 2a. Original question: for keysets and
   enrolled identities, which of `p256`, `ed25519`, `p384`, `p521` and
   `rsa` should be `allowed`, `flagged` or `refused` by default?
   Recommended then: all `allowed`, `p256` and `ed25519` settable to
   `flagged` or `refused` per deployment; refusing either identity
   algorithm amends the canonical-identity ruling (slice 2a).
2. **U2. What refused means for existing objects.** **Decided** (the
   user, 2026-12-04, relayed by the lead): refuse new only; `blocked` is
   not built (slice 4 deferred). The deferral is since reversed: slice 4
   is promoted to release scope (the owner, 2026-12-12, relayed by the
   lead; [crypto agility](crypto-agility.md#questions) question 1), and
   built for operator credentials (section 7); `refused` keeps this
   meaning. Original question: refuse new only, or
   also stop verifying existing credentials, keysets and tokens in
   flight (`blocked`)?
3. **U3. Widening.** **Decided** (the user, 2026-12-04, relayed by the
   lead): W1 as proposed, a start-time acknowledgement bound to one
   transition (the policy it widens from, the policy it widens to, and
   the last change's event, so it passes one start and never again),
   audited as `system`. Original question: W1, or an
   operator-attributed online write (W2 or W3)?
4. **U4. TLS.** **Decided** (the user, 2026-12-04, relayed by the lead):
   out of scope; the policy covers enrolled keys and keysets only.
   Original question: also cover TLS (the audit sink's and the
   database's keys and certificates, the future admin listener and
   outbound fetchers, and the TLS key agreement groups)?
5. **U5. Scope.** **Decided** (the user, 2026-12-04, relayed by the
   lead): deployment-wide; no per-tenant policy.
6. **U6. Metrics.** **Decided** (the user, 2026-12-04, relayed by the
   lead): logs and audit only, until an exporter exists. The ruling
   covers metrics only; no `warnings` member on the wire is this
   document's pick, consistent with U6 (section 4, L6), and U6 does not
   rule out the slice 3 listing. Original question: logs and audit
   only, or build an exporter for this?
7. **U7. The recovery key's move off Ed25519** (follows from U1).
   **Decided but for the lead's encoding picks** (2026-12-11 and
   2026-12-12, relayed by the lead): the owner's rulings of 2026-12-11
   are recorded: the allowed scheme is a "hybrid
   ML-DSA-87 + ECDSA P-384 (CNSA 2.0 aligned)"; it is a release gate, not
   a milestone gate (tasks T13.11); the provider is "option A: one crypto
   provider, aws-lc-rs". The owner's rulings of 2026-12-12: "the first
   release" is the first release that is not an alpha, and alpha
   releases keep the Ed25519 recovery key; the v2 challenge and
   signed-message format of
   [the recovery-key signature format note](recovery-key-signature-format.md)
   section 4 is confirmed; the recovery signer signs with randomness
   from the OS random source (the provider's signing is randomized;
   accepted); and an existing alpha deployment moves its key by an
   operator restoration, which revokes the operator credentials and
   enrolls a replacement `security_admin` (T13.5), not by an in-place
   rotation, guaranteed for upgrades between tagged releases (always by
   a forward migration) and not for an untagged alpha database, which is
   recreated (that note's sections 5 and 8). What remains open of the question
   below, for the lead: the pair's encoding, which revisits the raw
   32-byte encoding (the note recommends a raw 97-byte P-384 point
   beside the 2592-byte ML-DSA-87 key), and the note's other lead
   decisions. Whether the recovery key comes under this policy
   after the move (question 4 of
   [the crypto-agility spike](crypto-agility.md#questions)) is decided:
   it stays exempt (the owner, 2026-12-12, relayed by the lead).
   ADR-013 item 7 carries a dated amendment line for the rulings.
   Original question: when, and how? Which scheme (ML-DSA alone, or which hybrid with
   Ed25519, and its encoding); the revisit of ADR-013 item 7 ("Ed25519
   via `ed25519-dalek`") and of the raw 32-byte encoding
   (identity-registry :639-641), with any new dependency it needs; and
   the migration of an enrolled recovery key, which no online path may
   replace (OQ-TM-15): presumably one signed restore that enrolls the
   new key, as a rotation does today (inferred). Not needed for the
   first alpha release.

For the lead (L):

- **L1.** Slice 0 now, ahead of the user's answers? Done: slice 0 is
  implemented (#274).
- **L2.** The conformance ID or sub-ID range for the new cases. Done: they
  are A65 (tasks §8), whose M1a stage is `implemented`.
- **L3.** Enforce the mirrored row read under each request's lock, as
  `single_actor_mode` is, with checker writes gaining a `FOR SHARE`
  read, `approve_operation` re-reading it under its lock for the four
  trust kinds only (the toggle already locks the row `FOR NO KEY
  UPDATE`, and a `FOR SHARE` first would risk a deadlock on the
  upgrade), and the local socket reading it after the `0005` operator
  rows, bootstrap under its own `FOR UPDATE` (section 2)?
- **L4.** Accept that W1 gates a mirror write, a departure from the
  mirror proposal's "Clearing a sink is not a widening", with the
  `<event>;<from>;<to>` acknowledgement of section 3? Settled by U3: the
  user ruled W1 as proposed (2026-12-04), which takes the departure, and
  the acknowledgement's `<event>;<from>;<to>` form with it (the user,
  2026-12-04, U3). Nothing remains open for the lead.
- **L5.** Recovery: the replacement key's algorithm as
  `administrative_operation.credential_key_algorithm`, outside the
  signed plan, in slice 1; a `NULL` one always refused with a new
  `NotRestorableReason`; the restore's flagged-use event after its
  two "LAST" events, amending that ruling's text; and no flagged-use
  event at bootstrap (WARN only), so that "Bootstrap is one event"
  (`bootstrap.rs`:46-50, your provisional pick) stays as it is?
- **L6.** No response body gains a `warnings` member: neither the local
  socket's v1 replies nor the admin 2xx bodies, which the remote client
  parses exactly (section 4). Is a negotiated local `*.v2.json`, or an
  `admin_http` fixture v2 with the client's shape change and a
  mixed-version test before S9, wanted later, or are WARN, audit and the
  listing enough? Open for the lead. No `warnings` member for now is
  this document's pick, consistent with U6 (the user, 2026-12-04: logs
  and audit only until an exporter exists), which ruled on metrics only.
- **L7.** `blocked` on an established admin connection: refuse per
  request at the credential lookup (recommended), or tear the
  connection down? **Decided** by the lead with slice 4: refuse per
  request, 401 `unauthenticated` (not this document's 403 pick), the
  connection not torn down; no handshake alert now (deferred
  defence-in-depth, not built).
- **L8.** For `oidc_discovery`, is a fetched key "new use" (so
  `refused` empties the cache at the next refresh), and is "added" the
  set difference over the stored list?

## Reconciliation

Each slice changes these with its code (section 7; not edited here):

- tasks §13: a new entry for the policy and a note on "Canonical public
  identity" (:1028); tasks §3, the new columns in
  `ResourceServerChecker(...)` (:217-218), `AdminCredential(...)` (:377),
  `AdministrativeOperation(...)` (:381-385) and
  `InstanceSecurityPolicy(...)` (:240-241);
- identity-registry: §7.3 (:763-798, the amendment, slice 2a) and its
  `ResourceServerChecker(...)` model (:765-766); the policy row's column
  list (:477-479) and IR-053; IR-059 (:645-691), its list of inferred
  names, with `change_algorithms` and the four `use_flagged_algorithm`
  actions;
- `service/src/persistence/registry/recovery.rs` module docs: the
  issue's new column, step 5's check and the new reason, step 10's
  "LAST" (L5); `service/src/persistence/registry/bootstrap.rs`:46-50,
  "Bootstrap is one event", unchanged (no flagged-use event at bootstrap,
  L5); `service/migrations/README.md`, the `0005` lock order
  (:2334-2337) gaining the policy row, the trust-source approval's
  "it takes no policy row" (:4008-4011) becoming a `FOR SHARE` read
  after the operation row, and bootstrap's one event (:3475-3479)
  unchanged;
- `service/src/persistence/runtime_privileges.sql`: the `UPDATE` column
  lists of `instance_security_policy` (:49) and `resource_server_checker`
  (:56), and the tests that pin those lists (slice 1);
- design :808 (the amendment) and §7.2 (:660, the deployment
  configuration that is read-only online gains the policy);
- public-api :449 (the read-only member), a row for
  `/admin/v1/signature-algorithms` and API-156 (if W2); no `warnings`
  member and no new error code, so `docs/contracts/errors-retry.md` and
  the planned `_wire/admin_http.v1.json` are unchanged (section 4,
  section 5); `_wire/errors.v1.json` changes in slice 0 only in the
  `applies_when` and `notes` text of `invalid_request` (the algorithm name
  clause and the set-difference caveat), not in a code or a status;
- `service/src/persistence/registry/event_actions.rs` (five actions);
- `service/src/admin_http/error.rs`: `from_source_write` and
  `from_approval`'s exhaustive match for the new `SourceWriteError`
  variant; the local socket's v1 wire, its parser and fixture: unchanged
  (section 4);
- `service/migrations/0004_trust_binding_grant.sql`:214-216, the comment
  "the value set is open (OQ-TP-3), so only non-empty names are checked"
  (slice 0);
- `README.md` "Instance security policy at start" (:301-349) and the
  variable table; `service/src/jwk/mod.rs` "Follow-ups" (:266-267, the
  allowed set's source);
- the [mirror proposal](mirror-revision-rule.md)'s column table (section
  2) and O3 (the name and the order);
- `docs/testing/conformance-layout.md` section 2 and the registry (test
  session).

## Not verified

- Nothing was built or run but the docs check.
- The content, number and date of the advisory the user cited: not read,
  not researched.
- Which signature schemes `rustls`' `ring` default provider verifies for
  the audit sink, and what `sqlx`'s `tls-rustls` accepts; which RSA sizes
  `rustls` accepts for the sink's client key and its peers' certificates.
- "Where the RSA size is observable today" (section 1): read in the code
  at `06eaed0`, not exercised.
- That no golden transcript changes under `p256 = flagged`: from reading
  the journeys, not run.
- Which tests pin the policy row's columns or the trigger's arguments:
  found by searching for the column names, not read in full.
- The cost of reading the latest `change_algorithms` event inside the
  mirror's transaction: when this proposal was written, the
  `(tenant_id, sequence)` index of `0002` and the runtime role's
  `SELECT` on `audit_event` (`runtime_privileges.sql`) were read, the
  query plan was not. Since the startup hardening (#295), `0002` has a
  partial index for this lookup,
  `audit_event_instance_action_object_id_sequence_idx`, and the test
  `the_latest_change_algorithms_lookup_reads_the_instance_event_index`
  (`service/tests/policy_mirror.rs`) pins the plan.
- Which TLS alert the S7b acceptor (S6 folded into it) would send (answered in the S7 note's 7.2), and which key agreement
  groups the `ring` default offers: not built, not checked.
- The sizes in section 7: estimates from the size of comparable modules.

## Open questions

Added 2026-12-11 for the recovery key's rulings, updated 2026-12-12; the
questions of [Questions](#questions) not listed here are unchanged.

- **U7, what remains** (above): the pair's encoding (the lead's). The
  versioned challenge format is confirmed (the owner, 2026-12-12).
  Whether the recovery key comes under this policy is
  decided: it stays exempt (the owner, 2026-12-12, relayed by the lead;
  question 4 of [the crypto-agility spike](crypto-agility.md#questions)).
- **Randomized signing** of the recovery pair: decided (the owner,
  2026-12-12, relayed by the lead): accepted, with the OS random source
  ([format note](recovery-key-signature-format.md#randomized-signing-decided-2026-12-12)).
- **Crypto agility questions 1 and 2. Decided** (the owner, 2026-12-12,
  relayed by the lead): slice 4 is promoted to release scope (built for
  operator credentials, its other parts pending, section 7), and a key
  added later starts `allowed`; question 3 was decided earlier
  ("blocking is at combo level", the owner, 2026-12-11).
- **The exact policy key name for the hybrid** (`mldsa87+p384` is a
  working name) and **the P-384 public-key encoding** (the raw point is
  only recommended): [format note](recovery-key-signature-format.md#open-questions).
