# Proposal: the recovery key's signature format after Ed25519 (T13.11)

Status: design note for the lead, 2026-12-11; revised the same day for
the owner's rulings on the scheme and the crypto provider, and again on
2026-12-12 for the owner's rulings of that day (randomized signing, the
v2 format, "the first release" and the alpha migration; below). Docs
only: no code, no migration, no dependency, no contract and no test
registry change. It answers the lead's brief of 2026-12-11 for the T13.11
release gate and leaves every open decision in
[Decisions needed](#decisions-needed) and [Open questions](#open-questions).
Line numbers refer to `main` at `9cf82ea` unless another commit is
named. Labels, as in
[the signature algorithm policy](signature-algorithm-policy.md):
**(pick)** a choice made here that no source fixes; **(inferred)** a
reading of the sources that no text states; **(to verify)** a claim not
checked in this repository (every claim about a standard's numbers or a
draft is one: no web access was used to write this note). Crate facts
about `aws-lc-rs` are cited from the aws-lc-rs migration plan
(`docs/proposals/aws-lc-rs-migration-plan.md`, PR #318, not on `main`
when this revision was written, so not linked; "the migration plan"
below), which read them in the local Cargo registry cache and a probe
build; this note re-checked none of them.

## Who decided what

- **The owner's rulings of 2026-12-12** (relayed by the lead), which this
  revision records (text it changed is marked **(revised 2026-12-12)**):
  - **Randomized signing is accepted** for the recovery pair's signer,
    with the OS random source (option (i) of
    [Randomized signing](#randomized-signing-decided-2026-12-12)): the
    operator crate's "no random source" rule no longer holds for the
    recovery signer. Verification stays deterministic.
  - **The v2 signed-message format is confirmed** (section 4; decision
    8): the versioned challenge `C` with its eleven-member plan and
    `M = "skyoauth.recovery_challenge.v2\n" || C`, which both halves of
    the pair sign.
  - **"The first release"** of T13.11 is the first release that is not
    an alpha (decision 5). Alpha releases keep the Ed25519 recovery key,
    accepted for the alpha.
  - **The alpha migration is restoration-based** (section 8; decision
    4): an existing alpha deployment moves its recovery key by an
    operator restoration, the break-glass transaction, which revokes the
    operator credentials and enrolls a replacement `security_admin`
    (T13.5), not by an in-place rotation. Under the owner's standing
    rule (upgrades only across tagged public releases; pre-beta
    migrations may be amended in place), the guarantee that the enrolled
    key and operator state survive holds for upgrades between tagged
    releases, which always use a forward migration; an untagged alpha
    database may be amended in place and is recreated, with no guarantee
    (sections 5 and 8).
  - **The recovery key stays exempt** from the signature algorithm
    policy before and after the move (already decided on 2026-12-12,
    crypto agility question 4; decision 3; unchanged).
- **The owner's rulings of 2026-12-11** (relayed by the lead), which the
  2026-12-11 revision records:
  - **The scheme:** the recovery key moves off Ed25519 to a "hybrid
    ML-DSA-87 + ECDSA P-384 (CNSA 2.0 aligned)". It is a **release
    gate** (T13.11), not a milestone gate; Ed25519 stays acceptable for
    the alpha. ML-KEM does not apply. This replaces the recommendation
    of this note's first version, the hybrid Ed25519 + ML-DSA-65
    ([Superseded](#superseded-2026-12-11)).
  - **The provider:** "option A: one crypto provider, aws-lc-rs, the
    most tested implementation for the latest releases", for TLS and for
    the recovery pair. The migration is planned in the migration plan;
    `aws-lc-rs` is not a dependency today (`Cargo.lock` has `ring` only,
    the plan's section 1).
- **User rulings of 2026-12-11 it keeps** (the user, 2026-12-11, relayed
  by the lead): the recovery key moves from Ed25519 to ML-DSA or a hybrid
  of Ed25519 and ML-DSA; SLH-DSA is also allowed. Its scheme part is
  replaced by the owner's ruling above, whose classical half, P-384, is
  outside "a hybrid of Ed25519 and ML-DSA" (inferred: the later ruling
  governs; the lead confirms the reading). The release gate, its
  not being a milestone gate, Ed25519 for alpha releases and ML-KEM not
  applying (a key encapsulation mechanism, not a signature; the lead's
  correction, which the user agreed) are the same in both. The migration
  path, the per-use rotation (every break-glass transaction enrolls a
  replacement recovery key), is a lead proposal, accepted with the
  2026-12-11 release-gate ruling; it was not separately ruled then, and
  the owner's 2026-12-12 ruling makes the alpha move an operator
  restoration (above; section 8). Recorded in
  [tasks T13.11 and §8](../skyoauth-tasks.md#t13--independent-operator-authority-provisioning-and-recovery)
  and [threat model TM-15](../threat-model.md#tm-15--operator-recovery).
- **Randomized signing: decided** (the owner, 2026-12-12, above).
  `aws-lc-rs` signs both halves with a random nonce (the migration plan,
  3(a) and 3(b)); the owner accepted that
  ([Randomized signing](#randomized-signing-decided-2026-12-12)).
- **Platforms:** macOS and Windows support is deferred for the first
  release (PR #316, `docs/proposals/linux-only-first-release.md`, not on
  `main` when this was written). This revision adds no per-platform
  text and leaves the platform cells of section 6 to that PR.
- **Earlier user rulings it keeps:** the first alpha release accepts
  Ed25519 and the recovery key is exempt from the algorithm policy (U1,
  the user, 2026-12-04; [policy](signature-algorithm-policy.md#questions),
  U1 and U7); the library verifies inside `restore_operator`, the format
  of `M` with a closed plan and the workstation's re-encode check, and
  weak-key refusal at verify and enrollment (the user, 2026-11-24;
  [recovery-verified-response](recovery-verified-response.md), "Rulings
  and open questions"); `ed25519-dalek` 3.0.0 (same, ruling 1; after the
  move it serves the alpha Ed25519 key and the migration's verify-only
  path, section 8, inferred from the provider ruling); one
  recovery key, rotated after every use, no online replacement (OQ-TM-8,
  OQ-TM-15; [design §7.2](../skyoauth-design.md#72-independent-operator-roles-provisioning-and-recovery));
  the pre-beta in-place migration exception (the user, 2026-11-23;
  `service/migrations/README.md`:30-37).
- **Lead picks it touches:** the raw 32-byte key encoding (lead pick,
  2026-11-21, provisional; identity-registry IR-058, :701-703); the closed
  eight-member plan and the `M` prefix (provisional lead picks,
  2026-11-24; `recovery.rs`:59-81, :143-160), which the user accepted as
  implementation choices "that ordinary review can change"
  ([recovery-verified-response](recovery-verified-response.md), Status),
  while the same document lists "the format of `M`, with a closed plan"
  among the user's rulings. Section 4 changes both, so this note reads
  the change as needing the user's confirmation (inferred). **Confirmed**
  (revised 2026-12-12): the owner confirmed the v2 format on 2026-12-12
  (above; decision 8).
- **The lead's brief** (2026-12-11): a hybrid carries two signatures and
  both must verify. Everything else below is proposed here and labelled.
  Text that the 2026-12-11 revision changed is marked **(revised
  2026-12-11)**, text the 2026-12-12 revision changed **(revised
  2026-12-12)**; the first version's recommendations that the owner's
  rulings replaced are kept in [Superseded](#superseded-2026-12-11).

## 1. What is fixed to Ed25519 today

| Place | What | Citation |
| --- | --- | --- |
| ADR-013 item 7 | "Ed25519 via `ed25519-dalek`" for the recovery check | `docs/adr/ADR-013-operator-trust-provisioning.md`:72-76 |
| Key length | `RECOVERY_PUBLIC_KEY_LENGTH = 32` (service), the same constant in `operator/` | `service/src/persistence/registry/bootstrap.rs`:268; `operator/src/recovery/mod.rs`:92 |
| Key checks | `recovery_key`: 32 bytes, decodes, canonical re-encoding, not of small order | `recovery.rs`:1467-1480; `operator/src/recovery/key.rs`:1-84 |
| Shared with identities | `check_accepted_key` checks an Ed25519 mTLS key with `recovery_key` | `service/src/identity.rs`:591-596 |
| Verify | `verify_signature`: 64 bytes, then `verify_strict` | `recovery.rs`:1485-1496 |
| The response | `SignedRecoveryResponse::signature`, "64 bytes; any other length is `BadSignature`" | `recovery.rs`:1037-1046 |
| What is signed | `M = "skyoauth.recovery_challenge.v1\n" \|\| C`, Ed25519 pure (RFC 8032) | `recovery.rs`:59-81, `CHALLENGE_PREFIX` :619; `operator/src/recovery/mod.rs`:100 |
| The plan | exactly eight members, `new_recovery_public_key` as 64 lowercase hex digits | `recovery.rs`:143-160, `PLAN_MEMBERS` :1534-1544, `plan_key` :1580-1590 |
| The signer | `RecoverySigner::sign` returns `[u8; SIGNATURE_LENGTH]`, 64 | `operator/src/recovery/sign.rs`:77-83; `mod.rs`:96 |
| The seed file | 32-byte Ed25519 seed as 64 hex digits; a file over 128 bytes refused | `operator/src/bin/skyoauth-operator/seed_file.rs`:1-4, :71, :76 |
| The response artifact | `{"operation_id":"…","signature":"…"}`, hex | `operator/src/bin/skyoauth-operator/artifact.rs`:8-11 |
| CLI length checks | `preview` and `restore` refuse a signature that is not 64 bytes | `cmd_preview.rs`:8, `cmd_restore.rs`:8 |
| Storage | `recovery_state.recovery_public_key bytea`, 1 to 8192 bytes, "room for a post-quantum key"; **no algorithm column** | `service/migrations/0005_operator.sql`:208-213 |
| Policy | the recovery key exempt; a start WARN when `ed25519` is not `allowed` | `service/src/algorithm_policy.rs`:389-391; `service/src/main.rs`:603-607 |
| Fixtures | `key.v1.json`, `challenge.v1.json`, `signature.v1.json`, `recovery.test-key.json` | `tests/conformance/fixtures/_recovery/` |

## 2. The scheme: ML-DSA-87 + ECDSA P-384 (revised 2026-12-11)

The owner ruled the scheme (a "hybrid ML-DSA-87 + ECDSA P-384 (CNSA 2.0
aligned)") and the provider (`aws-lc-rs`); the first version's three
candidates and its recommendation are in
[Superseded](#superseded-2026-12-11). A pair signature is valid only if
**both** halves verify (the lead's brief), so a forger must forge
ML-DSA-87 and ECDSA P-384 over the same `M` (section 3) (inferred: the
pair holds while either half holds).

### Sizes

ML-DSA-87 and P-384 as the migration plan's probe on `aws-lc-rs` 1.19.0
measured them (its 3(a) and 3(b)); the ML-DSA-87 figures also match
FIPS 204's table as this note's first version gave it **(to verify
against the published standard)**. The SPKI length is computed here
from the RFC 5480 layout, not measured **(to verify)**.

| Part | Public key (bytes) | Signature (bytes) | As hex (key / signature) |
| --- | --- | --- | --- |
| Ed25519 (today, alpha) | 32 | 64 | 64 / 128 |
| ML-DSA-87 (pure, empty context) | 2592 | 4627 | 5184 / 9254 |
| ECDSA P-384 with SHA-384, fixed `r \|\| s` | 97 as the raw uncompressed point (`04`, then the two 48-byte coordinates); 120 as DER SPKI | 96 | 194 / 192 (raw point) |
| The pair, concatenated (section 3) | 2689 | 4723 | 5378 / 9446 |

### What the provider gives (the migration plan, not re-checked)

- **ML-DSA-87** is outside `aws-lc-rs`'s `unstable` feature from 1.18.0:
  `aws_lc_rs::signature` exports `PqdsaKeyPair`, `ML_DSA_87` and
  `ML_DSA_87_SIGNING` with no feature gate; a key from a 32-byte seed
  (`PqdsaKeyPair::from_seed`), the same seed giving the same public key;
  verify with `UnparsedPublicKey::new(&ML_DSA_87, …)`. Pure ML-DSA with
  an empty context, no HashML-DSA, no external mu, by the crate's docs
  (plan 3(a)). Still to verify there: the crate's stability promise in
  its own words, the version PR 3 pins and known-answer tests.
- **ECDSA P-384** with `ECDSA_P384_SHA384_FIXED` and
  `ECDSA_P384_SHA384_FIXED_SIGNING`: a 97-byte public key starting `04`,
  a 96-byte `r || s` signature, verify through
  `UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point)` with the raw
  point (plan 3(b)). Keys from given bytes:
  `from_private_key_and_public_key` and `from_private_key_der` exist, not
  exercised. Still to verify there: rejection of a point off the curve
  and of the point at infinity at `UnparsedPublicKey`, and the `r`, `s`
  range checks.
- **Signing is randomized for both** in `aws-lc-rs` 1.19.0: two
  signatures of the same message by the same key differed, and no
  deterministic call (no RFC 6979 call for ECDSA) was found in its
  sources (plan 3(a), 3(b)). Accepted (the owner, 2026-12-12; revised
  2026-12-12): the recovery pair is signed this way, with the OS random
  source ([Randomized signing](#randomized-signing-decided-2026-12-12)).

### Fit with today's bounds

Every bound of section 4 holds for the pair (section 4's table). The
SLH-DSA `f` sets, which did not fit, are out of scope with the ruling.

## 3. How the pair carries and verifies two signatures (revised 2026-12-11)

- **Algorithm name** (pick): `mldsa87+p384`, one name for the pair, used
  as the algorithm member of `C` (section 4), the stored algorithm
  (section 5) and the seed file (section 5a). It is meant to be the same
  text as the pair's key in the policy vocabulary
  ([crypto agility](crypto-agility.md), section 3, "Hybrids"), so the
  exact text is defined once, there (an [open question](#open-questions)).
  The alpha key keeps `ed25519`.
- **Encoding** (pick; revised: the first version put the classical half
  first): fixed-length concatenation, ML-DSA-87 first, in the order of
  the name. Public key `pk = pk_mldsa87 (2592) || pk_p384 (97)`;
  signature `sig = sig_mldsa87 (4627) || sig_p384 (96)`. **No length
  prefix** (kept): each length is fixed by the stored algorithm, so the
  split is unambiguous, and a prefix would be a second statement of a
  length that must equal the fixed one anyway, one more thing to check
  and to get wrong. This is why the P-384 half uses the **fixed** `r || s`
  form and not the ASN.1 DER `ECDSA-Sig-Value`, whose length varies with
  the integers and would need a prefix and a DER parser (pick). The IETF
  composite-signature drafts for ML-DSA with ECDSA define another
  encoding and a pre-hash **(to verify: the drafts' status, their
  encoding, whether they cover this pair and whether any hardware signer
  implements them)**; this format is private to SkyOAuth (the service and
  `skyoauth-operator` only), so matching them buys nothing until a
  hardware recovery signer (T13.7, S9c) needs it.
- **The P-384 public key: raw point or SPKI** (recommendation, pick):

  | | Raw uncompressed point (recommended) | DER SPKI (RFC 5480, `id-ecPublicKey`, `secp384r1`) |
  | --- | --- | --- |
  | Size | 97 bytes | 120 bytes (computed, to verify) |
  | Canonical form | one: `04`, then `x` and `y` of 48 bytes each; compressed (`02`, `03`), hybrid (`06`, `07`) and the `00` encoding of the point at infinity are refused by the first byte; a coordinate at or above the prime by the key check | one, only with the strict DER and fixed-prefix checks `identity.rs` already applies to P-256, which then reduce it to a fixed 23-byte prefix and the same 97 bytes |
  | Parser surface | a length, a byte, two fixed slices | a DER parser (the service has one, `check_spki`; the operator has none: it hashes SPKI bytes without parsing them, `operator/src/identity.rs`:7-14) |
  | Provider input | what `UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point)` takes (the migration plan, 3(b)) | needs the prefix stripped first (pick: no SPKI call was read in the plan) |
  | The ML-DSA half and the pair | a raw byte string too (2592 bytes); the pair stays one concatenation | no SPKI form for the pair in this repository; ML-DSA SPKI and composite OIDs are in IETF documents **(to verify)** |
  | Consistency in this repository | the recovery key is raw today (32 bytes, the raw-encoding lead pick, IR-058) and the plan carries it as hex; the JWK checks take raw coordinates (`service/src/jwk/point.rs`, which already covers P-384) | the mTLS identities (Ed25519, P-256) are DER SPKI, because the identity is the SHA-256 of the SPKI (design §14, `identity.rs`); the recovery key has no such identity |

  Recommended: **the raw 97-byte uncompressed point**. It is the smaller
  form, has one encoding with no parser, is what the provider takes, and
  keeps the recovery key a raw byte string as it is today; SPKI's one
  advantage, a self-describing algorithm, is given by the stored
  algorithm (section 5) and `C`'s algorithm members (section 4) instead.
  Only recommended: the lead confirms it
  ([Decisions needed](#decisions-needed), item 7).
- **What each half signs:** the same `M` (section 4). ML-DSA-87 pure (not
  HashML-DSA), with an empty context string (kept pick: the prefix of `M`
  already separates domains; the provider's API as read offers only the
  empty context, plan 3(a)). ECDSA P-384 hashes `M` with **SHA-384**, the
  hash `ECDSA_P384_SHA384_FIXED` names; what CNSA 2.0 itself requires of
  the classical half is not checked here **(to verify)**. `M` is at most
  64 KiB (`MAX_CHALLENGE_BYTES`, `operator/src/recovery/mod.rs`:127), so
  no pre-hash is needed for ML-DSA.
- **Cross-component binding** (pick; revised: the member naming the
  signing key is new): both halves sign the **same** `M`, and `M` names
  the pair's algorithm (`recovery_key_algorithm`), **both public keys of
  the signing pair** (`recovery_public_key`, the concatenation above) and
  both public keys of the new pair (`new_recovery_public_key`) (section
  4). So a half cut out of a pair signature is a signature over a
  message that names the pair: no verifier that reads its algorithm from
  the stored state (below) accepts it as a standalone signature; and a
  half taken from a signature by another pair that shares one component
  key signed an `M` naming that other pair, not the `M` the restore
  rebuilds from the stored row (section 4, "The restore"), so it does
  not verify there (inferred from the construction, not from a proof).
- **Verification** (the lead's brief: both must verify; kept, for the
  pair): the service splits by the **stored** algorithm, never by
  anything the response says; it checks the ML-DSA-87 half and the P-384
  half with the provider's verify; any failure of either is
  `NotRestorableReason::BadSignature`, one reason, without saying which
  half failed (pick; no new reason, so the `not_restorable` wire code and
  `service/tests/redaction.rs` stay as they are). A stored Ed25519 key
  (an alpha key during the migration, section 8) is checked as today
  (`recovery_key`, then `verify_strict`). A stored pair whose P-384 half
  fails the key check below is `WeakKey`, as an Ed25519 key is now
  (pick).
- **Key checks at enrollment** (bootstrap, a plan's new key at issue and
  at restore): the ML-DSA-87 half by its exact length, 2592 bytes **(to
  verify: whether FIPS 204 defines any further public key validation;
  this note assumes any byte string of the right length decodes)**; the
  P-384 half by its length (97), its first byte (`04`), and each
  coordinate below the field prime and on the curve. The service already
  has that check for P-384 in `check_ec` (`service/src/jwk/point.rs`,
  hand-written; the curve has cofactor 1, so a point on it is in the
  prime-order group, and the point at infinity has no uncompressed form)
  (pick: reuse it); `aws-lc-rs`'s own refusal at `UnparsedPublicKey` is
  to verify (plan 3(b)). The operator has no such code and cannot depend
  on the service; it relies on the provider's parse when it checks a new
  key (to verify, the same item).
- **Signing** (revised 2026-12-12): randomized, in the provider as read
  (section 2), with the OS random source: accepted (the owner,
  2026-12-12; [Randomized signing](#randomized-signing-decided-2026-12-12)).
  Two signatures of the same `M` by the same pair differ; nothing relies
  on their equality: the service verifies and never compares signatures
  (inferred). **Verification stays deterministic**: the same stored key,
  `M` and signature verify, or fail, the same way every time. The first
  version's pick of deterministic signing is in
  [Superseded](#superseded-2026-12-11), superseded for good.

## 4. A versioned challenge and signature format

**Today's v1** stays byte for byte for Ed25519 challenges: the alpha
format and its fixtures do not change.

**v2** (pick; revised 2026-12-11: an eleventh member, and the pair's
name and sizes). **Confirmed** (the owner, 2026-12-12, relayed by the
lead; decision 8): the format below is the v2 signed message of the
recovery pair.

```text
C  = canonical JSON of {"actor_id", "expected_revision", "expires_at",
       "id", "kind": "operator_restoration", "plan", "tenant_id": null}
     with a plan of eleven members: the eight of v1, plus
       "recovery_key_algorithm"      the algorithm of the key that signs
                                     (the stored state's): "ed25519"
                                     or "mldsa87+p384",
       "recovery_public_key"         that key, lowercase hex of its
                                     encoding (new in this revision), and
       "new_recovery_key_algorithm"  the algorithm of the new key
M  = "skyoauth.recovery_challenge.v2\n" || C
sig = Sign(current recovery private key, M), in the encoding of
      "recovery_key_algorithm" (section 3 for the pair: both halves
      sign this same M)
```

- The prefix names the format version and separates the domain of `M`
  from every other signed message, as in v1 (kept); the algorithm
  members name the schemes, so the signer displays, and signs, which
  scheme it signs with and which it enrolls. Both are needed for the
  migration: the first v2 challenge of an alpha instance, an operator
  restoration's, is signed by an Ed25519 key and enrolls a pair
  (section 8).
- `recovery_public_key` (new): it makes `M` name both public keys of the
  signing pair (section 3, "Cross-component binding"), and lets the
  workstation check, before it signs, that the seed file it holds is the
  enrolled key's (pick). It is copied from the stored row at the issue,
  never from the caller. 64 digits for an Ed25519 key, 5378 for the pair.
- `request_digest` keeps its own prefix
  (`skyoauth.administrative_operation.v1\n`): the plan is free JSON to
  the digest envelope, so eleven members change nothing there (inferred).
- `new_recovery_public_key` stays one member, lowercase hex of the
  algorithm's encoding: 5378 digits for the pair (section 2). The
  workstation's bound on exact strings, 2048 bytes, covers
  `public_identity` and `trust_anchor_ref` only
  (`operator/src/recovery/challenge.rs`:43-45), so each key member needs
  its own bound per algorithm (pick: exactly the algorithm's length).
- **The eight-member closed plan** (`PLAN_MEMBERS`, `recovery.rs`
  :1534-1544; `operator/src/recovery/challenge.rs`) becomes eleven in v2.
  Alternative (not picked): keep eight and make the key text
  self-describing (`mldsa87+p384:<hex>`); it needs no new member but
  hides the signing key's algorithm, and the signing key, from `C`.
- **The restore** rebuilds `C` and `M` from the stored row
  (step 3, `recovery.rs`:204-220). A row issued as v1 before an upgrade (at most
  15 minutes old, `MAX_CHALLENGE_TTL`) is refused at the restore and
  re-issued (pick, the precedent of slice 1b's `NULL` algorithm,
  [policy](signature-algorithm-policy.md) section 5, "Challenges without
  the column"), so no v1 verify path survives the move.

**What the sizes do to the bounds** (revised 2026-12-11 for the pair;
every figure from section 2):

| Bound | Today | The pair | Fits |
| --- | --- | --- | --- |
| `recovery_state.recovery_public_key`, 1 to 8192 bytes (`0005`:211-213) | 32 | 2689 | yes |
| Request line, 64 KiB (`service/src/local_transport/connection.rs`:20; `operator/src/local/mod.rs`:212) | a 128-digit signature | 9446 digits | yes |
| `M`, at most 64 KiB (`MAX_CHALLENGE_BYTES`) | plan key 64 digits | two key members, up to 10756 digits | yes |
| Reply, 4 MiB (`operator/src/local/mod.rs`:225) | `M` in `issue_challenge`, the key in `status` | about 11 KB more | yes |
| Response artifact read, 64 KiB (`cmd_verify_response.rs`:16) | 128 digits | 9446 | yes |
| `administrative_operation.immutable_plan` | `jsonb` object, no size check (`0005`:283) | 11 members | yes |
| `request_digest`, `challenge_hash`, 32 to 64 bytes (`0005`:276-288) | SHA-256 | unchanged | yes |
| Seed file, at most 128 bytes, 64 hex digits (`seed_file.rs`:71, :76) | 32-byte seed | per section 5a | no for the recommended form: the cap moves (section 5a) |

## 5. Storage, the plan and the `key_algorithm` constraints

- **`recovery_state`** gains `recovery_key_algorithm text COLLATE "C"
  NOT NULL` with a canonical-text `CHECK` (pick, the shape slice 1b gave
  `key_algorithm`, `0005`:138-140), and its epoch trigger
  (`0005`:221-241) extended: the algorithm changes only with the key, so
  only with an epoch advance. Alternative (not picked): a one-byte
  algorithm tag in front of `recovery_public_key`; no column, but the key
  bytes stop being the key. **How the column arrives** (revised
  2026-12-12, the owner's standing rule, relayed by the lead: upgrades
  are supported only across tagged public releases; pre-beta migrations
  may be amended in place; `service/migrations/README.md`:14-37):
  - **Across tagged releases:** an upgrade from a tagged release always
    uses a **forward migration**, here a new file adding the column with
    `DEFAULT 'ed25519'`, never an in-place amendment of `0005`, so the
    SQLx checksum of every migration a tagged database applied stays
    stable. Only this path carries the restoration guarantee of section 8
    (the enrolled key and the operator state survive the upgrade).
  - **Untagged (pre-release) databases:** while no tagged release
    contains it, `0005` may be amended in place (as slice 1b did,
    README :452-460, :985-1000), and a database created from its earlier
    text is recreated, not migrated: no guarantee that its enrolled key
    or operator state survive.
- **The `key_algorithm` `CHECK`s are not touched.**
  `admin_credential_key_algorithm_check` (`0005`:138-140),
  `resource_server_checker_key_algorithm_check` (`0003`:157-159) and
  `administrative_operation_credential_key_algorithm_check`
  (`0005`:324-328) hold the mTLS identity algorithms of identity-registry
  §7.3 (`ed25519`, `p256`); the recovery key is another surface. The
  recovery algorithm's names should still come from the one vocabulary
  proposed in [crypto agility](crypto-agility.md) section 3, so that
  `ed25519` means one thing everywhere (pick).
- **`identity.rs`** stops calling `recovery_key` for an Ed25519 mTLS key
  (`identity.rs`:595): the Ed25519 point checks move to a function both
  use, and `recovery_key` dispatches on the recovery algorithm (pick).
- **The local socket**: `bootstrap` and `issue_challenge` carry a key and
  now its algorithm, and `status` reports both
  (`service/src/local_transport/mod.rs`:248-251, :325). Adding a member
  is a breaking wire change, so `*.v2.json` is added and v1 kept
  (`docs/testing/conformance-layout.md`:119; the policy proposal's
  reading, section 4). The response members (`operation_id`,
  `signature`) keep their shape; only the length check changes.
- **`restore_operator`** (`recovery.rs`): step 2 reads the algorithm with
  the key; step 3 rebuilds `M` in the row's version and verifies by the
  stored algorithm (section 3); step 5 checks the plan's new key and its
  algorithm as the issue does; step 8's rotation writes the new key and
  its algorithm. `preview_recovery_response` runs the same checks.
- **`skyoauth-operator`**: `RecoveryPublicKey`, `KeyError`, `SIGNATURE_LENGTH`
  and `RecoverySigner::sign`'s fixed array become per algorithm; the
  seed file names its algorithm, or a second file form is added
  (pick: one line `<algorithm>:<hex>`, so a seed is never read as the
  wrong scheme); `parse_challenge` accepts v1 and v2, shows the
  algorithm members before signing and checks `recovery_public_key`
  against the seed file's public key (section 4). The pair's seed file:
  section 5a (revised 2026-12-11). The pair's signer draws on the OS
  random source through the provider (revised 2026-12-12; randomized
  signing accepted, the owner, 2026-12-12): the crate's rule "No I/O,
  clock or random source is used" (`operator/src/recovery/mod.rs`:70;
  `operator/src/lib.rs`:40, at `c357af1`) gains that exception for the
  recovery signer, and the manifest comment that leaves out `rand_core`
  "since Ed25519 signing is deterministic" (`operator/Cargo.toml`:25)
  stays true of the alpha Ed25519 signer only. Both texts change with
  the implementation PR, not here.
- **The policy** (revised 2026-12-11): the recovery key stays exempt
  from the signature algorithm policy (U1; unchanged by the owner's
  rulings). The exemption WARN says the recovery key "stays Ed25519"
  (`main.rs`:603-607); after the move it names the stored algorithm. The
  vocabulary's `p384` key keeps naming ordinary keys only (keyset
  P-384, `ES384`; no identity accepts P-384): flagging or refusing it
  does not govern the P-384 half of the recovery pair, which is exempt,
  and which, if it ever came under the policy, would be governed by the
  pair's own key under the owner's "blocking is at combo level"
  ([crypto agility](crypto-agility.md), section 3). The recovery key does
  not come under the policy: ruled (the owner, 2026-12-12, relayed by
  the lead; crypto agility question 4; decision 3 below), before and
  after the move.

## 5a. The seed file for the pair (added 2026-12-11)

Today's file holds one 32-byte Ed25519 seed as 64 hex digits, at most
128 bytes (`seed_file.rs`:1-4, :71, :76). The pair needs a secret for
each half:

| | One seed per component (recommended) | One master seed and a labelled KDF |
| --- | --- | --- |
| ML-DSA-87 | its 32-byte seed, loaded by `PqdsaKeyPair::from_seed` (the migration plan, 3(a)) | 32 bytes derived from the master seed under a label such as `skyoauth.recovery_seed.v2.mldsa87`, then `from_seed` |
| ECDSA P-384 | its private key in a form the provider loads: the private scalar with its public point (`from_private_key_and_public_key`) or a DER private key (`from_private_key_der`); which one, and its exact length, **to verify** in the pinned version | a 48-byte scalar derived under a second label, reduced into the scalar range, and its public point computed: the plan names no call that takes a private scalar alone and computes the point (whether `from_private_key_der` does is **to verify**), so this may need hand-written reduction and point multiplication |
| Crypto code of our own | none: every step is a provider call | the KDF use, the reduction, possibly the point arithmetic: hand-written signing-key code, which the provider ruling's reason ("the most tested implementation") argues against (inferred) |
| Size in the file | larger than 128 bytes: the cap moves to fit the chosen P-384 form (pick) | one 32-byte seed, within today's cap |
| Separation | none gained: both secrets sit in one file anyway | the same |

Recommended (pick): **one seed per component, in one file**, as one line
`mldsa87+p384:<hex of the ML-DSA-87 seed>:<hex of the P-384 private
key>` (the `<algorithm>:<hex>` form of section 5, with one field per
half, in the pair's order). Reason: it keeps all key derivation inside
the provider, and a derived P-384 scalar would need code the provider
does not offer as read. The file's other rules (a regular file, owner
and mode 0600 on Unix, wiped on drop) stay; the cap moves to the
recommended line's length plus a newline, refusing a longer file as
today. If a later pinned version offers a P-384 key from a seed, the
master-seed form becomes cheap and can be reconsidered (to verify).

## 6. The crypto provider: `aws-lc-rs` (revised 2026-12-11)

**Decided** (the owner, 2026-12-11, relayed by the lead): "option A: one
crypto provider, aws-lc-rs, the most tested implementation for the
latest releases", for TLS and for the recovery pair. Both halves of the
pair come from `aws-lc-rs`; no second crate signs or verifies either
half. What that needs, in order (the migration plan, section 4): PR 1
switches TLS from `ring` to `aws-lc-rs`; this note's revision; PR 3 adds
`aws-lc-rs` as a direct dependency of `skyoauth-service` and
`skyoauth-operator` with the pair's code. `aws-lc-rs` is **not** a
dependency today: `Cargo.lock` has `ring` 0.17.14 as the only TLS crypto
provider and no `aws-lc-rs` package (the plan, section 1). The provider
facts this note uses are in section 2, each cited to the plan; what the
plan marks to verify stays to verify here. `ed25519-dalek` 3.0.0 stays
for the alpha Ed25519 key (the plan's D2, decided by the lead,
provisional: "one provider" means the TLS stack and the recovery pair).
Whether `aws-lc-rs`'s elliptic-curve code sits with the user's
2026-11-22 "no elliptic-curve crate" ruling (`service/src/jwk/point.rs`
:1-4) is the plan's D8, for the lead.

**Considered, not chosen:** RustCrypto's `ml-dsa` with `p384`, pure Rust
(no C toolchain), sharing the `signature` traits the lock already has
(to verify), but pre-1.0 with no published audit known (to verify),
two crates instead of one, and a provider apart from the TLS stack's.
The ruling's option A, one provider, excludes it.

The first version's candidate table follows, kept as history
(superseded 2026-12-11 by the ruling above; its rows are not updated).
At `9cf82ea`, `Cargo.lock` had `ed25519-dalek`
3.0.0, `curve25519-dalek` 5.0.0, `sha2` 0.11.3, `digest` 0.11.3,
`signature` 3.0.0 and `ring` 0.17.14, and no package for ML-DSA,
SLH-DSA, SHA-3 or Keccak (checked by name). The repository has no
`deny.toml`, `cargo-vet` configuration or `supply-chain/` directory
(checked). ML-DSA and SLH-DSA-SHAKE use SHAKE, so a pure-Rust choice
also brings SHA-3 code (`sha3` and `keccak`, or the crate's own)
**(to verify)**. **Every row is to verify**: name, maturity, audit,
license, language and standard status were not checked against the
registry, the repositories or any audit report.

| Crate | Scheme | Pure Rust | Maturity, audit | License | Standard | Note |
| --- | --- | --- | --- | --- | --- | --- |
| `ml-dsa` (RustCrypto) | ML-DSA-44/65/87 | yes (to verify) | pre-1.0, no published audit known (to verify) | Apache-2.0 or MIT (to verify) | implements FIPS 204; not CMVP-validated (to verify) | uses the `signature` traits the lock already has at 3.0.0, if its version matches (to verify); check RustSec for advisories (to verify) |
| `slh-dsa` (RustCrypto) | SLH-DSA | yes (to verify) | pre-1.0, no audit known (to verify) | Apache-2.0 or MIT (to verify) | FIPS 205 (to verify) | its `sha2` and `digest` versions must match 0.11 or they duplicate (to verify) |
| `fips204`, `fips205` (one author) | ML-DSA, SLH-DSA | yes, `no_std` (to verify) | pre-1.0, audit unknown (to verify) | Apache-2.0 or MIT (to verify) | claims FIPS 204/205 conformance by test vectors; not CMVP-validated (to verify) | |
| `libcrux-ml-dsa` | ML-DSA | yes (to verify) | parts formally verified, by the authors' account (to verify) | Apache-2.0 (to verify) | FIPS 204 (to verify) | its own SHA-3 (to verify) |
| `aws-lc-rs` | ML-DSA (and more) | no: C and assembly (AWS-LC) | widely used; a FIPS 140-3 validated module exists for some versions, whether ML-DSA is inside it unknown (to verify) | Apache-2.0 and ISC (to verify) | FIPS 204 (to verify) | a second C crypto library beside `ring`; `operator/` builds on Windows too (deferred: the first release is Linux only, tasks §8, "Platforms of the first release") |
| `pqcrypto-mldsa`, `oqs` | ML-DSA, SLH-DSA | no: C (PQClean, liboqs) | reference-code bindings (to verify) | MIT or Apache-2.0 (to verify) | FIPS 204/205 (to verify) | C toolchain on all three `native-3os` legs (Linux only in the first release, macOS and Windows deferred) |
| `ring` 0.17.14 (in the lock) | — | — | — | — | no ML-DSA or SLH-DSA (to verify) | |

Both `skyoauth-service` and `skyoauth-operator` need the crate (the
operator reimplements the formats and must not depend on the service,
`operator/Cargo.toml` comments; ADR-013 item 6). **No dependency is
added by this note.** The owner's ruling chose the crate; the dependency
change itself is its own PR, approved by the lead and checked by the
owner (the migration plan, its ruling 3 and PR 3), as the
`ed25519-dalek` choice
([recovery-verified-response](recovery-verified-response.md), ruling 1)
and the `rustls` edge of `operator/`
([operator-cli-remote](operator-cli-remote.md#open-questions), item 1)
went through review before.

## 7. Tests the implementation would need (a list, not a registration)

Revised 2026-12-11 for the pair, and 2026-12-12 for randomized signing.
Known answers for ML-DSA-87 (the standard's verification vectors,
**to verify** which; its signing vectors need a deterministic mode the
provider does not expose as read, so they are not used:
[Randomized signing](#randomized-signing-decided-2026-12-12)) and for
ECDSA P-384 (verify only, the same reason); a pinned v2 `C` and `M`, and
a pinned verify-only signature over that `M`, in `_recovery/*.v2.json`,
with v1 kept; a pair signature with either half flipped, cut off, swapped with
the other pair's half or zeroed refused as `BadSignature`; a half
presented alone; a wrong length for each algorithm; a P-384 half that is
compressed, off the curve, with a coordinate at or above the prime, or
the `00` point, refused at enrollment; a `recovery_public_key` that does
not match the seed file refused by the workstation; a v1 row refused
after the move; the migration journey from a tagged alpha's database,
brought forward by the forward migration of section 5 (section 8: an
Ed25519 key signs a
v2 operator restoration challenge that enrolls a pair, the operator
credentials are revoked and a replacement `security_admin` enrolled;
the next challenge needs the pair); weak Ed25519 keys still refused at
enrollment and verify; the bounds of section 4 at their edges; the CLI's
seed file forms (section 5a). Signing is randomized (accepted, the
owner, 2026-12-12), so the pair's sign tests are sign-then-verify, not
byte equality, and the fixtures pin verify-only vectors (a fixed key,
`M` and signature that must verify); two signatures of one `M` differing
is expected, not a failure. The alpha Ed25519 signer stays deterministic
and keeps its byte-exact v1 fixtures. Conformance rows A32 and A64 are the
affected ones; registering cases is the test session's.

## 8. The migration path (revised 2026-12-11; revised 2026-12-12)

**Decided** (the owner, 2026-12-12, relayed by the lead): the move of an
existing alpha deployment is **restoration-based**. Its recovery key
moves by an operator restoration, the break-glass transaction, which
revokes the operator credentials and enrolls a replacement
`security_admin` (T13.5), not by an in-place rotation: the new key is
enrolled by the replacement of the recovery key that every break-glass
transaction makes (the per-use rotation T13.5 already requires; the lead
proposal accepted with the 2026-12-11 release-gate ruling), inside that
restoration, and by no transaction that rotates the key alone. "The
first release" is the first
release that is not an alpha (the owner, 2026-12-12).

**Which deployments it covers** (revised 2026-12-12, the owner's
standing rule, relayed by the lead: upgrades only across tagged public
releases; pre-beta migrations may be amended in place): the restoration
guarantee, that the enrolled Ed25519 key and the operator state survive
the upgrade so the restoration can be signed and applied, holds only for
an upgrade from a **tagged** release. Such an upgrade always runs a
forward migration (section 5), never an in-place amendment, so the SQLx
checksums stay stable. An **untagged** alpha database may have had its
migrations amended in place; it is recreated, and the new instance
bootstraps with a pair (step 3): no guarantee, nothing to restore from.

Adapted to the pair:

1. **Alpha instances** bootstrap and rotate Ed25519 keys as today
   (Ed25519 stays acceptable for the alpha, accepted by the owner).
2. **The release binary** issues v2 challenges only (section 4). On an
   instance upgraded from a tagged release whose stored key is Ed25519
   (the forward migration of section 5 has set its
   `recovery_key_algorithm` to `ed25519`), the move is the next operator
   restoration: its challenge has `recovery_key_algorithm` `ed25519`,
   `recovery_public_key` the enrolled Ed25519 key,
   `new_recovery_key_algorithm` `mldsa87+p384` and
   `new_recovery_public_key` the new pair's 2689 bytes as hex. The
   workstation signs it with the Ed25519 seed file; the service verifies
   it with today's Ed25519 checks (verify-only: the release enrolls no
   new Ed25519 key, pick) and, in the same transaction, revokes every
   operator credential, enrolls the replacement `security_admin`,
   enrolls the pair and retires the Ed25519 key (OQ-TM-8). Every later
   challenge is signed by the pair.
3. **A fresh release instance**, a recreated untagged alpha database
   included, enrolls a pair at bootstrap; it never holds an Ed25519
   recovery key (pick).
4. **Cost** (decided, the owner, 2026-12-12): the move revokes every
   operator credential and enrolls a replacement `security_admin`
   (T13.5; decision 4).
5. **Until it commits** the enrolled Ed25519 key is trusted, so the move
   must happen before Ed25519 forgery is practical (TM-15).
6. **Rollback** (revised 2026-12-12): a binary-only rollback, the
   previous binary on the same database, ends when the release's forward
   migration (section 5) is applied, not when the first pair is
   enrolled. The previous binary's start check refuses a database with a
   migration it does not embed (`check_schema`,
   `service/src/persistence/start_checks.rs`:141-189, an applied version
   unknown to the binary at :174), even while the stored key is still
   Ed25519. After that point the rollback is a restore of the database
   from a backup taken before the migration, with the previous binary
   (TM-15's old-backup residual applies), or a forward fix; once a pair
   is enrolled, a binary without the pair's code cannot verify it, and a
   restore from such a backup brings back the retired Ed25519 key, so
   the rollback is a forward fix (the migration plan, PR 3; inferred).
   Before the migration is applied, reverting the code is enough.
7. **When the Ed25519 verify-only path ends** is open (decision 10).
   The release keeps it for upgrades from a tagged alpha: the
   restoration that moves that key is signed by it.

## Randomized signing (decided 2026-12-12)

**Decided** (the owner, 2026-12-12, relayed by the lead): randomized
signing is accepted for the recovery pair's signer, with the OS random
source, option (i) below. `aws-lc-rs` 1.19.0 signed the same message
twice with different ML-DSA-87 signatures and different ECDSA P-384
signatures, and no deterministic call was found in its sources (the
migration plan, 3(a), 3(b); its "Decisions needed" states the same
options). This note's first version picked deterministic signing
(section 3, now in [Superseded](#superseded-2026-12-11)); that pick is
reversed for good.

- **(i) Randomized or hedged signing with the OS random source** for
  the recovery pair (chosen; that AWS-LC seeds from the OS is to verify,
  as the migration plan says). What it means:
  - the operator crate's rule "No I/O, clock or random source is used"
    (`operator/src/recovery/mod.rs`:70; the crate-level statement,
    `operator/src/lib.rs`:40, at `c357af1`) gets an exception for the
    recovery signer (section 5);
  - the operator manifest's comment that leaves out `rand_core` "since
    Ed25519 signing is deterministic" (`operator/Cargo.toml`:25) no
    longer describes the pair's signer (it stays true of the alpha
    Ed25519 signer);
  - fixtures check verify only: the `_recovery` fixtures for the pair
    hold verify-only vectors (a fixed key, `M` and signature that must
    verify), and its sign tests are sign-then-verify, not byte equality
    (section 7);
  - verification is unchanged and deterministic: the service verifies
    each half over `M` with the stored key and never compares signature
    bytes (section 3);
  - the first version's choice of deterministic signing (now in
    [Superseded](#superseded-2026-12-11)) is reversed for good.
- **(ii) A deterministic variant**, if a crate version exposes one: not
  chosen. None in 1.19.0's API as read for ML-DSA or ECDSA (**to
  verify** in the version PR 3 pins). Kept for the record.
- **(iii) Other**, for example a second crate for a deterministic half
  (against the owner's one-provider ruling) or deriving the ECDSA nonce
  in our own code (hand-written signing code): not chosen, not
  advisable.

## Decisions needed

Revised 2026-12-11 and 2026-12-12. For the user or the owner (each
widens or changes a user ruling or the trust surface):

1. **The scheme. Decided** (the owner, 2026-12-11, relayed by the lead):
   "hybrid ML-DSA-87 + ECDSA P-384 (CNSA 2.0 aligned)". ADR-013 item 7
   ("Ed25519 via `ed25519-dalek`") carries a dated amendment line; the
   user's 2026-11-24 rulings on the recovery check (verify inside
   `restore_operator`, the format of `M`, weak-key refusal) stay, and
   their application to the pair is items 6 and 7 below.
2. **The crate. Decided** (the owner, 2026-12-11, relayed by the lead):
   "option A: one crypto provider, aws-lc-rs". The dependency PRs still
   need the lead's approval and the owner's check (the migration plan).
3. **The recovery key under the policy** after the move. **Decided**
   (the owner, 2026-12-12, relayed by the lead; also
   [crypto agility](crypto-agility.md) question 4): it stays exempt,
   before and after the move. The
   alternative, giving the recovery algorithm a policy key (under the
   owner's "blocking is at combo level" the pair's own key, not `p384`),
   is not taken: refusing the algorithm of the *current* recovery key would
   leave no way to restore (no online path, OQ-TM-15), and such a key would
   need a nothing-usable rule.
4. **The migration. Decided** (the owner, 2026-12-12, relayed by the
   lead): restoration-based. An existing alpha deployment moves its
   recovery key by an operator restoration, the break-glass transaction,
   which revokes every operator credential and enrolls a replacement
   `security_admin` (T13.5), not by an in-place rotation (section 8).
   The guarantee that the enrolled key and operator state survive to be
   restored holds for upgrades between tagged releases, which always use
   a forward migration; an untagged alpha database may be amended in
   place and is recreated, with no guarantee (the owner's standing rule;
   sections 5 and 8).
   This supersedes the option this item weighed before, a rotation-only
   signed transaction that would have avoided the revocation (a scope
   change: design §7.2 permits only restoration and the provider switch
   or rollback); it is not proposed any more.
5. **"The first release". Decided** (the owner, 2026-12-12, relayed by
   the lead): the first release that is not an alpha; a beta, if one
   comes first, counts (inferred from "not an alpha"). Alpha releases
   keep the Ed25519 recovery key, accepted for the alpha.
6. **Randomized signing. Decided** (the owner, 2026-12-12, relayed by
   the lead): accepted, with the OS random source
   ([Randomized signing](#randomized-signing-decided-2026-12-12)).

For the lead:

7. The pair's encoding (fixed concatenation, ML-DSA-87 first; the P-384
   key as the raw 97-byte point, recommended over SPKI; the fixed
   `r || s` signature; SHA-384), pure ML-DSA with an empty context, and
   one `BadSignature` reason for either half.
8. v2 with an eleven-member plan (two algorithm members and
   `recovery_public_key`) over a self-describing key text; v1 rows
   refused after the move. The user listed the format of `M` among the
   2026-11-24 rulings, so the lead's choice went for confirmation
   (inferred, "Who decided what"). **Confirmed** (the owner, 2026-12-12,
   relayed by the lead): the v2 signed-message format of section 4.
9. `recovery_state.recovery_key_algorithm` as a column with a `CHECK`.
   How it arrives follows the owner's standing rule (section 5): a
   forward migration with `DEFAULT 'ed25519'` once a tagged release
   precedes the move, an in-place amendment of `0005` only for untagged
   databases.
10. When the release's verification-only support for an Ed25519
    *current* key ends. The release keeps it, enrolling only the pair,
    for the restoration that moves a tagged alpha's key (section 8).
11. The seed file (section 5a): one seed per component in one
    `mldsa87+p384:<hex>:<hex>` line with a larger cap (recommended), or
    one master seed and a labelled KDF.
12. The algorithm name `mldsa87+p384`, defined once with the policy
    vocabulary's key for the pair ([crypto agility](crypto-agility.md)).

## Superseded (2026-12-11)

Kept as history. Each item below was this note's recommendation or pick
before the owner's rulings of 2026-12-11 replaced it; none of it is
proposed any more.

- **The scheme recommendation** (superseded by the owner's scheme
  ruling): "**the hybrid Ed25519 + ML-DSA-65**. It is the only candidate
  whose security does not rest on one young implementation alone: the
  ML-DSA crates in section 6 are unaudited as far as this note can say,
  and a verifier bug that accepts a forgery is backstopped by the Ed25519
  half, whose checks and crate the user already ruled." Alternatives it
  weighed: pure ML-DSA-65 or -87, or an SLH-DSA `s` set
  (SLH-DSA-128s, hash assumptions only, a 32-byte key, about 7.8 KB per
  signature).
- **The encoding** (superseded by section 3): Ed25519 first,
  `pk = pk_ed25519 (32) || pk_mldsa (1952)`, `sig = sig_ed25519 (64) ||
  sig_mldsa (3309)`; the self-describing alternative
  `hybrid-ed25519-mldsa65:<hex>`.
- **Deterministic signing** (pick; superseded for good by the owner's
  acceptance of randomized signing, 2026-12-12,
  [Randomized signing](#randomized-signing-decided-2026-12-12)): "for an
  offline workstation that signs once per break-glass, deterministic is
  proposed", to keep the operator's "no I/O, clock or random source".
- **The seed file** (pick; superseded by section 5a): "one 32-byte seed
  from which both halves derive by a fixed derivation (pick, to keep
  within the 128-byte cap; both halves sit in the same file anyway, so
  separate seeds add no separation) or two seeds with a larger cap".
- **The crate choice** (superseded by section 6): a decision for the
  user after the lead's review of the candidate table, which section 6
  keeps.
- **The candidates' sizes**, from the parameter tables of FIPS 204 and
  FIPS 205 as the first version gave them **(to verify against the
  published standards)**:

| Scheme | Public key (bytes) | Signature (bytes) | Signature as hex | NIST category |
| --- | --- | --- | --- | --- |
| Ed25519 (today) | 32 | 64 | 128 | classical |
| ML-DSA-44 | 1312 | 2420 | 4840 | 2 |
| ML-DSA-65 | 1952 | 3309 | 6618 | 3 |
| ML-DSA-87 | 2592 | 4627 | 9254 | 5 |
| Hybrid Ed25519 + ML-DSA-65 (concatenated) | 1984 | 3373 | 6746 | 3 and classical |
| Hybrid Ed25519 + ML-DSA-87 | 2624 | 4691 | 9382 | 5 and classical |
| SLH-DSA-128s (SHA2 or SHAKE) | 32 | 7856 | 15712 | 1 |
| SLH-DSA-128f | 32 | 17088 | 34176 | 1 |
| SLH-DSA-192s | 48 | 16224 | 32448 | 3 |
| SLH-DSA-192f | 48 | 35664 | 71328 | 3 |
| SLH-DSA-256s | 64 | 29792 | 59584 | 5 |
| SLH-DSA-256f | 64 | 49856 | 99712 | 5 |

## Not verified

- Every `aws-lc-rs` fact in sections 2, 3, 5a and 6: cited from the
  migration plan, which read the local registry cache and ran a probe;
  not re-checked here. The P-384 SPKI length (computed). The candidate
  table of section 6 and the superseded sizes (from the standards'
  tables as remembered, not re-read); FIPS 204's deterministic variant
  and public key validation; whether AWS-LC seeds its signing randomness
  from the OS; the status of the composite-signature drafts; what CNSA
  2.0 requires of the classical half.
- Nothing was built or run but the docs check.

## Open questions

- **Randomized signing** of the recovery pair: decided (the owner,
  2026-12-12): accepted, with the OS random source
  ([Randomized signing](#randomized-signing-decided-2026-12-12)).
- **The v2 format, "the first release" and the alpha migration**:
  decided (the owner, 2026-12-12): v2 confirmed (decision 8), the first
  non-alpha release (decision 5), restoration-based for upgrades between
  tagged releases (decision 4).
- **Crypto agility question 1**, promoting slice 4 (`blocked`) to
  release scope: decided (the owner, 2026-12-12, all default
  recommendations): promoted; the vocabulary and the `0002` `CHECK` carry
  `blocked` (done, merged), its enforcement is implementation pending
  ([crypto agility](crypto-agility.md#questions)).
- **Crypto agility question 2**, the introduction state of a key added
  after the first release (which the pair's key would be): decided (the
  owner, 2026-12-12): a new key starts `allowed`.
- **Crypto agility question 4**, the recovery key under the policy:
  decided (the owner, 2026-12-12): the recovery key is exempt from the
  policy (decision 3 above).
- **The P-384 public-key encoding**: the raw 97-byte point is only
  recommended (section 3); the lead confirms it (decision 7).
- **The exact policy key name for the pair**: `mldsa87+p384` is a
  working name, to define with the vocabulary (decision 12).
