# Proposal: the recovery key's signature format after Ed25519 (T13.11)

Status: design note for the lead, 2026-12-11. Docs only: no code, no
migration, no dependency, no contract and no test registry change. It
answers the lead's brief of 2026-12-11 for the T13.11 release gate and
leaves every decision in [Decisions needed](#decisions-needed). Line
numbers refer to `main` at `9cf82ea`. Labels, as in
[the signature algorithm policy](signature-algorithm-policy.md):
**(pick)** a choice made here that no source fixes; **(inferred)** a
reading of the sources that no text states; **(to verify)** a claim not
checked in this repository (every claim about a crate, a standard's
numbers or a draft is one: no web access was used to write this note).

## Who decided what

- **User rulings this note builds on** (the user, 2026-12-11, relayed by
  the lead): the recovery key moves from Ed25519 to ML-DSA or a hybrid of
  Ed25519 and ML-DSA; SLH-DSA is also allowed. It is a **release gate**:
  the first release cannot ship without it; it is not a milestone gate,
  and Ed25519 stays acceptable for alpha releases. ML-KEM does not apply
  (a key encapsulation mechanism, not a signature; the lead's correction,
  which the user agreed). The migration path, the per-use rotation (every
  break-glass transaction enrolls a replacement recovery key), is a lead
  proposal, accepted with the 2026-12-11 release-gate ruling; it was not
  separately ruled. Recorded in
  [tasks T13.11 and §8](../skyoauth-tasks.md#t13--independent-operator-authority-provisioning-and-recovery)
  and [threat model TM-15](../threat-model.md#tm-15--operator-recovery).
- **Earlier user rulings it keeps:** the first alpha release accepts
  Ed25519 and the recovery key is exempt from the algorithm policy (U1,
  the user, 2026-12-04; [policy](signature-algorithm-policy.md#questions),
  U1 and U7); the library verifies inside `restore_operator`, the format
  of `M` with a closed plan and the workstation's re-encode check, and
  weak-key refusal at verify and enrollment (the user, 2026-11-24;
  [recovery-verified-response](recovery-verified-response.md), "Rulings
  and open questions"); `ed25519-dalek` 3.0.0 (same, ruling 1); one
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
  the change as needing the user's confirmation (inferred).
- **The lead's brief** (2026-12-11): a hybrid carries two signatures and
  both must verify. Everything else below is proposed here and labelled.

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

## 2. The three candidates

### Sizes

From the parameter tables of FIPS 204 and FIPS 205 **(to verify against
the published standards)**; Ed25519 from RFC 8032 and this repository's
constants.

| Scheme | Public key (bytes) | Signature (bytes) | Signature as hex | NIST category |
| --- | --- | --- | --- | --- |
| Ed25519 (today) | 32 | 64 | 128 | classical |
| ML-DSA-44 | 1312 | 2420 | 4840 | 2 |
| ML-DSA-65 | 1952 | 3309 | 6618 | 3 |
| ML-DSA-87 | 2592 | 4627 | 9254 | 5 |
| Hybrid Ed25519 + ML-DSA-65 (concatenated, section 3) | 1984 | 3373 | 6746 | 3 and classical |
| Hybrid Ed25519 + ML-DSA-87 | 2624 | 4691 | 9382 | 5 and classical |
| SLH-DSA-128s (SHA2 or SHAKE) | 32 | 7856 | 15712 | 1 |
| SLH-DSA-128f | 32 | 17088 | 34176 | 1 |
| SLH-DSA-192s | 48 | 16224 | 32448 | 3 |
| SLH-DSA-192f | 48 | 35664 | 71328 | 3 |
| SLH-DSA-256s | 64 | 29792 | 59584 | 5 |
| SLH-DSA-256f | 64 | 49856 | 99712 | 5 |

### Trade-offs

| | Pure ML-DSA-65 | Hybrid Ed25519 + ML-DSA-65 | SLH-DSA (an `s` set) |
| --- | --- | --- | --- |
| Security if ML-DSA or its implementation is broken | none left | Ed25519 still holds (until a quantum forger exists) | not affected (hash-based only) |
| Security against a quantum forger | ML-DSA | ML-DSA | SLH-DSA |
| Key and signature | 1952 / 3309 | 1984 / 3373 | 32 to 64 / 7856 to 29792 |
| Signing time | fast **(to verify)** | fast | slow: the `s` sets take far longer than ML-DSA **(to verify; not measured)**, and break-glass signs rarely |
| Code | one verifier | two verifiers, a split, both must verify | one verifier |
| Keeps today's checks | no | yes, for the Ed25519 half | no |
| Seed file | one 32-byte seed **(to verify: FIPS 204 key generation from a 32-byte seed)** | two seeds, or one seed and a derivation (section 5) | 3n bytes: 48, 72 or 96 **(to verify)** |
| Fits every bound today (section 4) | yes | yes | `s` sets yes; `192f` and `256f` no |

Recommendation (pick, for the lead and the user to decide): **the hybrid
Ed25519 + ML-DSA-65**. It is the only candidate whose security does not
rest on one young implementation alone: the ML-DSA crates in section 6
are unaudited as far as this note can say, and a verifier bug that
accepts a forgery is backstopped by the Ed25519 half, whose checks and
crate the user already ruled. It costs 96 bytes over pure ML-DSA-65 and
one more verify. ML-DSA-87 fits every bound too, if a higher category is
wanted. SLH-DSA-128s is the conservative alternative (hash assumptions
only, a 32-byte key), at about 7.8 KB per signature and a slower sign;
its `f` sets above 128 do not fit the 64 KiB request line.

## 3. How a hybrid carries and verifies two signatures

- **Encoding** (pick): fixed-length concatenation, Ed25519 first. Public
  key `pk = pk_ed25519 (32) || pk_mldsa (1952)`; signature `sig =
  sig_ed25519 (64) || sig_mldsa (3309)`. The lengths are fixed by the
  stored algorithm, so the split is unambiguous and no length prefix or
  ASN.1 is needed. The IETF composite-signature drafts for ML-DSA with
  Ed25519 define another encoding and a pre-hash **(to verify: the
  drafts' status, their encoding and whether any hardware signer
  implements them)**; this format is private to SkyOAuth (the service and
  `skyoauth-operator` only), so matching them buys nothing until a
  hardware recovery signer (T13.7, S9c) needs it.
- **What each half signs:** the same `M` (section 4), whose `C` names the
  hybrid algorithm, so a half cut out of a hybrid signature is a
  signature over a message that names the hybrid: no verifier that reads
  its algorithm from the stored state (below) accepts it as a
  standalone signature. ML-DSA pure (not HashML-DSA), with an empty
  context string (pick: the prefix of `M` already separates domains, and
  the Ed25519 half has no context). `M` is at most 64 KiB
  (`MAX_CHALLENGE_BYTES`, `operator/src/recovery/mod.rs`:127), so no
  pre-hash is needed.
- **Verification** (the lead's brief: both must verify): the service
  splits by the **stored** algorithm, never by anything the response
  says; it checks the Ed25519 half as today (`recovery_key`, then
  `verify_strict`) and the ML-DSA half with the chosen crate's verify;
  any failure of either is `NotRestorableReason::BadSignature`, one
  reason, without saying which half failed (pick; no new reason, so the
  `not_restorable` wire code and `service/tests/redaction.rs` stay as
  they are). A stored key whose Ed25519 half fails today's checks is
  `WeakKey`, as now.
- **Key checks at enrollment** (bootstrap, a plan's new key at issue and
  at restore): the Ed25519 half as today; the ML-DSA half by its exact
  length **(to verify: whether FIPS 204 defines any further public key
  validation; this note assumes any byte string of the right length
  decodes)**.
- **Deterministic signing** (pick): the operator crate uses "no I/O,
  clock or random source" (`operator/src/recovery/mod.rs`:70) and its
  manifest leaves out `rand_core` "since Ed25519 signing is
  deterministic" (`operator/Cargo.toml`, the `ed25519-dalek` comment).
  FIPS 204 has a deterministic variant **(to verify)**; using it keeps
  that property. The hedged variant needs a random source in `operator/`
  and protects better against fault attacks **(to verify)**; for an
  offline workstation that signs once per break-glass, deterministic is
  proposed.

## 4. A versioned challenge and signature format

**Today's v1** stays byte for byte for Ed25519 challenges: the alpha
format and its fixtures do not change.

**v2** (pick):

```text
C  = canonical JSON of {"actor_id", "expected_revision", "expires_at",
       "id", "kind": "operator_restoration", "plan", "tenant_id": null}
     with a plan of ten members: the eight of v1, plus
       "recovery_key_algorithm"      the algorithm of the key that signs
                                     (the stored state's), and
       "new_recovery_key_algorithm"  the algorithm of the new key
M  = "skyoauth.recovery_challenge.v2\n" || C
sig = Sign(current recovery private key, M), in the encoding of
      "recovery_key_algorithm" (section 3 for the hybrid)
```

- The prefix names the format version; the two plan members name the
  algorithms, so the signer displays, and signs, which scheme it signs
  with and which it enrolls. Both are needed for the migration: the
  first v2 challenge of an alpha instance is signed by an Ed25519 key and
  enrolls a hybrid one.
- `request_digest` keeps its own prefix
  (`skyoauth.administrative_operation.v1\n`): the plan is free JSON to
  the digest envelope, so ten members change nothing there (inferred).
- `new_recovery_public_key` stays one member, lowercase hex of the
  algorithm's encoding: 3968 digits for the hybrid. The workstation's
  bound on exact strings, 2048 bytes, covers `public_identity` and
  `trust_anchor_ref` only (`operator/src/recovery/challenge.rs`:43-45),
  so a longer key member needs its own bound per algorithm.
- **The eight-member closed plan** (`PLAN_MEMBERS`, `recovery.rs`
  :1534-1544; `operator/src/recovery/challenge.rs`) becomes ten in v2.
  Alternative (not picked): keep eight and make the key text
  self-describing (`hybrid-ed25519-mldsa65:<hex>`); it needs no new
  member but hides the signing key's algorithm from `C`.
- **The restore** rebuilds `C` and `M` from the stored row
  (step 3, `recovery.rs`:204-220). A row issued as v1 before an upgrade (at most
  15 minutes old, `MAX_CHALLENGE_TTL`) is refused at the restore and
  re-issued (pick, the precedent of slice 1b's `NULL` algorithm,
  [policy](signature-algorithm-policy.md) section 5, "Challenges without
  the column"), so no v1 verify path survives the move.

**What the sizes do to the bounds** (hybrid ML-DSA-65; every figure
from section 2):

| Bound | Today | Hybrid | Fits |
| --- | --- | --- | --- |
| `recovery_state.recovery_public_key`, 1 to 8192 bytes (`0005`:211-213) | 32 | 1984 (ML-DSA-87 hybrid 2624; SLH-DSA 32 to 64) | yes |
| Request line, 64 KiB (`service/src/local_transport/connection.rs`:20; `operator/src/local/mod.rs`:212) | a 128-digit signature | 6746 digits; SLH-DSA-256s 59584 | yes; SLH-DSA `192f` and `256f` no |
| `M`, at most 64 KiB (`MAX_CHALLENGE_BYTES`) | plan key 64 digits | 3968 digits | yes |
| Reply, 4 MiB (`operator/src/local/mod.rs`:225) | `M` in `issue_challenge`, the key in `status` | about 4 KB more | yes |
| Response artifact read, 64 KiB (`cmd_verify_response.rs`:16) | 128 digits | 6746 | yes |
| `administrative_operation.immutable_plan` | `jsonb` object, no size check (`0005`:283) | 10 members | yes |
| `request_digest`, `challenge_hash`, 32 to 64 bytes (`0005`:276-288) | SHA-256 | unchanged | yes |
| Seed file, at most 128 bytes, 64 hex digits (`seed_file.rs`:71, :76) | 32-byte seed | two 32-byte seeds as 128 digits plus a newline is 129 bytes | no, unless one seed derives both (section 5) or the cap moves |

## 5. Storage, the plan and the `key_algorithm` constraints

- **`recovery_state`** gains `recovery_key_algorithm text COLLATE "C"
  NOT NULL` with a canonical-text `CHECK` (pick, the shape slice 1b gave
  `key_algorithm`, `0005`:138-140), amended in place pre-beta
  (`service/migrations/README.md`:30-37; slice 1b's amendment, :452-460,
  :985-1000), and its epoch trigger (`0005`:221-241) extended: the
  algorithm changes only with the key, so only with an epoch advance.
  Alternative (not picked): a one-byte algorithm tag in front of
  `recovery_public_key`; no column, but the key bytes stop being the key.
  If the first alpha is tagged before the move, the in-place amendment
  is no longer open under the README's rule ("Until the first tagged
  release"), and the column comes by a forward migration with `DEFAULT
  'ed25519'` (inferred; a question below).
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
  wrong scheme); `parse_challenge` accepts v1 and v2 and shows both
  algorithm members before signing. For a hybrid, the seed file holds
  one 32-byte seed from which both halves derive by a fixed derivation
  (pick, to keep within the 128-byte cap; both halves sit in the same
  file anyway, so separate seeds add no separation) or two seeds with a
  larger cap.
- **The policy**: the exemption WARN says the recovery key "stays
  Ed25519" (`main.rs`:603-607); after the move it names the stored
  algorithm. Whether the recovery key comes under the policy is a
  decision (below; the user's, since U1's exemption was for the first
  alpha release).

## 6. Candidate crates

Nothing here is in `Cargo.lock` at `9cf82ea`: it has `ed25519-dalek`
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
added by this note.** A new crate needs the lead's approval, and widening
the trust surface goes to the user, as the `ed25519-dalek` choice did
([recovery-verified-response](recovery-verified-response.md), ruling 1)
and the `rustls` edge of `operator/` did
([operator-cli-remote](operator-cli-remote.md#open-questions), item 1).

## 7. Tests the implementation would need (a list, not a registration)

Known answers for each half and for the hybrid (the standard's vectors
for ML-DSA, **to verify** which); a pinned v2 `C`, `M` and signature in
`_recovery/*.v2.json`, with v1 kept; a hybrid with either half flipped,
cut off, swapped or zeroed refused as `BadSignature`; a half presented
alone; a wrong length for each algorithm; a v1 row refused after the
move; the migration journey (an Ed25519 key signs a v2 challenge that
enrolls a hybrid key; the next challenge needs the hybrid); weak Ed25519
halves refused at enrollment and verify; the bounds of section 4 at
their edges; the CLI's seed file forms. Conformance rows A32 and A64 are
the affected ones; registering cases is the test session's.

## Decisions needed

For the user (each widens or changes a user ruling or the trust surface):

1. **The scheme.** Hybrid Ed25519 + ML-DSA-65 (recommended), pure
   ML-DSA-65 or -87, or an SLH-DSA `s` set. Revisits ADR-013 item 7
   ("Ed25519 via `ed25519-dalek`") and the user's 2026-11-24 rulings on
   the recovery check.
2. **The crate**, after the lead's review of section 6, for both
   `service/` and `operator/`: a new dependency and trust-surface
   widening.
3. **The recovery key under the policy** after the move: keep it exempt
   (U1's exemption was for the first alpha release), or give the
   recovery algorithm a policy key. Refusing the algorithm of the
   *current* recovery key would leave no way to restore (no online path,
   OQ-TM-15), so such a key would need a nothing-usable rule.
4. **The migration's cost.** In M1a the only break-glass transaction is
   an operator restoration, so moving an enrolled key also revokes every
   operator credential and enrolls a replacement `security_admin`
   (T13.5). A rotation-only signed transaction would avoid that, but
   design §7.2 permits only restoration and the provider switch or
   rollback; adding one is a scope change for the user.
5. **"The first release"**: read here as the first release that is not
   an alpha (inferred, tasks §8); does a beta count?

For the lead:

6. The hybrid encoding (fixed concatenation, Ed25519 first), pure ML-DSA
   with an empty context, deterministic signing, and one `BadSignature`
   reason for either half.
7. v2 with a ten-member plan (two algorithm members) over a
   self-describing key text; v1 rows refused after the move. The user
   listed the format of `M` among the 2026-11-24 rulings, so the lead's
   choice goes to the user for confirmation (inferred, "Who decided
   what").
8. `recovery_state.recovery_key_algorithm` as a column with a `CHECK`,
   and whether the first alpha is a tagged release under
   `service/migrations/README.md`'s rule (if so, the column is a forward
   migration with `DEFAULT 'ed25519'`).
9. The seed file: one seed deriving both halves within the 128-byte cap,
   or two seeds and a larger cap; and the `<algorithm>:<hex>` line.
10. Whether the release still accepts an Ed25519 *current* key for
    verification only (needed by the per-use migration of an alpha
    instance) while enrolling only the new scheme, and when that
    verify-only support ends.

## Not verified

- Every crate fact in section 6; every size in section 2 (from the
  standards' tables as remembered, not re-read); FIPS 204's deterministic
  variant, key generation from a 32-byte seed and public key validation;
  SLH-DSA signing speed; the status of the composite-signature drafts.
- Nothing was built or run but the docs check.
