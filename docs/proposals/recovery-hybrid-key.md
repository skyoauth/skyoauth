# Proposal: the hybrid recovery key, ML-DSA-87 + ECDSA P-384 (T13.11)

Status: design document for the lead, 2026-12-19, to be reviewed before
any code (the lead's brief of the same day). Docs only: no code, no
migration, no dependency, no contract, fixture or test registry change.
It turns the owner's rulings on T13.11 into byte layouts, parsing rules,
service and workstation changes, a transition table and a test plan,
and checks every claim about the provider against a build of the pinned
`aws-lc-rs` ([Appendix A](#appendix-a-the-aws-lc-rs-spike)). Line
numbers refer to `main` at `d6a2213` unless another commit is named.
Labels: **proposed (pick)** is a choice made here that no ruling fixes,
for the lead to take or change; **(inferred)** is a reading of the
sources that no text states; **(to verify)** is a claim not checked here.
Every ruling is quoted with its source and date. The earlier
[recovery-key signature format note](recovery-key-signature-format.md)
("the format note" below) is the background; where this document departs
from one of its picks it says so (section 10).

## Who decided what

- **The owner, 2026-12-11** (relayed by the lead; T13.11 in
  [the tasks](../skyoauth-tasks.md)): the scheme is a "hybrid ML-DSA-87 +
  ECDSA P-384 (CNSA 2.0 aligned)", a **release gate**, not a milestone
  gate. The provider is "option A: one crypto provider, aws-lc-rs, the
  most tested implementation for the latest releases", for TLS and the
  recovery pair ([the migration plan](aws-lc-rs-migration-plan.md)).
- **The owner, 2026-12-12** (relayed by the lead; T13.11): "the first
  release" is the first release that is not an alpha, and alpha releases
  keep the Ed25519 recovery key; the alpha migration is
  restoration-based (an operator restoration, T13.5, not an in-place
  rotation); "the guarantee that the enrolled key and operator state
  survive to be restored holds for upgrades between tagged releases,
  which always use a forward migration"; "an untagged alpha database may
  be amended in place and is recreated, with no guarantee"; the v2
  signed-message format of the pair is confirmed; randomized signing is
  accepted "with the OS random source", so the recovery signer is
  excepted from the operator crate's "no random source" rule; the
  recovery key stays exempt from
  [the signature algorithm policy](signature-algorithm-policy.md).
- **The user, 2026-11-24** (ADR-013 item 7): the signature is verified
  inside `restore_operator`; weak keys are refused at verify and at every
  enrollment point.
- **Decided threat-model questions**: OQ-TM-8 (every break-glass
  transaction enrolls a replacement recovery key and retires the used
  one) and OQ-TM-15 ("No online operation ... replaces the recovery key;
  only a transaction signed by the current recovery key over the local
  channel does", [the threat model](../threat-model.md)).
- **The lead's brief, 2026-12-19** (the requirements this document
  answers): one key file with a versioned header holding seeds; a
  versioned, **length-prefixed** public encoding; an identity string
  hashed with domain separation; both signatures over the same v2
  message, both required, no downgrade, randomized; the transition rule
  "the first non-alpha release refuses them, alpha accepts" (Ed25519
  recovery keys); the database rule "untagged alpha DB amendable in
  place; restoration-based migration only between TAGGED releases"; one
  provider, `aws-lc-rs` 1.19.0 as pinned, with no new crate and no
  change to `Cargo.lock` in this work.

## Summary

| Item | Proposed | Section |
| --- | --- | --- |
| Algorithm name | `mldsa87+p384` (the format note's working name), suite byte `0x01` | 2 |
| Key file | text, exactly 200 bytes: a header line, 64 hex digits of the ML-DSA-87 seed, 96 hex digits of the P-384 scalar | 1 |
| Public encoding | 2695 bytes: `01 01`, then `u16be 2592`, the ML-DSA-87 key, `u16be 97`, the uncompressed SEC1 P-384 point | 2 |
| Identity | `recovery-sha384:` and 96 hex digits of SHA-384 over a labelled preimage, 112 characters | 3 |
| Signature | 4729 bytes: `01 01`, then `u16be 4627`, the ML-DSA-87 signature, `u16be 96`, the P-384 `r` and `s`; both over the v2 `M` | 4 |
| Verification | both halves always computed, one refusal reason, the wire names no half | 4 |
| Key generation | a new offline `keygen` command | 5 |
| Database | an algorithm and an identity column on `recovery_state`, an insert-only key history with a unique identity | 5 |
| Transition | a hybrid-aware alpha accepts both and refuses a downgrade; the first non-alpha release accepts only the pair and refuses to upgrade a database whose key is Ed25519 | 6 |
| Provider | `aws-lc-rs` 1.19.0 as already locked, no feature beyond `aws-lc-sys`, no new crate, no version bump | Appendix A |

## 1. The key file

Today the workstation signs with `--seed-file`: 64 lowercase hex digits
of a 32-byte Ed25519 seed and an optional newline, at most 128 bytes,
read into a 129-byte buffer
(`operator/src/bin/skyoauth-operator/seed_file.rs`:71, :76, :125;
[the artifacts proposal](operator-cli-artifacts.md)). The pair needs two
secrets, so a new file with a header **proposed (pick)**:

```text
offset  bytes  content
0       37     "skyoauth-recovery-key-v1 mldsa87+p384"   (ASCII)
37      1      "\n"
38      64     ML-DSA-87 seed, 32 bytes, lowercase hex
102     1      "\n"
103     96     P-384 private scalar, 48 bytes big-endian, lowercase hex
199     1      "\n"
total   200
```

- **What is stored.** The ML-DSA-87 32-byte seed `xi` (FIPS 204 key
  generation from a seed; `PqdsaKeyPair::from_seed` is deterministic,
  [Appendix A](#appendix-a-the-aws-lc-rs-spike)) and the P-384 scalar `d`,
  left-padded to 48 bytes (`EcPrivateKeyBin` from `as_be_bytes` is 48
  bytes for every key the spike generated). Both public keys are derived
  from them; no public key is stored in this file, so the file cannot
  hold a mismatched pair.
- **Strict parsing.** The file is exactly these 200 bytes: the header
  compared byte for byte, `\n` (0x0a) at offsets 37, 102 and 199 and
  nowhere else, only `0-9a-f` in the hex fields, no `\r`, no BOM, no
  trailing byte. A final newline is required (it is written by
  `keygen`, section 5; an optional one, as the seed file allows, adds a
  second accepted form for no gain). The seed is passed to
  `PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, ..)`; the scalar to
  `agreement::PrivateKey::from_private_key(&ECDH_P384, ..)`, whose
  `compute_public_key` gives the point, then
  `EcdsaKeyPair::from_private_key_and_public_key(&ECDSA_P384_SHA384_FIXED_SIGNING, d, point)`.
  The provider refuses a zero scalar, `n` and every scalar at or above
  `n` (spike). The alternative path, an RFC 5915 `ECPrivateKey` built
  around the scalar without its public key and read with
  `from_private_key_der`, gives the same key (spike) but assembles DER
  around the secret; not picked.
- **Size bound.** At most 256 bytes are read, through a 257-byte buffer:
  a file above 256 bytes is an I/O refusal (exit 3), as a seed file above
  128 bytes is today; a file of at most 256 bytes that is not the layout
  above is a content refusal (exit 1).
- **What an error prints.** Fixed text, never a key byte, an offset, a
  length or a hex digit. **proposed (pick)**, three texts:
  `--key-file: unknown key file version` (the first line is not the
  header, so a future version is told apart from a damaged file),
  `--key-file: the file is not a recovery key file` (any other layout
  error), `--key-file: the key is not valid` (a seed or scalar the
  provider refuses). The seed file's rule of one message for every
  content error is kept within each class.
- **File checks**, unchanged from the seed file (the artifacts proposal,
  "The seed file"): a regular file, not a symbolic link, the same device
  and inode at the check and at the open, owned by the effective user,
  mode `0600` exactly; Linux only (the first release's platform rule,
  tasks §8 "Platforms of the first release"). The code is shared with the
  seed file's reader **proposed (pick)**.
- **In memory.** The read buffer, the decoded seed and the decoded
  scalar are `Zeroizing` arrays of fixed size, decoded in place (no
  growable buffer that reallocates and leaves copies), and dropped as
  soon as the two key pairs are built. `aws-lc-rs` wipes what it holds:
  its `Buffer` (the type of `EcPrivateKeyBin`) zeroizes on drop, and both
  key pair types free an `EVP_PKEY` through `OPENSSL_free`, which
  cleanses the memory (Appendix A, "Zeroization"). The residual: neither
  `PqdsaKeyPair` nor `EcdsaKeyPair` implements `ZeroizeOnDrop`, so the
  compile-time `assert_wiped_on_drop` check of today's `SoftwareSigner`
  (`operator/src/recovery/sign.rs`:159-164) cannot cover them; both
  derive `Clone`, so the signer must not clone them (a review rule).
- **Relation to the seed file.** The seed file stays, for Ed25519 only:
  an alpha signs with it, and so does the migration's restoration, which
  the enrolled Ed25519 key signs (section 6). The key file is used only
  for the pair. `sign` takes exactly one of `--seed-file` and
  `--key-file`, and the one given must match the challenge's
  `recovery_key_algorithm` (section 5). No converter from a seed file is
  offered: a pair is generated, never derived from an Ed25519 seed.
- **Public key file** (for the flags of section 5) **proposed (pick)**:
  `skyoauth-recovery-public-key-v1 mldsa87+p384\n` followed by the 5390
  lowercase hex digits of the public encoding (section 2) and `\n`, 5436
  bytes; not secret, mode not checked; read with a 8 KiB cap. It exists
  because 5390 digits on a command line are impractical to compare by
  eye; the identity (section 3) is what a person compares.

## 2. The canonical public encoding

**proposed (pick)**, as the brief requires, versioned and length-prefixed:

```text
offset  bytes  content
0       1      format version  0x01
1       1      suite           0x01 = mldsa87+p384 (ML-DSA-87, ECDSA P-384 with SHA-384)
2       2      u16 big-endian  2592 (0x0a20)
4       2592   ML-DSA-87 public key, FIPS 204 encoding (rho 32 bytes, t1 2560 bytes)
2596    2      u16 big-endian  97 (0x0061)
2598    97     P-384 public key, uncompressed SEC1 point: 0x04 || X (48) || Y (48)
total   2695   (5390 lowercase hex digits)
```

- **Why the raw ML-DSA key and the uncompressed point, not SPKI.** These
  are the forms `aws-lc-rs` 1.19.0 exposes: `PqdsaKeyPair::public_key()`
  gives 2592 bytes and `EcdsaKeyPair::public_key()` 97 bytes starting
  with `0x04`; the SPKI forms are 2614 and 120 bytes (spike). No SPKI
  standard exists for the pair (the IETF composite signature drafts are
  not final, to verify), so a prefix of our own is needed anyway.
- **Strict parsing** (one parser, in the operator library and in the
  service, pinned by a shared fixture):
  1. exactly 2695 bytes;
  2. version `0x01`, suite `0x01`; anything else is refused, never
     skipped;
  3. the two length fields equal 2592 and 97 exactly: for suite `0x01`
     they are checked, never used to size a read;
  4. the P-384 half starts with `0x04`, then
     `ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, ..)` succeeds (on
     the curve, coordinates below `p`, not the point at infinity);
  5. `ParsedPublicKey::new(&ML_DSA_87, ..)` succeeds, and `t1` (bytes 32
     to 2591 of the ML-DSA key) is not all zero.
- **Why steps 3 to 5 cannot be left to the provider.** The spike found
  the `aws-lc-rs` verifiers lenient: the P-384 verifier also accepts a
  compressed 49-byte point, the 120-byte SPKI and the hybrid `0x06` and
  `0x07` forms; the ML-DSA-87 verifier also accepts the 2614-byte SPKI
  form; an all-zero 2592-byte ML-DSA key passes the parse. One accepted
  form per key keeps one identity per key (section 3), as
  `canonical_public_identity` does for credentials (tasks §13,
  "Canonical public identity").
- **The weak-key refusal** (the user's 2026-11-24 rule applied to the
  pair, **proposed (pick)**): an ML-DSA-87 key whose `t1` is zero makes
  forgery trivial (the Wycheproof vector set's note on its zero public
  key test, and its test 66, a valid signature under such a key: spike),
  so step 5 refuses it at every enrollment point and at verify. FIPS 204
  defines no public-key validation beyond the length (to verify), so
  this is the one structural check; a P-384 point is fully validated by
  step 4.
- **Bounds.** 2695 bytes fit `recovery_state.recovery_public_key`
  (1 to 8192 bytes, `service/migrations/0005_operator.sql`:211-213); 5390
  hex digits fit the request line (64 KiB) and `M` (64 KiB,
  `MAX_CHALLENGE_BYTES`, `operator/src/recovery/mod.rs`:127), with both
  key members in `M` (10780 digits).

## 3. The recovery identity string

**proposed (pick)**:

```text
preimage = "skyoauth.recovery_key_identity.v1\n" || algorithm || "\n" || encoding
identity = "recovery-sha384:" || lowercase hex(SHA-384(preimage))     (112 characters)

algorithm  "ed25519"       encoding = the raw 32-byte key
           "mldsa87+p384"  encoding = the 2695 bytes of section 2
```

- **Domain separation.** The label names the purpose and its version,
  the algorithm name separates the two key types, and the encoding is
  the canonical one (section 2), so one key has one identity. The
  preimage is not ambiguous: the label and the algorithm name are fixed
  strings without `\n`, and the encoding runs to the end.
- **The hash.** SHA-384, the CNSA 2.0 hash, through
  `aws_lc_rs::digest::SHA384` **proposed (pick)**; `sha2::Sha384` gives
  the same value and is already a dependency of both crates; a fixture
  pins the value either way. The alternative, SHA-256 for symmetry with
  `spki-sha256:`, is not picked.
- **Relation to `spki-sha256:`.** A credential's canonical public
  identity is `spki-sha256:<64 hex>` of its DER SPKI
  (`service/src/identity.rs`:210, :290). The recovery identity is another
  namespace with another prefix and length: no recovery identity can
  equal a credential identity, and the two are never compared. A
  recovery key is not a credential and has no SPKI.
- **Storage and comparison.** The service computes the identity from the
  key bytes it has checked, never from a caller's string, and stores it
  in `recovery_state.recovery_key_identity` and in the key history
  (section 5), `text COLLATE "C"` with a `CHECK` on
  `^recovery-sha384:[0-9a-f]{96}$`, compared byte for byte. The
  operator library reimplements it (as `operator/src/identity.rs`
  reimplements `spki-sha256:`), pinned by the same fixture.
- **The unique constraint.** The key history's identity is `UNIQUE`, so
  a retired key is never enrolled again (a new rule, open question 3).
  `recovery_state` is a single row (`recovery_state_single_row`), so its
  own identity needs no index.
- **Where it is shown.** `keygen`, `verify-challenge` (the current and
  the new key), `status` and the audit events of bootstrap and restore
  name keys by identity, never by their hex.

## 4. The signature

### What is signed

Both halves sign the same message, the confirmed v2 `M` (the format
note, section 4; the owner, 2026-12-12):

```text
M = "skyoauth.recovery_challenge.v2\n" || C
C = canonical JSON of the challenge, with the eleven-member plan:
    the eight of v1, plus
    "recovery_key_algorithm"      "mldsa87+p384"  (the stored key's)
    "recovery_public_key"         5390 hex digits (section 2, starting "0101")
    "new_recovery_key_algorithm"  "mldsa87+p384"
```

- **Domain separation** is the v2 prefix: it separates `M` from v1 and
  from every other signed message (the request digest's
  `skyoauth.administrative_operation.v1\n` included; the spike's
  cross-protocol checks refuse a pair signature over either).
- **The algorithm identifiers are bound in** twice: `M` names the
  algorithm and the full public encoding of the signing pair, whose
  first two bytes are the version and the suite; and the signature
  encoding's own version and suite bytes (below) must equal the stored
  key's.
- **ML-DSA-87** is pure ML-DSA with an empty context: `aws-lc-rs` 1.19.0
  offers no context parameter in Rust (the C function has one; the
  wrapper passes an empty one, spike) and no pre-hash variant. A
  context string would add a second separator; it is not available, and
  the prefix of `M` already separates the domain (open question 6).
- **ECDSA P-384** signs `M` with SHA-384
  (`ECDSA_P384_SHA384_FIXED_SIGNING`), giving the fixed 96-byte `r || s`.
  The ASN.1 form (101 to 104 bytes in the spike) is not used: it varies
  in length and is a second encoding.
- **Randomized signing** (the owner, 2026-12-12): both are randomized by
  the provider from AWS-LC's random source (`RAND_bytes`, which prefers
  `getrandom`); `aws-lc-rs` offers no deterministic signing for either
  (spike: two signatures of one message differ, both verify;
  `EcdsaKeyPair::sign` ignores its `rng` argument). Verification is
  deterministic.

### The encoding

**proposed (pick)**:

```text
offset  bytes  content
0       1      format version  0x01
1       1      suite           0x01
2       2      u16 big-endian  4627 (0x1213)
4       4627   ML-DSA-87 signature
4631    2      u16 big-endian  96 (0x0060)
4633    96     P-384 r || s, 48 bytes each, big-endian
total   4729   (9458 lowercase hex digits)
```

The response artifact and the `preview` and `restore` requests carry it
as today's `signature` member, in hex: 9458 digits fit the 64 KiB
request line and the 64 KiB response read (`cmd_verify_response.rs`).

### Verification

The restore (and the preview) verify the pair inside `restore_operator`,
at today's step 3 (`service/src/persistence/registry/recovery.rs`
:204-315), dispatched by the **stored** `recovery_key_algorithm` only,
never by the signature's length or bytes:

1. The stored key is parsed by section 2 (a failure is `WeakKey`).
2. The signature is exactly 4729 bytes, version `0x01`, the stored key's
   suite, length fields 4627 and 96 (a failure is `BadSignature`).
3. ML-DSA-87 verifies over `M` with the ML-DSA half of the key, and
   P-384 verifies over `M` with the P-384 half. Both are computed, and
   the result is their conjunction (`a & b`, not a short-circuit).
4. Either half failing, or both, is one `BadSignature`.

- **No downgrade.** A single signature (4627 or 96 bytes), a signature
  with a zeroed or missing half, or halves from two pairs are refused
  (spike); a pair key never verifies an Ed25519 signature, and an
  Ed25519 key never a pair signature, because the dispatch reads the
  stored algorithm. A replacement key of a weaker algorithm is refused
  (section 6).
- **Constant error behaviour** **proposed (pick)**: the wire never says
  which half failed. Every `NotRestorable` reason is already one wire
  code, `not_restorable` (`service/src/local_transport/mod.rs`, "Errors":
  "Every reason of `NotRestorable` is one code"); within the library the
  reason is one `BadSignature` for a malformed encoding and for either
  half; logs and audit name no half. This is not a secrecy property (the
  key, `M` and the signature are all public to the signer) but it leaves
  no half-by-half oracle and no branch for an implementation to get
  wrong. The workstation's `verify-response` and `sign`'s self-check use
  the same single reason.
- **Malleability** (spike): `(r, n - s)` also verifies, as for every
  ECDSA. Signatures are never compared, stored as identifiers or hashed
  into a key: the challenge is single use and bound by its row, so this
  is harmless; it is recorded so no later code uses a signature as an ID.
- **Cost.** A pair signature took about 218 µs and a verification about
  270 µs on the spike's host (release build).

## 5. Changes to enrollment, the workstation and the schema

### Service

| Path | Today | Change |
| --- | --- | --- |
| Bootstrap (`bootstrap.rs`:274-277, :314-316, :725) | 32-byte Ed25519, refused when weak | takes `recovery_key_algorithm` and the key; parses by section 2 or by today's Ed25519 checks; stores the algorithm and the identity; inserts the history row |
| Issue (`issue_recovery_challenge`, `recovery.rs`:1766) | v1 `C`, eight members; a new key equal to the current one is `NotIssuable` (`recovery.rs`:100-107) | issues v2 only, eleven members copied from the stored row; checks the new key by its algorithm; refuses a downgrade and a retired key (section 6, open question 3) |
| Preview and restore (`recovery.rs`:2277, :2370) | Ed25519 over v1 `M` | rebuilds v2 `M` from the row; verifies by the stored algorithm (section 4); a v1 row issued before the upgrade is refused and re-issued (the format note's pick) |
| Rotation inside the restore (step 8) | key and epoch | key, algorithm, identity and epoch; history: retire the used key, insert the new one |
| `status` | `recovery_public_key` | adds `recovery_key_algorithm` and `recovery_key_identity` |
| Policy | recovery key exempt | unchanged (the owner, 2026-12-12) |

The transport checks every key before the registry sees it, as today
(`invalid_request` for a key that does not parse).

### Workstation (`skyoauth-operator`)

| Command | Change **proposed (pick)** |
| --- | --- |
| `keygen` (new) | `keygen --out FILE --public-out FILE`: draws the 32-byte ML-DSA seed with `aws_lc_rs::rand::fill`, generates the P-384 key with `EcdsaKeyPair::generate` and exports its scalar with `private_key().as_be_bytes()`, rebuilds both key pairs from the file's bytes, signs and verifies a fixed self-test message (a pairwise check), then creates the key file with `O_CREAT | O_EXCL`, mode `0600`, and the public key file, and prints the identity. Refuses an existing output. Offline, Linux only. |
| `verify-challenge` | parses v2 `M`; prints both algorithms and both identities; `--new-recovery-key-file FILE` beside today's `--new-recovery-key HEX` (Ed25519 only) |
| `sign` | `--key-file FILE` beside `--seed-file FILE`, exactly one; the key's algorithm must be `M`'s `recovery_key_algorithm`, and its public encoding must equal `M`'s `recovery_public_key` (the format note's pick); signs randomized; verifies its own signature before writing |
| `verify-response` | `--key-file FILE` (a public key file) beside `--key HEX`; one `BadSignature` |
| `bootstrap`, `issue-challenge`, `status --reconcile bootstrap` | `--recovery-key-file FILE` and `--new-recovery-key-file FILE` beside the HEX flags |

- **Key generation does not exist today**; the recommendation is the
  `keygen` command above, on the offline workstation, so the secret is
  created where it is used and never crosses a network. The ML-DSA seed
  is drawn by us because `aws-lc-rs` 1.19.0 has no API that exports the
  seed of a generated `PqdsaKeyPair` (`PqdsaSeedRaw` is declared but
  unused, spike); the P-384 scalar is exported by the provider. An
  external generator (for example an OpenSSL build with ML-DSA, to
  verify) would need a converter and is not proposed.
- **The signer seam.** `RecoverySigner` (`sign.rs`:71-84) returns
  `[u8; 64]`; it becomes an algorithm-tagged signature of variable
  length (`Vec<u8>` checked against the algorithm's exact length,
  **proposed (pick)**). A hardware signer stays behind this seam: T13.7
  allows "Unsupported adapters fail explicitly", and `pkcs11` is
  unsupported in M1a ([the remote client proposal](operator-cli-remote.md),
  "S9c, the signer seam"). Whether a PKCS#11 token (SoftHSM2 in A64's
  harness) can hold an ML-DSA-87 key is to verify (open question 7); the
  pair changes nothing in A64's SoftHSM2 leg, which covers the mTLS key
  source.

### Database

**proposed (pick)**:

- `recovery_state` gains `recovery_key_algorithm text COLLATE "C" NOT
  NULL CHECK (recovery_key_algorithm IN ('ed25519', 'mldsa87+p384'))`,
  `recovery_key_identity text COLLATE "C" NOT NULL` with the pattern
  `CHECK` of section 3, and a `CHECK` that ties the key's length to the
  algorithm (32 for `ed25519`, 2695 for `mldsa87+p384`). The rotation
  trigger (`0005`:222-245) also requires that the algorithm and the
  identity change only with the key, and the identity exactly when the
  key changes.
- A new insert-only table, `recovery_key_history` (`identity` primary
  key, `algorithm`, `epoch` unique, `enrolled_at`, `retired_at`, set
  once), written at bootstrap and by every rotation. It stores identities,
  not keys. It makes the rule "a retired key is never re-enrolled"
  enforceable; today the trigger comment says "The database holds only
  the current key, so it cannot refuse a retired key; the service does",
  while the service refuses only the current key
  (`RestoreError::RecoveryKeyUnchanged`). Open question 3.
- `administrative_operation.immutable_plan` is `jsonb` with no size
  check: the eleven members need no schema change.
- **How it lands.** The ruling: "untagged alpha DB amendable in place;
  restoration-based migration only between TAGGED releases" (the
  owner's standing rule as quoted in the brief and in T13.11). No tag
  exists at `d6a2213` (`git tag` is empty), so if PR 2 merges before the
  first tag, `0005` is amended in place and existing databases are
  recreated. If a tag precedes it, a forward migration adds the columns
  with `DEFAULT 'ed25519'`, backfills the identity in SQL (`sha384()`,
  PostgreSQL 11 and later, over the section 3 preimage), creates the
  history row of the current key and drops the default, under the
  migrations README's "Upgrade precondition" pattern.

### Contracts and wire (listed, not edited)

- [identity-registry](../contracts/identity-registry.md): "Recovery key
  at bootstrap" (:309-312, IR-058's raw 32-byte Ed25519 key), the
  challenge's `new_recovery_public_key` "as 64" hex digits (:364-366),
  "the 64-byte Ed25519 signature" of the restore (:395-402), the
  Ed25519 provenance note (:720-727).
- [public-api](../contracts/public-api.md): the workstation row (:520)
  and API-152 (:777) need no change of meaning (inferred); their
  wording is checked when the contracts are amended.
- ADR-013 item 7: a dated line that the pair is implemented, once it is.
- The local transport wire (`service/src/local_transport/wire.rs`:55-89):
  `bootstrap` gains `recovery_key_algorithm`, `issue_challenge` gains
  `new_recovery_key_algorithm`, `status` replies gain the algorithm and
  the identity; the fixture `tests/conformance/fixtures/_wire/local_transport.v1.json`
  gets a v2 or an in-place amendment (the test session's pick).
- Recovery fixtures (`tests/conformance/fixtures/_recovery/`): v2 files
  for the challenge, the key, the identity, the signature and the key
  file beside the v1 files, which stay for the alpha.
- [The artifacts proposal](operator-cli-artifacts.md) and the online
  commands proposal: the new flags, `keygen`, the key file and the exit
  codes of section 7.

## 6. The migration and the transition

The move of an existing deployment is the per-use rotation of T13.5: "a
break-glass transaction signed by the enrolled key enrolls the
replacement recovery public key, of the new scheme, and retires the used
key; no online path replaces it (OQ-TM-15)" (T13.11), by an operator
restoration (the owner, 2026-12-12). Concretely: the operator runs
`keygen`; `issue-challenge` names the pair as the new key; the challenge
says `recovery_key_algorithm` `ed25519`, `recovery_public_key` the
enrolled Ed25519 key, `new_recovery_key_algorithm` `mldsa87+p384`;
`sign --seed-file` signs it with the Ed25519 seed; the restore verifies
the Ed25519 signature over v2 `M` and, in one transaction, revokes the
operator credentials, enrolls the replacement `security_admin`, enrolls
the pair and retires the Ed25519 key (OQ-TM-8). The next challenge is
signed by the pair.

What each build accepts **proposed (pick)**, with the brief's rule "the
first non-alpha release refuses them, alpha accepts":

| Build | Bootstrap enrolls | Restore verifies a current key of | Replacement may be | Challenge format |
| --- | --- | --- | --- | --- |
| Alpha today | `ed25519` | `ed25519` | `ed25519` | v1 |
| Hybrid-aware alpha (after PR 2) | `ed25519` or `mldsa87+p384` | `ed25519` or `mldsa87+p384` | `mldsa87+p384`; `ed25519` only while the current key is `ed25519` | v2 only |
| First non-alpha release | `mldsa87+p384` | `mldsa87+p384` | `mldsa87+p384` | v2 only |

- **No downgrade.** Once a pair is enrolled, no build accepts an Ed25519
  replacement: the issue refuses it (`invalid_request`) and the restore
  re-checks it, since a binary may change between the two.
- **The migration happens on an alpha.** The release refuses Ed25519
  keys, so the restoration that moves a key, signed by the Ed25519 key,
  must run on a hybrid-aware alpha before the upgrade. This is how the
  brief's rule reads with OQ-TM-15: the release has no Ed25519 verify
  path, so it could not run that restoration.
- **An upgrade of a database still holding an Ed25519 key** to the
  release is refused before anything changes: the release's forward
  migration carries an upgrade precondition that fails when
  `recovery_state.recovery_key_algorithm` is `ed25519`, with a message
  telling the operator to rotate on the alpha first, and the release's
  start check refuses such a database as a backstop **proposed (pick)**.
  Refusing the upgrade keeps the deployment on the alpha binary, which
  still works; starting the release on that database would leave it
  with a recovery key nothing can verify.
- **How a build knows it is the release.** No build flag exists for
  "alpha" (the release feature guard only covers `test-support`). The
  pick is a code change at release time: the release's change removes
  the Ed25519 enrollment and verify paths and adds the precondition.
  That change is small and ships with the release; it is outside the
  three PRs of section 9.
- **Untagged databases** are recreated (the ruling above): a recreated
  instance bootstraps with a pair on a hybrid-aware build.
- **Until the move commits**, the Ed25519 key is trusted; the move must
  happen before Ed25519 forgery is practical (TM-15; the format note,
  section 8).
- **Rollback.** Before the forward migration, the previous binary. After
  it, a forward fix or a restore of a backup from before the migration
  (the format note, section 8, step 6, unchanged).

## 7. Failures and exit codes

### The workstation

Today's meanings stay (the artifacts proposal, "Exit codes": 0 passed,
1 refused, 2 usage, 3 I/O, 4 not confirmed; the online commands add 5
and 6). The new cases **proposed (pick)**:

| Case | Exit | Text (fixed) |
| --- | --- | --- |
| `--key-file` above 256 bytes, a symbolic link, not a regular file, changed between check and open, wrong owner, mode not `0600` | 3 | as the seed file's |
| key file of at most 256 bytes, wrong header | 1 | `--key-file: unknown key file version` |
| key file, any other layout error | 1 | `--key-file: the file is not a recovery key file` |
| seed or scalar refused by the provider | 1 | `--key-file: the key is not valid` |
| both or neither of `--seed-file` and `--key-file` | 2 | usage |
| key type not `M`'s `recovery_key_algorithm` | 1 | `refused (KeyAlgorithm)` |
| key's public encoding not `M`'s `recovery_public_key` | 1 | `refused (KeyMismatch)` |
| the self-check of a fresh signature fails | 1 | `refused (BadSignature)` |
| random source fails while signing or in `keygen` | 3 | `random source unavailable` |
| `keygen` output exists or cannot be created, written or synchronized | 3 | as `--out` today |
| public key file not of section 1, or its key not of section 2 | 1 | `refused (PublicKey)` |
| `verify-response`: any malformed or failing pair signature | 1 | `refused (BadSignature)` |
| `verify-challenge`: a v1 challenge on a hybrid-aware build | 1 | `refused (Version)` |

No text names a half, a byte, an offset or a length.

### The service

| Case | Library | Wire |
| --- | --- | --- |
| bootstrap or issue: key that is not hex, not of its algorithm's length, not section 2, weak, or algorithm unknown | transport check | `invalid_request` |
| bootstrap: `ed25519` on the release | transport check | `invalid_request` |
| issue: downgrade (`ed25519` replacing a pair, or any `ed25519` on the release) | `ChallengeError` (new variant, pick) | `invalid_request` |
| issue: new key is the current one (today) or a retired one (new) | `ChallengeError::NotIssuable`, widened (pick) | `conflict`, as today |
| restore: stored key fails section 2 | `NotRestorable(WeakKey)` | `not_restorable` |
| restore: signature malformed, or either half fails | `NotRestorable(BadSignature)` | `not_restorable` |
| restore: v1 row | `NotRestorable(NotLibraryEncoding)` (pick) | `not_restorable` |
| restore: replacement no longer acceptable (downgrade, retired) | `RecoveryKeyUnchanged`, widened (pick) | `not_restorable` |
| upgrade of an Ed25519 database to the release | migration precondition, start check | the service does not start |

Every refusal writes nothing (the savepoint rollback, as today).

## 8. Test plan

Writing these tests is the test session's job; this is the list.

- **Known answers.** ML-DSA-87: the Wycheproof (C2SP) sets
  `mldsa_87_verify_test.json` and `mldsa_87_sign_seed_test.json`, and the
  NIST ACVP FIPS 204 key generation and signature verification vectors
  (to verify: their source and licence for vendoring). P-384:
  `ecdsa_secp384r1_sha384_p1363_test.json`. The spike ran the Wycheproof
  sets against the pinned provider: every applicable test agrees
  (Appendix A). A test with a context string is out of scope (empty
  context only).
- **Key generation from a seed.** A fixed seed gives the vector's public
  key; a fixed scalar gives its point; both pinned in the v2 key fixture.
- **Tampering.** One bit flipped in each half of the signature, in each
  half of the public encoding, in the version, suite and each length
  field; each refused with the one reason.
- **Truncation and extension** by one byte of the whole signature and of
  each half; a 4627-byte and a 96-byte signature alone.
- **Wrong version or suite** in the key, in the signature, and a
  signature suite unlike the key's.
- **Cross-protocol replay.** A pair signature over v2 `M` refused over v1
  `M`, over the request digest's envelope, and for another challenge.
- **Downgrade.** A pair-holding state refuses an Ed25519 signature, an
  Ed25519 replacement at the issue and at the restore; a hybrid-aware
  build issues no v1 challenge and refuses a v1 row; the release refuses
  an Ed25519 bootstrap and the upgrade of an Ed25519 database.
- **Randomized signing.** Two signatures of one `M` by one key differ and
  both verify (a check that signing is not accidentally deterministic,
  and that verification does not depend on it).
- **Weak and non-canonical keys.** `t1` zero; a compressed, hybrid
  (`0x06`, `0x07`), infinity, off-curve and `x >= p` P-384 half; the
  SPKI forms of either half; each refused at bootstrap, at the issue and
  at verify.
- **Key file parser.** Exactly 200 bytes accepted; each of: a missing or
  extra newline, `\r\n`, uppercase hex, a non-hex byte, a short or long
  field, an unknown header, 256 and 257 bytes, a zero scalar, `n`, a
  scalar above `n`; the file checks of the seed file (owner, mode,
  symbolic link, a changed inode); no output contains a key byte (a
  capture test).
- **Identity.** The fixture value for an Ed25519 key and for a pair, in
  the service and in the operator; uniqueness in the key history.
- **Demo.** `tests/demo/m1a_5.rs` and its golden file
  (`tests/demo/golden/m1a/m1a-5.jsonl`): add the journey `keygen`,
  bootstrap with the pair, issue, `verify-challenge`, `sign --key-file`,
  restore, and the move from an Ed25519 key to a pair by a restoration.
- **Conformance rows** (`docs/testing/conformance-layout.md`, not edited
  here; tasks §8 says A32 and A64 "are amended, or a row is added, when
  the pair's format is chosen"):
  - A32: + a restore signed by the pair; + the move from Ed25519 to the
    pair; − a single half, a tampered half, a downgrade replacement, a
    retired key re-enrolled, a v1 challenge after the upgrade.
  - A64: + the offline chain with `keygen` and `--key-file`; − a key
    file of wrong mode or owner.
  - A new row, numbered by the test session: the release's refusal of an
    Ed25519 recovery key (bootstrap, upgrade precondition, start check).

## 9. Pull requests

Three PRs, line counts of non-test code, estimated from today's sizes
(`recovery.rs` 2606 non-test lines, `bootstrap.rs` 883, `sign.rs` 402,
`key.rs` 112, `seed_file.rs` 260):

| PR | Scope | Estimate |
| --- | --- | --- |
| 1 | Library: `aws-lc-rs` as a direct dependency of `skyoauth-service` and `skyoauth-operator` (`=1.19.0`, `default-features = false`, `features = ["aws-lc-sys"]`, the migration plan's PR 3 line; `Cargo.lock` gains the dependency edges, no package); the public encoding, the signature encoding, the pair verifier, the identity, in both crates; the operator's pair signer from seeds; the key file and public key file parsers | about 750 |
| 2 | Service: the schema (amendment or forward migration), bootstrap, v2 issue, preview and restore, the rotation and history, no-downgrade, the transport's members and checks, `status` | about 700 |
| 3 | Workstation and docs: v2 challenge parsing, `keygen`, the new flags of section 5, exit codes; the contracts and proposals of section 5; the demo update | about 800, of which about 200 docs |

The release-time change of section 6 (removing the Ed25519 paths, the
upgrade precondition) follows, with the release.

## 10. Departures from the format note

Stated plainly, for the lead:

1. **Length prefixes.** The format note recommended plain concatenation
   (2689-byte key, 4723-byte signature, decision 7). The brief requires
   a versioned, length-prefixed encoding, so the key is 2695 bytes and
   the signature 4729, and `recovery_public_key` in `M` is 5390 digits,
   not 5378.
2. **The key file.** The format note's pick was one line
   `mldsa87+p384:<hex>:<hex>` (decision 11); the brief asks for a
   versioned header, so section 1 replaces it.
3. **Ed25519 in the release.** The format note's section 8, step 2 has
   the release keep a verify-only Ed25519 path for the migration, and
   its decision 10 asks when that ends. The brief's rule, "the first
   non-alpha release refuses them, alpha accepts", ends it at the
   release itself, so the migration must happen on a hybrid-aware alpha
   (section 6). An operator upgrading from an Ed25519 alpha straight to
   the release is stopped by the precondition and must go back to the
   alpha to rotate. This is the reading of the brief, open question 1.
4. **No contradiction** was found between the brief and the provider:
   everything it requires is available in `aws-lc-rs` 1.19.0 without a
   feature or version change. Two provider facts constrain the design:
   no ML-DSA context parameter (domain separation comes from `M`) and no
   seed export (keygen draws the seed itself); and the provider's
   verifiers accept more key forms than the canonical ones (section 2's
   own checks).

## Open questions

For the lead:

1. **The transition** (section 6, section 10 item 3): confirm that the
   release has no Ed25519 verify path, so the move runs on a hybrid-aware
   alpha and the release refuses to upgrade an Ed25519 database; or keep
   the format note's verify-only path in the release (which the brief's
   rule would then need to allow).
2. **The encodings** (sections 2 and 4): version and suite bytes, `u16`
   length fields checked against fixed values, the uncompressed point,
   fixed `r || s`; and the algorithm name `mldsa87+p384` (the format
   note's decision 12).
3. **Retired keys** (sections 3 and 5): a new rule that a retired
   recovery key is never enrolled again, with an insert-only history
   table; today only the current key is refused.
4. **The identity** (section 3): SHA-384 with the `recovery-sha384:`
   prefix, or SHA-256 for symmetry with `spki-sha256:`.
5. **Key generation** (section 5): a `keygen` command in
   `skyoauth-operator`, or keys made elsewhere.
6. **The ML-DSA context.** None is available in `aws-lc-rs` 1.19.0; if a
   later version offers one, whether to bind a context string too (a
   new suite byte, not a change of suite `0x01`).
7. **Hardware signers.** Whether a PKCS#11 token, SoftHSM2 included, is
   ever wanted for the recovery pair; ML-DSA support in PKCS#11 3.2
   tokens is to verify. Nothing in this design needs it (T13.7's
   explicit failure holds).
8. **The weak-key check** (section 2): `t1` all zero as the ML-DSA-87
   weak key; whether more is wanted.
9. **Timing of PR 2 against the first tag**: in place or a forward
   migration (section 5).

## Appendix A. The aws-lc-rs spike

A standalone crate outside the repository (a scratch directory, not in
the tree) built with `cargo +1.98.1`, `-j2`, no debug info, no
incremental build, against `aws-lc-rs = "=1.19.0"` with
`default-features = false` and `features = ["aws-lc-sys", "prebuilt-nasm"]`,
the features the repository's lock already resolves through `rustls`.
AWS-LC reports version 5.12.0 (`aws-lc-sys` 0.47.0). The repository's
`Cargo.lock` was not touched.

**Dependencies.** The spike's lock has 15 packages, each at the
repository's version (`aws-lc-rs` 1.19.0, `aws-lc-sys` 0.47.0, `cc`
1.11.2, `cmake` 0.1.58, `zeroize` 1.9.2 and their build helpers). Against
the repository's `Cargo.lock`: the base features, `unstable` and
`alloc` add no crate; the default features add `untrusted` 0.7.1 (the
repository has 0.9.0), so the default features stay off, as the
migration plan says. `aws-lc-sys`'s `unstable` feature is empty;
`aws-lc-rs`'s `unstable` adds only `KECCAK256` and deprecated ML-DSA
aliases (`aws_lc_rs::unstable::signature`, deprecated since 1.18.0). No
feature and no version bump is needed.

**ML-DSA-87** (`aws_lc_rs::signature`, no feature gate): `ML_DSA_87`,
`ML_DSA_87_SIGNING`, `PqdsaKeyPair::{from_seed, generate, sign}`,
`ParsedPublicKey`, `UnparsedPublicKey`.

| Check | Result |
| --- | --- |
| seed, public key, signature lengths | 32, 2592, 4627 |
| SPKI DER, expanded private key, `to_pkcs8v1` | 2614, 4896, 54 bytes (the PKCS#8 ends with the seed) |
| `from_seed` deterministic; 31 and 33 bytes | yes; refused |
| signing randomized; deterministic API | yes; none |
| context parameter in Rust | none (empty context) |
| flipped first or last byte, 4626 or 4628 bytes, other message, 2591-byte key, short output buffer | refused |
| SPKI DER accepted by the verifier | yes (lenient) |
| all-zero 2592-byte key accepted at parse | yes |
| Wycheproof `mldsa_87_verify`, empty context | 234 agree, 0 differ; 7 with a context, of which 2 valid ones refused (empty context only) |
| Wycheproof `mldsa_87_sign_seed` | keys from seed 72 of 72 match; vector signatures verify 72 of 72; 7 skipped |
| seed export of a generated key | no API |

**ECDSA P-384** (`ECDSA_P384_SHA384_FIXED_SIGNING`, `EcdsaKeyPair`):

| Check | Result |
| --- | --- |
| public key, SPKI, scalar, RFC 5915 DER, PKCS#8 | 97 (first byte `0x04`), 120, 48, 167, 185 bytes |
| `as_be_bytes` length over 300 keys | always 48 |
| `from_private_key_and_public_key`; with another point | same key; refused |
| scalar alone through RFC 5915 DER without the point, or through `agreement::PrivateKey::compute_public_key` | same point |
| scalar zero, `n`, 47 bytes, 49 bytes with a leading zero; `n - 1` | refused; accepted |
| fixed signature length; randomized; refused by the ASN.1 verifier | 96; yes; yes |
| ASN.1 signature lengths over 500 | 101 to 104 |
| compressed point, SPKI, hybrid `0x06`/`0x07` accepted by the verifier | yes (lenient) |
| infinity, off-curve, `x >= p`, `r = 0`, `s = 0`, `r = n` | refused |
| `(r, n - s)` | verifies (malleable) |
| Wycheproof `ecdsa_secp384r1_sha384_p1363` | 280 agree, 0 differ |
| `EcdsaKeyPair::sign`'s `rng` argument | ignored (randomized inside AWS-LC) |

**The proposed encodings**: key 2695 bytes, signature 4729, identity 112
characters. A generated pair parses, signs and verifies; two signatures
of one `M` differ and both verify. Refused: a tampered half, one byte
less or more, version 2, suite 2, a 4626 length field, either half
alone, a zero P-384 half, halves of two pairs, the v1 prefix, the
request digest's prefix; and in the key, a non-uncompressed or
off-curve P-384 half and one byte short.

**Zeroization** (read in the crates' source): `aws-lc-rs`'s `Buffer`
zeroizes on drop (`src/buffer.rs`:22-26), so `EcPrivateKeyBin` is
wiped; `PqdsaKeyPair` and `EcdsaKeyPair` hold an `EVP_PKEY` freed by
`EVP_PKEY_free`, and AWS-LC's `OPENSSL_free` cleanses before freeing
(`crypto/mem.c`:191-195) unless custom allocator hooks are set, which
`aws-lc-rs` does not; the ML-DSA code wipes its intermediates with
`OPENSSL_cleanse` (`ml_dsa/mldsa_native_config.h`:82-83). Neither key
pair type implements `ZeroizeOnDrop`; both derive `Clone`.

**Random source**: AWS-LC's `RAND_bytes`, `getrandom` preferred over
`/dev/urandom` (`crypto/rand_extra/urandom.c`:76-81).

**SoftHSM2** is not installed on the spike's host; no PKCS#11 test was
run (open question 7).

**Test vectors** came from the `wycheproof` 0.7.0 crate on crates.io,
which bundles the C2SP Wycheproof JSON files; they were used as data
only.
