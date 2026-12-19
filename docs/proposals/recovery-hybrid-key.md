# Proposal: the hybrid recovery key, ML-DSA-87 + ECDSA P-384 (T13.11)

Status: design document for the lead, 2026-12-19, to be reviewed before
any code (the lead's brief of the same day); revised the same day for
the owner's and the lead's rulings on its open questions and the lead's
review (marked **(revised 2026-12-19)** where a ruling changed the
text). Docs only: no code, no
migration, no dependency, no contract, fixture or test registry change.
It turns the owner's rulings on T13.11 into byte layouts, parsing rules,
service and workstation changes, a transition table and a test plan,
and checks every claim about the provider against a build of the pinned
`aws-lc-rs` ([Appendix A](#appendix-a-the-aws-lc-rs-spike)); the
revision ran no build (claims it adds about the provider are read in the
crates' source, and are marked so). Line
numbers refer to `main` at `d6a2213` unless another commit is named.
Labels: **proposed (pick)** is a choice made here that no ruling fixes,
for the lead to take or change; **(inferred)** is a reading of the
sources that no text states; **(to verify)** is a claim not checked here.
Every ruling is quoted with its source and date. The earlier
[recovery-key signature format note](recovery-key-signature-format.md)
("the format note" below) is the background; where this document departs
from one of its picks it says so (section 10).

## Who decided what

- **The owner's and the lead's rulings on this document's open
  questions, 2026-12-19** (relayed by the lead), which this revision
  records:
  - the encodings of sections 2 and 4 and the name `mldsa87+p384` are
    approved (question 2);
  - a retired recovery key is never enrolled again, and the database
    enforces it (question 3);
  - the identity hash is SHA-384 (question 4);
  - key generation is an offline `keygen` command (question 5);
  - no ML-DSA context: suite `0x01` is pure ML-DSA-87 with an empty
    context, permanently; separation comes from the prefix of `M` and its
    `kind` member (question 6);
  - PKCS#11 and SoftHSM2 are not in the release; T13.7's explicit
    failure and the variable-length signer seam stay (question 7);
  - the `t1`-all-zero rule is replaced by a coefficient count, an
    accident guard (question 8; section 2);
  - questions 1 and 9 wait on a **user decision about alpha tagging**.
    This document is written to the plan the lead recommends: no alpha is
    tagged before a hybrid-aware build, the first tag has the hybrid key,
    no tagged release has an Ed25519 verify path, and untagged alpha
    databases are recreated (section 6). The other two options are kept
    short in [Appendix B](#appendix-b-alternatives-for-the-alpha-tagging-decision).
  - PR 1's direct dependency is approved by the lead: `aws-lc-rs` direct
    in the operator and the service, no version bump, the lock gaining
    dependency edges only, shown in PR 1's lock diff (section 9).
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
| Algorithm name | `mldsa87+p384`, suite byte `0x01` (approved, 2026-12-19) | 2 |
| Key file | text, exactly 200 bytes: a header line, 64 hex digits of the ML-DSA-87 seed, 96 hex digits of the P-384 scalar | 1 |
| Public encoding | 2695 bytes: encoding version `0x01`, suite `0x01`, then `u16be 2592`, the ML-DSA-87 key, `u16be 97`, the uncompressed SEC1 P-384 point (approved) | 2 |
| Weak-key guard | at least 1024 of the 2048 `t1` coefficients outside {0, 1, 1022, 1023} (ruled, 2026-12-19) | 2 |
| Identity | `recovery-sha384:` and 96 hex digits of SHA-384 over a labelled preimage, 112 characters (SHA-384 ruled) | 3 |
| Signature | 4729 bytes: encoding version `0x01`, suite `0x01`, then `u16be 4627`, the ML-DSA-87 signature, `u16be 96`, the P-384 `r` and `s`; both halves over the challenge format v2 `M` (approved) | 4 |
| Verification | both halves always computed, one refusal reason, the wire names no half | 4 |
| Key generation | an offline `keygen` command (ruled) | 5 |
| Database | an algorithm column and a generated identity column on `recovery_state`; an insert-only `recovery_key_history` whose identity and halves are unique, so no retired key is enrolled again (ruled) | 5 |
| Transition | recommended plan: Ed25519 only in untagged builds, behind a build-time switch; the first tag and every later one accept only the pair; untagged databases are recreated; upgrade eligibility is checked before any migration runs | 6 |
| Provider | `aws-lc-rs` 1.19.0 as already locked, no feature beyond `aws-lc-sys`, no new crate, no version bump, no FIPS claim | Appendix A |

**Version spaces** (revised 2026-12-19). Each version below counts on
its own; none implies another:

| What | Version today | Where |
| --- | --- | --- |
| Secret key file | `skyoauth-recovery-key-v1` (header) | section 1 |
| Public key file | `skyoauth-recovery-public-key-v1` (header) | section 1 |
| Public encoding and signature encoding | encoding version byte `0x01`, shared by both; suite byte `0x01` names the pair in both | sections 2 and 4 |
| Identity preimage | `skyoauth.recovery_key_identity.v1` | section 3 |
| Challenge format (`C` and `M`) | v2 (`skyoauth.recovery_challenge.v2`), for Ed25519 and the pair alike; v1 is today's | section 4 |
| Conformance fixtures | `fixture_version` and the `*.v2.json` file names of the fixture rule | section 8 |

So a "v2 signature" does not exist: a pair signature is encoding version
`0x01`, suite `0x01`, over a challenge of format v2.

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
  (`operator/src/recovery/sign.rs`:159-164) cannot cover them. Both
  derive `Clone`, and a clone is not a second copy of the secret: it
  takes another reference to the same `EVP_PKEY` (`EVP_PKEY_up_ref`,
  `aws-lc-rs` `src/evp_pkey.rs`:564-574, read in the source), so the
  secret is freed and cleansed only when the last clone drops. A stray
  clone therefore extends the secret's lifetime; the signer holds one
  owner and does not clone (a review rule).
- **Relation to the seed file.** The seed file stays, for Ed25519 only,
  in untagged builds with the Ed25519 switch on (section 6): it signs
  there, and so does a move from an Ed25519 key to a pair, which the
  enrolled Ed25519 key signs. The key file is used only
  for the pair. `sign` takes exactly one of `--seed-file` and
  `--key-file`, and the one given must match the challenge's
  `recovery_key_algorithm` (section 5). No converter from a seed file is
  offered: a pair is generated, never derived from an Ed25519 seed.
- **Public key file** (for the `--recovery-key-file` and
  `--new-recovery-key-file` flags of section 5) **proposed (pick)**:
  `skyoauth-recovery-public-key-v1 mldsa87+p384\n` followed by the 5390
  lowercase hex digits of the public encoding (section 2) and `\n`, 5436
  bytes; not secret, mode not checked; read with a 8 KiB cap. It exists
  because 5390 digits on a command line are impractical to compare by
  eye; the identity (section 3) is what a person compares.

## 2. The canonical public encoding

**Approved** (the owner and the lead, 2026-12-19), versioned and
length-prefixed as the brief requires:

```text
offset  bytes  content
0       1      encoding version  0x01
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
     the curve, coordinates below `p`, not the point at infinity); the
     service also runs its own point check,
     `check_ec(EcCurve::P384, x, y)` (`service/src/jwk/point.rs`:258,
     which already covers P-384), as `check_accepted_key` does for P-256
     credentials (`service/src/identity.rs`:605), so the hand-written
     validation that the 2026-11-22 ruling kept stays the service's check
     and the provider's parse is a second one **proposed (pick)**; the
     operator, which has no such code, relies on the provider's parse,
     and a shared fixture holds the points both must refuse;
  5. `ParsedPublicKey::new(&ML_DSA_87, ..)` succeeds, and the weak-key
     guard below passes.
- **Why steps 3 to 5 cannot be left to the provider.** The spike found
  the `aws-lc-rs` verifiers lenient: the P-384 verifier also accepts a
  compressed 49-byte point, the 120-byte SPKI and the hybrid `0x06` and
  `0x07` forms; the ML-DSA-87 verifier also accepts the 2614-byte SPKI
  form; an all-zero 2592-byte ML-DSA key passes the parse (step 5's
  guard refuses it). One accepted
  form per key keeps one identity per key (section 3), as
  `canonical_public_identity` does for credentials (tasks §13,
  "Canonical public identity").
- **The weak-key guard** (revised 2026-12-19; ruled by the lead,
  replacing this document's first rule, "`t1` not all zero"). `t1` is
  the last 2560 bytes of the ML-DSA-87 key: 8 polynomials of 256
  coefficients, 2048 coefficients of 10 bits each, packed
  little-endian, 4 coefficients in 5 bytes (FIPS 204 `pkEncode`,
  `SimpleBitPack`). The Wycheproof zero-`t1` forgery (its zero public
  key test; test 66, a valid signature under such a key, verified by the
  spike) verifies under **any** key whose `t1` coefficients are all 0 or
  1023, so all-`0xff` `t1` bytes as well as all-zero ones (the lead's
  review; this revision ran no build to re-check it). The rule: a key is
  refused unless at least 1024 of its 2048 `t1` coefficients lie outside
  {0, 1, 1022, 1023}. An honestly generated key has about 2040 such
  coefficients (4 of 1024 values are excluded); the lowest count the
  lead measured over 300 generated keys is 2035, so the threshold never
  refuses a generated key in practice. It applies at every enrollment
  point and at verify (the user's 2026-11-24 weak-key rule, applied to
  the pair). It is an **accident guard**, against a damaged, truncated,
  zero-filled or hand-made key, not a FIPS 204 validation: FIPS 204
  defines no public-key validation beyond the length, and no count of
  coefficients makes an arbitrary key safe. A P-384 point is fully
  validated by step 4.
- **Bounds.** 2695 bytes fit `recovery_state.recovery_public_key`
  (1 to 8192 bytes, `service/migrations/0005_operator.sql`:211-213); 5390
  hex digits fit the request line (64 KiB) and `M` (64 KiB,
  `MAX_CHALLENGE_BYTES`, `operator/src/recovery/mod.rs`:127), with both
  key members in `M` (10780 digits).

## 3. The recovery identity string

**proposed (pick)**; the hash, SHA-384, is ruled (2026-12-19):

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
- **The hash.** SHA-384, the CNSA 2.0 hash (ruled, 2026-12-19), through
  `aws_lc_rs::digest::SHA384` **proposed (pick)**; `sha2::Sha384` gives
  the same value and is already a dependency of both crates; a fixture
  pins the value either way, and the database derives the same value
  (below).
- **Relation to `spki-sha256:`.** A credential's canonical public
  identity is `spki-sha256:<64 hex>` of its DER SPKI
  (`service/src/identity.rs`:210, :290). The recovery identity is another
  namespace with another prefix and length: no recovery identity can
  equal a credential identity, and the two are never compared. A
  recovery key is not a credential and has no SPKI.
- **Storage and comparison** (revised 2026-12-19). The identity is a
  generated column, `recovery_key_identity text COLLATE "C" GENERATED
  ALWAYS AS (...) STORED`, in `recovery_state` and in
  `recovery_key_history` (section 5), computed by PostgreSQL from the
  stored algorithm and key, never written by a caller; compared byte for
  byte. The service computes the same value in Rust from the key it has
  checked, for its replies and audit details, and a test holds the two
  equal. The operator library reimplements it (as
  `operator/src/identity.rs` reimplements `spki-sha256:`), pinned by the
  same fixture.
- **The unique constraint.** The key history's identity is `UNIQUE`, so
  a retired key is never enrolled again (ruled, 2026-12-19, database
  enforced; section 5). `recovery_state` is a single row
  (`recovery_state_single_row`); its identity is a foreign key into the
  history.
- **Half reuse** (revised 2026-12-19, **proposed (pick)**). A new pair
  that reuses one half of a retired pair has a new identity, so the
  identity alone would let a half outlive its retirement, and the pair
  would then rest on one fresh algorithm. The history therefore also
  holds each half unique: a unique index on SHA-384 of the ML-DSA-87 key
  bytes and one on SHA-384 of the P-384 point, over the pair rows
  (section 5). `keygen` never reuses a half; the index refuses a
  hand-assembled key file that does. Each half's fingerprint is internal
  to the database and is not shown.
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

- **Domain separation** is the v2 prefix and `C`'s `kind` member
  (`operator_restoration`; ruled, 2026-12-19): the prefix separates `M`
  from v1 and from every other signed message (the request digest's
  `skyoauth.administrative_operation.v1\n` included; the spike's
  cross-protocol checks refuse a pair signature over either), and
  `kind` separates the break-glass kinds under one prefix (a provider
  switch or rollback, M1b, would carry its own).
- **The algorithm identifiers are bound in** twice: `M` names the
  algorithm and the full public encoding of the signing pair, whose
  first two bytes are the version and the suite; and the signature
  encoding's own version and suite bytes (below) must equal the stored
  key's.
- **ML-DSA-87** is pure ML-DSA with an empty context, and suite `0x01`
  means exactly that, **permanently** (ruled, 2026-12-19: no ML-DSA
  context). `aws-lc-rs` 1.19.0 offers no context parameter in Rust (the C
  function has one; the wrapper passes an empty one, spike) and no
  pre-hash variant. Should a context ever be wanted, it is a new suite
  byte, never a change to suite `0x01`.
- **ECDSA P-384** signs `M` with SHA-384
  (`ECDSA_P384_SHA384_FIXED_SIGNING`), giving the fixed 96-byte `r || s`.
  The ASN.1 form (101 to 104 bytes in the spike) is not used: it varies
  in length and is a second encoding.
- **Randomized signing** (the owner, 2026-12-12): both halves use
  **hedged** signing, randomness mixed with the secret, so neither
  depends on the random source alone. ML-DSA-87 signs with FIPS 204's
  hedged variant: a fresh 32-byte `rnd` from `RAND_bytes`, mixed with the
  key's `K` and the message representative. ECDSA P-384 draws its nonce
  from `RAND_bytes` with SHA-512 of the private key and the digest as
  additional data (AWS-LC `crypto/fipsmodule/ecdsa/ecdsa.c`:280-300, read
  in the source). `RAND_bytes` prefers `getrandom`. `aws-lc-rs` offers
  no deterministic signing for either (spike: two signatures of one
  message differ, both verify; `EcdsaKeyPair::sign` ignores its `rng`
  argument). Verification is deterministic.
- **A failing random source fails closed by abort.** AWS-LC's
  `RAND_bytes` returns only on success and calls `abort()` on any
  failure (`crypto/fipsmodule/rand/rand.c`:553, :565, :619-625, read in
  the source), so no signature or key is ever made from a failed draw,
  and no error path exists to handle: the process ends, and since
  `sign` and `keygen` write their files only after the draw (section
  5), nothing is written.

### The encoding

**Approved** (2026-12-19). The signature encoding shares the encoding
version byte of section 2 (version spaces, in the summary); it is not
"v2" and does not follow the challenge format's number:

```text
offset  bytes  content
0       1      encoding version  0x01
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

0. The plan's `recovery_key_algorithm` and `recovery_public_key` equal
   the stored state's algorithm and key, byte for byte, as its instance
   and epoch must today (a failure is `NotBound`; revised 2026-12-19).
   The issue copies them from the row, so only a rotation between the
   issue and the restore, or a row written outside the library, fails
   this.
1. The stored key is parsed by section 2 (a failure is `WeakKey`).
2. The signature is exactly 4729 bytes, encoding version `0x01`, the
   stored key's suite, length fields 4627 and 96 (a failure is
   `BadSignature`).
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
  is harmless (a consumed challenge's response replayed with `(r, n - s)`
  is `Consumed`, a test of section 8); it is recorded so no later code
  uses a signature as an ID.
- **Common mode** (revised 2026-12-19). Both halves come from one
  provider, so the hybrid guards against a break of one algorithm, not
  against a defect in code the halves share (AWS-LC's hashing, random
  source or EVP glue). The mitigation is evidence, not a second provider:
  CI runs the Wycheproof sets of both halves against the pinned provider
  (section 8), and the strict parsing of sections 2 and 4 is ours.
- **Cost.** A pair signature took about 218 µs and a verification about
  270 µs on the spike's host (release build).

## 5. Changes to enrollment, the workstation and the schema

### Service

| Path | Today | Change |
| --- | --- | --- |
| Bootstrap (`bootstrap.rs`:274-277, :314-316, :725) | 32-byte Ed25519, refused when weak | takes `recovery_key_algorithm`, a **required** wire member with no default (a request without it is `invalid_request`), and the key; parses by section 2, or by today's Ed25519 checks where the Ed25519 switch is on (section 6); inserts the history row of epoch 1, then the state row |
| Issue (`issue_recovery_challenge`, `recovery.rs`:1766) | v1 `C`, eight members; a new key equal to the current one is `NotIssuable` (`recovery.rs`:100-107) | issues v2 only, eleven members copied from the stored row; checks the new key by its algorithm (`new_recovery_key_algorithm`, required, no default); refuses a downgrade and a key whose identity or either half is in the history (new `ChallengeError` variants, section 7) |
| Preview and restore (`recovery.rs`:2277, :2370) | Ed25519 over v1 `M` | rebuilds v2 `M` from the row; checks the plan's key and algorithm against the state (section 4, step 0); verifies by the stored algorithm; re-checks the replacement (new `RestoreError` variant, section 7); a v1 row issued before the cutover is refused and re-issued (the format note's pick) |
| Rotation inside the restore (step 8) | key and epoch | inserts the new key's history row at the next epoch, then updates the state's key, algorithm and epoch; the used key is retired by that epoch change (section 5, "Database") |
| Audit | actor `recovery_key:<epoch>` (step 10) | unchanged: the epoch maps to the key's identity through the history table, so the event envelope does not change (revised 2026-12-19) |
| `status` | `recovery_public_key` | adds `recovery_key_algorithm` and `recovery_key_identity` |
| Policy | recovery key exempt | unchanged (the owner, 2026-12-12) |

The transport checks every key before the registry sees it, as today
(`invalid_request` for a key that does not parse).

`recovery_key` (`recovery.rs`:1510-1521), today's Ed25519 recovery key
check, is also the Ed25519 point check of mTLS credential keys
(`service/src/identity.rs`:595, in `check_accepted_key`). It is not part
of the Ed25519 recovery path that the switch of section 6 turns off: it
moves out of the switch's reach (renamed for what it checks,
**proposed (pick)**), and a test that an Ed25519 credential is still
enrolled with the switch off guards it.

### Workstation (`skyoauth-operator`)

| Command | Change **proposed (pick)** |
| --- | --- |
| `keygen` (new; ruled, 2026-12-19) | `keygen --out FILE --public-out FILE`, offline, Linux only; detail below |
| `verify-challenge` | parses v2 `M`; prints both algorithms and both identities; the replacement key is given by exactly one of `--new-recovery-key HEX` (Ed25519, where the switch is on) and `--new-recovery-key-file FILE` (a public key file) |
| `sign` | the signing key by exactly one of `--seed-file FILE` (Ed25519) and `--key-file FILE` (the pair); the replacement key by the same two options as `verify-challenge` (revised 2026-12-19: `sign` checks the plan's `new_recovery_public_key` against it, as it does today against `--new-recovery-key HEX`, so a pair replacement needs the file option); the signing key's algorithm must be `M`'s `recovery_key_algorithm` and its public encoding `M`'s `recovery_public_key` (the format note's pick); signs randomized; verifies its own signature before writing |
| `verify-response` | `--recovery-key-file FILE` (a public key file; revised 2026-12-19, renamed from `--key-file` so that `--key-file` always names a secret) beside `--key HEX`; one `BadSignature` |
| `preview`, `restore` | today they refuse a signature that is not 64 bytes (`cmd_preview.rs`:8, `cmd_restore.rs`:8; `operator/src/local/mod.rs`:556 holds `[u8; 64]`); they take the length of the response's algorithm instead, in the cutover change (section 9) |
| `bootstrap`, `issue-challenge`, `status --reconcile bootstrap` | `--recovery-key-file FILE` and `--new-recovery-key-file FILE` beside the HEX flags |

- **`keygen`** **proposed (pick)** in its detail:
  1. draws the 32-byte ML-DSA seed with `aws_lc_rs::rand::fill` and
     builds the key with `PqdsaKeyPair::from_seed`; generates the P-384
     key with `EcdsaKeyPair::generate` and takes its scalar with
     `private_key().as_be_bytes()`;
  2. writes the 200-byte key file text into one fixed-size `Zeroizing`
     buffer, rebuilds both key pairs from that text by the section 1
     parser, signs a fixed self-test message,
     `"skyoauth.recovery_keygen_self_test.v1\n"` (a label that is never a
     prefix of `M`, so the self-test signature is worthless to anyone),
     verifies it with the derived public encoding, and discards it;
  3. creates the public key file first (`O_CREAT | O_EXCL | O_NOFOLLOW`),
     then the key file the same way, and sets each mode with an explicit
     `fchmod` (`0600` for the key file, `0644` for the public file), since
     the mode at `open` is reduced by the umask and the key file's reader
     requires `0600` exactly; writes, `fsync`s each file and then the
     directory;
  4. if anything fails after a file is created, removes the files it
     created (the key file first), so a failed run leaves no key file and
     no public file without its key; an existing output is refused before
     anything is drawn;
  5. prints the identity (section 3), never the key.
- **Why `keygen` draws the ML-DSA seed itself** (revised 2026-12-19;
  this document first said no API exports the seed, which was wrong:
  `to_pkcs8v1` serializes the seed form, 54 bytes ending with the seed,
  Appendix A). Drawing the seed and calling `from_seed` makes key
  generation and key loading one code path, and avoids taking the seed
  out of a PKCS#8 structure whose layout the design would then depend
  on. The alternative, `generate` and the last 32 bytes of `to_pkcs8v1`,
  is not picked. An external generator (for example an OpenSSL build
  with ML-DSA, to verify) would need a converter and is not proposed.
- **The signer seam.** `RecoverySigner` (`sign.rs`:71-84) returns
  `[u8; 64]`; it becomes an algorithm-tagged signature of variable
  length (`Vec<u8>` checked against the algorithm's exact length;
  kept, ruled 2026-12-19). PKCS#11 and SoftHSM2 are **not in the
  release** (ruled, 2026-12-19): T13.7's "Unsupported adapters fail
  explicitly" holds, and `pkcs11` stays unsupported
  ([the remote client proposal](operator-cli-remote.md), "S9c, the
  signer seam"); the seam keeps a hardware signer possible later. The
  pair changes nothing in A64's SoftHSM2 leg, which covers the mTLS key
  source.

### Database

Ruled (2026-12-19): a retired key is never enrolled again, and the
database enforces it. Today it cannot: the rotation trigger's comment
says "The database holds only the current key, so it cannot refuse a
retired key; the service does" (`0005`:222-227), while the service
refuses only the current key, and the contract says "reusing an older
retired key is not refused (a follow-up)"
([identity-registry](../contracts/identity-registry.md):436-438). The
schema **proposed (pick)** (revised 2026-12-19):

- **`recovery_key_history`**, new, one row per key the instance ever
  enrolled:
  - `epoch bigint PRIMARY KEY CHECK (epoch >= 1)`;
  - `recovery_key_algorithm text COLLATE "C" NOT NULL`, `CHECK` in
    (`ed25519`, `mldsa87+p384`);
  - `recovery_public_key bytea NOT NULL`, with a `CHECK` tying its
    length to the algorithm (32 or 2695 bytes);
  - `recovery_key_identity text COLLATE "C" GENERATED ALWAYS AS (...)
    STORED`, `UNIQUE`: the section 3 value, computed with
    `sha384()` and `encode(..., 'hex')` over
    `decode('skyoauth.recovery_key_identity.v1' || E'\n' || recovery_key_algorithm || E'\n', 'escape') || recovery_public_key`
    (the newlines written as `E'\n'`: in a standard SQL string `'\n'`
    is a backslash and an `n`; the algorithm `CHECK` keeps backslashes
    out of the `escape` input). `sha384`, `decode`, `encode` and `||`
    are immutable, as a generated column requires (to verify on the
    oldest supported PostgreSQL);
  - `UNIQUE (epoch, recovery_key_identity)`, the target of the state's
    foreign key;
  - two unique indexes on the halves of the pair rows,
    `sha384(substring(recovery_public_key FROM 5 FOR 2592))` and
    `sha384(substring(recovery_public_key FROM 2599 FOR 97))`, each
    `WHERE recovery_key_algorithm = 'mldsa87+p384'` (section 3, "Half
    reuse").
- **Insert-only, retirement derived** (revised 2026-12-19, resolving
  "insert-only" against the first revision's `retired_at`). No row is
  ever updated or deleted: a trigger refuses `UPDATE` and `DELETE` for
  every role, as `0005`'s immutability triggers do (`0005`:451-477), and
  a row's insert must have `epoch` equal to the highest epoch plus one
  (1 for the first). A key is **current** when its epoch is
  `recovery_state.recovery_key_epoch` and **retired** when its epoch is
  lower; there is no `retired_at`, so "at most one unretired row" holds
  by construction. The time of a retirement is in the restore's audit
  event.
- **`recovery_state`** gains `recovery_key_algorithm` (the same `CHECK`
  and length `CHECK` as the history) and the same generated
  `recovery_key_identity`, and the foreign key
  `(recovery_key_epoch, recovery_key_identity) REFERENCES
  recovery_key_history (epoch, recovery_key_identity)`: the current key
  is always the history row of its epoch, so the state and the history
  cannot disagree on the key, its algorithm or its identity. A bootstrap
  inserts the history row first; a rotation inserts the next history
  row, then updates the state. A replacement whose identity or either
  half is already in the history fails the insert's unique constraint
  and the transaction writes nothing; the service checks first, to
  answer with its own error (section 7), and the constraint is the
  enforcement. The rotation trigger (`0005`:228-245) also requires that
  the algorithm change only with the key.
- **The release's `CHECK`** (section 6): the release-time change
  tightens `recovery_state`'s algorithm `CHECK` to `mldsa87+p384` only,
  never the history's, whose rows keep the algorithms of retired keys.
- **Runtime grants** (`service/src/persistence/runtime_privileges.sql`,
  revised 2026-12-19). "Every table of the schema must have an entry in
  the privilege table below: a migration that adds a table adds its
  entry here, or `migrate` fails" (the file's header). The change:
  `recovery_key_history`: `select` and `insert`, no `delete`, no
  `update` columns (retirement needs no write); `recovery_state`'s
  `update` list gains `recovery_key_algorithm` (the generated identity
  is never updated directly). The migrate role owns the table, its
  trigger and its indexes. Tests run with separate migrate and runtime
  roles (`tests/src/pg.rs`, `service/tests/runtime_privileges.rs`): the
  runtime role inserts and reads history rows, and its `UPDATE` and
  `DELETE` are refused by the grants (`42501`), and by the trigger for
  the owner.
- **When tracking begins** (revised 2026-12-19). The guarantee covers
  every key enrolled while the history exists: under the recommended
  plan (section 6), from the bootstrap of every database a tagged
  release supports, since untagged databases are recreated, so every
  key such an instance ever had is in its history. A database that
  receives the history by a forward migration (Appendix B) gets one
  backfilled row, for its current key; keys it retired before that
  migration are unknown and are not refused.
- `administrative_operation.immutable_plan` is `jsonb` with no size
  check: the eleven members need no schema change.
- **How it lands.** The ruling: "untagged alpha DB amendable in place;
  restoration-based migration only between TAGGED releases" (the
  owner's standing rule as quoted in the brief and in T13.11). No tag
  exists at `d6a2213` (`git tag` is empty). Under the recommended plan
  PR 2 merges before the first tag, so `0005` is amended in place and
  existing databases are recreated (the answer to question 9). The
  forward-migration form, needed only if a tag comes first, is in
  Appendix B.

### Contracts and wire (listed, not edited)

- [identity-registry](../contracts/identity-registry.md): "Recovery key
  at bootstrap" (:309-312, IR-058's raw 32-byte Ed25519 key), the
  challenge's `new_recovery_public_key` "as 64" hex digits (:364-366),
  "the 64-byte Ed25519 signature" of the restore (:395-402), "It
  refuses a new key equal to the current one; the table keeps no older
  key, so reusing an older retired key is not refused (a follow-up)"
  (:436-438, which the ruled history replaces), the Ed25519 provenance
  note (:720-727).
- [public-api](../contracts/public-api.md): the workstation row (:520)
  and API-152 (:777) need no change of meaning (inferred); their
  wording is checked when the contracts are amended.
- ADR-013 item 7: a dated line that the pair is implemented, once it is.
- The local transport wire (`service/src/local_transport/wire.rs`:55-89):
  `bootstrap` gains `recovery_key_algorithm`, `issue_challenge` gains
  `new_recovery_key_algorithm`, both required with no default (the
  structs keep `deny_unknown_fields`; a missing member is
  `invalid_request`); `status` replies gain the algorithm and the
  identity. This is a breaking wire change, so by the fixture rule ("A
  breaking wire change adds `*.v2.json` and keeps v1",
  [the conformance layout](../testing/conformance-layout.md), section
  1.3) `tests/conformance/fixtures/_wire/local_transport.v1.json` stays
  and a sibling `local_transport.v2.json` is added (revised
  2026-12-19).
- Recovery fixtures (`tests/conformance/fixtures/_recovery/`): v2 files
  for the challenge, the key, the identity, the signature, the key file
  and the weak-key and point refusals, beside the v1 files. The v1 files
  stay, as **negative** fixtures after the cutover: a hybrid-aware
  workstation and service must refuse each v1 challenge and response
  (revised 2026-12-19).
- **Version skew** (revised 2026-12-19). A workstation and a service on
  either side of the cutover do not interoperate, and fail closed: an
  older workstation refuses a v2 challenge (it accepts only the v1
  prefix), and a newer one refuses v1. The operator upgrades the
  workstation together with the service; the release notes and the
  artifacts proposal say so.
- [The artifacts proposal](operator-cli-artifacts.md) and the online
  commands proposal: the new flags, `keygen`, the key file and the exit
  codes of section 7.

## 6. The migration and the transition

Revised 2026-12-19. **The recommended plan** (the lead's, pending the
user's decision on alpha tagging; Appendix B holds the other two): no
alpha is tagged before a hybrid-aware build; the first tag has the
hybrid key; no tagged release has an Ed25519 verify path; untagged
alpha databases are recreated. Under it the owner's 2026-12-12 rulings
that "alpha releases keep the Ed25519 recovery key" and that the alpha
migration is restoration-based have no tagged release to apply to:
Ed25519 lives only in untagged builds, and the guarantee "for upgrades
between tagged releases" never meets an Ed25519 key. If the user tags
an alpha earlier, Appendix B, option B1, applies instead.

What each build accepts:

| Build | Bootstrap enrolls | Restore verifies a current key of | Replacement may be | Challenge format |
| --- | --- | --- | --- | --- |
| `main` today (untagged) | `ed25519` | `ed25519` | `ed25519` | v1 |
| `main` after the cutover (untagged, Ed25519 switch on) | `ed25519` or `mldsa87+p384` | `ed25519` or `mldsa87+p384` | `mldsa87+p384`; `ed25519` only while the current key is `ed25519` | v2 only |
| The first tag and every later one (switch off, `CHECK` tightened) | `mldsa87+p384` | `mldsa87+p384` | `mldsa87+p384` | v2 only |

- **No downgrade.** Once a pair is enrolled, no build accepts an Ed25519
  replacement: the issue refuses it (`invalid_request`) and the restore
  re-checks it, since a binary may change between the two.
- **A move from Ed25519 to a pair** still works on untagged builds with
  the switch on, by the per-use rotation of T13.5 ("a break-glass
  transaction signed by the enrolled key enrolls the replacement
  recovery public key, of the new scheme, and retires the used key; no
  online path replaces it (OQ-TM-15)", T13.11): `keygen`;
  `issue-challenge --new-recovery-key-file`; the challenge says
  `recovery_key_algorithm` `ed25519` and `new_recovery_key_algorithm`
  `mldsa87+p384`; `sign --seed-file --new-recovery-key-file` signs it
  with the Ed25519 seed; the restore verifies it, and in one transaction
  revokes the operator credentials, enrolls the replacement
  `security_admin`, enrolls the pair and retires the Ed25519 key
  (OQ-TM-8). It is tested (section 8) and used by the demo; it carries
  no upgrade guarantee, since no tagged release holds an Ed25519 key.
- **The Ed25519 switch** (revised 2026-12-19, as the lead asked: a
  build-time switch). The Ed25519 recovery path (enrollment, the issue
  of an Ed25519-signed challenge, Ed25519 verification, `--seed-file`
  and the HEX key flags of the workstation) is compiled only with a
  cargo feature, `ed25519-recovery` **proposed (pick)**, on
  `skyoauth-service` and `skyoauth-operator`. The Ed25519 point check
  that mTLS credentials use is outside it (section 5). The cutover
  (section 9) adds the feature, on by default, so untagged `main` keeps
  today's behaviour and the demo keeps running.
- **The release-time change**, a T13.11 sub-item, scheduled before the
  first tag (the tasks row records it), with its acceptance test:
  1. the feature is off by default, and `check-release-features.mjs`
     refuses it in a release build's feature resolution the way it
     refuses `test-support`, so the "Release build features" CI job
     (`.github/workflows/ci.yml`) exercises it;
  2. `recovery_state`'s algorithm `CHECK` is tightened to
     `mldsa87+p384`, by an in-place amendment of `0005` before the first
     tag (a forward migration after it, Appendix B); the history's
     `CHECK` is not tightened;
  3. the eligibility check below is added to `migrate`;
  4. acceptance: the release build resolves without the feature; with it
     off, an Ed25519 bootstrap is refused at the transport, a direct
     insert of an Ed25519 state row is refused by the `CHECK`, an
     Ed25519 credential is still enrolled, and the eligibility check
     refuses an Ed25519 database with its applied migrations unchanged.
- **Upgrade eligibility, before any migration** (revised 2026-12-19).
  Each migration runs in its own transaction, so a refusal inside a
  migration would leave the earlier ones of the run applied. `migrate`
  therefore checks eligibility first, on its migrate connection, before
  `MIGRATOR.run_direct` (`service/src/persistence/mod.rs`:136-146)
  applies anything, and refuses, writing nothing, when `recovery_state`
  exists and holds a row whose key is not a pair: a row of a schema that
  predates `recovery_key_algorithm` (every such key is Ed25519), or a
  row whose algorithm is `ed25519`. An empty database, a schema without
  `recovery_state` and a state without a row are eligible. The refusal
  names the cause and the remedy (recreate an untagged database; for
  Appendix B's option B1, rotate on the alpha first). Under the
  recommended plan sqlx's checksum check also refuses a database that
  applied an earlier text of `0005`; the eligibility check runs first
  so the refusal says why. Test: a database at today's schema with an
  Ed25519 row, and one at the cutover's schema with an `ed25519` row;
  `migrate` of the release refuses both, and `_sqlx_migrations` is
  unchanged.
- **Untagged databases** are recreated (the ruling above): a recreated
  instance bootstraps with a pair.
- **Until a key moves**, the Ed25519 key is trusted; on any deployment
  that uses one, the move must happen before Ed25519 forgery is
  practical (TM-15; the format note, section 8).
- **Rollback.** On `main`, reverting the code before the tightened
  `CHECK` lands; after the first tag, the forward-only rule applies and
  a rollback is a forward fix (the format note, section 8, step 6).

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
| both or neither of `--seed-file` and `--key-file`; both or neither of `--new-recovery-key` and `--new-recovery-key-file` (`sign`; `verify-challenge` allows neither, exit 4 as today) | 2 | usage |
| key type not `M`'s `recovery_key_algorithm` | 1 | `refused (KeyAlgorithm)` |
| key's public encoding not `M`'s `recovery_public_key` | 1 | `refused (KeyMismatch)` |
| the replacement key given is not `M`'s `new_recovery_public_key` | 1 | as today's expectation refusal |
| the self-check of a fresh signature fails | 1 | `refused (BadSignature)` |
| `keygen` output exists, or cannot be created, written, set to its mode or synchronized (files it created are removed) | 3 | as `--out` today |
| public key file (`--recovery-key-file`, `--new-recovery-key-file`) not of section 1, or its key not of section 2 | 1 | `refused (PublicKey)` |
| `verify-response`: any malformed or failing pair signature | 1 | `refused (BadSignature)` |
| `verify-challenge`, `sign`: a v1 challenge on a hybrid-aware build | 1 | `refused (Version)` |
| an Ed25519 flag (`--seed-file`, a HEX key flag) in a build without the Ed25519 switch | 2 | usage: the flag is unknown |

The random source has no row: AWS-LC aborts the process on a failed
draw (section 4), before any file is written. No text names a half, a
byte, an offset or a length.

### The service

| Case | Library | Wire |
| --- | --- | --- |
| bootstrap or issue: key that is not hex, not of its algorithm's length, not section 2, weak, or algorithm unknown or missing | transport check | `invalid_request` |
| bootstrap: `ed25519` without the Ed25519 switch | transport check | `invalid_request` |
| issue: downgrade (`ed25519` replacing a pair, or any `ed25519` without the switch) | `ChallengeError::RecoveryKeyAlgorithm` (new) | `invalid_request` |
| issue: new key is the current one | `ChallengeError::NotIssuable`, as today | `conflict` |
| issue: new key, or one of its halves, is in the history | `ChallengeError::RecoveryKeyRetired` (new) | `conflict` |
| restore: plan's key or algorithm is not the state's | `NotRestorable(NotBound)` | `not_restorable` |
| restore: stored key fails section 2 | `NotRestorable(WeakKey)` | `not_restorable` |
| restore: signature malformed, or either half fails | `NotRestorable(BadSignature)` | `not_restorable` |
| restore: v1 row | `NotRestorable(NotLibraryEncoding)` (pick) | `not_restorable` |
| restore: new key is the current one | `RecoveryKeyUnchanged`, unchanged | `not_restorable` |
| restore: replacement no longer acceptable (a downgrade, or a key or half in the history) | `RestoreError::RecoveryKeyRefused` (new; revised 2026-12-19, not a widening of `RecoveryKeyUnchanged`) | `not_restorable` |
| restore: the history's unique constraint fires anyway (a concurrent writer) | `RegistryError`, rolled back | `conflict` |
| `migrate` of a database holding a key that is not a pair, after the release-time change | eligibility check (section 6) | `migrate` exits non-zero, nothing applied |

Every refusal writes nothing (the savepoint rollback, as today). The
new variants carry no key, identity or half, like every variant today.

## 8. Test plan

Writing these tests is the test session's job; this is the list.

- **Known answers.** ML-DSA-87: the Wycheproof (C2SP) sets
  `mldsa_87_verify_test.json` and `mldsa_87_sign_seed_test.json`, and the
  NIST ACVP FIPS 204 key generation and signature verification vectors
  (to verify: their source and licence for vendoring). P-384:
  `ecdsa_secp384r1_sha384_p1363_test.json`. The spike ran the Wycheproof
  sets against the pinned provider: every applicable test agrees
  (Appendix A). A test with a context string is out of scope (empty
  context only, ruled). These sets run in CI for **both** halves, the
  evidence against a common-mode defect (section 4).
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
  build issues no v1 challenge and refuses a v1 row; a build without the
  Ed25519 switch refuses an Ed25519 bootstrap, and its `migrate` the
  upgrade of an Ed25519 database.
- **Randomized signing.** Two signatures of one `M` by one key differ and
  both verify (a check that signing is not accidentally deterministic,
  and that verification does not depend on it).
- **Weak and non-canonical keys.** The weak-key guard (revised
  2026-12-19): `t1` all zero; `t1` all `0xff` bytes (every coefficient
  1023); a `t1` mixing only coefficients 0 and 1023; for each, the
  Wycheproof-style forged signature verifies under the provider alone
  and the guard refuses the key; a key at exactly 1024 coefficients
  outside {0, 1, 1022, 1023} accepted and one at 1023 refused; generated
  keys never refused. A compressed, hybrid (`0x06`, `0x07`), infinity,
  off-curve and `x >= p` P-384 half, refused by the service's
  `check_ec` and by the provider; the SPKI forms of either half; each
  refused at bootstrap, at the issue and at verify.
- **Replay.** A consumed pair response replayed is `Consumed`; so is its
  `(r, n - s)` variant (malleability gives no second use).
- **The history table** (database tests): a re-enrolled retired key, and
  a new pair reusing either half of a retired pair, refused by the
  unique constraints even with the service's check bypassed; `UPDATE`
  and `DELETE` refused by the trigger and, for the runtime role, by the
  grants; an insert out of epoch order refused; the state's foreign key
  refuses a key with no history row; the generated identity equals the
  Rust value; all with separate migrate and runtime roles.
- **Upgrade eligibility** (section 6): `migrate` refuses a database at
  today's schema holding an Ed25519 row and one with an `ed25519` row,
  and `_sqlx_migrations` is unchanged after each.
- **The replacement key at `sign`**: the move from Ed25519 to a pair
  (`--seed-file` with `--new-recovery-key-file`) and a later rotation
  from a pair to a pair (`--key-file` with `--new-recovery-key-file`),
  each through restore; a replacement file that is not the plan's key
  refused.
- **The Ed25519 switch off**: Ed25519 bootstrap and challenges refused,
  the Ed25519 workstation flags unknown, an Ed25519 mTLS credential still
  enrolled.
- **Version skew**: the v1 fixtures, kept, refused by the hybrid-aware
  workstation and service.
- **Key file parser.** Exactly 200 bytes accepted; each of: a missing or
  extra newline, `\r\n`, uppercase hex, a non-hex byte, a short or long
  field, an unknown header, 256 and 257 bytes, a zero scalar, `n`, a
  scalar above `n`; the file checks of the seed file (owner, mode,
  symbolic link, a changed inode); no output contains a key byte (a
  capture test).
- **`keygen`**: under umask `0277` the key file is still `0600` and the
  public file `0644`, and `sign` accepts the key file; an existing
  output refused before any draw; a failure after the first file is
  created leaves neither file; the printed identity equals the public
  file's.
- **Identity.** The fixture value for an Ed25519 key and for a pair, in
  the service and in the operator; uniqueness in the key history.
- **Demo.** `tests/demo/m1a_5.rs` and its golden file
  (`tests/demo/golden/m1a/m1a-5.jsonl`): at the cutover (section 9) its
  Ed25519 journey runs over v2 unchanged in substance, and the pair
  journey is added (bootstrap with the pair, issue, `verify-challenge`,
  `sign --key-file`, restore, a second rotation) with the move from an
  Ed25519 key to a pair; PR 3 adds `keygen` to it.
- **Conformance rows** (`docs/testing/conformance-layout.md`, not edited
  here; tasks §8 says A32 and A64 "are amended, or a row is added, when
  the pair's format is chosen"):
  - A32: + a restore signed by the pair; + the move from Ed25519 to the
    pair; − a single half, a tampered half, a downgrade replacement, a
    retired key or half re-enrolled, a v1 challenge after the cutover,
    a replayed pair response and its `(r, n - s)` variant.
  - A64: + the offline chain with `keygen` and `--key-file`; − a key
    file of wrong mode or owner.
  - A new row, numbered by the test session: the release-time change's
    refusal of an Ed25519 recovery key (bootstrap, the tightened
    `CHECK`, the eligibility check before any migration, the release
    feature resolution).

## 9. Pull requests

Three PRs, line counts of non-test code, estimated from today's sizes
(`recovery.rs` 2606 non-test lines, `bootstrap.rs` 883, `sign.rs` 402,
`key.rs` 112, `seed_file.rs` 260):

Revised 2026-12-19 so that no PR leaves `main` between formats: the v2
cutover is one PR, in which the service, the workstation and the demo
move together.

| PR | Scope | Estimate |
| --- | --- | --- |
| 1 | Library, nothing switched over: `aws-lc-rs` as a direct dependency of `skyoauth-service` and `skyoauth-operator` (approved by the lead, 2026-12-19: `=1.19.0`, `default-features = false`, `features = ["aws-lc-sys"]`, the migration plan's PR 3 line, no version bump; `Cargo.lock` gains dependency edges only, no package, shown in the PR's lock diff); the public encoding with the weak-key guard and the service's `check_ec`, the signature encoding, the pair verifier, the identity, in both crates; the operator's pair signer from seeds; the key file and public key file parsers; the v2 `C` and `M` encoder and parser in both crates, and Ed25519 signing and verification over v2 `M`, beside v1 and unused by the binaries | about 900 |
| 2 | The cutover, service and workstation together: the schema (`0005` amended in place: algorithm, generated identity, `recovery_key_history`, triggers, foreign key; the runtime grants); bootstrap, v2-only issue, preview and restore, rotation and history, no-downgrade, the new error variants, the transport's required members and `status`, `local_transport.v2.json`; the `ed25519-recovery` switch, on by default; the workstation's v2 `verify-challenge` and `sign` (`--key-file`, the replacement-key options), `--recovery-key-file` and `--new-recovery-key-file` on `bootstrap`, `issue-challenge` and `verify-response`, and the per-algorithm signature length of `preview` and `restore`; `tests/demo/m1a_5.rs` and the operator tests moved to v2 in the same PR, and the whole flow (bootstrap, issue, verify, sign, preview, restore, a second rotation) run for Ed25519 and for the pair | about 1000 |
| 3 | `keygen`; `status --reconcile bootstrap`'s file flag; exit codes and help text; the contracts and proposals of section 5; the demo's `keygen` step | about 500, of which about 200 docs |

Then the **release-time change** (section 6), a T13.11 sub-item before
the first tag: the switch off by default and refused by the release
feature guard, the tightened `recovery_state` `CHECK`, the eligibility
check in `migrate`, and its acceptance test; about 150 lines.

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
3. **Ed25519 in the release** (revised 2026-12-19). The format note's
   section 8, step 2 has the release keep a verify-only Ed25519 path for
   the migration, and its decision 10 asks when that ends. Under the
   recommended plan (section 6) no tagged release has an Ed25519 path at
   all, so decision 10 does not arise; the format note's path is
   Appendix B, option B2, and the user's decision on alpha tagging
   chooses.
4. **Point validation** (revised 2026-12-19). The service validates the
   P-384 half with its own `check_ec` and the provider's parse; the
   operator, which has no hand-written curve code, relies on the
   provider's parse alone. This keeps D8 of the migration plan as
   recommended there (the "no elliptic-curve crate" ruling read as about
   point validation, whose code stays the service's), and the shared
   fixture keeps the two crates refusing the same points.
5. **No contradiction** was found between the brief and the provider:
   everything it requires is available in `aws-lc-rs` 1.19.0 without a
   feature or version change. Provider facts that shape the design: no
   ML-DSA context parameter (ruled: none is used); the provider's
   verifiers accept more key forms than the canonical ones (section 2's
   own checks); and no `ZeroizeOnDrop` on the key pairs (section 1).
   The first revision also listed "no seed export", which was wrong
   (`to_pkcs8v1` exports the seed form; section 5).

## Open questions

Revised 2026-12-19. Decided (Who decided what): 2 (the encodings and
the name, approved), 3 (retired keys never re-enrolled, database
enforced), 4 (SHA-384), 5 (`keygen`), 6 (no ML-DSA context; suite
`0x01` permanently empty-context), 7 (no PKCS#11 or SoftHSM2 in the
release), 8 (the coefficient-count accident guard).

Waiting on the **user's** decision about alpha tagging (relayed by the
lead):

- **Question 1, the transition** (section 6, Appendix B): the
  recommended plan (no alpha tagged before a hybrid-aware build; the
  first tag has the pair; no Ed25519 verify path in any tagged release;
  untagged databases recreated), or option B1 (a tagged Ed25519 alpha,
  moved by restoration on a hybrid-aware alpha) or B2 (the format note's
  verify-only Ed25519 path in the release).
- **Question 9, the timing of PR 2 against the first tag**: under the
  recommended plan, `0005` is amended in place, since PR 2 merges before
  the first tag; under B1 or B2, a forward migration (Appendix B).

For the lead, smaller picks this revision makes: the feature name
`ed25519-recovery`; the service's `check_ec` beside the provider's
parse; per-half uniqueness in the history; the new error variants'
names; the `keygen` file order and modes.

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

**What `=1.19.0` pins** (revised 2026-12-19). It pins `aws-lc-rs` only:
`aws-lc-rs` 1.19.0 requires `aws-lc-sys` `0.47.0` as a caret range (its
`Cargo.toml`, read in the registry), so a later 0.47.x is allowed by the
manifest and only `Cargo.lock` holds 0.47.0; a lock update that moves it
is a reviewed change like any other. **No FIPS claim** is made: the
build uses `aws-lc-sys`, not `aws-lc-fips-sys`, so nothing here is a
FIPS 140-3 validated module, and the design says "CNSA 2.0 aligned" for
the algorithms only.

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
| seed export of a generated key | through `to_pkcs8v1`, the seed form (corrected 2026-12-19; the first revision said "no API") |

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
pair type implements `ZeroizeOnDrop`; both derive `Clone`, which takes a
reference to the same `EVP_PKEY` (`src/evp_pkey.rs`:564-574), not a
copy.

**Random source**: AWS-LC's `RAND_bytes`, `getrandom` preferred over
`/dev/urandom` (`crypto/rand_extra/urandom.c`:76-81); it returns only on
success and aborts on failure (`crypto/fipsmodule/rand/rand.c`:553,
:565, :619-625). ECDSA mixes SHA-512 of the private key and the digest
into its nonce draw (`crypto/fipsmodule/ecdsa/ecdsa.c`:280-300). Both
read in the `aws-lc-sys` 0.47.0 source for this revision.

**SoftHSM2** is not installed on the spike's host; no PKCS#11 test was
run (not in the release, ruled 2026-12-19).

## Appendix B. Alternatives for the alpha tagging decision

Added 2026-12-19. The user's decision on alpha tagging chooses between
the recommended plan (section 6) and these two; each is written so the
document flips to it by replacing section 6's table and the "How it
lands" paragraph of section 5.

**B1. A tagged alpha with an Ed25519 key, moved by restoration.** An
alpha is tagged before the hybrid-aware build. Then a tagged database
can hold an Ed25519 key, and the owner's 2026-12-12 rulings apply as
written: the move is an operator restoration on a hybrid-aware **tagged
alpha** (Ed25519 switch on), and the first non-alpha release (switch
off) refuses Ed25519 ("the first non-alpha release refuses them, alpha
accepts", the brief). Differences from section 6:

- the schema arrives by a forward migration with an upgrade
  precondition, not by amending `0005`: it adds the columns with
  `DEFAULT 'ed25519'`, creates the history and backfills one row, for
  the current key (its identity computed by the generated column, with
  `E'\n'` in the preimage), adds the foreign key, then drops the
  default; tracking of retired keys starts at that migration (section
  5);
- the release's tightened `CHECK` is a forward migration too, and the
  eligibility check before it (section 6) is what stops an Ed25519
  database: its refusal tells the operator to rotate on the alpha
  first; the alpha binary keeps running meanwhile;
- the release-time change ships with the first non-alpha release, not
  before the first tag.

**B2. The format note's verify-only Ed25519 path in the release.** The
release keeps verifying an enrolled Ed25519 key (enrolling none), so an
operator may move a tagged alpha's key by a restoration on the release
itself. This conflicts with the brief's "the first non-alpha release
refuses them"; it would need the owner to change that rule, and the
format note's decision 10 (when the path ends) to be answered. The
eligibility check would then refuse nothing at the release; the switch
would stay on in the release for verification only.

**Test vectors** came from the `wycheproof` 0.7.0 crate on crates.io,
which bundles the C2SP Wycheproof JSON files; they were used as data
only.
