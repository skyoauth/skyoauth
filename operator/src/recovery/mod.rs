//! The offline recovery formats (ADR-013 items 7 and 8;
//! docs/proposals/recovery-verified-response.md, section 4).
//!
//! # Keys
//!
//! The recovery public key, [`RecoveryPublicKey`], is the raw 32-byte
//! Ed25519 public key, and in text 64 lowercase hexadecimal digits. The
//! service refuses a key that is small-order, non-canonically encoded or
//! undecodable at every enrollment point (the bootstrap key, the plan's new
//! key at the issue and again at the restore; user ruling, 2026-11-24), so
//! the workstation runs the same checks in the same order before it hands
//! a key over.
//!
//! # What is signed
//!
//! The service issues a challenge as the bytes `M`, which the recovery key
//! signs (`skyoauth_service::persistence::registry::recovery`, module docs
//! "What is signed"):
//!
//! ```text
//! C = canonical JSON of {"actor_id": "deployment_operator",
//!       "expected_revision", "expires_at" (µs), "id",
//!       "kind": "operator_restoration", "plan", "tenant_id": null}
//! M = "skyoauth.recovery_challenge.v1\n" || C
//! ```
//!
//! `C` has its members sorted byte-wise at both levels, no whitespace,
//! integers (`i64` only) in decimal and strings escaped as the service
//! escapes them. The plan is closed: exactly the eight members
//! [`PLAN_INSTANCE_ID`], [`PLAN_RECOVERY_KEY_EPOCH`] (an integer),
//! [`PLAN_ADMIN_ID`], [`PLAN_CREDENTIAL_ID`], [`PLAN_BINDING_ID`],
//! [`PLAN_PUBLIC_IDENTITY`], [`PLAN_TRUST_ANCHOR_REF`] and
//! [`PLAN_NEW_RECOVERY_PUBLIC_KEY`] (the others strings).
//!
//! [`parse_challenge`] reads `M` strictly, then re-encodes what it read
//! with [`canonical_json`] and requires the same bytes, so a non-canonical
//! or extended `C` is never accepted (provisional lead pick, 2026-11-24).
//! It refuses an `M` over [`MAX_CHALLENGE_BYTES`] before reading it, and
//! reads the rest in time linear in its length.
//! [`check_challenge`] then checks the challenge against what the operator
//! expects ([`Expectations`]) and the operator's clock; only its result, a
//! [`VerifiedChallenge`], is meant to be signed.
//!
//! # Signing and verifying
//!
//! [`sign_challenge`] signs a [`VerifiedChallenge`] with a
//! [`RecoverySigner`] ([`SoftwareSigner`] for a seed held in memory): only
//! a challenge whose replacement the operator confirmed (the public
//! identity, its trust anchor and the new recovery public key were all
//! expected and matched; the server-generated `admin_id`, `credential_id`
//! and `binding_id` are deliberately not),
//! never with the plan's new key, over `M` itself, and only once the
//! signature verifies as the service verifies it. A signer is asked to
//! sign only a [`SigningRequest`], which [`sign_challenge`] alone makes,
//! so those checks hold for every signature this crate asks of a signer,
//! and a [`SoftwareSigner`] signs nothing else. [`verify_response`]
//! checks a signature over a challenge's `M` as the service's restore
//! does: 64 bytes, then `ed25519-dalek`'s `verify_strict`. The result,
//! [`SignedResponse`], is the challenge's operation ID and the 64 bytes.
//!
//! The seed of a [`SoftwareSigner`] is never written or shown, and the
//! signer's copies are wiped from memory, as a best effort with documented
//! limits (see [`SoftwareSigner`], "The seed").
//!
//! The fixtures `tests/conformance/fixtures/_recovery/key.v1.json`,
//! `challenge.v1.json` and `signature.v1.json` hold the known answers both
//! sides check; `recovery.test-key.json` holds the test-only keys that
//! sign them.
//!
//! # The hybrid pair
//!
//! The primitives of the hybrid recovery key, ML-DSA-87 and ECDSA P-384
//! (`mldsa87+p384`, T13.11; docs/proposals/recovery-hybrid-key.md,
//! sections 1 to 4), which no command uses yet (PR 1a of that proposal):
//!
//! - [`PairPublicKey`]: the canonical public encoding of section 2,
//!   [`PAIR_PUBLIC_KEY_LENGTH`] bytes, read strictly, with the provider's
//!   parse of each half and the weak-key guard of the ML-DSA-87 half;
//! - [`verify_pair_signature`]: the signature encoding of section 4,
//!   [`PAIR_SIGNATURE_LENGTH`] bytes, both halves verified over the same
//!   message and both required, one refusal for every failure;
//! - [`recovery_key_identity`]: the recovery identity of section 3,
//!   `recovery-sha384:` and 96 lowercase hexadecimal digits, for either
//!   algorithm;
//! - [`PairSigner`]: the pair built from its two secrets, the ML-DSA-87
//!   seed and the P-384 scalar, which signs a [`SigningRequestV2`] with
//!   both halves, and by its type nothing else: never a [`SigningRequest`],
//!   so never a challenge of the format v1;
//! - [`parse_key_file`] and [`parse_public_key_file`]: the text of the key
//!   file and of the public key file of section 1, bytes to keys. Reading
//!   the files (their checks and bounds) is the binary's.
//!
//! # The challenge format v2
//!
//! The challenge format of the hybrid recovery key
//! (docs/proposals/recovery-hybrid-key.md, section 4; the format note,
//! section 4), for Ed25519 keys and the pair alike, beside the format v1
//! above, which is unchanged. No command uses it yet (PR 1b of that
//! proposal):
//!
//! ```text
//! C = canonical JSON of the same seven members as in the format v1,
//!     "kind": "operator_restoration" among them, with a plan of eleven:
//!     the eight of the format v1, plus
//!       "recovery_key_algorithm"      the signing key's: "ed25519" or
//!                                     "mldsa87+p384"
//!       "recovery_public_key"         the signing key, lowercase hex of its
//!                                     encoding (64 or 5390 digits)
//!       "new_recovery_key_algorithm"  the new key's, likewise
//!     and "new_recovery_public_key" the new key's encoding in lowercase
//!     hex, 64 or 5390 digits by its algorithm
//! M = "skyoauth.recovery_challenge.v2\n" || C
//! ```
//!
//! `C` is written and read as in the format v1 (byte-wise order at both
//! levels, no whitespace, the same escapes), by [`canonical_json_v2`],
//! [`challenge_message_v2`] and [`parse_challenge_v2`] over a
//! [`RestorationPlanV2`], whose two keys are [`RecoveryKey`]s of either
//! algorithm. [`check_challenge_v2`] checks a [`ChallengeV2`] against the
//! operator's [`ExpectationsV2`], as [`check_challenge`] does.
//!
//! [`sign_challenge_v2`] signs a [`VerifiedChallengeV2`] with Ed25519,
//! through a [`RecoverySignerV2`] whose key must be the plan's
//! `recovery_public_key`, as a [`SigningRequestV2`]: a request type of its
//! own, which only [`sign_challenge_v2`] makes, so neither format's request
//! can be signed as the other's. [`verify_response_v2`] checks a signature
//! over a v2 `M` with the plan's own recovery key, Ed25519 or the pair.
//! The prefix of `M` separates the two formats: each parser refuses the
//! other's `M`.
//!
//! No I/O or clock is used: the time is the caller's. Randomness, drawn by
//! `aws-lc-rs` from the operating system, is used in two places: the
//! [`PairSigner`], both halves of which sign hedged (the owner's exception
//! for the recovery signer, 2026-12-12), and [`generate_key`], which makes a
//! new pair (`keygen`, ruled 2026-12-19); everything else, Ed25519 signing
//! included, is deterministic.

pub(crate) mod canonical;
mod challenge;
mod challenge_v2;
mod key;
mod key_file;
mod pair;
mod pair_sign;
mod sign;

use std::time::Duration;

pub use canonical::{canonical_json, canonical_json_v2, challenge_message, challenge_message_v2};
pub use challenge::{
    Challenge, ChallengeError, Expectations, Refusal, RestorationPlan, VerifiedChallenge,
    check_challenge, parse_challenge,
};
pub use challenge_v2::{
    ChallengeV2, ExpectationsV2, RecoveryKey, RestorationPlanV2, VerifiedChallengeV2,
    check_challenge_v2, parse_challenge_v2,
};
pub use key::{KeyError, RecoveryPublicKey};
pub use key_file::{
    GeneratedKey, KeyTextError, KeygenError, PublicKeyTextError, generate_key, parse_key_file,
    parse_public_key_file,
};
pub use pair::{
    PairKeyError, PairPublicKey, PairVerifyError, RecoveryKeyAlgorithm, recovery_key_identity,
    verify_pair_signature,
};
pub use pair_sign::{PairSeedError, PairSigner};
pub use sign::{
    PairSignedResponse, RecoverySigner, RecoverySignerV2, SignError, SignedResponse, SignerError,
    SigningRequest, SigningRequestV2, SoftwareSigner, VerifyError, sign_challenge,
    sign_challenge_pair, sign_challenge_v2, verify_response, verify_response_v2,
};

/// The length of a recovery public key, in bytes (the service's
/// `RECOVERY_PUBLIC_KEY_LENGTH`).
pub const RECOVERY_PUBLIC_KEY_LENGTH: usize = 32;

/// The length of a recovery signature, in bytes: a pure Ed25519 signature
/// (RFC 8032).
pub const SIGNATURE_LENGTH: usize = 64;

/// The domain-separation prefix of `M` the service issues, with its
/// newline: the challenge format v2's, [`CHALLENGE_PREFIX_V2`]
/// (docs/proposals/recovery-hybrid-key.md, section 9, "Protected tests in
/// PR 2"). The format v1's is [`CHALLENGE_PREFIX_V1`], kept for the
/// checks that refuse it.
pub const CHALLENGE_PREFIX: &[u8] = CHALLENGE_PREFIX_V2;

/// The domain-separation prefix of `M` in the challenge format v1, with
/// its newline, which the service no longer issues.
pub const CHALLENGE_PREFIX_V1: &[u8] = b"skyoauth.recovery_challenge.v1\n";

/// The domain-separation prefix of `M` in the challenge format v2, with
/// its newline (the service's `CHALLENGE_PREFIX_V2`).
pub const CHALLENGE_PREFIX_V2: &[u8] = b"skyoauth.recovery_challenge.v2\n";

/// The one challenge kind, `C`'s `kind` (the service's
/// `OPERATOR_RESTORATION`).
pub const OPERATOR_RESTORATION: &str = "operator_restoration";

/// The actor that records a challenge, `C`'s `actor_id` (the service's
/// `DEPLOYMENT_OPERATOR_ACTOR`).
pub const DEPLOYMENT_OPERATOR_ACTOR: &str = "deployment_operator";

/// The shortest TTL the service gives a challenge: 1 second.
pub const MIN_CHALLENGE_TTL: Duration = Duration::from_secs(1);

/// The TTL the service gives a challenge when its caller has no other: 5
/// minutes.
pub const DEFAULT_CHALLENGE_TTL: Duration = Duration::from_secs(5 * 60);

/// The longest TTL the service gives a challenge: 15 minutes. Also the
/// furthest ahead of the operator's clock that [`check_challenge`] accepts
/// an expiry.
pub const MAX_CHALLENGE_TTL: Duration = Duration::from_secs(15 * 60);

/// The largest `M` [`parse_challenge`] reads, in bytes: 64 KiB, the
/// deployment-local transport's largest request line (the service's
/// `MAX_REQUEST_BYTES`). An `M` the service issues is far smaller: the
/// plan's `public_identity` and `trust_anchor_ref` are at most 2048 bytes
/// each, and its other strings are identifiers (inferred bound).
pub const MAX_CHALLENGE_BYTES: usize = 64 * 1024;

/// The plan member that names the instance.
pub const PLAN_INSTANCE_ID: &str = "instance_id";

/// The plan member that names the epoch of the key that must sign.
pub const PLAN_RECOVERY_KEY_EPOCH: &str = "recovery_key_epoch";

/// The plan member that names the replacement operator.
pub const PLAN_ADMIN_ID: &str = "admin_id";

/// The plan member that names the replacement's credential.
pub const PLAN_CREDENTIAL_ID: &str = "credential_id";

/// The plan member that names the replacement's role binding.
pub const PLAN_BINDING_ID: &str = "binding_id";

/// The plan member that holds the replacement credential's public identity.
pub const PLAN_PUBLIC_IDENTITY: &str = "public_identity";

/// The plan member that holds the replacement credential's trust anchor
/// reference.
pub const PLAN_TRUST_ANCHOR_REF: &str = "trust_anchor_ref";

/// The plan member that holds the new recovery public key, 64 lowercase
/// hexadecimal digits (in the format v2, the lowercase hexadecimal digits
/// of the encoding of [`PLAN_NEW_RECOVERY_KEY_ALGORITHM`]: 64 or 5390).
pub const PLAN_NEW_RECOVERY_PUBLIC_KEY: &str = "new_recovery_public_key";

/// Format v2: the plan member that names the algorithm of the recovery key
/// that must sign, [`ED25519_ALGORITHM`] or [`PAIR_ALGORITHM`].
pub const PLAN_RECOVERY_KEY_ALGORITHM: &str = "recovery_key_algorithm";

/// Format v2: the plan member that holds the recovery key that must sign,
/// the lowercase hexadecimal digits of its encoding (64 or 5390).
pub const PLAN_RECOVERY_PUBLIC_KEY: &str = "recovery_public_key";

/// Format v2: the plan member that names the algorithm of the new recovery
/// public key, [`ED25519_ALGORITHM`] or [`PAIR_ALGORITHM`].
pub const PLAN_NEW_RECOVERY_KEY_ALGORITHM: &str = "new_recovery_key_algorithm";

/// The name of the Ed25519 recovery key's algorithm, in the identity's
/// preimage (docs/proposals/recovery-hybrid-key.md, section 3).
pub const ED25519_ALGORITHM: &str = "ed25519";

/// The name of the hybrid pair's algorithm, ML-DSA-87 and ECDSA P-384
/// with SHA-384 (section 2; approved, 2026-12-19).
pub const PAIR_ALGORITHM: &str = "mldsa87+p384";

/// The encoding version byte of the pair's public encoding and of its
/// signature encoding, the first byte of each (sections 2 and 4).
pub const PAIR_ENCODING_VERSION: u8 = 0x01;

/// The suite byte of [`PAIR_ALGORITHM`], the second byte of the public
/// encoding and of the signature encoding: pure ML-DSA-87 with an empty
/// context and ECDSA P-384 with SHA-384, permanently (ruled, 2026-12-19).
pub const PAIR_SUITE: u8 = 0x01;

/// The length of an ML-DSA-87 public key, in bytes (FIPS 204: `rho`, 32
/// bytes, and `t1`, 2560 bytes).
pub const MLDSA87_PUBLIC_KEY_LENGTH: usize = 2592;

/// The length of an uncompressed SEC1 P-384 point, in bytes: `0x04`, `X`
/// and `Y`, 48 bytes each.
pub const P384_POINT_LENGTH: usize = 97;

/// The length of the pair's public encoding, in bytes: the version, the
/// suite, a `u16` length, the ML-DSA-87 key, a `u16` length and the P-384
/// point (section 2).
pub const PAIR_PUBLIC_KEY_LENGTH: usize = 4 + MLDSA87_PUBLIC_KEY_LENGTH + 2 + P384_POINT_LENGTH;

/// The length of an ML-DSA-87 signature, in bytes.
pub const MLDSA87_SIGNATURE_LENGTH: usize = 4627;

/// The length of a fixed-size P-384 signature, `r` and `s`, 48 bytes each,
/// big-endian.
pub const P384_SIGNATURE_LENGTH: usize = 96;

/// The length of the pair's signature encoding, in bytes: the version,
/// the suite, a `u16` length, the ML-DSA-87 signature, a `u16` length and
/// the P-384 signature (section 4).
pub const PAIR_SIGNATURE_LENGTH: usize = 4 + MLDSA87_SIGNATURE_LENGTH + 2 + P384_SIGNATURE_LENGTH;

/// The length of an ML-DSA-87 seed, in bytes (FIPS 204 `xi`).
pub const MLDSA87_SEED_LENGTH: usize = 32;

/// The length of a P-384 private scalar, in bytes, big-endian and padded
/// to this length on the left.
pub const P384_SCALAR_LENGTH: usize = 48;

/// The prefix of a recovery identity (section 3).
pub const RECOVERY_IDENTITY_PREFIX: &str = "recovery-sha384:";

/// The length of a recovery identity, in characters: the prefix and the
/// 96 lowercase hexadecimal digits of a SHA-384 digest.
pub const RECOVERY_IDENTITY_LENGTH: usize = 112;

/// The first line of the key file, without its newline (section 1).
pub const KEY_FILE_HEADER: &str = "skyoauth-recovery-key-v1 mldsa87+p384";

/// The start of the first line of every version of the key file: a file
/// that starts with it but does not start with [`KEY_FILE_HEADER`] is of a
/// version this build does not read.
pub const KEY_FILE_VERSION_PREFIX: &str = "skyoauth-recovery-key-v";

/// The length of the key file, in bytes: the header, the 64 digits of the
/// seed and the 96 digits of the scalar, each line ended by a newline.
pub const KEY_FILE_LENGTH: usize =
    KEY_FILE_HEADER.len() + 1 + 2 * MLDSA87_SEED_LENGTH + 1 + 2 * P384_SCALAR_LENGTH + 1;

/// The most bytes the binary reads of a key file: a longer file is an I/O
/// refusal, not a content one (section 1, "Size bound").
pub const MAX_KEY_FILE_BYTES: usize = 256;

/// The first line of the public key file, without its newline (section
/// 1).
pub const PUBLIC_KEY_FILE_HEADER: &str = "skyoauth-recovery-public-key-v1 mldsa87+p384";

/// The length of the public key file, in bytes: the header and the
/// lowercase hexadecimal digits of the public encoding, each line ended by
/// a newline.
pub const PUBLIC_KEY_FILE_LENGTH: usize =
    PUBLIC_KEY_FILE_HEADER.len() + 1 + 2 * PAIR_PUBLIC_KEY_LENGTH + 1;

/// The most bytes the binary reads of a public key file: 8 KiB.
pub const MAX_PUBLIC_KEY_FILE_BYTES: usize = 8 * 1024;
