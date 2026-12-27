//! `sign`: checks a challenge artifact (of the format v2) as
//! `verify-challenge` does, with every expectation required, then signs it
//! with the seed file's Ed25519 key ([`sign_challenge_v2`] with a
//! [`SoftwareSigner`], where the `ed25519-recovery` switch is on) or the
//! key file's pair ([`sign_challenge_pair`], the pair's own entry point)
//! and writes the response artifact to a new file, `--out` (required).
//!
//! In this order: the challenge artifact is read, then a replacement's
//! public key file, then the clock, and the challenge is checked; then the
//! signing key's algorithm is compared with `M`'s
//! (`refused (KeyAlgorithm)`); only then is the seed or key file read and
//! the signer made, and the library's entry point refuses a key that is
//! not `M`'s (`refused (KeyMismatch)`), an unconfirmed replacement and a
//! new recovery key that is the signer's own, and checks its own
//! signature before it returns it (`refused (BadSignature)`); the response
//! is written last. So nothing is written, and no secret is read, for a
//! challenge that is refused. The signature is never
//! printed: it goes to the `--out` file only, never to standard output,
//! whose descriptor may be closed (the Rust runtime reopens it on
//! `/dev/null` on Unix, so the response would be lost with exit 0) or
//! redirected to a file that is not created new nor of mode 0600.

use std::{fmt::Write as _, path::Path};

#[cfg(feature = "ed25519-recovery")]
use skyoauth_operator::recovery::{SoftwareSigner, sign_challenge_v2};
use skyoauth_operator::{
    local::{MAX_REPLY_BYTES, Op, Request, ResponseRequest},
    recovery::{
        ExpectationsV2, KeyTextError, MAX_KEY_FILE_BYTES, RecoveryKeyAlgorithm, SignError,
        VerifiedChallengeV2, check_challenge_v2, parse_key_file, sign_challenge_pair,
    },
};

use crate::{
    Failure, Outcome,
    args::{Sign, SignerFile},
    artifact,
    cmd_verify_challenge::clock,
    input, out_file, seed_file,
    show::quoted,
};

pub fn run(flags: &Sign) -> Outcome {
    match sign(flags) {
        Ok(output) => Outcome {
            output,
            result: Ok(()),
        },
        Err(failure) => failure.into(),
    }
}

fn sign(flags: &Sign) -> Result<String, Failure> {
    let bytes = input::read_file("--challenge", &flags.challenge, MAX_REPLY_BYTES)?;
    let challenge = artifact::challenge(&bytes)?;
    let new_recovery_key = input::recovery_key("--new-recovery-key-file", &flags.new_recovery_key)?;
    // The clock is read last, just before the check.
    let clock = clock(flags.now)?;
    let expectations = ExpectationsV2 {
        instance_id: &flags.instance_id,
        now_micros: clock.now_micros,
        recovery_key_epoch: Some(flags.epoch),
        replacement_public_identity: Some(&flags.replacement_identity),
        trust_anchor_ref: Some(&flags.trust_anchor),
        new_recovery_public_key: Some(&new_recovery_key),
    };
    let verified = check_challenge_v2(&challenge, &expectations)
        .map_err(|refusal| Failure::Refused(format!("refused ({refusal:?}): {refusal}")))?;
    let signing_algorithm = match &flags.signer_file {
        #[cfg(feature = "ed25519-recovery")]
        SignerFile::Seed(_) => RecoveryKeyAlgorithm::Ed25519,
        SignerFile::Pair(_) => RecoveryKeyAlgorithm::MlDsa87P384,
    };
    // The key type must be `M`'s, before any secret is read.
    if challenge.plan().recovery_public_key.algorithm() != signing_algorithm {
        return Err(Failure::Refused(
            "refused (KeyAlgorithm): the signing key is not of the challenge's \
             recovery_key_algorithm"
                .to_owned(),
        ));
    }
    let signed = match &flags.signer_file {
        #[cfg(feature = "ed25519-recovery")]
        SignerFile::Seed(path) => sign_ed25519(path, &verified)?,
        SignerFile::Pair(path) => sign_pair(path, &verified)?,
    };
    let response = response_artifact(&signed.operation_id, &signed.signature)?;
    out_file::write_new(&flags.out, response.as_bytes())?;
    let mut output = String::new();
    // Writing to a `String` cannot fail.
    let _ = write!(
        output,
        "clock: {} {}\n\
         operation_id: {}\n\
         replacement_confirmed: yes\n\
         result: ok; the challenge is signed, the response artifact is written to --out\n",
        clock.source,
        clock.now_micros,
        quoted(&signed.operation_id),
    );
    Ok(output)
}

/// A signed response of either algorithm, as the artifact writes it.
struct Signed {
    operation_id: String,
    signature: Vec<u8>,
}

/// A refusal of the library's signing entry point, in the texts of
/// docs/proposals/recovery-hybrid-key.md, section 7: the key's public
/// encoding not `M`'s (`KeyMismatch`), a fresh signature that does not
/// verify (`BadSignature`), else the refusal's own name.
fn sign_refusal(err: SignError) -> Failure {
    match err {
        SignError::OtherSigningKey => Failure::Refused(format!("refused (KeyMismatch): {err}")),
        SignError::NotVerified => Failure::Refused(format!("refused (BadSignature): {err}")),
        other => Failure::Refused(format!("refused ({other:?}): {other}")),
    }
}

/// Signs with the Ed25519 seed of the seed file at `path`.
///
/// The seed and the signer live in this function only, and neither is
/// moved or copied by value: the seed is a `seed_file::Seed`, read in
/// place, which `from_seed` borrows and wipes in place once the signing
/// key is made (and which is wiped again on drop); the signer stays in its
/// `Result`, borrowed, and its signing key is wiped when the function
/// returns, on every return.
#[cfg(feature = "ed25519-recovery")]
fn sign_ed25519(path: &Path, verified: &VerifiedChallengeV2<'_>) -> Result<Signed, Failure> {
    let mut seed = seed_file::Seed::default();
    seed_file::read(path, &mut seed)?;
    let signer = SoftwareSigner::from_seed(&mut seed);
    let signer = match &signer {
        Ok(signer) => signer,
        Err(err) => {
            return Err(Failure::Refused(format!(
                "--seed-file: the seed's public key is refused ({err:?}): {err}"
            )));
        }
    };
    let signed = sign_challenge_v2(verified, signer).map_err(sign_refusal)?;
    Ok(Signed {
        operation_id: signed.operation_id().to_owned(),
        signature: signed.signature().to_vec(),
    })
}

/// Signs with the pair of the key file at `path` (`--key-file`).
///
/// The file's bytes are read into a buffer wiped on drop; the library's
/// parser builds the pair from them (its key pairs are freed and cleansed
/// when the signer drops, at the end of this function).
fn sign_pair(path: &Path, verified: &VerifiedChallengeV2<'_>) -> Result<Signed, Failure> {
    let mut buffer = seed_file::KeyFileBuffer::new([0; MAX_KEY_FILE_BYTES + 1]);
    let length = seed_file::read_key_file(path, &mut buffer)?;
    let signer = parse_key_file(&buffer[..length]).map_err(|err| {
        Failure::Refused(match err {
            KeyTextError::UnknownVersion => "--key-file: unknown key file version".to_owned(),
            KeyTextError::NotRecoveryKey => {
                "--key-file: the file is not a recovery key file".to_owned()
            }
            KeyTextError::KeyNotValid => "--key-file: the key is not valid".to_owned(),
        })
    })?;
    let signed = sign_challenge_pair(verified, &signer).map_err(sign_refusal)?;
    Ok(Signed {
        operation_id: signed.operation_id().to_owned(),
        signature: signed.signature().to_vec(),
    })
}

/// The response artifact of a signed response: the `restore` request line
/// of the transport's codec without its `op` member, so the operation ID is
/// escaped and the signature written exactly as a `restore` request
/// carries them.
fn response_artifact(operation_id: &str, signature: &[u8]) -> Result<String, Failure> {
    let cannot =
        || Failure::Refused("the response cannot be written as a restore request".to_owned());
    let line = Request::Restore(ResponseRequest {
        operation_id: operation_id.to_owned(),
        signature: signature.to_vec(),
    })
    .encode()
    .map_err(|_| cannot())?;
    let op_member = format!("{{\"op\":\"{}\",", Op::Restore.as_str());
    let line = std::str::from_utf8(line.as_bytes()).map_err(|_| cannot())?;
    let members = line.strip_prefix(&op_member).ok_or_else(cannot)?;
    Ok(format!("{{{members}"))
}
