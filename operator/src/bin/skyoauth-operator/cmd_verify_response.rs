//! `verify-response`: checks a response artifact's signature over a
//! challenge with a recovery public key, as the service's restore does.
//! Neither the signature nor any part of it is printed, whatever the
//! result.

use skyoauth_operator::{
    local::{MAX_REPLY_BYTES, MAX_REQUEST_BYTES},
    recovery::{RecoveryKey, VerifyError, verify_response_v2},
};

use crate::{Failure, Outcome, args::VerifyResponse, artifact, input, show::quoted};

/// The largest response artifact: a response is sent as a `restore`
/// request, whose line is at most [`MAX_REQUEST_BYTES`] and holds more than
/// the artifact.
pub const MAX_RESPONSE_BYTES: usize = MAX_REQUEST_BYTES;

pub fn run(flags: &VerifyResponse) -> Outcome {
    match check(flags) {
        Ok(output) => Outcome {
            output,
            result: Ok(()),
        },
        Err(failure) => failure.into(),
    }
}

fn check(flags: &VerifyResponse) -> Result<String, Failure> {
    let challenge_bytes = input::read_file("--challenge", &flags.challenge, MAX_REPLY_BYTES)?;
    let response_bytes = input::read_file("--response", &flags.response, MAX_RESPONSE_BYTES)?;
    let challenge = artifact::challenge(&challenge_bytes)?;
    let response = artifact::response(&response_bytes)?;
    if response.operation_id != challenge.operation_id() {
        return Err(Failure::Refused(
            "refused (OtherOperation): the response is for another operation than the challenge"
                .to_owned(),
        ));
    }
    let key = input::recovery_key("--recovery-key-file", &flags.key)?;
    verify_response_v2(&key, &challenge, &response.signature).map_err(|err| match (&key, err) {
        (_, VerifyError::OtherKey) => Failure::Refused(format!("refused (KeyMismatch): {err}")),
        // Every failure of a pair signature is one refusal
        // (docs/proposals/recovery-hybrid-key.md, section 7).
        (RecoveryKey::Pair(_), _) => Failure::Refused(format!("refused (BadSignature): {err}")),
        (RecoveryKey::Ed25519(_), _) => Failure::Refused(format!("refused ({err:?}): {err}")),
    })?;
    let how = match key {
        RecoveryKey::Ed25519(_) => "verify_strict",
        RecoveryKey::Pair(_) => "both halves of the pair",
    };
    Ok(format!(
        "operation_id: {}\n\
         result: ok; the signature verifies with the given recovery public key over the \
         challenge ({how})\n",
        quoted(challenge.operation_id())
    ))
}
