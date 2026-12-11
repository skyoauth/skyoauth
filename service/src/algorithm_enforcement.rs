//! The enforcement of the signature algorithm policy
//! (`docs/proposals/signature-algorithm-policy.md`, slice 2): the verdict
//! on one new use of a key algorithm, and the WARN lines of section 4 and
//! section 5.
//!
//! Every writer reads the policy from the instance security policy row
//! (L3; [`crate::persistence::registry::share_signature_algorithm_policy`]),
//! never from the process's variable, and checks it after every structural
//! and validity check of its own (section 5: a malformed or weak key keeps
//! its existing error). A `refused` key is refused with the writer's typed
//! error; a `flagged` one is accepted, and the writer appends its
//! `<entity>.use_flagged_algorithm` event where section 4 says so
//! ([`FLAGGED_USE_VERB`]).
//!
//! # The WARN lines
//!
//! - `signature_algorithm.flagged` ([`warn_flagged`]): an accepted new use
//!   of a flagged key, naming the surface, the object's ID and the policy
//!   key. It is logged where the write's check accepts the key, inside its
//!   transaction (inferred): a later failure of the same transaction can
//!   leave a line for a write that did not commit.
//! - `signature_algorithm.refused` ([`warn_refused`]): a refused new use,
//!   naming the surface, the policy key and the state, so an operator can
//!   tell a policy refusal apart from another `invalid_request` (section 5,
//!   "One code for a refused algorithm"; the alert's name is this slice's
//!   pick).
//!
//! Neither line carries a key, an identity hash, a JWK member or any other
//! text of the request: the policy key's name (`ed25519`, `p256`, ...) is
//! the only algorithm value, and the object ID is a server-assigned ID.

use crate::algorithm_policy::{AlgorithmPolicy, AlgorithmState, PolicyKey};
use crate::ids::{IdError, IdGenerator, IdKind, RandomIds};

/// The alert of an accepted new use of a flagged key.
pub const FLAGGED_ALERT: &str = "signature_algorithm.flagged";

/// The alert of a refused new use of a refused key.
pub const REFUSED_ALERT: &str = "signature_algorithm.refused";

/// The verb of the audit event of a new use of a flagged key:
/// `<entity>.use_flagged_algorithm` (section 4, its pick).
pub const FLAGGED_USE_VERB: &str = "use_flagged_algorithm";

/// The audit action of a new use of a flagged key by an operator
/// credential.
pub const ADMIN_CREDENTIAL_FLAGGED: &str = "admin_credential.use_flagged_algorithm";

/// The audit action of a new use of a flagged key by a resource server
/// checker.
pub const CHECKER_FLAGGED: &str = "resource_server_checker.use_flagged_algorithm";

/// The audit action of a new use of a flagged key by a keyset version.
pub const KEYSET_VERSION_FLAGGED: &str = "trust_keyset_version.use_flagged_algorithm";

/// The audit action of a new use of a flagged algorithm name by a trust
/// source.
pub const TRUST_SOURCE_FLAGGED: &str = "trust_source.use_flagged_algorithm";

/// The verdict on one new use of `key` under `policy`: `Err(Refused)` for
/// a refused key, after its WARN on `surface`; otherwise whether the key
/// is flagged. The caller logs a flagged use with [`warn_flagged`] once the
/// object's ID is known.
pub fn check_new_use(
    policy: &AlgorithmPolicy,
    surface: &'static str,
    key: PolicyKey,
) -> Result<bool, Refused> {
    match policy.state(key) {
        AlgorithmState::Allowed => Ok(false),
        AlgorithmState::Flagged => Ok(true),
        AlgorithmState::Refused => {
            warn_refused(surface, key);
            Err(Refused)
        }
    }
}

/// The ID of a write's `<entity>.use_flagged_algorithm` event (section 4):
/// `injected`, the one a `*_with_flagged_event` entry point brings (those
/// entry points exist so a caller, a test included, names the event), or
/// otherwise a new one from the production generator ([`RandomIds`]), for
/// the entry points kept with their signature from before slice 2, which
/// bring none: their flagged write applies with its event as the others'.
/// Called only once the write accepted a flagged key, so a write without
/// one takes no ID.
///
/// # Errors
///
/// The generator's [`IdError`]; the caller writes nothing (a server error,
/// as for every ID it cannot get).
pub(crate) fn flagged_use_id(injected: Option<&str>) -> Result<String, IdError> {
    match injected {
        Some(id) => Ok(id.to_owned()),
        None => RandomIds::new().new_id(IdKind::AuditEvent),
    }
}

/// A new use the policy refuses. Carries nothing: each writer maps it to
/// its own typed error (section 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

/// The WARN `signature_algorithm.flagged` of an accepted new use of the
/// flagged `key` on `surface` by the object `object_id`.
pub fn warn_flagged(surface: &'static str, object_id: &str, key: PolicyKey) {
    tracing::warn!(
        alert = FLAGGED_ALERT,
        surface,
        object_id,
        key = %key,
        state = AlgorithmState::Flagged.name(),
        "a write accepted a key algorithm the signature algorithm policy flags"
    );
}

/// The WARN `signature_algorithm.refused` of a refused new use of `key` on
/// `surface`.
pub fn warn_refused(surface: &'static str, key: PolicyKey) {
    tracing::warn!(
        alert = REFUSED_ALERT,
        surface,
        key = %key,
        state = AlgorithmState::Refused.name(),
        "a write was refused: the signature algorithm policy refuses its key algorithm"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::registry::is_audit_action;

    #[test]
    fn the_flagged_use_actions_are_audit_actions() {
        for action in [
            ADMIN_CREDENTIAL_FLAGGED,
            CHECKER_FLAGGED,
            KEYSET_VERSION_FLAGGED,
            TRUST_SOURCE_FLAGGED,
        ] {
            assert!(is_audit_action(action), "{action}");
            assert_eq!(
                action.split_once('.').map(|(_, verb)| verb),
                Some(FLAGGED_USE_VERB)
            );
        }
    }

    #[test]
    fn each_state_gives_its_verdict() {
        let policy = AlgorithmPolicy::default()
            .with(PolicyKey::P256, AlgorithmState::Flagged)
            .with(PolicyKey::Rsa2048, AlgorithmState::Refused);
        assert_eq!(
            check_new_use(&policy, "test", PolicyKey::Ed25519),
            Ok(false)
        );
        assert_eq!(check_new_use(&policy, "test", PolicyKey::P256), Ok(true));
        assert_eq!(
            check_new_use(&policy, "test", PolicyKey::Rsa2048),
            Err(Refused)
        );
        assert_eq!(check_new_use(&policy, "test", PolicyKey::Rsa), Ok(false));
    }
}
