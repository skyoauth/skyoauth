//! The enforcement of the signature algorithm policy
//! (`docs/proposals/signature-algorithm-policy.md`, slices 2 and 4): the
//! verdict on one new use of a key algorithm, the verdict on an enrolled
//! operator credential's key, and the WARN lines of section 4 and
//! section 5.
//!
//! Every writer reads the policy from the instance security policy row
//! (L3; [`crate::persistence::registry::share_signature_algorithm_policy`]),
//! never from the process's variable, and checks it after every structural
//! and validity check of its own (section 5: a malformed or weak key keeps
//! its existing error). A `refused` or `blocked` key is refused with the
//! writer's typed error, the same for both states; a `flagged` one is
//! accepted, and the writer appends its `<entity>.use_flagged_algorithm`
//! event where section 4 says so ([`FLAGGED_USE_VERB`]).
//!
//! # `blocked`: existing operator credentials (slice 4)
//!
//! An enrolled operator credential whose stored `key_algorithm` is
//! `blocked` in the row's policy ([`CredentialKey::Blocked`]) is refused at
//! every admin request, by the anchored check of the admin edge, 401
//! `unauthenticated`, the same bytes as an anchor mismatch or a disabled
//! credential; and a pending operation it requested is refused at the
//! approve as one whose requester was disabled. Both log
//! [`BLOCKED_ALERT`] with the credential's ID ([`warn_blocked`]). No
//! handshake reads the policy, and no checker or keyset key is verified
//! anywhere yet, so neither is refused for its existing use.
//!
//! # The WARN lines
//!
//! - `signature_algorithm.flagged` ([`warn_flagged`]): an accepted new use
//!   of a flagged key, naming the surface, the object's ID and the policy
//!   key. It is logged where the write's check accepts the key, inside its
//!   transaction (inferred): a later failure of the same transaction can
//!   leave a line for a write that did not commit.
//! - `signature_algorithm.refused` ([`warn_refused`]): a refused new use,
//!   naming the surface, the policy key and the state (`refused` or
//!   `blocked`), so an operator can tell a policy refusal apart from
//!   another `invalid_request` (section 5, "One code for a refused
//!   algorithm"; the alert's name is slice 2's pick).
//! - `signature_algorithm.blocked` ([`warn_blocked`]): an enrolled
//!   operator credential refused because its key's algorithm is `blocked`,
//!   naming the surface, the credential's ID and the policy key.
//!
//! No line carries a key, an identity hash, a JWK member or any other
//! text of the request: the policy key's name (`ed25519`, `p256`, ...) is
//! the only algorithm value, and the object ID is a server-assigned ID.

use std::str::FromStr;

use crate::algorithm_policy::{AlgorithmPolicy, AlgorithmState, PolicyKey};
use crate::ids::{IdError, IdGenerator, IdKind, RandomIds};
use crate::persistence::registry::KeyAlgorithm;

/// The alert of an accepted new use of a flagged key.
pub const FLAGGED_ALERT: &str = "signature_algorithm.flagged";

/// The alert of a refused new use of a refused or blocked key.
pub const REFUSED_ALERT: &str = "signature_algorithm.refused";

/// The alert of an enrolled operator credential refused because its key's
/// algorithm is blocked (slice 4).
pub const BLOCKED_ALERT: &str = "signature_algorithm.blocked";

/// The surface of [`warn_blocked`] at the admin edge's anchored check.
pub const ADMIN_REQUEST_SURFACE: &str = "admin_request";

/// The surface of [`warn_blocked`] at the approve of a pending operation
/// whose requester's credential is on a blocked key.
pub const APPROVAL_REQUESTER_SURFACE: &str = "approval_requester";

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
/// a refused or blocked key, after its WARN on `surface`; otherwise whether
/// the key is flagged. The caller logs a flagged use with [`warn_flagged`]
/// once the object's ID is known.
pub fn check_new_use(
    policy: &AlgorithmPolicy,
    surface: &'static str,
    key: PolicyKey,
) -> Result<bool, Refused> {
    match policy.state(key) {
        AlgorithmState::Allowed => Ok(false),
        AlgorithmState::Flagged => Ok(true),
        state @ (AlgorithmState::Refused | AlgorithmState::Blocked) => {
            warn_refused(surface, key, state);
            Err(Refused)
        }
    }
}

/// The verdict on an enrolled operator credential's key (slice 4): the
/// stored `key_algorithm` of the credential read against the stored text
/// of the row's `signature_algorithm_policy`, both read by the caller in
/// its transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialKey {
    /// The key's algorithm is not `blocked`: the credential is checked as
    /// before.
    Usable,
    /// The key's algorithm, `key`, is `blocked`: the credential is refused.
    Blocked(PolicyKey),
    /// No policy can be read: no row, a stored text that is not canonical
    /// (only with its `CHECK` dropped), or a stored `key_algorithm` that is
    /// not one (only with its `CHECK` dropped). Refused as a missing policy
    /// is elsewhere, never read as every key `allowed`.
    Unavailable,
}

/// The [`CredentialKey`] of a credential whose stored `key_algorithm` is
/// `key_algorithm` under the stored policy text `policy` (`None` without
/// the row).
pub fn credential_key(key_algorithm: &str, policy: Option<&str>) -> CredentialKey {
    let Some(policy) = policy.and_then(|text| AlgorithmPolicy::parse_canonical(text).ok()) else {
        return CredentialKey::Unavailable;
    };
    let Ok(algorithm) = KeyAlgorithm::from_str(key_algorithm) else {
        return CredentialKey::Unavailable;
    };
    let key = algorithm.policy_key();
    match policy.state(key) {
        AlgorithmState::Blocked => CredentialKey::Blocked(key),
        AlgorithmState::Allowed | AlgorithmState::Flagged | AlgorithmState::Refused => {
            CredentialKey::Usable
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

/// The WARN `signature_algorithm.refused` of a refused new use of `key`,
/// whose state is `state` (`refused` or `blocked`), on `surface`.
pub fn warn_refused(surface: &'static str, key: PolicyKey, state: AlgorithmState) {
    tracing::warn!(
        alert = REFUSED_ALERT,
        surface,
        key = %key,
        state = state.name(),
        "a write was refused: the signature algorithm policy refuses its key algorithm"
    );
}

/// The WARN `signature_algorithm.blocked` of the enrolled operator
/// credential `credential_id`, refused on `surface` because its key's
/// algorithm, `key`, is blocked.
pub fn warn_blocked(surface: &'static str, credential_id: &str, key: PolicyKey) {
    tracing::warn!(
        alert = BLOCKED_ALERT,
        surface,
        credential_id,
        key = %key,
        state = AlgorithmState::Blocked.name(),
        "an operator credential was refused: the signature algorithm policy blocks its key \
         algorithm"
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
            .with(PolicyKey::Rsa2048, AlgorithmState::Refused)
            .with(PolicyKey::P384, AlgorithmState::Blocked);
        // `blocked` refuses a new use exactly as `refused` does.
        assert_eq!(
            check_new_use(&policy, "test", PolicyKey::P384),
            Err(Refused)
        );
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

    /// An enrolled credential's key: refused only when its algorithm is
    /// `blocked`; `refused` refuses new use only, so the credential stays
    /// usable; a policy or an algorithm that cannot be read is no verdict.
    #[test]
    fn a_credential_key_is_refused_only_when_blocked() {
        for (ed25519, p256) in [
            (AlgorithmState::Allowed, AlgorithmState::Blocked),
            (AlgorithmState::Flagged, AlgorithmState::Refused),
            (AlgorithmState::Refused, AlgorithmState::Allowed),
            (AlgorithmState::Blocked, AlgorithmState::Flagged),
        ] {
            let text = AlgorithmPolicy::default()
                .with(PolicyKey::Ed25519, ed25519)
                .with(PolicyKey::P256, p256)
                .canonical();
            for (stored, key, state) in [
                ("ed25519", PolicyKey::Ed25519, ed25519),
                ("p256", PolicyKey::P256, p256),
            ] {
                let expected = if state == AlgorithmState::Blocked {
                    CredentialKey::Blocked(key)
                } else {
                    CredentialKey::Usable
                };
                assert_eq!(credential_key(stored, Some(&text)), expected, "{text}");
            }
        }
        // Every other key blocked leaves an identity key usable.
        let others = POLICY_KEYS_BUT_IDENTITIES
            .into_iter()
            .fold(AlgorithmPolicy::default(), |policy, key| {
                policy.with(key, AlgorithmState::Blocked)
            })
            .canonical();
        assert_eq!(
            credential_key("ed25519", Some(&others)),
            CredentialKey::Usable
        );
        let blocked = AlgorithmPolicy::default()
            .with(PolicyKey::Ed25519, AlgorithmState::Blocked)
            .canonical();
        for (stored, policy) in [
            ("ed25519", None),
            ("ed25519", Some("")),
            ("ed25519", Some("ed25519=blocked")),
            ("ed25519", Some("ed25519=blocked,p256=allowed")),
            ("p384", Some(blocked.as_str())),
            ("ED25519", Some(blocked.as_str())),
            ("", Some(blocked.as_str())),
        ] {
            assert_eq!(
                credential_key(stored, policy),
                CredentialKey::Unavailable,
                "{stored:?} {policy:?}"
            );
        }
    }

    /// The policy keys no identity can have.
    const POLICY_KEYS_BUT_IDENTITIES: [PolicyKey; 4] = [
        PolicyKey::P384,
        PolicyKey::P521,
        PolicyKey::Rsa,
        PolicyKey::Rsa2048,
    ];
}
