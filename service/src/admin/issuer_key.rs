//! The writes of the public access-token signer's keys (M2 WP5, part 5b;
//! tasks T20.2; public-api API-153; ADR-002 item 4; the M2 decision record,
//! "Public key life cycle"): enrollment, promotion, retirement and disable
//! of `issuer_key_version` rows. Each is an instance `security_admin`'s,
//! one actor, never gated by a second approver, at an expected revision,
//! with its audit events.
//!
//! # The life cycle
//!
//! A key is **enrolled** ([`enroll_issuer_key`]) as an enabled standby, from
//! its public key and the name of the file that holds its private half, which
//! is not read here (a replica does not mount the standby's: U3). It may be
//! **promoted** ([`promote_issuer_key`]) from its `activate_after`,
//! [`PUBLICATION_WAIT`] after the enrollment, so that a verifier's cached
//! JWKS has it by then. A promotion is the one way a key becomes active, the
//! first key's included, and retires the key that was active in the same
//! transaction. A standby that is not wanted is **retired**
//! ([`retire_issuer_key`]); an active key is retired only by a promotion. A
//! key is **disabled** ([`disable_issuer_key`]) in any state, for good: a
//! disabled active key leaves no signer until a promotion.
//!
//! # Against the exchange
//!
//! Each write, once authorized, holds the instance's authority key exclusive
//! (the decision record, "Authority locks") before its first lock on a row
//! the exchange reads, so it waits for the exchanges that hold the key
//! shared, and new ones wait for it: no issuance signs with a key while a
//! write changes it. For that wait alone its transaction's `lock_timeout` and
//! `statement_timeout` are raised to [`KEY_WAIT_FLOOR`] where they are
//! shorter or unset.
//!
//! # The audit sink (IR-053)
//!
//! An enrollment, which publishes the key, is refused
//! ([`AdminWriteError::AuditSinkRequired`]) until the policy row holds a
//! sink that is set and validated at startup. A promotion and a disable are
//! never refused for the sink (lead decision, 2026-12-30: every standby to
//! active step is a promotion); their results say whether the sink is ready,
//! for the caller's alert after the commit.
//!
//! # Not here
//!
//! The JWKS (the private `jwks` module, which serves it from committed rows
//! with no cache in the server, as [`PUBLICATION_WAIT`] counts on), the
//! loading of the private key and the check of the
//! configured signing algorithm ([`crate::signer`], whose first caller is
//! WP6), and the `refused`, `flagged` and `blocked` states of the signature
//! algorithm policy on these keys (WP17).

use std::{
    fmt,
    time::{Duration, SystemTime},
};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ParsedPublicKey};
use sqlx::{Postgres, Transaction};

use super::workload::security_admin;
use super::{AdminRequest, AdminWriteError, Audited, append_applied_event};
use crate::identity::IdentityError;
use crate::ids::IdKind;
use crate::jwk::{Algorithm, EcCurve};
use crate::operation::{Clock, OUTCOME_SUCCESS, Requester, UnstampedEvent};
use crate::persistence::registry::{
    self, AuditActor, AuthorityScope, FINALIZE_DEADLINE, FINALIZE_STATEMENT_TIMEOUT,
    IssuerKeyVersion, NewIssuerKey, RegistryError, SigningState, Status, floor_to_microsecond,
    lock_authority_write,
};
use crate::signer::is_plain_file_name;
use crate::trust::write::in_savepoint;

/// How long after its `published_at` a key may first be promoted: the JWKS
/// cache time of 300 s (API-042), the clock skew's ceiling of 120 s
/// (OQ-TP-10; no skew setting exists), which the database holds too
/// (`0019`), and 30 s for the time from the sample of `published_at` to the
/// enrollment's commit, before which no one sees the key (lead decisions,
/// 2026-12-30).
///
/// The 30 s are not an enforced bound. An admin write's `lock_timeout` and
/// `statement_timeout` bound each statement, not the transaction, and do not
/// bound a commit that waits for a synchronous standby. A commit later than
/// that leaves verifiers less than the 420 s.
pub const PUBLICATION_WAIT: Duration = Duration::from_secs(450);

/// The least `lock_timeout` and `statement_timeout` under which a key's write
/// waits for the instance's authority key, 8 s: an exchange admitted before
/// it holds the key shared for at most its client deadline
/// ([`FINALIZE_DEADLINE`]) and one statement still running then
/// ([`FINALIZE_STATEMENT_TIMEOUT`]), so with a second's margin a disable or a
/// promotion is not given up while it waits for one.
///
/// It covers an exchange whose client gives up at its deadline, not a hung
/// one that goes on sending statements: a write behind that may answer 503,
/// to be retried, and nothing is issued or changed by it. The floor also
/// raises a stricter role or database setting, for this wait alone.
pub const KEY_WAIT_FLOOR: Duration = FINALIZE_DEADLINE
    .saturating_add(FINALIZE_STATEMENT_TIMEOUT)
    .saturating_add(Duration::from_secs(1));

/// Raises the transaction's `lock_timeout` and `statement_timeout` to `$1`
/// milliseconds where they are shorter or unset (0), a longer one staying,
/// and returns the values they had, in milliseconds. The settings are read as
/// `admin_http::write`'s are, without a relation lock.
const FLOOR_TIMEOUTS: &str = "SELECT l.setting, s.setting, \
       pg_catalog.set_config('lock_timeout', \
         greatest(l.setting::bigint, $1::bigint)::text || 'ms', true), \
       pg_catalog.set_config('statement_timeout', \
         greatest(s.setting::bigint, $1::bigint)::text || 'ms', true) \
     FROM pg_catalog.pg_show_all_settings() l, pg_catalog.pg_show_all_settings() s \
     WHERE l.name = 'lock_timeout' AND l.unit = 'ms' \
       AND s.name = 'statement_timeout' AND s.unit = 'ms'";

/// Sets the transaction's `lock_timeout` to `$1` and `statement_timeout` to
/// `$2`, both in milliseconds.
const RESTORE_TIMEOUTS: &str = "SELECT \
       pg_catalog.set_config('lock_timeout', $1 || 'ms', true), \
       pg_catalog.set_config('statement_timeout', $2 || 'ms', true)";

/// Takes the instance's authority key for the rest of the transaction (see
/// the module docs, "Against the exchange"). The timeouts are raised for that
/// wait only: the write's later waits keep the caller's bounds.
async fn lock_key_write(
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<(), AdminWriteError> {
    let floor = i64::try_from(KEY_WAIT_FLOOR.as_millis()).unwrap_or(i64::MAX);
    // No row, from a setting whose unit is not `ms`, is an error here: the
    // write never goes on to wait without a bound.
    let (lock_timeout, statement_timeout): (String, String) = sqlx::query_as(FLOOR_TIMEOUTS)
        .bind(floor)
        .fetch_one(&mut **transaction)
        .await?;
    lock_authority_write(transaction, AuthorityScope::Instance).await?;
    // A failed wait needs no restore: the write's savepoint rolls back.
    sqlx::query(RESTORE_TIMEOUTS)
        .bind(lock_timeout)
        .bind(statement_timeout)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

const CREATE: &str = "issuer_key_version.create";
const UPDATE: &str = "issuer_key_version.update";
const DISABLE: &str = "issuer_key_version.disable";

/// The input of [`enroll_issuer_key`]. `Debug` leaves out the file's name,
/// as that of the row does.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuerKeyEnrollment {
    /// `ES256` or `ES384` (U2).
    pub algorithm: Algorithm,
    /// The DER `SubjectPublicKeyInfo` of the key: the named curve of the
    /// algorithm and the uncompressed point, the form [`crate::signer`]
    /// compares byte for byte with the private key's.
    pub public_key: Vec<u8>,
    /// The plain name of the private key's file in the signing key
    /// directory.
    pub signing_key_reference: String,
    /// The end of the key's validity, after its `activate_after`; `None`
    /// for none.
    pub valid_until: Option<SystemTime>,
}

impl fmt::Debug for IssuerKeyEnrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuerKeyEnrollment")
            .field("algorithm", &self.algorithm)
            .field("valid_until", &self.valid_until)
            .finish_non_exhaustive()
    }
}

/// A promotion's writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromotedIssuerKey {
    /// The key that is now active.
    pub promoted: Audited<IssuerKeyVersion>,
    /// The key that was active until now, retired; `None` when none was.
    pub retired: Option<Audited<IssuerKeyVersion>>,
    /// Whether the audit sink is set and validated: `false` asks for an
    /// alert.
    pub sink_ready: bool,
}

/// A disable's writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisabledIssuerKey {
    pub disabled: Audited<IssuerKeyVersion>,
    /// As [`PromotedIssuerKey::sink_ready`].
    pub sink_ready: bool,
}

/// Whether `der` is a key [`issuer_key_coordinates`] reads.
fn is_issuer_public_key(algorithm: Algorithm, der: &[u8]) -> bool {
    issuer_key_coordinates(algorithm, der).is_some()
}

/// The curve and the coordinates, `x` then `y`, of `der` when it is the one
/// accepted `SubjectPublicKeyInfo` of a public key on `algorithm`: ECDSA on
/// P-256 (`ES256`) or P-384 (`ES384`), the named curve, the point
/// uncompressed and on the curve; `None` for anything else. The enrollment's
/// check and the JWKS's reading of a stored key.
pub(crate) fn issuer_key_coordinates(algorithm: Algorithm, der: &[u8]) -> Option<(EcCurve, &[u8])> {
    // SubjectPublicKeyInfo { AlgorithmIdentifier { id-ecPublicKey, curve },
    // BIT STRING }, up to and including the point's 0x04.
    const P256: &[u8] = b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\
        \x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04";
    const P384: &[u8] = b"\x30\x76\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\
        \x06\x05\x2b\x81\x04\x00\x22\x03\x62\x00\x04";
    let (curve, prefix, verification) = match algorithm {
        Algorithm::Es256 => (EcCurve::P256, P256, &ECDSA_P256_SHA256_FIXED),
        Algorithm::Es384 => (EcCurve::P384, P384, &ECDSA_P384_SHA384_FIXED),
        _ => return None,
    };
    let rest = der.strip_prefix(prefix)?;
    // The point is the prefix's last byte and the coordinates.
    (rest.len() == 2 * curve.coordinate_len()
        && ParsedPublicKey::new(verification, &der[prefix.len() - 1..]).is_ok())
    .then_some((curve, rest))
}

/// Whether the policy row holds a sink that is set and validated (IR-053).
fn is_sink_ready(policy: &registry::InstanceSecurityPolicy) -> bool {
    policy.audit_sink_config_digest.is_some() && policy.audit_sink_validated_at.is_some()
}

/// [`is_sink_ready`] of the stored row, read without a lock, for a write the
/// sink never refuses. No row, and a read that fails for any reason, are not
/// ready: the read runs in a savepoint, so that its failure leaves the
/// write's transaction usable.
async fn sink_ready_now(transaction: &mut Transaction<'_, Postgres>) -> bool {
    let policy = in_savepoint(transaction, async |transaction| {
        registry::get_instance_security_policy(&mut **transaction)
            .await
            .map_err(AdminWriteError::from)
    })
    .await;
    policy.is_ok_and(|policy| is_sink_ready(&policy))
}

/// `row`'s event, appended: an instance event with the requester as actor
/// and the key as its object.
async fn audited(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    requester: &Requester,
    action: &'static str,
    previous_revision: Option<i64>,
    row: IssuerKeyVersion,
) -> Result<Audited<IssuerKeyVersion>, AdminWriteError> {
    let event = UnstampedEvent {
        tenant_id: None,
        actor: AuditActor::Operator(requester.admin_id.clone()),
        action,
        object_id: row.kid.clone(),
        previous_revision,
        new_revision: Some(row.revision),
    };
    let event = append_applied_event(transaction, request, event, OUTCOME_SUCCESS).await?;
    Ok(Audited { row, event })
}

/// The key `kid` at `expected_revision`, unlocked: [`RegistryError::NotFound`]
/// or [`RegistryError::StaleRevision`] otherwise.
async fn current(
    transaction: &mut Transaction<'_, Postgres>,
    kid: &str,
    expected_revision: i64,
) -> Result<IssuerKeyVersion, AdminWriteError> {
    let row = registry::get_issuer_key(&mut **transaction, kid).await?;
    if row.revision != expected_revision {
        return Err(RegistryError::StaleRevision.into());
    }
    Ok(row)
}

/// Enrolls a key as an enabled standby under a generated `kid`
/// ([`IdKind::IssuerKey`]), published from the time `clock` gives after the
/// policy lock (not `request.now`, which a wait for that lock leaves behind)
/// and promotable [`PUBLICATION_WAIT`] later, and appends
/// `issuer_key_version.create`.
///
/// After the authorization: a public key that is not the accepted form of
/// its algorithm is [`AdminWriteError::PublicKey`] and a reference that is
/// not a plain file name [`AdminWriteError::InvalidKeyReference`]; then,
/// with the policy row locked `FOR SHARE` (no row:
/// [`AdminWriteError::PolicyUnavailable`]), a `valid_until` not after the
/// `activate_after` is [`AdminWriteError::InvalidKeyValidity`] and a sink
/// not ready [`AdminWriteError::AuditSinkRequired`]. A public key that
/// another row holds, whatever its state, is
/// [`RegistryError::AlreadyExists`].
pub async fn enroll_issuer_key(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    new: &IssuerKeyEnrollment,
    clock: &dyn Clock,
) -> Result<Audited<IssuerKeyVersion>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        if !is_issuer_public_key(new.algorithm, &new.public_key) {
            return Err(AdminWriteError::PublicKey(IdentityError::UnsupportedKey));
        }
        if !is_plain_file_name(&new.signing_key_reference) {
            return Err(AdminWriteError::InvalidKeyReference);
        }
        lock_key_write(transaction).await?;
        let policy = match registry::lock_instance_security_policy_shared(transaction).await {
            Ok(policy) => policy,
            Err(RegistryError::NotFound) => return Err(AdminWriteError::PolicyUnavailable),
            Err(err) => return Err(err.into()),
        };
        // Both bounds as the database stores them.
        let published_at = floor_to_microsecond(clock.now());
        let activate_after = published_at
            .checked_add(PUBLICATION_WAIT)
            .ok_or(AdminWriteError::InvalidKeyValidity)?;
        let valid_until = new.valid_until.map(floor_to_microsecond);
        if valid_until.is_some_and(|end| end <= activate_after) {
            return Err(AdminWriteError::InvalidKeyValidity);
        }
        if !is_sink_ready(&policy) {
            return Err(AdminWriteError::AuditSinkRequired);
        }
        let kid = request.ids.new_id(IdKind::IssuerKey)?;
        let row = registry::create_issuer_key(
            &mut **transaction,
            &NewIssuerKey {
                kid: &kid,
                algorithm: new.algorithm.name(),
                public_key: &new.public_key,
                signing_key_reference: &new.signing_key_reference,
                published_at,
                activate_after,
                valid_until,
            },
        )
        .await?;
        audited(transaction, request, &requester, CREATE, None, row).await
    })
    .await
}

/// Makes the standby key `kid` the active one, at `expected_revision`, and
/// retires the key that was active, if any: two
/// `issuer_key_version.update` events, the retirement's first. Never refused
/// for the audit sink.
///
/// The instance's authority key is held first (see the module docs), so two
/// promotions run one after the other and a promotion waits for the
/// issuances in progress; every key not retired is then locked. A missing
/// key is [`RegistryError::NotFound`], another revision
/// [`RegistryError::StaleRevision`]; a key that is not an enabled standby,
/// or that `clock` is before the `activate_after` of or not before the
/// `valid_until` of, is [`AdminWriteError::IssuerKeyNotPromotable`].
///
/// The window is checked by `clock`, not `request.now`, which a wait for a
/// lock leaves behind: after the key locks, and again after the last audit
/// append, which waits for the chain head. A promotion that ran past the
/// window is undone as a whole: the retirement it made is final.
pub async fn promote_issuer_key(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    kid: &str,
    expected_revision: i64,
    clock: &dyn Clock,
) -> Result<PromotedIssuerKey, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        lock_key_write(transaction).await?;
        let keys = registry::lock_unretired_issuer_keys(&mut **transaction).await?;
        let Some(target) = keys.iter().find(|key| key.kid == kid) else {
            // A retired key, or none: the unlocked read tells which.
            current(transaction, kid, expected_revision).await?;
            return Err(AdminWriteError::IssuerKeyNotPromotable);
        };
        if target.revision != expected_revision {
            return Err(RegistryError::StaleRevision.into());
        }
        let in_window = || {
            let now = floor_to_microsecond(clock.now());
            target.activate_after <= now && target.valid_until.is_none_or(|end| now < end)
        };
        let promotable = target.signing_state == SigningState::Standby
            && target.status == Status::Enabled
            && in_window();
        if !promotable {
            return Err(AdminWriteError::IssuerKeyNotPromotable);
        }
        // The retirement first: at most one row is active (0019).
        let active = keys
            .iter()
            .find(|key| key.signing_state == SigningState::Active);
        let retired = match active {
            Some(active) => {
                let row = registry::update_issuer_key(
                    &mut **transaction,
                    &active.kid,
                    active.revision,
                    Some(SigningState::Retired),
                    None,
                )
                .await?;
                let previous = Some(active.revision);
                Some(audited(transaction, request, &requester, UPDATE, previous, row).await?)
            }
            None => None,
        };
        let row = registry::update_issuer_key(
            &mut **transaction,
            kid,
            expected_revision,
            Some(SigningState::Active),
            None,
        )
        .await?;
        let previous = Some(expected_revision);
        let promoted = audited(transaction, request, &requester, UPDATE, previous, row).await?;
        if !in_window() {
            return Err(AdminWriteError::IssuerKeyNotPromotable);
        }
        let sink_ready = sink_ready_now(transaction).await;
        Ok(PromotedIssuerKey {
            promoted,
            retired,
            sink_ready,
        })
    })
    .await
}

/// Retires the standby key `kid` at `expected_revision`, enabled or
/// disabled, and appends `issuer_key_version.update`. An active key (which
/// only a promotion retires) or a retired one is
/// [`AdminWriteError::IssuerKeyNotRetirable`].
pub async fn retire_issuer_key(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    kid: &str,
    expected_revision: i64,
) -> Result<Audited<IssuerKeyVersion>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        lock_key_write(transaction).await?;
        let stored = current(transaction, kid, expected_revision).await?;
        if stored.signing_state != SigningState::Standby {
            return Err(AdminWriteError::IssuerKeyNotRetirable);
        }
        // The compare-and-set refuses a key promoted since the read.
        let row = registry::update_issuer_key(
            &mut **transaction,
            kid,
            expected_revision,
            Some(SigningState::Retired),
            None,
        )
        .await?;
        let previous = Some(expected_revision);
        audited(transaction, request, &requester, UPDATE, previous, row).await
    })
    .await
}

/// Disables the key `kid` at `expected_revision`, in any signing state, and
/// appends `issuer_key_version.disable`, also when it is already disabled.
/// Never enabled again. Never refused for the audit sink.
pub async fn disable_issuer_key(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    kid: &str,
    expected_revision: i64,
) -> Result<DisabledIssuerKey, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        lock_key_write(transaction).await?;
        let row = registry::update_issuer_key(
            &mut **transaction,
            kid,
            expected_revision,
            None,
            Some(Status::Disabled),
        )
        .await?;
        let previous = Some(expected_revision);
        let disabled = audited(transaction, request, &requester, DISABLE, previous, row).await?;
        let sink_ready = sink_ready_now(transaction).await;
        Ok(DisabledIssuerKey {
            disabled,
            sink_ready,
        })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::registry::is_audit_action;
    use aws_lc_rs::{
        encoding::AsDer as _,
        signature::{
            ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
            KeyPair as _,
        },
    };

    #[test]
    fn every_action_is_in_the_table() {
        for action in [CREATE, UPDATE, DISABLE] {
            assert!(is_audit_action(action), "{action}");
        }
    }

    /// The wait is the JWKS cache bound plus the skew's ceiling.
    #[test]
    fn the_publication_wait_is_the_cache_the_skew_and_the_commit_margin() {
        assert_eq!(PUBLICATION_WAIT.as_secs(), 300 + 120 + 30);
    }

    /// The DER the signer compares with is accepted for its algorithm only;
    /// a changed, cut or longer encoding is not, nor a point off the curve.
    #[test]
    fn only_the_signers_form_of_the_algorithms_curve_is_accepted() {
        for (algorithm, other, signing) in [
            (
                Algorithm::Es256,
                Algorithm::Es384,
                &ECDSA_P256_SHA256_FIXED_SIGNING,
            ),
            (
                Algorithm::Es384,
                Algorithm::Es256,
                &ECDSA_P384_SHA384_FIXED_SIGNING,
            ),
        ] {
            let pair = EcdsaKeyPair::generate(signing).unwrap();
            let der = pair.public_key().as_der().unwrap().as_ref().to_vec();
            assert!(is_issuer_public_key(algorithm, &der), "{algorithm:?}");
            assert!(!is_issuer_public_key(other, &der), "{algorithm:?}");
            assert!(!is_issuer_public_key(Algorithm::EdDsa, &der));
            assert!(!is_issuer_public_key(algorithm, &der[..der.len() - 1]));
            let mut longer = der.clone();
            longer.push(0);
            assert!(!is_issuer_public_key(algorithm, &longer));
            // The last byte of y: the point leaves the curve.
            let mut off_curve = der.clone();
            *off_curve.last_mut().unwrap() ^= 1;
            assert!(!is_issuer_public_key(algorithm, &off_curve));
            // The prefix's first byte, the outer SEQUENCE's tag.
            let mut retagged = der.clone();
            retagged[0] ^= 1;
            assert!(!is_issuer_public_key(algorithm, &retagged));
            assert!(!is_issuer_public_key(algorithm, &[]));
        }
    }
}
