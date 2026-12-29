//! The five operations: each checks its wire values, generates its IDs,
//! runs one `READ COMMITTED` transaction around one registry call, and
//! commits only on success; `preview` and `status` never commit (see the
//! module docs of [`crate::local_transport`], "Operations" and
//! "Transactions").

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use sqlx::{Connection as _, PgConnection, Postgres, Transaction, pool::PoolConnection};
use tokio::time::{Instant, timeout, timeout_at};

use super::{
    Shared,
    connection::refusal,
    error::{
        ErrorCode, from_bootstrap, from_challenge, from_id, from_registry, from_restore,
        from_status, from_store_failure,
    },
    wire::{
        BootstrapWire, IssueWire, Reply, Request, ResponseWire, StatusReply, StatusWire,
        decode_hex, encode_hex,
    },
};
use crate::identity::canonical_public_identity;
use crate::ids::IdKind;
use crate::persistence::registry::{
    ChallengeIssue, ChallengeStatus, EnrolledState, Enrollment, InstanceBootstrap, JsonObject,
    OPERATOR_RESTORATION, PLAN_ADMIN_ID, PLAN_BINDING_ID, PLAN_CREDENTIAL_ID, PLAN_INSTANCE_ID,
    PLAN_NEW_RECOVERY_KEY_ALGORITHM, PLAN_NEW_RECOVERY_PUBLIC_KEY, PLAN_RECOVERY_KEY_EPOCH,
    PLAN_TRUST_ANCHOR_REF, RecoveryChallenge, RecoveryKey, RecoveryKeyAlgorithm, RecoveryStatus,
    RestoreRequest, SignedRecoveryResponse, StatusQuery, bootstrap_instance, get_recovery_state,
    is_lowercase_uuid_v7, is_valid_trust_anchor_ref, issue_recovery_challenge,
    preview_recovery_response, read_recovery_status, restore_operator_with_flagged_event,
    revoked_by_restoration,
};

/// Every transaction of the transport: `restore_operator` runs only at
/// `READ COMMITTED`, so the level is stated rather than taken from the
/// database's default.
const BEGIN: &str = "BEGIN ISOLATION LEVEL READ COMMITTED";

/// The transaction's `lock_timeout` and `statement_timeout`, both `$1`, and
/// its `idle_in_transaction_session_timeout`, `$2`: the transaction timeout,
/// so a session whose client stopped answering, or whose close never
/// reached the server, does not keep the transaction's locks (the
/// `recovery_state` row's, say) once it has been idle that long.
const SET_TIMEOUTS: &str = "SELECT set_config('lock_timeout', $1, true), \
     set_config('statement_timeout', $1, true), \
     set_config('idle_in_transaction_session_timeout', $2, true)";

/// Whether the replacement key of the challenge `$1`, just issued, is
/// already registered: a credential with the `public_identity` the issue
/// derived into its plan, revoked or not (the key is unique across every
/// credential, so the restore could not enroll it).
const CREDENTIAL_REGISTERED: &str = "SELECT EXISTS (SELECT FROM admin_credential c \
     JOIN administrative_operation o ON c.public_identity = o.immutable_plan ->> 'public_identity' \
     WHERE o.id = $1)";

/// Why an operation stopped without its result.
pub(super) enum Stop {
    /// Refused with this code; nothing was written.
    Refused(ErrorCode),
    /// Closed without a response: the connection's deadline passed before
    /// the transaction began (while a pooled connection was acquired or
    /// `BEGIN` ran), and nothing was written; or the transaction did not end
    /// within the transaction timeout ([`Settings::transaction_timeout`]),
    /// and nothing was written unless the commit had been sent, whose
    /// outcome is then unknown (see the module docs, "Transactions"). A
    /// connection cut mid-exchange is discarded ([`Link`]).
    ///
    /// [`Settings::transaction_timeout`]: super::Settings::transaction_timeout
    Expired,
}

impl From<ErrorCode> for Stop {
    fn from(code: ErrorCode) -> Self {
        Self::Refused(code)
    }
}

/// Runs `request` (see the module docs, "Operations"); `None` when the
/// `deadline` passed before its transaction began, or the transaction did
/// not end within the transaction timeout, which bounds everything after
/// `BEGIN` (the deadline does not; the module docs, "Time limits").
pub(super) async fn execute(shared: &Shared, request: Request, deadline: Instant) -> Option<Reply> {
    let result = match request {
        Request::Bootstrap(wire) => bootstrap(shared, wire, deadline).await,
        Request::IssueChallenge(wire) => issue(shared, wire, deadline).await,
        Request::Preview(wire) => preview(shared, wire, deadline).await,
        Request::Restore(wire) => restore(shared, wire, deadline).await,
        Request::Status(wire) => status(shared, wire, deadline).await,
    };
    match result {
        Ok(reply) => Some(reply),
        Err(Stop::Refused(code)) => Some(refusal(code)),
        Err(Stop::Expired) => None,
    }
}

/// The DER `SubjectPublicKeyInfo` in `hex`, if [`canonical_public_identity`]
/// accepts it: a bootstrap and an issue pass the key itself to the
/// registry, which derives the credential's identity from it.
fn credential_key(hex: &str) -> Result<Vec<u8>, ErrorCode> {
    let der = decode_hex(hex).ok_or(ErrorCode::InvalidRequest)?;
    canonical_public_identity(&der).map_err(|_| ErrorCode::InvalidRequest)?;
    Ok(der)
}

/// The canonical public identity of the DER `SubjectPublicKeyInfo` in
/// `hex`, computed here, never taken from the request.
fn credential_identity(hex: &str) -> Result<String, ErrorCode> {
    let der = decode_hex(hex).ok_or(ErrorCode::InvalidRequest)?;
    canonical_public_identity(&der).map_err(|_| ErrorCode::InvalidRequest)
}

/// The registry's one format check of a `trust_anchor_ref`
/// ([`is_valid_trust_anchor_ref`], the `0005` checks of
/// `admin_credential.trust_anchor_ref`), refused as `invalid_request`.
/// Checked here for the issue too, whose plan the restore stores later, so
/// a challenge is never issued for a replacement the restore could not
/// enroll; the registry checks the plan with the same function.
fn check_trust_anchor_ref(value: &str) -> Result<(), ErrorCode> {
    if is_valid_trust_anchor_ref(value) {
        Ok(())
    } else {
        Err(ErrorCode::InvalidRequest)
    }
}

/// A recovery public key in `hex` of the algorithm named `algorithm` that
/// passes the registry's checks ([`RecoveryKey::from_bytes`]): an Ed25519
/// key, only in a build with the `ed25519-recovery` feature, or an
/// `mldsa87+p384` pair key. Any other name or key is `invalid_request`.
fn checked_recovery_key(algorithm: &str, hex: &str) -> Result<RecoveryKey, ErrorCode> {
    let algorithm = RecoveryKeyAlgorithm::from_name(algorithm).ok_or(ErrorCode::InvalidRequest)?;
    let key = decode_hex(hex).ok_or(ErrorCode::InvalidRequest)?;
    RecoveryKey::from_bytes(algorithm, &key).ok_or(ErrorCode::InvalidRequest)
}

/// An operation ID the database can bind: no NUL character.
fn check_operation_id(id: &str) -> Result<(), ErrorCode> {
    if id.contains('\0') {
        Err(ErrorCode::InvalidRequest)
    } else {
        Ok(())
    }
}

/// A new ID of `kind`.
fn new_id(shared: &Shared, kind: IdKind) -> Result<String, ErrorCode> {
    shared.ids.new_id(kind).map_err(|err| from_id(&err))
}

/// `time` in whole microseconds since the Unix epoch (negative before it),
/// as the stored times are.
fn micros(time: SystemTime) -> Result<i64, ErrorCode> {
    let micros = match time.duration_since(UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_micros()),
        Err(before) => i64::try_from(before.duration().as_micros()).map(|micros| -micros),
    };
    micros.map_err(|_| ErrorCode::ServerError)
}

/// The request's pooled connection. Dropped before [`Link::release`] (its
/// transaction cut by the transaction timeout, its `BEGIN` by the
/// deadline, or the request's task aborted at shutdown), it is discarded:
/// detached from the pool, which may open a replacement, and closed at
/// once, never reused or tested mid-exchange; the server rolls back its
/// open transaction, if any, when it sees the connection end.
struct Link(Option<PoolConnection<Postgres>>);

impl Link {
    /// The connection (always there until [`Link::release`] or the drop).
    fn connection(&mut self) -> Result<&mut PgConnection, Stop> {
        self.0
            .as_deref_mut()
            .ok_or(Stop::Refused(ErrorCode::ServerError))
    }

    /// Returns the connection to the pool: the request's use of it ended
    /// without being cut ([`settle`]).
    fn release(mut self) {
        drop(self.0.take());
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        if let Some(connection) = self.0.take() {
            drop(connection.detach());
        }
    }
}

/// Ends the request's use of `link` after `outcome`: returned to the pool,
/// unless the request was cut ([`Stop::Expired`]), when it is discarded.
fn settle<T>(link: Link, outcome: &Result<T, Stop>) {
    if !matches!(outcome, Err(Stop::Expired)) {
        link.release();
    }
}

/// A pooled connection for the request; the pool's acquire must end
/// before `deadline` ([`Stop::Expired`]).
async fn acquire(shared: &Shared, deadline: Instant) -> Result<Link, Stop> {
    let connection = timeout_at(deadline, shared.pool.acquire())
        .await
        .map_err(|_| Stop::Expired)?
        .map_err(|err| from_store_failure(&err))?;
    Ok(Link(Some(connection)))
}

/// Begins the request's transaction on `link`: `READ COMMITTED`. The
/// `BEGIN` must end before `deadline` ([`Stop::Expired`]; the connection,
/// cut mid-exchange, is then discarded).
async fn begin(link: &mut Link, deadline: Instant) -> Result<Transaction<'_, Postgres>, Stop> {
    let begin = link.connection()?.begin_with(BEGIN);
    timeout_at(deadline, begin)
        .await
        .map_err(|_| Stop::Expired)?
        .map_err(|err| Stop::from(from_store_failure(&err)))
}

/// Runs `work`, everything after `BEGIN` (setting the timeouts, the
/// operation's statements, the commit or the rollback), within the
/// transaction timeout: the backstop for a database that stopped answering,
/// which the server's own timeouts cannot end. On expiry `work` is dropped
/// mid-exchange and the request stops with [`Stop::Expired`] (no response;
/// the caller discards the connection).
async fn within<T>(
    shared: &Shared,
    work: impl Future<Output = Result<T, Stop>>,
) -> Result<T, Stop> {
    timeout(shared.settings.transaction_timeout, work)
        .await
        .unwrap_or(Err(Stop::Expired))
}

/// Sets the transport's lock and statement timeouts for `transaction` only.
async fn set_timeouts(
    shared: &Shared,
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<(), Stop> {
    let timeout = format!("{}ms", shared.settings.statement_timeout.as_millis());
    let idle = format!("{}ms", shared.settings.transaction_timeout.as_millis());
    sqlx::query(SET_TIMEOUTS)
        .bind(timeout)
        .bind(idle)
        .execute(&mut **transaction)
        .await
        .map_err(|err| from_store_failure(&err))?;
    Ok(())
}

/// Commits `transaction` when `result` is `Ok`, else rolls it back: a
/// refusal writes nothing (a failed rollback too: the connection is closed
/// or the server aborts the transaction).
async fn finish<T>(
    transaction: Transaction<'_, Postgres>,
    result: Result<T, ErrorCode>,
) -> Result<T, Stop> {
    match result {
        Ok(value) => {
            transaction
                .commit()
                .await
                .map_err(|err| from_store_failure(&err))?;
            Ok(value)
        }
        Err(code) => {
            let _ = transaction.rollback().await;
            Err(code.into())
        }
    }
}

/// `bootstrap`: [`bootstrap_instance`].
async fn bootstrap(shared: &Shared, wire: BootstrapWire, deadline: Instant) -> Result<Reply, Stop> {
    if !is_lowercase_uuid_v7(&wire.instance_id) {
        return Err(ErrorCode::InvalidRequest.into());
    }
    let credential_public_key_der = credential_key(&wire.credential_spki)?;
    check_trust_anchor_ref(&wire.trust_anchor_ref)?;
    let recovery_key =
        checked_recovery_key(&wire.recovery_key_algorithm, &wire.recovery_public_key)?;
    let admin_id = new_id(shared, IdKind::AdminIdentity)?;
    let credential_id = new_id(shared, IdKind::AdminCredential)?;
    let binding_id = new_id(shared, IdKind::AdminRoleBinding)?;
    let audit_event_id = new_id(shared, IdKind::AuditEvent)?;

    let mut link = acquire(shared, deadline).await?;
    let outcome = async {
        let mut transaction = begin(&mut link, deadline).await?;
        within(shared, async {
            set_timeouts(shared, &mut transaction).await?;
            let request = InstanceBootstrap {
                instance_id: &wire.instance_id,
                admin_id: &admin_id,
                credential_id: &credential_id,
                credential_public_key_der: &credential_public_key_der,
                trust_anchor_ref: &wire.trust_anchor_ref,
                binding_id: &binding_id,
                recovery_key_algorithm: recovery_key.algorithm(),
                recovery_public_key: recovery_key.encoding(),
                audit_event_id: &audit_event_id,
                now: shared.clock.now(),
            };
            let result = bootstrap_instance(&mut transaction, &request)
                .await
                .map_err(|err| from_bootstrap(&err));
            finish(transaction, result).await
        })
        .await
    }
    .await;
    settle(link, &outcome);
    let outcome = outcome?;
    // Break-glass (T13.5, design section 7.2, "audit/alert"): after the
    // commit, with no key, signature or reference.
    tracing::warn!(
        alert = "recovery.bootstrap_completed",
        recovery_key_epoch = outcome.recovery_key_epoch,
        "the deployment-local channel bootstrapped the instance"
    );
    Ok(Reply::Bootstrapped {
        instance_id: outcome.instance_id,
        admin_id: outcome.admin_id,
        credential_id: outcome.credential_id,
        binding_id: outcome.binding_id,
        recovery_key_epoch: outcome.recovery_key_epoch,
    })
}

/// The restoration plan: the instance and the key epoch of the recovery
/// state read in the transaction, and the replacement but its identity,
/// which the registry derives from the DER key into the plan. The registry
/// adds the current key's algorithm and encoding from the state row.
struct Replacement<'a> {
    admin_id: &'a str,
    credential_id: &'a str,
    binding_id: &'a str,
    trust_anchor_ref: &'a str,
    new_recovery_key_algorithm: &'a str,
    new_recovery_public_key: &'a str,
}

fn plan(instance_id: &str, recovery_key_epoch: i64, replacement: &Replacement<'_>) -> JsonObject {
    let text = |value: &str| Value::String(value.to_owned());
    JsonObject::from_iter([
        (PLAN_INSTANCE_ID.to_owned(), text(instance_id)),
        (
            PLAN_RECOVERY_KEY_EPOCH.to_owned(),
            Value::from(recovery_key_epoch),
        ),
        (PLAN_ADMIN_ID.to_owned(), text(replacement.admin_id)),
        (
            PLAN_CREDENTIAL_ID.to_owned(),
            text(replacement.credential_id),
        ),
        (PLAN_BINDING_ID.to_owned(), text(replacement.binding_id)),
        (
            PLAN_TRUST_ANCHOR_REF.to_owned(),
            text(replacement.trust_anchor_ref),
        ),
        (
            PLAN_NEW_RECOVERY_KEY_ALGORITHM.to_owned(),
            text(replacement.new_recovery_key_algorithm),
        ),
        (
            PLAN_NEW_RECOVERY_PUBLIC_KEY.to_owned(),
            text(replacement.new_recovery_public_key),
        ),
    ])
}

/// `issue_challenge`: [`issue_recovery_challenge`] for the plan built from
/// the recovery state and the replacement.
async fn issue(shared: &Shared, wire: IssueWire, deadline: Instant) -> Result<Reply, Stop> {
    let credential_public_key_der = credential_key(&wire.credential_spki)?;
    check_trust_anchor_ref(&wire.trust_anchor_ref)?;
    // Checked as the registry checks it; the plan carries the hex text.
    checked_recovery_key(
        &wire.new_recovery_key_algorithm,
        &wire.new_recovery_public_key,
    )?;
    let operation_id = new_id(shared, IdKind::AdministrativeOperation)?;
    let audit_event_id = new_id(shared, IdKind::AuditEvent)?;
    let admin_id = new_id(shared, IdKind::AdminIdentity)?;
    let credential_id = new_id(shared, IdKind::AdminCredential)?;
    let binding_id = new_id(shared, IdKind::AdminRoleBinding)?;
    let replacement = Replacement {
        admin_id: &admin_id,
        credential_id: &credential_id,
        binding_id: &binding_id,
        trust_anchor_ref: &wire.trust_anchor_ref,
        new_recovery_key_algorithm: &wire.new_recovery_key_algorithm,
        new_recovery_public_key: &wire.new_recovery_public_key,
    };

    let mut link = acquire(shared, deadline).await?;
    let challenge = async {
        let mut transaction = begin(&mut link, deadline).await?;
        within(shared, async {
            set_timeouts(shared, &mut transaction).await?;
            let result = issue_step(
                shared,
                &mut transaction,
                &credential_public_key_der,
                &replacement,
                &operation_id,
                &audit_event_id,
            )
            .await;
            finish(transaction, result).await
        })
        .await
    }
    .await;
    settle(link, &challenge);
    let challenge = challenge?;
    Ok(Reply::Issued {
        operation_id: challenge.operation_id,
        expires_at: micros(challenge.expires_at)?,
        expected_revision: challenge.expected_revision,
        challenge: encode_hex(&challenge.challenge),
    })
}

/// The statements of an issue in `transaction`: the recovery state,
/// [`issue_recovery_challenge`] with the replacement's DER key, and the
/// lookup of the identity it derived.
async fn issue_step(
    shared: &Shared,
    transaction: &mut Transaction<'_, Postgres>,
    credential_public_key_der: &[u8],
    replacement: &Replacement<'_>,
    operation_id: &str,
    audit_event_id: &str,
) -> Result<RecoveryChallenge, ErrorCode> {
    // The issue reads the row again `FOR SHARE` and refuses a plan
    // whose instance or epoch it no longer holds.
    let state = get_recovery_state(&mut **transaction)
        .await
        .map_err(|err| from_registry(&err))?
        .filter(|state| state.bootstrap_closed)
        .ok_or(ErrorCode::Conflict)?;
    let plan = plan(&state.instance_id, state.recovery_key_epoch, replacement);
    let challenge = issue_recovery_challenge(
        transaction,
        &ChallengeIssue {
            operation_id,
            kind: OPERATOR_RESTORATION,
            plan: &plan,
            credential_public_key_der,
            ttl: shared.settings.challenge_ttl,
            now: shared.clock.now(),
            audit_event_id,
        },
    )
    .await
    .map_err(|err| from_challenge(&err))?;
    // A key already registered, by a live or a revoked credential,
    // would make a challenge that previews but never restores
    // (`admin_credential`'s unique `public_identity`): refused, and the
    // caller rolls the issue back, so nothing is written.
    let registered: bool = sqlx::query_scalar(CREDENTIAL_REGISTERED)
        .bind(&challenge.operation_id)
        .fetch_one(&mut **transaction)
        .await
        .map_err(|err| from_store_failure(&err))?;
    if registered {
        return Err(ErrorCode::Conflict);
    }
    Ok(challenge)
}

/// The signed response of a `preview` or `restore`, decoded.
fn signature(wire: &ResponseWire) -> Result<Vec<u8>, ErrorCode> {
    check_operation_id(&wire.operation_id)?;
    decode_hex(&wire.signature).ok_or(ErrorCode::InvalidRequest)
}

/// `preview`: [`preview_recovery_response`], in a transaction that is
/// always rolled back (it writes nothing).
async fn preview(shared: &Shared, wire: ResponseWire, deadline: Instant) -> Result<Reply, Stop> {
    let signature = signature(&wire)?;
    let response = SignedRecoveryResponse {
        operation_id: &wire.operation_id,
        signature: &signature,
    };
    let mut link = acquire(shared, deadline).await?;
    let preview = async {
        let mut transaction = begin(&mut link, deadline).await?;
        within(shared, async {
            set_timeouts(shared, &mut transaction).await?;
            let result =
                preview_recovery_response(&mut transaction, &response, shared.clock.now()).await;
            // Written nothing to keep: a failed rollback changes no answer.
            let _ = transaction.rollback().await;
            result.map_err(|err| Stop::from(from_restore(&err)))
        })
        .await
    }
    .await;
    settle(link, &preview);
    let preview = preview?;
    Ok(Reply::Previewed {
        admin_id: preview.admin_id,
        credential_id: preview.credential_id,
        binding_id: preview.binding_id,
        new_recovery_key_epoch: preview.new_recovery_key_epoch,
        expires_at: micros(preview.expires_at)?,
    })
}

/// `restore`: [`restore_operator`], which verifies the signature itself,
/// then, in the same transaction before the commit, the count and the
/// first page of the credentials it revoked by the predicate `status` uses
/// ([`revoked_by_restoration`]: a plain statement, no barrier), so the
/// reply and a later `status` agree (absent a tie). A failure of that read
/// rolls the restore back.
async fn restore(shared: &Shared, wire: ResponseWire, deadline: Instant) -> Result<Reply, Stop> {
    let signature = signature(&wire)?;
    let audit_event_id = new_id(shared, IdKind::AuditEvent)?;
    let rotation_audit_event_id = new_id(shared, IdKind::AuditEvent)?;
    // Written only when the signature algorithm policy flags the
    // replacement key's algorithm (its `use_flagged_algorithm` event).
    let flagged_audit_event_id = new_id(shared, IdKind::AuditEvent)?;
    let response = SignedRecoveryResponse {
        operation_id: &wire.operation_id,
        signature: &signature,
    };
    let mut link = acquire(shared, deadline).await?;
    let restored = async {
        let mut transaction = begin(&mut link, deadline).await?;
        within(shared, async {
            set_timeouts(shared, &mut transaction).await?;
            // `now` immediately before the call (the recovery module, "Time").
            let request = RestoreRequest {
                audit_event_id: &audit_event_id,
                rotation_audit_event_id: &rotation_audit_event_id,
                now: shared.clock.now(),
            };
            let restored = restore_operator_with_flagged_event(
                &mut transaction,
                &response,
                &request,
                &flagged_audit_event_id,
            )
            .await;
            let result = match restored {
                Ok(restored) => revoked_by_restoration(&mut transaction, &wire.operation_id)
                    .await
                    .map(|revoked| (restored, revoked))
                    .map_err(|err| from_status(&err)),
                Err(err) => Err(from_restore(&err)),
            };
            finish(transaction, result).await
        })
        .await
    }
    .await;
    settle(link, &restored);
    let (restored, revoked) = restored?;
    tracing::warn!(
        alert = "recovery.operator_restored",
        operation_id = wire.operation_id.as_str(),
        recovery_key_epoch = restored.recovery_key_epoch,
        "a signed recovery restored the operator and rotated the recovery key"
    );
    Ok(Reply::Restored {
        admin_id: restored.admin_id,
        credential_id: restored.credential_id,
        binding_id: restored.binding_id,
        revoked_credential_count: revoked.count,
        revoked_credential_ids: revoked.ids,
        recovery_key_epoch: restored.recovery_key_epoch,
        recovery_state_revision: restored.recovery_state_revision,
    })
}

/// `status`: [`read_recovery_status`], in a transaction that is always
/// rolled back (it writes nothing), with the transaction timeout as the
/// expiry's margin.
async fn status(shared: &Shared, wire: StatusWire, deadline: Instant) -> Result<Reply, Stop> {
    if wire.revoked_after.is_some() && wire.operation_id.is_none() {
        return Err(ErrorCode::InvalidRequest.into());
    }
    for id in [&wire.operation_id, &wire.revoked_after]
        .into_iter()
        .flatten()
    {
        check_operation_id(id)?;
    }
    let public_identity = wire
        .credential_spki
        .as_deref()
        .map(credential_identity)
        .transpose()?;
    let query = StatusQuery {
        operation_id: wire.operation_id.as_deref(),
        public_identity: public_identity.as_deref(),
        revoked_after: wire.revoked_after.as_deref(),
        settle: shared.settings.transaction_timeout,
    };
    let mut link = acquire(shared, deadline).await?;
    let status = async {
        let mut transaction = begin(&mut link, deadline).await?;
        within(shared, async {
            set_timeouts(shared, &mut transaction).await?;
            // `now` after the barrier, which the registry takes first.
            let result =
                read_recovery_status(&mut transaction, &query, || shared.clock.now()).await;
            // Written nothing to keep: a failed rollback changes no answer.
            let _ = transaction.rollback().await;
            result.map_err(|err| Stop::from(from_status(&err)))
        })
        .await
    }
    .await;
    settle(link, &status);
    Ok(Reply::Status(Box::new(status_reply(status?)?)))
}

/// The `status` reply of what [`read_recovery_status`] read. The
/// `instance_id` is the recovery state's, else the policy row's (before
/// bootstrap: the ID a bootstrap must name), else `null`; the other three
/// state members are the recovery state's only.
fn status_reply(status: RecoveryStatus) -> Result<StatusReply, ErrorCode> {
    let mut reply = StatusReply {
        server_time: micros(status.server_time)?,
        instance_id: status.policy_instance_id,
        ..StatusReply::default()
    };
    if let Some(state) = status.state {
        reply.instance_id = Some(state.instance_id);
        reply.recovery_key_epoch = Some(state.recovery_key_epoch);
        reply.recovery_state_revision = Some(state.revision);
        reply.recovery_key_algorithm = Some(state.recovery_key_algorithm.clone());
        reply.recovery_public_key = Some(encode_hex(&state.recovery_public_key));
        reply.recovery_key_identity = Some(state.recovery_key_identity.clone());
    }
    if let Some(challenge) = status.challenge {
        let (name, expires_at) = match challenge {
            ChallengeStatus::NotFound => ("not_found", None),
            ChallengeStatus::Restored {
                expires_at,
                restoration,
            } => {
                reply.restored_at = Some(micros(restoration.restored_at)?);
                reply.admin_id = Some(restoration.admin_id);
                reply.credential_id = Some(restoration.credential_id);
                reply.binding_id = Some(restoration.binding_id);
                reply.revoked_credential_count = Some(restoration.revoked.count);
                reply.revoked_credential_ids = Some(restoration.revoked.ids);
                ("restored", Some(expires_at))
            }
            ChallengeStatus::Revoked { expires_at } => ("revoked", Some(expires_at)),
            ChallengeStatus::Retired { expires_at } => ("retired", Some(expires_at)),
            ChallengeStatus::Issued { expires_at } => ("issued", Some(expires_at)),
            ChallengeStatus::Expiring {
                expires_at,
                settles_at,
            } => {
                reply.settles_at = Some(micros(settles_at)?);
                ("expiring", Some(expires_at))
            }
            ChallengeStatus::Expired { expires_at } => ("expired", Some(expires_at)),
        };
        reply.operation_state = Some(name);
        reply.expires_at = expires_at.map(micros).transpose()?;
    }
    if let Some(enrolled) = status.enrolled {
        reply.enrolled_state = Some(match enrolled {
            Enrollment::NotFound => "not_found",
            Enrollment::Found(credential) => {
                reply.enrolled_admin_id = Some(credential.admin_id);
                reply.enrolled_credential_id = Some(credential.credential_id);
                reply.enrolled_trust_anchor_sha256 =
                    Some(encode_hex(&credential.trust_anchor_sha256));
                match credential.state {
                    EnrolledState::Enabled => "enabled",
                    EnrolledState::Disabled => "disabled",
                    EnrolledState::Revoked => "revoked",
                }
            }
        });
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_trust_anchor_ref_is_bounded_and_has_no_space_or_control() {
        for good in [
            "a",
            "deployment/operator-ca",
            "caf\u{e9}",
            "a\u{a0}b",
            "a\u{2028}b",
            "a\u{3000}b",
            "a\u{1680}b",
            &"k".repeat(2048),
            &"\u{e9}".repeat(1024),
        ] {
            assert_eq!(check_trust_anchor_ref(good), Ok(()), "{good}");
        }
        for bad in [
            "",
            " a",
            "a b",
            "a\tb",
            "a\nb",
            "a\u{7f}",
            "a\0",
            "a\u{b}",
            "a\u{1f}",
            "a\u{80}",
            "a\u{85}",
            "a\u{9f}",
            &"k".repeat(2049),
            &"\u{e9}".repeat(1025),
        ] {
            assert_eq!(
                check_trust_anchor_ref(bad),
                Err(ErrorCode::InvalidRequest),
                "{bad:?}"
            );
        }
    }

    /// The transport refuses exactly the values the registry's shared
    /// validator refuses, over every character to U+00A1 alone and inside
    /// a value, and at the length bound.
    #[test]
    fn the_trust_anchor_check_is_the_registrys() {
        let mut values: Vec<String> = (0..=0xa1_u32)
            .filter_map(char::from_u32)
            .flat_map(|c| [c.to_string(), format!("ca{c}ca")])
            .collect();
        values.extend(["\u{2028}", "\u{3000}", "\u{feff}", ""].map(String::from));
        values.extend([2047, 2048, 2049].map(|length| "k".repeat(length)));
        for value in &values {
            assert_eq!(
                check_trust_anchor_ref(value).is_ok(),
                is_valid_trust_anchor_ref(value),
                "{value:?}"
            );
        }
        assert!(
            values
                .iter()
                .any(|value| check_trust_anchor_ref(value).is_err())
        );
        assert!(
            values
                .iter()
                .any(|value| check_trust_anchor_ref(value).is_ok())
        );
    }

    /// A pair key made with the provider: the encoding of section 2 of
    /// `docs/proposals/recovery-hybrid-key.md`.
    fn pair_key_hex() -> String {
        use aws_lc_rs::signature::{
            ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, ML_DSA_87_SIGNING,
            PqdsaKeyPair,
        };
        let mldsa = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        let p384 = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
        let encoding = [
            &[1, 1, 0x0a, 0x20][..],
            mldsa.public_key().as_ref(),
            &[0, 97],
            p384.public_key().as_ref(),
        ]
        .concat();
        encode_hex(&encoding)
    }

    #[test]
    fn a_recovery_key_passes_the_registry_checks_of_its_algorithm() {
        // The public key of the seed `[0x51; 32]` (`registry_recovery.rs`).
        let good = "c050c5637a44fa8629fff3cccce2300cb362a63d99d95fc54145266f4332445a";
        let ed25519 = checked_recovery_key("ed25519", good).map(|key| key.encoding().to_vec());
        if crate::persistence::registry::ED25519_RECOVERY {
            assert_eq!(ed25519, Ok(decode_hex(good).unwrap()));
        } else {
            assert_eq!(ed25519, Err(ErrorCode::InvalidRequest));
        }
        let pair = pair_key_hex();
        assert_eq!(
            checked_recovery_key("mldsa87+p384", &pair).map(|key| key.encoding().to_vec()),
            Ok(decode_hex(&pair).unwrap())
        );
        let mut identity = [0; 32];
        identity[0] = 1;
        for (algorithm, bad) in [
            ("ed25519", String::new()),
            ("ed25519", encode_hex(&[0x11; 31])),
            ("ed25519", encode_hex(&[0x11; 33])),
            ("ed25519", encode_hex(&[7; 32])),
            ("ed25519", encode_hex(&identity)),
            ("ed25519", good.to_uppercase()),
            ("ed25519", format!("{good}00")),
            ("ed25519", pair.clone()),
            ("mldsa87+p384", good.to_owned()),
            ("mldsa87+p384", pair[..pair.len() - 2].to_owned()),
            ("mldsa87+p384", pair.to_uppercase()),
            ("Ed25519", good.to_owned()),
            ("mldsa87", pair.clone()),
            ("", good.to_owned()),
        ] {
            assert_eq!(
                checked_recovery_key(algorithm, &bad).map(|key| key.encoding().to_vec()),
                Err(ErrorCode::InvalidRequest),
                "{algorithm} {bad}"
            );
        }
    }

    #[test]
    fn a_credential_is_a_der_spki() {
        // The Ed25519 key of `crate::admin_http`'s peer tests.
        let spki = "302a300506032b657003210051f4589a4cc78fa1b0b8b62c23eb539068974c29ee0c6a\
                    229440518d9163f0e4";
        assert_eq!(
            credential_identity(spki).unwrap(),
            "spki-sha256:280292eab9838fde657039d990410c3525af3bcf2882b2cbee438d905d6e877f"
        );
        for bad in [
            "",
            "zz",
            "spki-sha256:280292eab9838fde657039d990410c3525af3bcf2882b2cbee438d905d6e877f",
            &spki.to_uppercase(),
            &spki[..spki.len() - 2],
        ] {
            assert_eq!(
                credential_identity(bad),
                Err(ErrorCode::InvalidRequest),
                "{bad}"
            );
            assert_eq!(credential_key(bad), Err(ErrorCode::InvalidRequest), "{bad}");
        }
        // A bootstrap and an issue pass the decoded key itself, which the
        // registry derives the same identity from.
        assert_eq!(credential_key(spki), Ok(decode_hex(spki).unwrap()));
    }

    #[test]
    fn an_operation_id_has_no_nul() {
        assert_eq!(check_operation_id("oper_1"), Ok(()));
        assert_eq!(check_operation_id(""), Ok(()));
        assert_eq!(
            check_operation_id("oper\0_1"),
            Err(ErrorCode::InvalidRequest)
        );
    }

    #[test]
    fn times_are_whole_microseconds() {
        assert_eq!(micros(UNIX_EPOCH), Ok(0));
        assert_eq!(micros(UNIX_EPOCH + Duration::from_nanos(1_999)), Ok(1));
        assert_eq!(micros(UNIX_EPOCH - Duration::from_micros(5)), Ok(-5));
    }

    /// The eight members but `public_identity`, which the registry derives
    /// from the DER key and adds, and the new key's algorithm; the
    /// registry adds the current key's algorithm and encoding.
    #[test]
    fn the_plan_has_eight_members_without_the_identity() {
        let replacement = Replacement {
            admin_id: "adm_1",
            credential_id: "cred_1",
            binding_id: "role_1",
            trust_anchor_ref: "anchor",
            new_recovery_key_algorithm: "mldsa87+p384",
            new_recovery_public_key: "ab",
        };
        let plan = plan("i", 7, &replacement);
        assert_eq!(
            Value::Object(plan),
            serde_json::json!({
                "instance_id": "i",
                "recovery_key_epoch": 7,
                "admin_id": "adm_1",
                "credential_id": "cred_1",
                "binding_id": "role_1",
                "trust_anchor_ref": "anchor",
                "new_recovery_key_algorithm": "mldsa87+p384",
                "new_recovery_public_key": "ab",
            })
        );
    }

    #[test]
    fn the_transaction_is_read_committed_with_local_timeouts() {
        assert_eq!(BEGIN, "BEGIN ISOLATION LEVEL READ COMMITTED");
        assert!(SET_TIMEOUTS.contains("set_config('lock_timeout', $1, true)"));
        assert!(SET_TIMEOUTS.contains("set_config('statement_timeout', $1, true)"));
    }
}
