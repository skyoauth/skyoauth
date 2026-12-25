//! The helpers several demo journeys share (docs/proposals/demo-walkthroughs.md
//! §2): a helper module of the `pg` target, not a scenario (no name matching
//! `a\d\d_`, no stage lists it). It holds what several journeys each had a
//! copy of: a sequential ID, string lists and JSON objects, the fixed clock
//! in microseconds of `demo::m1a_3` and `demo::m1a_9`, unpadded base64url,
//! the "nothing written" line after a refusal, an operator written with the
//! bare registry writers, an admin write's request, the grant input of
//! `demo::m1a_3`, the pipeline's `sub` of the bindings of `demo::m1a_1`,
//! `demo::m1a_2` and `demo::m1a_3`, and the DER key of an operator's seed
//! (`spki`). What one journey alone uses, or shows in text of its own, stays
//! in that journey. It also holds the committed transaction checked usable
//! first, which no journey runs any longer: the A43 admin writer tests
//! (`security::a43_admin`) and the A49 tests (`security::a49`) do, and this
//! module's one test, `the_probe_finds_an_aborted_transaction`, pins its
//! probe.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use serde_json::Value;
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::admin::{AdminRequest, GrantCreate};
use skyoauth_service::identity::canonical_public_identity;
use skyoauth_service::ids::{IdGenerator, IdKind, test_support::SequentialIds};
use skyoauth_service::persistence::{
    PgPool,
    registry::{
        self, ActivationState, AdminRole, GrantMode, JsonObject, NewAdminCredential,
        NewAdminIdentity, NewAdminRoleBinding, Status,
    },
};
use sqlx::{Acquire, Postgres, Transaction};

use super::runner::count;
use crate::security::ledger::{Ledger, assert_unchanged, ledger};
use crate::security::wire_fixture;

/// The trust anchor every operator credential of the journeys names.
pub(super) const TRUST_ANCHOR: &str = "deployment/operator-ca";

/// The `sub` the journeys' bindings name.
pub(super) const PIPELINE_SUB: &str = "pipeline:example/release";

/// The fixed clock: `micros` after an origin in microseconds from the
/// Unix epoch. Never shown. (`demo::m1a_4` and `demo::m1a_6` use the wire
/// fixture's clock in seconds instead, `security::wire_fixture::at`.)
pub(super) fn at(micros: u64) -> SystemTime {
    const T0: u64 = 1_790_000_000_000_000;
    UNIX_EPOCH + Duration::from_micros(T0 + micros)
}

pub(super) fn new_id(ids: &SequentialIds, kind: IdKind) -> String {
    ids.new_id(kind).expect("a sequential ID")
}

pub(super) fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

pub(super) fn object(value: Value) -> JsonObject {
    match value {
        Value::Object(map) => map,
        other => panic!("not an object: {other}"),
    }
}

/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo`.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The DER `SubjectPublicKeyInfo` of the operator key of `seed`: the
/// Ed25519 public key of the 32 bytes `seed`.
pub(super) fn spki(seed: u8) -> Vec<u8> {
    let mut der = ED25519_SPKI_PREFIX.to_vec();
    der.extend_from_slice(
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .as_bytes(),
    );
    der
}

/// Unpadded base64url (RFC 4648 §5) of `bytes`: how the router writes a
/// request digest, and the parts of an ID-token-shaped JWT.
pub(super) fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let group = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &b)| acc | (u32::from(b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(
                ALPHABET[((group >> (18 - 6 * i)) & 0x3f) as usize],
            ));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// No write left behind

/// The line a transcript shows after a refusal, once every table and the
/// audit chain are found as `before` left them ([`assert_unchanged`]).
/// Panics otherwise.
#[track_caller]
fn unchanged(what: &str, before: &Ledger, after: &Ledger) -> String {
    assert_unchanged(what, before, after);
    format!(
        "written: nothing (every table row for row as before; audit chain intact, last sequence {})",
        count(after.head)
    )
}

/// [`unchanged`] of the ledger read now from `pool`
/// ([`crate::security::ledger`]).
pub(super) async fn unchanged_line(pool: &PgPool, what: &str, before: &Ledger) -> String {
    let after = ledger(pool).await;
    unchanged(what, before, &after)
}

// ---------------------------------------------------------------------------
// Writes

/// An admin write's request by `key`, at `now`.
pub(super) fn request<'a>(
    key: &'a str,
    ids: &'a SequentialIds,
    now: SystemTime,
) -> AdminRequest<'a> {
    AdminRequest {
        public_identity: key,
        ids,
        now,
    }
}

/// Runs `steps` in a transaction of its own and commits it, also after an
/// error, so a refusal shows that the write's savepoint left nothing.
///
/// Before the commit, [`usable`] runs a statement on the same transaction
/// and fails the journey (or test) if the transaction is aborted. This pins the
/// savepoint guarantee of `skyoauth_service::admin` ("Errors and
/// rollback": an `Err` leaves the caller's transaction usable), which
/// `trust::submit_create_source` gives the same way. Without it, a write
/// that failed with no savepoint would abort the transaction, PostgreSQL
/// would answer the `COMMIT` with a rollback, and the ledger would show
/// nothing changed while a caller lost its earlier work.
pub(crate) async fn committed<T, E>(
    pool: &PgPool,
    steps: impl AsyncFnOnce(&mut Transaction<'_, Postgres>) -> Result<T, E>,
) -> Result<T, E> {
    let mut transaction = pool.begin().await.unwrap();
    let result = steps(&mut transaction).await;
    usable(&mut transaction)
        .await
        .unwrap_or_else(|err| panic!("the transaction is not usable after the write: {err}"));
    transaction.commit().await.unwrap();
    result
}

/// Runs `SELECT 1` on `transaction`: an `Err` (SQLSTATE `25P02`) when an
/// earlier statement failed outside a savepoint and aborted it
/// ([`the_probe_finds_an_aborted_transaction`]).
pub(crate) async fn usable(transaction: &mut Transaction<'_, Postgres>) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT 1")
        .execute(&mut **transaction)
        .await
        .map(drop)
}

/// A grant input of `actor` in `mode`, to `target` (`None` for a direct
/// grant), listing `bindings`, of the one audience `audience`, scope
/// `read`.
pub(super) fn grant_input(
    name: &str,
    mode: GrantMode,
    actor: &str,
    target: Option<&str>,
    bindings: &[&str],
    audience: &str,
) -> GrantCreate {
    GrantCreate {
        name: name.into(),
        actor_principal_id: actor.into(),
        target_service_id: target.map(str::to_owned),
        mode,
        scopes: strings(&["read"]),
        default_scopes: Some(strings(&["read"])),
        resource_constraints: JsonObject::new(),
        max_ttl: 300,
        valid_until: None,
        status: Status::Enabled,
        activation_state: ActivationState::NotRequired,
        allowed_binding_ids: strings(bindings),
        resource_server_ids: vec![audience.into()],
    }
}

// ---------------------------------------------------------------------------
// Setup

/// One operator: an enabled identity `admin_id`, its enabled credential of
/// `canonical_public_identity` of [`spki`]`(seed)` under [`TRUST_ANCHOR`], and its enabled
/// binding `binding_id` of `role` in `tenant` (`None`: the instance),
/// created at the wire fixture's bootstrap time. These are direct registry
/// writes, setup that omits audit events (audited enrolment and role writes
/// exist in `admin`, but this fixture does not use them), so the ledger
/// holds no event for them. Returns `(admin_id, binding_id,
/// credential_id)`.
pub(super) async fn operator(
    pool: &PgPool,
    ids: &SequentialIds,
    seed: u8,
    role: AdminRole,
    tenant: Option<&str>,
) -> (String, String, String) {
    let (admin_id, credential_id, binding_id) = (
        new_id(ids, IdKind::AdminIdentity),
        new_id(ids, IdKind::AdminCredential),
        new_id(ids, IdKind::AdminRoleBinding),
    );
    registry::test_support::create_admin_identity(
        pool,
        &NewAdminIdentity {
            id: admin_id.clone(),
            status: Status::Enabled,
            created_at: wire_fixture::at(0),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_credential(
        pool,
        &NewAdminCredential {
            id: credential_id.clone(),
            admin_id: admin_id.clone(),
            public_identity: canonical_public_identity(&spki(seed)).unwrap(),
            trust_anchor_ref: TRUST_ANCHOR.into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: binding_id.clone(),
            admin_id: admin_id.clone(),
            role,
            tenant_id: tenant.map(Into::into),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    (admin_id, binding_id, credential_id)
}

// ---------------------------------------------------------------------------
// The probe's test

/// The guard of [`committed`], through which `security::a43_admin` and
/// `security::a49` run their writes, sees an aborted transaction: a
/// failed statement outside a savepoint leaves it unusable, one inside a
/// rolled-back savepoint does not.
#[tokio::test]
async fn the_probe_finds_an_aborted_transaction() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let failing = "SELECT 1 / 0";

    let mut transaction = pool.begin().await.unwrap();
    let mut savepoint = transaction.begin().await.unwrap();
    assert!(sqlx::query(failing).execute(&mut *savepoint).await.is_err());
    savepoint.rollback().await.unwrap();
    usable(&mut transaction)
        .await
        .expect("a failure inside a rolled-back savepoint leaves the transaction usable");
    transaction.rollback().await.unwrap();

    let mut transaction = pool.begin().await.unwrap();
    assert!(
        sqlx::query(failing)
            .execute(&mut *transaction)
            .await
            .is_err()
    );
    let err = usable(&mut transaction)
        .await
        .expect_err("a failure outside a savepoint aborts the transaction");
    let code = err
        .as_database_error()
        .and_then(|database| database.code())
        .map(|code| code.into_owned());
    assert_eq!(code.as_deref(), Some("25P02"), "{err}");
    transaction.rollback().await.unwrap();

    db.drop([pool]).await;
}
