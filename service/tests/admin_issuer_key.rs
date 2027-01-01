//! The writes of the public signer's keys
//! (`skyoauth_service::admin::issuer_key`) on a real database: the life
//! cycle (enrollment, promotion, retirement, disable) with its events and
//! audit chain, run as the runtime role; the audit sink gate of an
//! enrollment only (IR-053); the refusals by the request's values, by the
//! stored state and by the time; who may write; two promotions at once; and
//! the writes' wait for the exchanges in progress.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` (see
//! `common/mod.rs`); each creates and drops its own database. They are
//! registry tests, not conformance scenarios.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::{
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    encoding::AsDer as _,
    signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        KeyPair as _,
    },
};
use common::TestDb;
use skyoauth_service::{
    admin::{
        AdminRequest, AdminWriteError, Audited,
        issuer_key::{
            self, IssuerKeyEnrollment, KEY_WAIT_FLOOR, PUBLICATION_WAIT, PromotedIssuerKey,
            disable_issuer_key, retire_issuer_key,
        },
    },
    identity::IdentityError,
    ids::test_support::SequentialIds,
    jwk::Algorithm,
    operation::Clock,
    persistence::{
        self, PgPool,
        registry::{
            self, AdminRole, BootstrapRequest, ChainVerdict, FINALIZE_DEADLINE,
            FINALIZE_STATEMENT_TIMEOUT, IssuerKeyVersion, NewAdminCredential, NewAdminIdentity,
            NewAdminRoleBinding, Page, RegistryError, SigningState, Status, bootstrap_instance,
            verify_audit_chain,
        },
    },
};
use sqlx::{AssertSqlSafe, Postgres, Transaction};

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;

/// The instance `security_admin` that performs the writes.
const KEY_SEC: &str = "key_sec";
/// An instance `auditor`, who may write none.
const KEY_AUDITOR: &str = "key_auditor";

/// `seconds` after `T0`.
fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0) + Duration::from_secs(seconds)
}

/// A clock a test sets.
struct TestClock(Mutex<SystemTime>);

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

/// [`issuer_key::enroll_issuer_key`] with a clock that stands at the
/// request's time.
async fn enroll_issuer_key(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    new: &IssuerKeyEnrollment,
) -> Result<Audited<IssuerKeyVersion>, AdminWriteError> {
    let clock = TestClock(Mutex::new(request.now));
    issuer_key::enroll_issuer_key(transaction, request, new, &clock).await
}

/// [`issuer_key::promote_issuer_key`] with a clock that stands at the
/// request's time.
async fn promote_issuer_key(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    kid: &str,
    expected_revision: i64,
) -> Result<PromotedIssuerKey, AdminWriteError> {
    let clock = TestClock(Mutex::new(request.now));
    issuer_key::promote_issuer_key(transaction, request, kid, expected_revision, &clock).await
}

/// A new public key on `algorithm`'s curve, as the signer writes it.
fn public_key(algorithm: Algorithm) -> Vec<u8> {
    let signing = match algorithm {
        Algorithm::Es384 => &ECDSA_P384_SHA384_FIXED_SIGNING,
        _ => &ECDSA_P256_SHA256_FIXED_SIGNING,
    };
    let pair = EcdsaKeyPair::generate(signing).unwrap();
    pair.public_key().as_der().unwrap().as_ref().to_vec()
}

fn enrollment(algorithm: Algorithm) -> IssuerKeyEnrollment {
    IssuerKeyEnrollment {
        algorithm,
        public_key: public_key(algorithm),
        signing_key_reference: "issuer-1.pem".into(),
        valid_until: None,
    }
}

async fn operator(pool: &PgPool, admin: &str, key: &str, role: AdminRole) {
    registry::test_support::create_admin_identity(
        pool,
        &NewAdminIdentity {
            id: admin.into(),
            status: Status::Enabled,
            created_at: at(0),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_credential(
        pool,
        &NewAdminCredential {
            id: format!("crd_{admin}"),
            admin_id: admin.into(),
            public_identity: key.into(),
            trust_anchor_ref: "deployment/operator-ca".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: format!("rb_{admin}"),
            admin_id: admin.into(),
            role,
            tenant_id: None,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

/// A bootstrapped instance with [`KEY_SEC`] and [`KEY_AUDITOR`] and no
/// audit sink.
async fn seeded() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: INSTANCE_ID,
            admin_id: "adm_first",
            credential_id: "crd_first",
            public_identity: "spki-sha256:first",
            trust_anchor_ref: "deployment/operator-ca",
            binding_id: "rb_first",
            recovery_public_key: &ed25519_dalek::SigningKey::from_bytes(&[0x51; 32])
                .verifying_key()
                .to_bytes(),
            audit_event_id: "aud_bootstrap",
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    operator(&pool, "adm_sec", KEY_SEC, AdminRole::SecurityAdmin).await;
    operator(&pool, "adm_auditor", KEY_AUDITOR, AdminRole::Auditor).await;
    (db, pool)
}

/// The policy row's sink: the digest of a set sink, and its validation. A
/// change of these mirrored columns alone keeps the revision (`0002`), so a
/// row that already holds the values is left alone.
async fn set_sink(pool: &PgPool, digest: bool, validated: bool) {
    sqlx::query(
        "WITH new AS (SELECT CASE WHEN $1 THEN '\\x0102'::bytea END AS digest, \
         CASE WHEN $2 THEN timestamptz '2026-01-01T00:00:00Z' END AS validated_at) \
         UPDATE instance_security_policy SET audit_sink_config_digest = new.digest, \
         audit_sink_validated_at = new.validated_at FROM new \
         WHERE (audit_sink_config_digest, audit_sink_validated_at) \
         IS DISTINCT FROM (new.digest, new.validated_at)",
    )
    .bind(digest)
    .bind(validated)
    .execute(pool)
    .await
    .unwrap();
}

/// One write of `$call` by `$key` at `at($seconds)`, in its own committed
/// transaction, a refused one too.
macro_rules! write {
    ($pool:expr, $ids:expr, $key:expr, $seconds:expr, $call:ident($($argument:expr),*)) => {{
        let request = AdminRequest {
            public_identity: $key,
            ids: $ids,
            now: at($seconds),
        };
        let mut transaction = $pool.begin().await.unwrap();
        let result = $call(&mut transaction, &request $(, $argument)*).await;
        transaction.commit().await.unwrap();
        result
    }};
}

async fn keys(pool: &PgPool) -> Vec<IssuerKeyVersion> {
    registry::list_issuer_keys(pool, Page::first(100))
        .await
        .unwrap()
}

/// `(action, object_id, previous_revision, new_revision)` of the key events,
/// in chain order.
async fn key_events(pool: &PgPool) -> Vec<(String, String, Option<i64>, Option<i64>)> {
    sqlx::query_as(
        "SELECT action, object_id, previous_revision, new_revision FROM audit_event \
         WHERE action LIKE 'issuer_key_version.%' ORDER BY sequence",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

fn event(
    action: &str,
    row: &IssuerKeyVersion,
    previous: Option<i64>,
) -> (String, String, Option<i64>, Option<i64>) {
    (
        format!("issuer_key_version.{action}"),
        row.kid.clone(),
        previous,
        Some(row.revision),
    )
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_enrollment_needs_a_sink_that_is_set_and_validated() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::default();
    let new = enrollment(Algorithm::Es256);

    for (digest, validated) in [(false, false), (true, false)] {
        set_sink(&pool, digest, validated).await;
        let refused = write!(pool, &ids, KEY_SEC, 0, enroll_issuer_key(&new));
        assert!(
            matches!(refused, Err(AdminWriteError::AuditSinkRequired)),
            "{refused:?}"
        );
    }
    assert_eq!(keys(&pool).await, []);
    assert_eq!(key_events(&pool).await, []);

    set_sink(&pool, true, true).await;
    let enrolled = write!(pool, &ids, KEY_SEC, 0, enroll_issuer_key(&new)).unwrap();
    let row = enrolled.row;
    assert!(row.kid.starts_with("ikey_"), "{}", row.kid);
    assert_eq!(row.algorithm, "ES256");
    assert_eq!(row.public_key, new.public_key);
    assert_eq!(row.signing_key_reference, "issuer-1.pem");
    assert_eq!(row.published_at, at(0));
    assert_eq!(row.activate_after, at(PUBLICATION_WAIT.as_secs()));
    assert_eq!(row.valid_until, None);
    assert_eq!(row.signing_state, SigningState::Standby);
    assert_eq!(row.status, Status::Enabled);
    assert_eq!(row.revision, 1);
    assert_eq!(keys(&pool).await, std::slice::from_ref(&row));
    assert_eq!(key_events(&pool).await, [event("create", &row, None)]);
    db.drop([pool]).await;
}

/// The whole life cycle, the writes run as the runtime role, so its grants
/// cover them.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn keys_are_promoted_retired_and_disabled_as_the_runtime_role() {
    let (mut db, pool) = seeded().await;
    set_sink(&pool, true, true).await;
    let runtime = db.runtime_pool().await;
    let ids = SequentialIds::default();
    let mut enrolled = Vec::new();
    for algorithm in [
        Algorithm::Es256,
        Algorithm::Es384,
        Algorithm::Es256,
        Algorithm::Es256,
    ] {
        let new = enrollment(algorithm);
        let key = write!(runtime, &ids, KEY_SEC, 0, enroll_issuer_key(&new)).unwrap();
        enrolled.push(key.row);
    }
    let [first, second, third, spare] = <[IssuerKeyVersion; 4]>::try_from(enrolled).unwrap();
    let wait = PUBLICATION_WAIT.as_secs();

    // One second early, then on time: the first key's activation, with no
    // key to retire.
    let early = write!(
        runtime,
        &ids,
        KEY_SEC,
        wait - 1,
        promote_issuer_key(&first.kid, 1)
    );
    assert!(
        matches!(early, Err(AdminWriteError::IssuerKeyNotPromotable)),
        "{early:?}"
    );
    let promoted = write!(
        runtime,
        &ids,
        KEY_SEC,
        wait,
        promote_issuer_key(&first.kid, 1)
    )
    .unwrap();
    assert!(promoted.sink_ready);
    assert_eq!(promoted.retired, None);
    let first = promoted.promoted.row;
    assert_eq!(first.signing_state, SigningState::Active);
    assert_eq!(first.revision, 2);

    // The rotation retires the first.
    let promoted = write!(
        runtime,
        &ids,
        KEY_SEC,
        wait,
        promote_issuer_key(&second.kid, 1)
    )
    .unwrap();
    let second = promoted.promoted.row;
    let first = promoted.retired.unwrap().row;
    assert_eq!(second.signing_state, SigningState::Active);
    assert_eq!(first.signing_state, SigningState::Retired);
    assert_eq!(first.revision, 3);

    // Neither the retired key nor the active one is promoted or retired.
    for (kid, revision) in [(&first.kid, 3), (&second.kid, 2)] {
        let refused = write!(
            runtime,
            &ids,
            KEY_SEC,
            wait,
            promote_issuer_key(kid, revision)
        );
        assert!(
            matches!(refused, Err(AdminWriteError::IssuerKeyNotPromotable)),
            "{refused:?}"
        );
        let refused = write!(
            runtime,
            &ids,
            KEY_SEC,
            wait,
            retire_issuer_key(kid, revision)
        );
        assert!(
            matches!(refused, Err(AdminWriteError::IssuerKeyNotRetirable)),
            "{refused:?}"
        );
    }

    // A standby is retired.
    let spare = write!(
        runtime,
        &ids,
        KEY_SEC,
        wait,
        retire_issuer_key(&spare.kid, 1)
    )
    .unwrap()
    .row;
    assert_eq!(spare.signing_state, SigningState::Retired);

    // Another revision, and no key, for each write of one.
    for (kid, revision) in [(second.kid.as_str(), 1), ("ikey_none", 1)] {
        let expected = |result: Option<AdminWriteError>| {
            let matched = match &result {
                Some(AdminWriteError::Registry(RegistryError::StaleRevision)) => kid != "ikey_none",
                Some(AdminWriteError::Registry(RegistryError::NotFound)) => kid == "ikey_none",
                _ => false,
            };
            assert!(matched, "{kid}: {result:?}");
        };
        expected(
            write!(
                runtime,
                &ids,
                KEY_SEC,
                wait,
                promote_issuer_key(kid, revision)
            )
            .err(),
        );
        expected(
            write!(
                runtime,
                &ids,
                KEY_SEC,
                wait,
                retire_issuer_key(kid, revision)
            )
            .err(),
        );
        expected(
            write!(
                runtime,
                &ids,
                KEY_SEC,
                wait,
                disable_issuer_key(kid, revision)
            )
            .err(),
        );
    }

    // The sink goes: no enrollment, but a disable and a promotion proceed.
    set_sink(&pool, false, false).await;
    let new = enrollment(Algorithm::Es256);
    let refused = write!(runtime, &ids, KEY_SEC, wait, enroll_issuer_key(&new));
    assert!(
        matches!(refused, Err(AdminWriteError::AuditSinkRequired)),
        "{refused:?}"
    );
    let disabled = write!(
        runtime,
        &ids,
        KEY_SEC,
        wait,
        disable_issuer_key(&second.kid, 2)
    )
    .unwrap();
    assert!(!disabled.sink_ready);
    let second = disabled.disabled.row;
    assert_eq!(second.status, Status::Disabled);
    assert_eq!(second.signing_state, SigningState::Active);
    let promoted = write!(
        runtime,
        &ids,
        KEY_SEC,
        wait,
        promote_issuer_key(&third.kid, 1)
    )
    .unwrap();
    assert!(!promoted.sink_ready);
    // The disabled active key is retired by the promotion, and stays
    // disabled.
    let third = promoted.promoted.row;
    let second = promoted.retired.unwrap().row;
    assert_eq!(second.signing_state, SigningState::Retired);
    assert_eq!(second.status, Status::Disabled);
    assert_eq!(third.signing_state, SigningState::Active);

    // A second disable is one more event; a disabled standby is never
    // promoted.
    let again = write!(
        runtime,
        &ids,
        KEY_SEC,
        wait,
        disable_issuer_key(&second.kid, second.revision)
    )
    .unwrap()
    .disabled
    .row;
    assert_eq!(again.revision, second.revision + 1);

    let events = key_events(&pool).await;
    let actions: Vec<&str> = events.iter().map(|event| event.0.as_str()).collect();
    let actions: Vec<&str> = actions
        .iter()
        .map(|action| action.trim_start_matches("issuer_key_version."))
        .collect();
    assert_eq!(
        actions,
        [
            "create", "create", "create", "create", // the enrollments
            "update", // the first activation
            "update", "update", // the rotation: the retirement first
            "update", // the retired standby
            "disable", "update", "update", "disable",
        ]
    );
    assert_eq!(events[5], event("update", &first, Some(2)));
    assert_eq!(events[7], event("update", &spare, Some(1)));
    assert_eq!(
        events[11],
        event("disable", &again, Some(again.revision - 1))
    );
    let mut connection = pool.acquire().await.unwrap();
    let verdict = verify_audit_chain(&mut connection).await.unwrap();
    assert!(
        matches!(verdict, ChainVerdict::Intact { .. }),
        "{verdict:?}"
    );
    drop(connection);
    db.drop([pool, runtime]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_disabled_standby_and_an_expired_one_are_not_promoted() {
    let (db, pool) = seeded().await;
    set_sink(&pool, true, true).await;
    let ids = SequentialIds::default();
    let wait = PUBLICATION_WAIT.as_secs();
    let new = enrollment(Algorithm::Es256);
    let disabled = write!(pool, &ids, KEY_SEC, 0, enroll_issuer_key(&new)).unwrap();
    let kid = disabled.row.kid;
    write!(pool, &ids, KEY_SEC, 0, disable_issuer_key(&kid, 1)).unwrap();
    let refused = write!(pool, &ids, KEY_SEC, wait, promote_issuer_key(&kid, 2));
    assert!(
        matches!(refused, Err(AdminWriteError::IssuerKeyNotPromotable)),
        "{refused:?}"
    );

    let new = IssuerKeyEnrollment {
        valid_until: Some(at(wait + 10)),
        ..enrollment(Algorithm::Es256)
    };
    let expiring = write!(pool, &ids, KEY_SEC, 0, enroll_issuer_key(&new)).unwrap();
    assert_eq!(expiring.row.valid_until, Some(at(wait + 10)));
    let kid = expiring.row.kid;
    // The end itself is outside the window.
    let refused = write!(pool, &ids, KEY_SEC, wait + 10, promote_issuer_key(&kid, 1));
    assert!(
        matches!(refused, Err(AdminWriteError::IssuerKeyNotPromotable)),
        "{refused:?}"
    );
    write!(pool, &ids, KEY_SEC, wait + 9, promote_issuer_key(&kid, 1)).unwrap();
    db.drop([pool]).await;
}

/// Refused by the request's values, and by a public key another row holds,
/// whatever that row's state.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_enrollment_refuses_bad_values_and_a_known_key() {
    let (db, pool) = seeded().await;
    set_sink(&pool, true, true).await;
    let ids = SequentialIds::default();
    let good = enrollment(Algorithm::Es256);
    let other_curve = IssuerKeyEnrollment {
        public_key: public_key(Algorithm::Es384),
        ..good.clone()
    };
    let refused = write!(pool, &ids, KEY_SEC, 0, enroll_issuer_key(&other_curve));
    assert!(
        matches!(
            refused,
            Err(AdminWriteError::PublicKey(IdentityError::UnsupportedKey))
        ),
        "{refused:?}"
    );
    for reference in ["", ".", "..", "dir/key.pem", "dir\\key.pem"] {
        let new = IssuerKeyEnrollment {
            signing_key_reference: reference.into(),
            ..good.clone()
        };
        let refused = write!(pool, &ids, KEY_SEC, 0, enroll_issuer_key(&new));
        assert!(
            matches!(refused, Err(AdminWriteError::InvalidKeyReference)),
            "{reference}: {refused:?}"
        );
    }
    // A nanosecond later is the same time once stored.
    for late in [0, 1] {
        let end = at(PUBLICATION_WAIT.as_secs()) + Duration::from_nanos(late);
        let new = IssuerKeyEnrollment {
            valid_until: Some(end),
            ..good.clone()
        };
        let refused = write!(pool, &ids, KEY_SEC, 0, enroll_issuer_key(&new));
        assert!(
            matches!(refused, Err(AdminWriteError::InvalidKeyValidity)),
            "{late}: {refused:?}"
        );
    }
    assert_eq!(keys(&pool).await, []);

    let first: Audited<IssuerKeyVersion> =
        write!(pool, &ids, KEY_SEC, 0, enroll_issuer_key(&good)).unwrap();
    write!(
        pool,
        &ids,
        KEY_SEC,
        0,
        disable_issuer_key(&first.row.kid, 1)
    )
    .unwrap();
    let refused = write!(pool, &ids, KEY_SEC, 0, enroll_issuer_key(&good));
    assert!(
        matches!(
            refused,
            Err(AdminWriteError::Registry(
                RegistryError::AlreadyExists { .. }
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(keys(&pool).await.len(), 1);
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn only_an_instance_security_admin_writes_a_key() {
    let (db, pool) = seeded().await;
    set_sink(&pool, true, true).await;
    let ids = SequentialIds::default();
    let new = enrollment(Algorithm::Es256);
    let kid = write!(pool, &ids, KEY_SEC, 0, enroll_issuer_key(&new))
        .unwrap()
        .row
        .kid;
    let before = keys(&pool).await;
    let wait = PUBLICATION_WAIT.as_secs();
    let other = enrollment(Algorithm::Es256);
    for key in [KEY_AUDITOR, "key_unknown"] {
        let results = [
            write!(pool, &ids, key, wait, enroll_issuer_key(&other)).err(),
            write!(pool, &ids, key, wait, promote_issuer_key(&kid, 1)).err(),
            write!(pool, &ids, key, wait, retire_issuer_key(&kid, 1)).err(),
            write!(pool, &ids, key, wait, disable_issuer_key(&kid, 1)).err(),
        ];
        for result in results {
            assert!(
                matches!(result, Some(AdminWriteError::Unauthorized)),
                "{key}: {result:?}"
            );
        }
    }
    assert_eq!(keys(&pool).await, before);
    assert_eq!(key_events(&pool).await.len(), 1);
    db.drop([pool]).await;
}

/// Until a session of this database waits for a lock.
async fn until_blocked(pool: &PgPool) {
    loop {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM pg_stat_activity \
             WHERE datname = current_database() AND wait_event_type = 'Lock')",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if blocked {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A transaction that holds the instance's authority key shared, as an
/// exchange does while it reads and signs.
async fn holding_the_instance_key(pool: &PgPool) -> Transaction<'static, Postgres> {
    let mut held = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock_shared(1397446985, 0)")
        .execute(&mut *held)
        .await
        .unwrap();
    held
}

/// Runs `$write`, which must wait while an exchange holds the instance's
/// authority key and succeed once it ends.
macro_rules! waits_for_the_exchange {
    ($pool:expr, $write:expr) => {{
        let mut held = holding_the_instance_key(&$pool).await;
        let waiting = async { $write };
        let release = async {
            until_blocked(&$pool).await;
            // The write waits for the key before it locks a row the exchange
            // reads: both are free to lock.
            for rows in [
                "SELECT 1 FROM instance_security_policy FOR UPDATE NOWAIT",
                "SELECT 1 FROM issuer_key_version FOR UPDATE NOWAIT",
            ] {
                sqlx::query(rows).execute(&mut *held).await.expect(rows);
            }
            held.commit().await.unwrap();
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(60), async {
            tokio::join!(waiting, release)
        })
        .await
        .unwrap();
        result.unwrap()
    }};
}

/// Each of the four writes of a key holds the instance's authority key, so it
/// waits for the exchanges in progress; a caller who may not write is refused
/// without waiting.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_write_of_a_key_waits_for_the_exchanges_in_progress() {
    let (db, pool) = seeded().await;
    set_sink(&pool, true, true).await;
    let ids = SequentialIds::default();
    let wait = PUBLICATION_WAIT.as_secs();
    let new = enrollment(Algorithm::Es256);
    let first = waits_for_the_exchange!(
        pool,
        write!(pool, &ids, KEY_SEC, 0, enroll_issuer_key(&new))
    );
    let new = enrollment(Algorithm::Es256);
    let second = write!(pool, &ids, KEY_SEC, 0, enroll_issuer_key(&new)).unwrap();
    waits_for_the_exchange!(
        pool,
        write!(
            pool,
            &ids,
            KEY_SEC,
            wait,
            promote_issuer_key(&first.row.kid, 1)
        )
    );
    waits_for_the_exchange!(
        pool,
        write!(
            pool,
            &ids,
            KEY_SEC,
            wait,
            retire_issuer_key(&second.row.kid, 1)
        )
    );
    waits_for_the_exchange!(
        pool,
        write!(
            pool,
            &ids,
            KEY_SEC,
            wait,
            disable_issuer_key(&first.row.kid, 2)
        )
    );

    let held = holding_the_instance_key(&pool).await;
    let refused = tokio::time::timeout(Duration::from_secs(60), async {
        write!(
            pool,
            &ids,
            KEY_AUDITOR,
            wait,
            disable_issuer_key(&second.row.kid, 2)
        )
    })
    .await
    .unwrap();
    assert!(
        matches!(refused, Err(AdminWriteError::Unauthorized)),
        "{refused:?}"
    );
    held.commit().await.unwrap();
    db.drop([pool]).await;
}

/// A write of a key waits for the instance's authority key under at least
/// [`KEY_WAIT_FLOOR`]: a shorter `lock_timeout` or `statement_timeout` is
/// raised for that wait and restored after it, a longer one stays, and an
/// unset one is bounded.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_write_of_a_key_waits_for_the_key_under_a_floor() {
    assert_eq!(KEY_WAIT_FLOOR, Duration::from_secs(8));
    assert!(KEY_WAIT_FLOOR > FINALIZE_DEADLINE + FINALIZE_STATEMENT_TIMEOUT);
    let (db, pool) = seeded().await;
    set_sink(&pool, true, true).await;
    let ids = SequentialIds::default();
    // The caller's timeouts, how long the exchange holds the key once the
    // write waits, and whether the write outlasts it.
    let never = Duration::from_secs(30);
    for (lock, statement, held_for, written) in [
        ("900ms", "900ms", Duration::from_millis(1500), true),
        ("10s", "1min", Duration::from_millis(8500), true),
        ("0", "0", never, false),
    ] {
        let held = holding_the_instance_key(&pool).await;
        let mut transaction = pool.begin().await.unwrap();
        sqlx::query(
            "SELECT set_config('lock_timeout', $1, true), \
             set_config('statement_timeout', $2, true)",
        )
        .bind(lock)
        .bind(statement)
        .execute(&mut *transaction)
        .await
        .unwrap();
        let request = AdminRequest {
            public_identity: KEY_SEC,
            ids: &ids,
            now: at(0),
        };
        let new = enrollment(Algorithm::Es256);
        let release = async {
            until_blocked(&pool).await;
            tokio::time::sleep(held_for).await;
            held.commit().await.unwrap();
        };
        let waiting = enroll_issuer_key(&mut transaction, &request, &new);
        // The write that gives up ends first, and the hold with it.
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(30), async {
            if written {
                tokio::join!(waiting, release).0
            } else {
                waiting.await
            }
        })
        .await
        .unwrap();
        assert_eq!(result.is_ok(), written, "{lock} {statement}: {result:?}");
        if let Err(err) = &result {
            // `lock_not_available` or `query_canceled`: the floor ran out.
            let err = format!("{err:?}");
            assert!(err.contains("55P03") || err.contains("57014"), "{err}");
            assert!(started.elapsed() >= KEY_WAIT_FLOOR, "{err}");
        }
        // Restored after the wait, and by the write's rollback when it gave up.
        let settings: (String, String) = sqlx::query_as(
            "SELECT current_setting('lock_timeout'), current_setting('statement_timeout')",
        )
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
        assert_eq!(settings, (lock.to_owned(), statement.to_owned()));
        transaction.rollback().await.unwrap();
    }
    db.drop([pool]).await;
}

/// An enrollment waits for a removal of the sink that has not committed, and
/// is then refused: it reads the policy row under a lock.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_enrollment_waits_for_a_removal_of_the_sink() {
    let (db, pool) = seeded().await;
    set_sink(&pool, true, true).await;
    let ids = SequentialIds::default();
    let new = enrollment(Algorithm::Es256);
    let mut held = pool.begin().await.unwrap();
    sqlx::query(
        "UPDATE instance_security_policy SET audit_sink_config_digest = NULL, \
         audit_sink_validated_at = NULL",
    )
    .execute(&mut *held)
    .await
    .unwrap();
    let waiting = async { write!(pool, &ids, KEY_SEC, 0, enroll_issuer_key(&new)) };
    let release = async {
        until_blocked(&pool).await;
        held.commit().await.unwrap();
    };
    let (refused, ()) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(waiting, release)
    })
    .await
    .unwrap();
    assert!(
        matches!(refused, Err(AdminWriteError::AuditSinkRequired)),
        "{refused:?}"
    );
    assert_eq!(keys(&pool).await, []);
    db.drop([pool]).await;
}

/// A sink state that cannot be read counts as not ready, and fails neither a
/// promotion nor a disable.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_unreadable_sink_state_stops_no_promotion_and_no_disable() {
    let (db, pool) = seeded().await;
    set_sink(&pool, true, true).await;
    let ids = SequentialIds::default();
    let wait = PUBLICATION_WAIT.as_secs();
    let new = enrollment(Algorithm::Es256);
    let kid = write!(pool, &ids, KEY_SEC, 0, enroll_issuer_key(&new))
        .unwrap()
        .row
        .kid;
    sqlx::query("ALTER TABLE instance_security_policy DROP COLUMN audit_sink_validated_at CASCADE")
        .execute(&pool)
        .await
        .unwrap();
    let promoted = write!(pool, &ids, KEY_SEC, wait, promote_issuer_key(&kid, 1)).unwrap();
    assert!(!promoted.sink_ready);
    let disabled = write!(pool, &ids, KEY_SEC, wait, disable_issuer_key(&kid, 2)).unwrap();
    assert!(!disabled.sink_ready);
    // Both committed.
    let stored = keys(&pool).await;
    assert_eq!(stored, [disabled.disabled.row]);
    assert_eq!(key_events(&pool).await.len(), 3);
    db.drop([pool]).await;
}

/// A key is published from the time after the wait for the policy lock, not
/// from the request's.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_publication_starts_after_the_policy_lock() {
    let (db, pool) = seeded().await;
    set_sink(&pool, true, true).await;
    let ids = SequentialIds::default();
    let new = enrollment(Algorithm::Es256);
    let request = AdminRequest {
        public_identity: KEY_SEC,
        ids: &ids,
        now: at(0),
    };
    let clock = TestClock(Mutex::new(at(0)));
    let mut held = pool.begin().await.unwrap();
    sqlx::query("SELECT instance_id FROM instance_security_policy FOR NO KEY UPDATE")
        .fetch_all(&mut *held)
        .await
        .unwrap();
    let waiting = async {
        let mut transaction = pool.begin().await.unwrap();
        let result = issuer_key::enroll_issuer_key(&mut transaction, &request, &new, &clock).await;
        transaction.commit().await.unwrap();
        result
    };
    let release = async {
        until_blocked(&pool).await;
        *clock.0.lock().unwrap() = at(100);
        held.commit().await.unwrap();
    };
    let (enrolled, ()) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(waiting, release)
    })
    .await
    .unwrap();
    let row = enrolled.unwrap().row;
    assert_eq!(row.published_at, at(100));
    assert_eq!(row.activate_after, at(100 + PUBLICATION_WAIT.as_secs()));
    db.drop([pool]).await;
}

/// A promotion that waits past the standby's end, for the key locks or for
/// the audit chain head, changes nothing: the active key is not retired.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_promotion_that_waits_past_the_window_changes_nothing() {
    let (db, pool) = seeded().await;
    set_sink(&pool, true, true).await;
    let ids = SequentialIds::default();
    let wait = PUBLICATION_WAIT.as_secs();
    let new = enrollment(Algorithm::Es256);
    let first = write!(pool, &ids, KEY_SEC, 0, enroll_issuer_key(&new)).unwrap();
    write!(
        pool,
        &ids,
        KEY_SEC,
        wait,
        promote_issuer_key(&first.row.kid, 1)
    )
    .unwrap();
    let new = IssuerKeyEnrollment {
        valid_until: Some(at(wait + 10)),
        ..enrollment(Algorithm::Es256)
    };
    let kid = write!(pool, &ids, KEY_SEC, 0, enroll_issuer_key(&new))
        .unwrap()
        .row
        .kid;
    let before = (keys(&pool).await, key_events(&pool).await);
    let request = AdminRequest {
        public_identity: KEY_SEC,
        ids: &ids,
        now: at(wait),
    };

    for lock in [
        "SELECT kid FROM issuer_key_version FOR NO KEY UPDATE",
        "SELECT sequence FROM audit_chain_head FOR UPDATE",
    ] {
        let clock = TestClock(Mutex::new(at(wait)));
        let mut held = pool.begin().await.unwrap();
        sqlx::query(AssertSqlSafe(lock.to_owned()))
            .fetch_all(&mut *held)
            .await
            .unwrap();
        let waiting = async {
            let mut transaction = pool.begin().await.unwrap();
            let result =
                issuer_key::promote_issuer_key(&mut transaction, &request, &kid, 1, &clock).await;
            transaction.commit().await.unwrap();
            result
        };
        let release = async {
            until_blocked(&pool).await;
            *clock.0.lock().unwrap() = at(wait + 10);
            held.commit().await.unwrap();
        };
        let (refused, ()) = tokio::time::timeout(Duration::from_secs(60), async {
            tokio::join!(waiting, release)
        })
        .await
        .unwrap();
        assert!(
            matches!(refused, Err(AdminWriteError::IssuerKeyNotPromotable)),
            "{lock}: {refused:?}"
        );
        assert_eq!((keys(&pool).await, key_events(&pool).await), before);
    }
    db.drop([pool]).await;
}

/// Two promotions at once run one after the other: the second waits for the
/// first's lock, then retires the key the first promoted.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn two_promotions_at_once_leave_one_active_key() {
    let (db, pool) = seeded().await;
    set_sink(&pool, true, true).await;
    let ids = SequentialIds::default();
    let wait = PUBLICATION_WAIT.as_secs();
    let mut kids = Vec::new();
    for _ in 0..3 {
        let new = enrollment(Algorithm::Es256);
        let key = write!(pool, &ids, KEY_SEC, 0, enroll_issuer_key(&new)).unwrap();
        kids.push(key.row.kid);
    }
    write!(pool, &ids, KEY_SEC, wait, promote_issuer_key(&kids[0], 1)).unwrap();

    let request = AdminRequest {
        public_identity: KEY_SEC,
        ids: &ids,
        now: at(wait),
    };
    let mut held = pool.begin().await.unwrap();
    promote_issuer_key(&mut held, &request, &kids[1], 1)
        .await
        .unwrap();
    let waiting = async {
        let result = write!(pool, &ids, KEY_SEC, wait, promote_issuer_key(&kids[2], 1));
        result.unwrap()
    };
    let release = async {
        // Until the second promotion waits.
        until_blocked(&pool).await;
        held.commit().await.unwrap();
    };
    let (second, ()) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(waiting, release)
    })
    .await
    .unwrap();
    assert_eq!(second.retired.unwrap().row.kid, kids[1]);
    let active: Vec<String> = keys(&pool)
        .await
        .into_iter()
        .filter(|key| key.signing_state == SigningState::Active)
        .map(|key| key.kid)
        .collect();
    assert_eq!(active, [kids[2].clone()]);
    db.drop([pool]).await;
}
