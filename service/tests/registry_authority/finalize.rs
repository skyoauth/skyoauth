//! [`finalize`], the exchange's transaction from the authority read to the
//! signed token, on the exchange login. A part of `registry_authority.rs`,
//! whose seed it finalizes on.

use std::{
    cell::RefCell,
    os::unix::fs::PermissionsExt,
    sync::{
        Arc, Mutex, Once,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use sha2::{Digest, Sha256};
use skyoauth_core::{
    binding::Claim,
    exchange::{ExchangeRequest, Proof, VerifiedEvidence, VerifiedToken},
    issuance::ExchangeMode,
    opaque::{Revision, Seconds},
    scope::ScopeRequest,
};
use skyoauth_service::{
    finalize::{Exchange, FinalizeError, Issuance, Issued, finalize},
    jwk::Algorithm,
    persistence::registry::{IssuanceBound, IssuanceRecordError, read_wif_audiences},
    signer::{KeyRegistration, SigningKey},
};
use sqlx::postgres::PgPoolOptions;

use super::{
    Db, opaque,
    signing_fixture::{KeyDir, generate},
};

const KID: &str = "ikey_1";

/// A new P-256 key, loaded from a file, and its public key's DER.
fn signing_key() -> (SigningKey, Vec<u8>) {
    let (pem, spki) = generate();
    let directory = KeyDir::new();
    let path = directory.0.join("issuer.pem");
    std::fs::write(&path, pem).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let key = SigningKey::load(
        &directory.0,
        &KeyRegistration {
            kid: KID,
            algorithm: "ES256",
            public_key: &spki,
            signing_key_reference: "issuer.pem",
        },
    );
    (key.unwrap(), spki)
}

pub(super) async fn run(db: &Db, sql: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(&db.owner)
        .await
        .unwrap();
}

/// The seed with a sink and a new active key, and the issuance that signs
/// with it under `clock`.
pub(super) async fn issuance(
    db: &Db,
    clock: impl Fn() -> SystemTime + Send + Sync + 'static,
) -> Arc<Issuance> {
    let issuance = standby_issuance(db, "NULL", clock).await;
    run(db, ACTIVATE).await;
    issuance
}

/// Makes the registered key the active one.
const ACTIVATE: &str = "UPDATE issuer_key_version SET signing_state = 'active', \
     revision = revision + 1";

/// [`issuance`] with its key still standby, valid until `valid_until`, an
/// SQL value.
async fn standby_issuance(
    db: &Db,
    valid_until: &str,
    clock: impl Fn() -> SystemTime + Send + Sync + 'static,
) -> Arc<Issuance> {
    let (key, spki) = signing_key();
    run(
        db,
        "INSERT INTO instance_security_policy (instance_id) VALUES ('inst_1'); \
         UPDATE instance_security_policy SET audit_sink_config_digest = sha256('sink')",
    )
    .await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO issuer_key_version (kid, algorithm, public_key, signing_key_reference, \
             published_at, activate_after, valid_until, signing_state, status, revision) \
         VALUES ($1, 'ES256', $2, 'issuer.pem', now() - interval '2 days', \
             now() - interval '1 day', {valid_until}, 'standby', 'enabled', 1)"
    )))
    .bind(KID)
    .bind(spki)
    .execute(&db.owner)
    .await
    .unwrap();
    Arc::new(Issuance::new(
        key,
        "https://identity.example.com".to_owned(),
        IssuanceBound::default(),
        Box::new(clock),
    ))
}

/// The delegation of `grt_deleg` through `src_ci`, its proof good for ten
/// minutes; `number` makes its `jti` and snapshot ID.
fn exchange(number: u32) -> Exchange {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now = i64::try_from(now).unwrap();
    Exchange {
        request: ExchangeRequest {
            mode: ExchangeMode::Delegation,
            source: opaque("src_ci"),
            grant: opaque("grt_deleg"),
            audience: opaque("api-1"),
            scope: ScopeRequest::Omitted,
        },
        evidence: VerifiedEvidence {
            source: opaque("src_ci"),
            tenant: opaque("ten_a"),
            source_revision: Revision(1),
            claims: vec![Claim {
                name: opaque("sub"),
                value: opaque("repo:acme/one"),
            }],
            proof: Proof::Token(VerifiedToken {
                exp: Seconds(now + 600),
                jti: Some(opaque("proof_1")),
                key_version: None,
            }),
        },
        jti: opaque(&format!("jti_{number}")),
        snapshot_id: format!("pr_{number}"),
        skew: 60,
        proof_signing_input_sha256: [1; 32],
    }
}

pub(super) async fn records(db: &Db) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM issuance_record")
        .fetch_one(&db.owner)
        .await
        .unwrap()
}

async fn refused(db: &Db, issuance: &Arc<Issuance>, number: u32) -> FinalizeError {
    let result: Result<Issued, FinalizeError> = finalize(
        db.exchange.clone(),
        Arc::clone(issuance),
        exchange(number),
        (),
    )
    .await;
    result.expect_err("no token")
}

/// The token is the one its committed record names: the record holds the
/// digest of its signing input and its `jti`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_token_is_given_out_with_its_record_committed() {
    let db = Db::seeded().await;
    let issuance = issuance(&db, SystemTime::now).await;
    assert_eq!(issuance.key.algorithm(), Algorithm::Es256);
    let issued = finalize(db.exchange.clone(), Arc::clone(&issuance), exchange(1), ())
        .await
        .unwrap();
    assert!((1..=300).contains(&issued.expires_in));
    assert!(!issued.scopes.is_empty());
    let token = issued.token.into_string();
    let (input, _) = token.rsplit_once('.').unwrap();
    let (kid, jti, digest): (String, String, Vec<u8>) =
        sqlx::query_as("SELECT kid, jti, signing_input_sha256 FROM issuance_record")
            .fetch_one(&db.owner)
            .await
            .unwrap();
    assert_eq!((kid.as_str(), jti.as_str()), (KID, "jti_1"));
    assert_eq!(digest, Sha256::digest(input.as_bytes()).as_slice());
    db.drop().await;
}

/// A loaded key that is not the one that may sign gives no token and no
/// record: still standby, disabled or retired since, or past its validity.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_key_that_may_not_sign_gives_no_token() {
    let disable = format!("{ACTIVATE}; {}", set_key("status = 'disabled'"));
    let retire = format!("{ACTIVATE}; {}", set_key("signing_state = 'retired'"));
    for (valid_until, then) in [
        ("NULL", "SELECT 1"),
        ("NULL", disable.as_str()),
        ("NULL", retire.as_str()),
        ("now() - interval '1 hour'", ACTIVATE),
    ] {
        let db = Db::seeded().await;
        let issuance = standby_issuance(&db, valid_until, SystemTime::now).await;
        run(&db, then).await;
        let err = refused(&db, &issuance, 1).await;
        assert!(
            matches!(err, FinalizeError::KeyUnavailable),
            "{then}: {err}"
        );
        assert_eq!(records(&db).await, 0);
        assert_eq!(last_record_id(&db).await, None, "{then}");
        db.drop().await;
    }
}

/// The last record id the sequence gave, if it gave any.
async fn last_record_id(db: &Db) -> Option<i64> {
    sqlx::query_scalar(
        "SELECT pg_sequence_last_value(pg_get_serial_sequence('issuance_record', 'id'))",
    )
    .fetch_one(&db.owner)
    .await
    .unwrap()
}

/// A token may name any enabled resource server that allows `wif`, and no
/// other.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_signing_audiences_are_the_enabled_wif_servers() {
    let db = Db::seeded().await;
    run(
        &db,
        "INSERT INTO resource_server VALUES \
             ('rs_off', 'api-off', 'Off', '[\"wif\"]', '[\"read\"]', '[]', 'disabled'), \
             ('rs_human', 'api-human', 'Human', '[\"human_cli\"]', '[\"read\"]', '[]', 'enabled')",
    )
    .await;
    let mut transaction = db.exchange.begin().await.unwrap();
    let audiences = read_wif_audiences(&mut transaction).await.unwrap();
    assert_eq!(audiences, ["api-1", "api-2"]);
    drop(transaction);
    db.drop().await;
}

/// The final clock is read once the record is written, after its waits.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_final_clock_is_read_after_the_record_is_written() {
    let db = Db::seeded().await;
    let reads = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&reads);
    let issuance = issuance(&db, move || {
        seen.lock().unwrap().push(Instant::now());
        SystemTime::now()
    })
    .await;
    slow_records(&db, "slow_insert", false, "PERFORM pg_sleep(1)").await;
    finalize(db.exchange.clone(), issuance, exchange(1), ())
        .await
        .unwrap();
    {
        let reads = reads.lock().unwrap();
        // The decision's, the finalizer's, and the one after the commit.
        assert_eq!(reads.len(), 3);
        assert!(reads[1] - reads[0] >= Duration::from_secs(1));
    }
    db.drop().await;
}

/// The lifetime an answer states is what is left once the commit is
/// confirmed; a token with none left is not given out, its record kept.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_stated_lifetime_is_what_is_left_after_the_commit() {
    // The clock of the decision and of the finalizer reads the time; the one
    // after the commit is `late` seconds on.
    for (late, left) in [(100, Some(1..=20)), (3600, None)] {
        let db = Db::seeded().await;
        let reads = AtomicUsize::new(0);
        let issuance = issuance(&db, move || {
            let after = reads.fetch_add(1, Ordering::SeqCst) >= 2;
            SystemTime::now() + Duration::from_secs(if after { late } else { 0 })
        })
        .await;
        let result = finalize(db.exchange.clone(), issuance, exchange(1), ()).await;
        match (result, left) {
            (Ok(issued), Some(left)) => assert!(left.contains(&issued.expires_in)),
            (Err(FinalizeError::Expired), None) => {}
            (result, _) => panic!("{late}: {result:?}"),
        }
        assert_eq!(records(&db).await, 1);
        db.drop().await;
    }
}

/// `exp` is whole seconds: a grant of one second gives its token until that
/// second ends, and not from then on.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_one_second_token_is_given_out_within_its_second() {
    // How long after the decision, made 100 ms into a second, the commit is
    // seen.
    for (millis, left) in [(899, Some(1)), (900, None)] {
        let db = Db::seeded().await;
        run(
            &db,
            "ALTER TABLE service_grant DISABLE TRIGGER USER; \
             UPDATE service_grant SET max_ttl = 1 WHERE id = 'grt_deleg'; \
             ALTER TABLE service_grant ENABLE TRIGGER USER",
        )
        .await;
        let second = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let decided = UNIX_EPOCH + Duration::from_millis(second * 1000 + 100);
        let reads = AtomicUsize::new(0);
        let issuance = issuance(&db, move || {
            let after = reads.fetch_add(1, Ordering::SeqCst) >= 2;
            decided + Duration::from_millis(if after { millis } else { 0 })
        })
        .await;
        let result = finalize(db.exchange.clone(), issuance, exchange(1), ()).await;
        match (result, left) {
            (Ok(issued), Some(left)) => assert_eq!(issued.expires_in, left),
            (Err(FinalizeError::Expired), None) => {}
            (result, _) => panic!("{millis}: {result:?}"),
        }
        db.drop().await;
    }
}

fn set_key(change: &str) -> String {
    format!("UPDATE issuer_key_version SET {change}, revision = revision + 1")
}

/// An instance with no sink and a refused decision
/// give no token and leave no record.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_exchange_that_may_not_be_issued_leaves_nothing() {
    let db = Db::seeded().await;
    let issuance = issuance(&db, SystemTime::now).await;
    run(
        &db,
        "UPDATE instance_security_policy SET audit_sink_config_digest = NULL",
    )
    .await;
    let err = refused(&db, &issuance, 3).await;
    assert!(
        matches!(err, FinalizeError::Record(IssuanceRecordError::NoSink)),
        "{err}"
    );
    run(
        &db,
        "UPDATE service_grant SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'grt_deleg'",
    )
    .await;
    let err = refused(&db, &issuance, 4).await;
    assert!(matches!(err, FinalizeError::Refused(_)), "{err}");
    assert_eq!(records(&db).await, 0);
    db.drop().await;
}

/// An assertion that may be used once is refused: nothing is inserted and no
/// record id is taken.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_single_use_exchange_is_refused_before_any_write() {
    let db = Db::seeded().await;
    let issuance = issuance(&db, SystemTime::now).await;
    run(
        &db,
        "UPDATE trust_source SET replay_mode = 'single_use', \
             assertion_profile = 'on_demand_jwt', revision = revision + 1 \
         WHERE id = 'src_ci'",
    )
    .await;
    let mut once = exchange(1);
    once.evidence.source_revision = Revision(2);
    let err = finalize(db.exchange.clone(), issuance, once, ())
        .await
        .expect_err("no token");
    assert!(matches!(err, FinalizeError::SingleUse), "{err}");
    let (records, consumed, revisions, last_id): (i64, i64, i64, Option<i64>) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM issuance_record), \
             (SELECT count(*) FROM consumed_assertion), \
             (SELECT count(*) FROM policy_revision), \
             pg_sequence_last_value(pg_get_serial_sequence('issuance_record', 'id'))",
    )
    .fetch_one(&db.owner)
    .await
    .unwrap();
    assert_eq!((records, consumed, revisions, last_id), (0, 0, 0, None));
    db.drop().await;
}

/// The final clock is read after the record: a token that has expired by
/// then is not signed, and its record is rolled back.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_final_clock_refuses_what_expired_while_it_waited() {
    let db = Db::seeded().await;
    let reads = AtomicUsize::new(0);
    let issuance = issuance(&db, move || {
        let later = match reads.fetch_add(1, Ordering::SeqCst) {
            0 => Duration::ZERO,
            _ => Duration::from_secs(400),
        };
        SystemTime::now() + later
    })
    .await;
    let err = refused(&db, &issuance, 1).await;
    assert!(matches!(err, FinalizeError::Finish(_)), "{err}");
    assert_eq!(records(&db).await, 0);
    db.drop().await;
}

/// A trigger of the records that runs `body`: `deferred` at the commit,
/// else at the insert.
async fn slow_records(db: &Db, name: &str, deferred: bool, body: &str) {
    let timing = if deferred {
        format!(
            "CREATE CONSTRAINT TRIGGER {name} AFTER INSERT ON issuance_record \
             DEFERRABLE INITIALLY DEFERRED"
        )
    } else {
        format!("CREATE TRIGGER {name} AFTER INSERT ON issuance_record")
    };
    run(
        db,
        &format!(
            "CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN {body}; RETURN NEW; END $$; \
             {timing} FOR EACH ROW EXECUTE FUNCTION {name}()"
        ),
    )
    .await;
}

/// A commit that fails gives no token.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_failed_commit_gives_no_token() {
    let db = Db::seeded().await;
    let issuance = issuance(&db, SystemTime::now).await;
    slow_records(&db, "refuse_commit", true, "RAISE EXCEPTION 'refused'").await;
    let err = refused(&db, &issuance, 1).await;
    assert!(matches!(err, FinalizeError::Commit(_)), "{err}");
    assert_eq!(records(&db).await, 0);
    db.drop().await;
}

/// A commit that has not answered by the client's deadline gives no token,
/// though the server may still commit the record.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_commit_past_the_deadline_gives_no_token() {
    let db = Db::seeded().await;
    let issuance = issuance(&db, SystemTime::now).await;
    // Each under the 3 s of one statement, together past the 4 s.
    slow_records(&db, "slow_insert", false, "PERFORM pg_sleep(2)").await;
    slow_records(&db, "slow_commit", true, "PERFORM pg_sleep(2.8)").await;
    let started = Instant::now();
    let err = refused(&db, &issuance, 1).await;
    // Given up at the deadline, not when the commit answered, 4.8 s in.
    let waited = started.elapsed();
    assert!(waited < Duration::from_millis(4600), "{waited:?}");
    assert!(matches!(err, FinalizeError::Deadline), "{err}");
    db.drop().await;
}

/// A token signed after the client's deadline is not committed.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_transaction_past_the_deadline_does_not_commit() {
    let db = Db::seeded().await;
    let reads = AtomicUsize::new(0);
    // The second read blocks the thread, so the deadline passes with no
    // chance for its timer to cut the work off before the commit. Each pause
    // is under the server's 3 s, which would otherwise end the transaction.
    let issuance = issuance(&db, move || {
        if reads.fetch_add(1, Ordering::SeqCst) == 1 {
            std::thread::sleep(Duration::from_millis(2200));
        }
        SystemTime::now()
    })
    .await;
    slow_records(&db, "slow_insert", false, "PERFORM pg_sleep(2)").await;
    let err = refused(&db, &issuance, 1).await;
    assert!(matches!(err, FinalizeError::Deadline), "{err}");
    // A commit already sent would have landed by now.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(records(&db).await, 0);
    db.drop().await;
}

/// A key whose validity ends while the record is written gives no token.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_key_that_expires_while_the_record_waits_gives_no_token() {
    let db = Db::seeded().await;
    let issuance = standby_issuance(&db, "now() + interval '2 seconds'", SystemTime::now).await;
    run(&db, ACTIVATE).await;
    slow_records(
        &db,
        "outlast_key",
        false,
        "PERFORM pg_sleep_until(valid_until + interval '100 milliseconds') \
         FROM issuer_key_version",
    )
    .await;
    let err = refused(&db, &issuance, 1).await;
    assert!(matches!(err, FinalizeError::KeyUnavailable), "{err}");
    assert_eq!(records(&db).await, 0);
    db.drop().await;
}

/// A caller that stops waiting does not cancel the transaction: the record
/// of the token nobody received is committed.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_caller_that_leaves_does_not_cancel_the_transaction() {
    let db = Db::seeded().await;
    let issuance = issuance(&db, SystemTime::now).await;
    slow_records(&db, "slow_insert", false, "PERFORM pg_sleep(1)").await;
    let held = Arc::new(());
    let waited = tokio::time::timeout(
        Duration::from_millis(500),
        finalize(
            db.exchange.clone(),
            issuance,
            exchange(1),
            Arc::clone(&held),
        ),
    )
    .await;
    assert!(waited.is_err());
    // Held by the work, not by the caller that left.
    assert_eq!(Arc::strong_count(&held), 2);
    let committed = async {
        while records(&db).await == 0 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), committed)
        .await
        .expect("the record is committed");
    let released = async {
        while Arc::strong_count(&held) > 1 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), released)
        .await
        .expect("what the work held is dropped");
    db.drop().await;
}

/// A caller that left while the work waited for a connection gets no
/// transaction: nothing is inserted and no record id is taken.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_caller_that_left_before_the_transaction_gets_none() {
    let db = Db::seeded().await;
    let issuance = issuance(&db, SystemTime::now).await;
    let one = PgPoolOptions::new()
        .max_connections(1)
        .connect_with((*db.exchange.connect_options()).clone())
        .await
        .unwrap();
    let busy = one.acquire().await.unwrap();
    let held = Arc::new(());
    let waited = tokio::time::timeout(
        Duration::from_millis(200),
        finalize(one.clone(), issuance, exchange(1), Arc::clone(&held)),
    )
    .await;
    assert!(waited.is_err());
    // While the connection is still taken: the wait for it ends too.
    let released = async {
        while Arc::strong_count(&held) > 1 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), released)
        .await
        .expect("the work ends");
    drop(busy);
    assert_eq!(records(&db).await, 0);
    assert_eq!(last_record_id(&db).await, None);
    one.close().await;
    db.drop().await;
}

thread_local! {
    static LOGGED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Writes to the buffer of the thread that logs.
struct ThreadLog;

impl std::io::Write for ThreadLog {
    fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
        LOGGED.with_borrow_mut(|logged| logged.extend_from_slice(line));
        Ok(line.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Logs into each thread's buffer, for the whole test binary. Not a
/// subscriber of one thread: a callsite first reached on another test's
/// thread, which has none, can then stay disabled.
fn capture_logs() {
    static CAPTURE: Once = Once::new();
    CAPTURE.call_once(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(|| ThreadLog)
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
    });
}

/// Past its limit a proof is refused before anything is written. A refused
/// exchange is not counted towards it, and the alert of a key that may not
/// sign is logged once for the exchanges that hit it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_proof_exchanged_too_often_is_refused_before_any_write() {
    let db = Db::seeded().await;
    capture_logs();
    let issuance = standby_issuance(&db, "NULL", SystemTime::now).await;
    for number in 101..=131 {
        let err = refused(&db, &issuance, number).await;
        assert!(matches!(err, FinalizeError::KeyUnavailable), "{err}");
        let mut unbound = exchange(number + 100);
        unbound.evidence.claims[0].value = opaque("repo:acme/other");
        let err = finalize(db.exchange.clone(), Arc::clone(&issuance), unbound, ())
            .await
            .expect_err("no token");
        assert!(matches!(err, FinalizeError::Refused(_)), "{err}");
    }
    // The finalize task runs on this test's thread.
    let logged = LOGGED.with_borrow(|logged| String::from_utf8(logged.clone()).unwrap());
    assert_eq!(
        logged.matches("issuer_key.cannot_sign").count(),
        1,
        "{logged}"
    );
    run(&db, ACTIVATE).await;
    for number in 1..=30 {
        finalize(
            db.exchange.clone(),
            Arc::clone(&issuance),
            exchange(number),
            (),
        )
        .await
        .unwrap();
    }
    let last_id = last_record_id(&db).await;
    let err = refused(&db, &issuance, 31).await;
    assert!(
        matches!(err, FinalizeError::RateLimited { retry_after }
            if retry_after <= Duration::from_secs(60)),
        "{err}"
    );
    assert_eq!(records(&db).await, 30);
    assert_eq!(last_record_id(&db).await, last_id);
    db.drop().await;
}

/// The claims a `github_production` binding must match (0008).
const MATCHED: [&str; 6] = [
    "repository_owner_id",
    "repository_id",
    "event_name",
    "ref",
    "environment",
    "workflow_ref",
];

/// Makes `binding` a `github_production` one.
async fn make_github(db: &Db, binding: &str) {
    let policy: Vec<String> = MATCHED
        .iter()
        .map(|name| format!("'{name}', 'x'"))
        .collect();
    run(
        db,
        &format!(
            "ALTER TABLE principal_binding DISABLE TRIGGER USER; \
             UPDATE principal_binding SET profile = 'github_production', \
             claim_match_policy = claim_match_policy || jsonb_build_object({}) \
             WHERE id = '{binding}'; \
             ALTER TABLE principal_binding ENABLE TRIGGER USER",
            policy.join(", ")
        ),
    )
    .await;
}

/// Only the profile of the binding the decision selected asks for a run: a
/// GitHub binding the grant also lists does not.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn another_bindings_profile_asks_for_no_run() {
    let db = Db::seeded().await;
    let issuance = issuance(&db, SystemTime::now).await;
    make_github(&db, "bnd_3_up").await;
    let mut direct = exchange(1);
    direct.request.mode = ExchangeMode::Direct;
    direct.request.grant = opaque("grt_direct");
    direct.request.scope = ScopeRequest::Explicit(vec![opaque("read")]);
    finalize(db.exchange.clone(), issuance, direct, ())
        .await
        .unwrap();
    let run: Option<i64> = sqlx::query_scalar("SELECT github_run_id FROM issuance_record")
        .fetch_one(&db.owner)
        .await
        .unwrap();
    assert_eq!(run, None);
    db.drop().await;
}

/// Through a GitHub binding the record names the run the claims name, and an
/// exchange whose claims name none is refused.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_github_exchange_records_the_run_its_claims_name() {
    let db = Db::seeded().await;
    let issuance = issuance(&db, SystemTime::now).await;
    make_github(&db, "bnd_1").await;
    let claim = |name: &str, value: &str| Claim {
        name: opaque(name),
        value: opaque(value),
    };
    let github = |number| {
        let mut github = exchange(number);
        let claims = MATCHED.iter().map(|name| claim(name, "x"));
        github.evidence.claims.extend(claims);
        github
    };
    // However often: a refusal of the claims is not counted against the proof.
    for number in 1..=31 {
        let err = finalize(
            db.exchange.clone(),
            Arc::clone(&issuance),
            github(number),
            (),
        )
        .await
        .expect_err("no token");
        assert!(matches!(err, FinalizeError::RunUnidentified), "{err}");
    }
    assert_eq!(records(&db).await, 0);
    assert_eq!(last_record_id(&db).await, None);
    let mut run_of = github(32);
    run_of
        .evidence
        .claims
        .extend([claim("run_id", "7001"), claim("run_attempt", "2")]);
    finalize(db.exchange.clone(), issuance, run_of, ())
        .await
        .unwrap();
    let recorded: (i64, i64) =
        sqlx::query_as("SELECT github_run_id, github_run_attempt FROM issuance_record")
            .fetch_one(&db.owner)
            .await
            .unwrap();
    assert_eq!(recorded, (7001, 2));
    db.drop().await;
}
