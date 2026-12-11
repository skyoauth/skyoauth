//! A65: the deployment's signature algorithm policy
//! (`docs/proposals/signature-algorithm-policy.md`). Expected: each of the
//! six keys `allowed`, `flagged` or `refused`, every key `allowed` by
//! default; a malformed or nothing-usable policy refuses the start; the
//! policy is mirrored into the instance security policy row at the same
//! revision with one audited `system` event; a widening applies only with
//! an acknowledgement of exactly that transition, once; RSA-2048 is told
//! apart from larger RSA keys by the modulus; refused algorithms are
//! refused for new use at every enrollment and upload surface (tasks §8).
//!
//! **A65 partial: slices 1a and 1b only; A65 M1a stays `planned`, with no
//! stamp.** These tests are registered on A65's planned M1a stage, so they
//! are no evidence for it: the reporter lists their results as not
//! counted, and they are no claim. They cover what slices 1a and 1b build
//! and nothing they do not: no surface refuses or flags anything yet
//! (slice 2), so the refusal halves of the row, and their notes on A05,
//! A22, A32, A48 and A64, wait for it.
//!
//! The configuration is read as the server's start reads it
//! ([`start`]): `SKYOAUTH_SIGNATURE_ALGORITHMS` with
//! `persistence::signature_algorithms_from_lookup`, which refuses a
//! malformed or nothing-usable value before any connection, and
//! `SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING` with
//! `persistence::acknowledge_algorithms_widening_from_lookup`, over a
//! lookup of the test's own variables (the process environment is never
//! read or set). The start's write is the startup mirror itself,
//! `mirror::sync_with_algorithms`, as `serve()` calls it
//! (`service/src/main.rs`), on a fresh pool of the test database's runtime
//! login (`TestDb::runtime_pool`, the server's role), closed after it; no
//! test-support setter exists for the column, and none is used (the two
//! tests of the stored text, below, write it with SQL). Every
//! time is fixed ([`at`]) and every event ID comes from a
//! `SequentialIds` of a seed of its own, one per start.
//!
//! The row's `signature_algorithm_policy` and the audit events are read
//! with read-only SQL: the registry's `InstanceSecurityPolicy` does not
//! carry the column, and the registry reads no audit event back. "Nothing
//! written" is `security::ledger`: every table and the audit chain head.
//!
//! - **The variable** (tasks §8 row A65; proposal section 3, "Deployment
//!   configuration, mirrored"):
//!   `a65_pos_each_key_takes_each_state_and_a_key_not_named_stays_allowed`,
//!   `a65_neg_a_malformed_setting_refuses_the_start_naming_only_the_variable`.
//! - **Nothing usable** (proposal section 2, "Nothing usable: validated at
//!   start"): `a65_neg_a_policy_that_leaves_nothing_usable_refuses_the_start`,
//!   `a65_pos_refusing_ed25519_alone_or_one_rsa_size_still_starts`.
//! - **The mirror** (section 3, "The write" and "Audit"):
//!   `a65_pos_a_changed_policy_is_mirrored_after_the_other_events_at_the_same_revision`,
//!   `a65_neg_an_unchanged_policy_writes_nothing`.
//! - **The RSA size** (section 2, "Keys"): the policy key of an uploaded
//!   key and of a stored version read again, through `validate_upload`, the
//!   gated `submit_create_version` and the start's per-key count
//!   `registry::count_keyset_versions_by_policy_key`:
//!   `a65_pos_exactly_2048_bits_is_rsa2048_and_2049_or_3072_is_rsa_on_upload_and_stored`,
//!   `a65_neg_a_2047_bit_modulus_is_refused_by_the_size_floor_not_the_policy`;
//!   and `a65_pos_rs256_stays_a_source_name_when_only_rsa2048_is_refused`
//!   (the gated `submit_create_source`; slice 2's enforcement must keep it).
//! - **W1** (section 3, "Widening needs an acknowledgement"):
//!   `a65_neg_an_unacknowledged_widening_is_refused_before_any_write`,
//!   `a65_pos_an_acknowledged_widening_passes_one_start_audited_as_system`,
//!   `a65_neg_an_acknowledgement_for_another_destination_is_refused`,
//!   `a65_neg_a_replayed_acknowledgement_is_refused`,
//!   `a65_pos_the_first_change_after_the_initial_row_is_acknowledged_as_initial`,
//!   `a65_pos_racing_starts_apply_an_acknowledged_widening_once`,
//!   `a65_pos_flagged_to_allowed_and_a_narrowing_need_no_acknowledgement`,
//!   `a65_neg_refused_to_flagged_is_a_widening`.
//! - **The grant** (section 7, slice 1: the `UPDATE` column list of
//!   `instance_security_policy` in `runtime_privileges.sql`):
//!   `a65_pos_the_runtime_role_may_update_the_policy_column`,
//!   `a65_neg_without_the_column_grant_the_mirror_writes_nothing`.
//! - **The stored text** (section 3, "Fail closed on a bad value"): the
//!   column's `CHECK` refuses an insert or update of a text that is not
//!   canonical, and with the `CHECK` dropped by hand such a text refuses
//!   every start: `a65_neg_the_column_check_admits_only_a_canonical_text`,
//!   `a65_neg_an_unreadable_stored_policy_refuses_the_start_and_writes_nothing`.
//!   These two write the row with SQL of their own, as the test's setup or
//!   as the statement the database must refuse; the second drops the
//!   `CHECK` as the database owner first (the only way to such a row).
//! - **Defaults** (section 2, "States"; U1): `a65_pos_the_default_policy_changes_nothing`.
//! - **The key algorithm** (slice 1b; sections 4 and 5; `0003`'s
//!   `resource_server_checker.key_algorithm`, `0005`'s
//!   `admin_credential.key_algorithm` and
//!   `administrative_operation.credential_key_algorithm`, and
//!   `runtime_privileges.sql`). The columns:
//!   `a65_neg_a_key_algorithm_column_admits_only_ed25519_or_p256_and_has_no_default`,
//!   `a65_neg_a_challenge_algorithm_is_canonical_and_only_on_a_restoration`.
//!   The writers that record it: operator credentials
//!   (`registry::test_support`'s writers from an identity string and from a
//!   DER key, and a rotation),
//!   `a65_pos_an_operator_credential_records_the_algorithm_of_its_key`;
//!   checkers (the audited `admin` writers, as the runtime role),
//!   `a65_pos_a_checker_records_its_key_algorithm_and_a_rotation_rewrites_it`;
//!   a recovery challenge's issue and its restore (as the runtime role),
//!   `a65_pos_a_restore_enrolls_the_algorithm_its_challenge_recorded`. A
//!   challenge with no algorithm (a row written by other means, the only
//!   way to one) is refused by the preview, the restore and the
//!   deployment-local transport (`not_restorable`), writing nothing:
//!   `a65_neg_a_challenge_without_a_key_algorithm_is_not_restorable_and_writes_nothing`.
//!   The grants and triggers: `a65_neg_a_recorded_operator_key_algorithm_is_never_updated`,
//!   `a65_pos_the_runtime_role_may_update_a_checkers_key_algorithm_with_its_identity`.
//!   These write rows with SQL of their own, as the database owner (the
//!   statements the columns must refuse or admit, and the challenge with no
//!   algorithm: no test-support setter writes one), and read the columns
//!   with read-only SQL (`AdminCredential` does not carry its algorithm).
//!
//! The same behaviour is tested at service level, which claims no
//! scenario (layout §6 "Still open", item 3): the unit tests of
//! `algorithm_policy` and `persistence::config`, `service/tests/jwk.rs`,
//! `policy_mirror.rs`, `serve_policy_mirror.rs` (the server binary's exit
//! and log lines, which these tests do not repeat), `registry_trust.rs`,
//! `schema_foundation.rs` and `runtime_privileges.rs`; slice 1b's in
//! `registry_recovery.rs`, `registry_operator.rs`, `registry_bootstrap.rs`,
//! `schema_operator.rs`, `schema_resource_servers.rs`, `admin_operator.rs`
//! and `admin_workload.rs`.

use std::{
    ffi::OsString,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};
use skyoauth_scenarios::{
    pg::{TestDb, is_insufficient_privilege},
    rep::{backend_pid, wait_until_blocked},
};
use skyoauth_service::{
    admin::{self, AdminRequest, CheckerChanges, CheckerCreate, ResourceServerCreate},
    algorithm_policy::{AlgorithmPolicy, PolicyTextError},
    algorithm_policy::{
        AlgorithmState, DEFAULT_CANONICAL, INITIAL_EVENT, NothingUsable, POLICY_KEYS, PolicyKey,
    },
    ids::test_support::SequentialIds,
    jwk::{DEFAULT_ALLOWED_ALGORITHMS, JwkError, JwkSetError, ValidatedKeyset, parse_stored},
    operation::{Gated, Submission},
    persistence::{
        self, ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR, ConfigError, PgPool, SIGNATURE_ALGORITHMS_VAR,
        registry::{
            self, AdminRole, AssertionProfile, BootstrapRequest, ChallengeIssue,
            DEFAULT_CHALLENGE_TTL, JsonObject, KeyAlgorithm, MAX_PAGE_SIZE, NewAdminCredential,
            NewAdminCredentialKey, NewAdminIdentity, NewAdminRoleBinding, NewTenant,
            NewTrustKeyset, NewTrustSource, NotRestorableReason, OPERATOR_RESTORATION, Page,
            PolicyKeyCounts, Profile, RegistryError, ReplayMode, RestoreError, RestoreRequest,
            SignedRecoveryResponse, Status, TrustSourceKind, bootstrap_instance,
            mirror::{
                self, Acknowledgement, ConfiguredAlgorithms, Deployment, MirrorError, MirroredSink,
                SyncOutcome,
            },
        },
    },
    trust::{
        KeysetWriteError, NewKeysetVersion, submit_create_source, submit_create_version,
        validate_upload,
    },
};

use super::ledger::{assert_unchanged, ledger};

/// The tenant of the keysets and sources.
const TENANT: &str = "ten_a";
/// The keyset of the uploads and of the `uploaded_jwks` source.
const KEYSET: &str = "ks_a";
/// The keys of the bootstrapped operator and of the tenant's `trust_admin`.
const FIRST_KEY: &str = "spki-sha256:a65-first";
const TRUST_KEY: &str = "spki-sha256:a65-trust";

/// The canonical texts the tests name.
const ALL_ALLOWED: &str =
    "ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";
const NO_P256: &str =
    "ed25519=allowed,p256=refused,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";
const P256_FLAGGED: &str =
    "ed25519=allowed,p256=flagged,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";

/// The fixed clock origin, in microseconds from the Unix epoch.
const T0: u64 = 1_790_000_000_000_000;

/// The bound of a start's mirror transaction (the server passes its
/// acquire timeout). Only the race waits, and only for the test's holder.
const BOUND: Duration = Duration::from_secs(30);

fn at(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros)
}

/// A deployment with no audit sink and `single_actor_mode` off: the
/// other mirrored columns stay as the first start wrote them.
const PLAIN: Deployment = Deployment {
    single_actor_mode: false,
    sink: MirroredSink::Absent,
};

/// The two variables as `serve()` reads them, from `algorithms` and
/// `acknowledge` (`None`: unset) instead of the process environment.
fn read_config(
    algorithms: Option<&str>,
    acknowledge: Option<&str>,
) -> Result<ConfiguredAlgorithms, ConfigError> {
    let lookup = |var: &str| -> Option<OsString> {
        match var {
            SIGNATURE_ALGORITHMS_VAR => algorithms.map(OsString::from),
            ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR => acknowledge.map(OsString::from),
            other => panic!("the start read {other}"),
        }
    };
    Ok(ConfiguredAlgorithms {
        policy: persistence::signature_algorithms_from_lookup(lookup)?,
        acknowledge_widening: persistence::acknowledge_algorithms_widening_from_lookup(lookup),
    })
}

/// What a start did.
#[derive(Debug)]
enum Started {
    /// Refused while reading its configuration, before any connection.
    Config(ConfigError),
    /// Refused by the mirror, which wrote nothing.
    Mirror(MirrorError),
    /// Mirrored; the server would then listen.
    Served(SyncOutcome),
}

impl Started {
    #[track_caller]
    fn served(self) -> SyncOutcome {
        match self {
            Self::Served(outcome) => outcome,
            other => panic!("the start was refused: {other:?}"),
        }
    }

    /// The refusal of the configuration, before any connection.
    #[track_caller]
    fn config(self) -> ConfigError {
        match self {
            Self::Config(err) => err,
            other => panic!("expected a refused configuration, got {other:?}"),
        }
    }

    /// The W1 refusal's widened keys and the acknowledgement it prints.
    #[track_caller]
    fn not_acknowledged(self) -> (Vec<PolicyKey>, String) {
        match self {
            Self::Mirror(MirrorError::WideningNotAcknowledged {
                keys,
                acknowledgement,
            }) => (keys, acknowledgement),
            other => panic!("expected WideningNotAcknowledged, got {other:?}"),
        }
    }
}

/// A start of the server with `deployment` and the two variables, at
/// `now`, with the event IDs of `seed`: the configuration read as
/// [`read_config`], then the startup mirror as the runtime role.
async fn start_with(
    db: &mut TestDb,
    deployment: &Deployment,
    algorithms: Option<&str>,
    acknowledge: Option<&str>,
    seed: u64,
    now: SystemTime,
) -> Started {
    let configured = match read_config(algorithms, acknowledge) {
        Ok(configured) => configured,
        Err(err) => return Started::Config(err),
    };
    let (_, runtime) = db.runtime_pool(1).await;
    let result = mirror::sync_with_algorithms(
        &runtime,
        deployment,
        &configured,
        &SequentialIds::with_seed(seed),
        now,
        BOUND,
    )
    .await;
    runtime.close().await;
    match result {
        Ok(outcome) => Started::Served(outcome),
        Err(err) => Started::Mirror(err),
    }
}

/// [`start_with`] and the [`PLAIN`] deployment.
async fn start(
    db: &mut TestDb,
    algorithms: Option<&str>,
    acknowledge: Option<&str>,
    seed: u64,
    now: SystemTime,
) -> Started {
    start_with(db, &PLAIN, algorithms, acknowledge, seed, now).await
}

/// The row's `signature_algorithm_policy`. Read-only SQL.
async fn stored(pool: &PgPool) -> String {
    sqlx::query_scalar("SELECT signature_algorithm_policy FROM instance_security_policy")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// An audit event of the policy row: actor, action, object, previous and
/// new revision, tenant, outcome, microseconds after [`at`]`(0)`.
type Event = (
    String,
    String,
    String,
    Option<i64>,
    Option<i64>,
    Option<String>,
    String,
    i64,
);

/// The policy row's events, in chain order. Read-only SQL.
async fn policy_events(pool: &PgPool) -> Vec<Event> {
    sqlx::query_as(
        "SELECT actor::text, action, object_id, previous_revision, new_revision, tenant_id, \
         outcome, (extract(epoch FROM timestamp) * 1000000)::bigint - $1 \
         FROM audit_event WHERE action LIKE 'instance\\_security\\_policy.%' ORDER BY sequence",
    )
    .bind(i64::try_from(T0).unwrap())
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The event of `action` on the instance `instance_id` by `system` at
/// revision 1 (a mirror write keeps it) at `at(micros)`.
fn system_event(action: &str, instance_id: &str, previous: Option<i64>, micros: i64) -> Event {
    (
        r#"{"id":"system","type":"system"}"#.into(),
        action.into(),
        instance_id.into(),
        previous,
        Some(1),
        None,
        "success".into(),
        micros,
    )
}

/// The ID of the latest `change_algorithms` event, by sequence: the
/// `<event>` of W1's acknowledgement. Read-only SQL.
async fn latest_change(pool: &PgPool) -> Option<String> {
    sqlx::query_scalar(
        "SELECT id FROM audit_event \
         WHERE action = 'instance_security_policy.change_algorithms' \
         ORDER BY sequence DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .unwrap()
}

/// The acknowledgement of the move from `from` to `to` after the event
/// `event`, as the proposal spells it: `<event>;<from>;<to>`.
fn ack(event: &str, from: &str, to: &str) -> String {
    format!("{event};{from};{to}")
}

/// A fresh database whose first start configured `algorithms` (the mirror
/// inserts the row with it), returned with the row's `instance_id`.
async fn started(algorithms: Option<&str>) -> (TestDb, PgPool, String) {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let outcome = start(&mut db, algorithms, None, 1, at(0)).await.served();
    assert!(outcome.mirror.created, "{outcome:?}");
    (db, pool, outcome.mirror.instance_id)
}

/// A fresh database whose row a first start inserted with every key
/// `allowed` and a second start narrowed to [`NO_P256`]: one
/// `change_algorithms` event, returned with the `instance_id`.
async fn narrowed() -> (TestDb, PgPool, String) {
    let (mut db, pool, instance_id) = started(None).await;
    let outcome = start(&mut db, Some("p256=refused"), None, 2, at(10))
        .await
        .served();
    assert_eq!(outcome.acknowledgement, Acknowledgement::NotSet);
    assert_eq!(stored(&pool).await, NO_P256);
    (db, pool, instance_id)
}

// ---------------------------------------------------------------------------
// The variable

/// Each of the six keys alone in each of the three states is read as
/// that state, every other key `allowed`; unset and empty are every key
/// `allowed`; a setting naming every key in any order is mirrored as the
/// canonical text, byte-wise key order.
#[tokio::test]
async fn a65_pos_each_key_takes_each_state_and_a_key_not_named_stays_allowed() {
    assert_eq!(
        POLICY_KEYS.map(PolicyKey::name),
        ["ed25519", "p256", "p384", "p521", "rsa", "rsa2048"]
    );
    for unset in [None, Some("")] {
        let policy = read_config(unset, None).unwrap().policy;
        assert_eq!(policy.canonical(), ALL_ALLOWED, "{unset:?}");
    }
    for key in POLICY_KEYS {
        for state in ["allowed", "flagged", "refused"] {
            let setting = format!("{key}={state}");
            let policy = read_config(Some(&setting), None)
                .unwrap_or_else(|err| panic!("{setting}: {err}"))
                .policy;
            for other in POLICY_KEYS {
                let expected = if other == key { state } else { "allowed" };
                assert_eq!(policy.state(other).name(), expected, "{setting}: {other}");
            }
        }
    }
    let (mut db, pool, _) = started(Some(
        "rsa2048=flagged,rsa=refused,p521=flagged,p384=refused,p256=allowed,ed25519=flagged",
    ))
    .await;
    assert_eq!(
        stored(&pool).await,
        "ed25519=flagged,p256=allowed,p384=refused,p521=flagged,rsa=refused,rsa2048=flagged"
    );
    // A key not named stays allowed, also in the row.
    let outcome = start(&mut db, Some("rsa=refused,p384=refused"), None, 2, at(1)).await;
    assert_eq!(outcome.served().acknowledgement, Acknowledgement::NotSet);
    assert_eq!(
        stored(&pool).await,
        "ed25519=allowed,p256=allowed,p384=refused,p521=allowed,rsa=refused,rsa2048=allowed"
    );
    db.drop([pool]).await;
}

/// Whether the database holds a policy row. Read-only SQL.
async fn has_row(pool: &PgPool) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT FROM instance_security_policy)")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// An unknown key or state, a repeated key, an empty entry, a key with no
/// state or with two, white space and a key or state in another case each
/// refuse the start before any connection, with an error that names the
/// variable and the rule, never the value: no row is inserted and nothing
/// is written.
#[tokio::test]
async fn a65_neg_a_malformed_setting_refuses_the_start_naming_only_the_variable() {
    use PolicyTextError::{RepeatedKey, Syntax, UnknownKey, UnknownState};
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let before = ledger(&pool).await;
    for (seed, (value, rule)) in (1..).zip([
        ("es256=refused", UnknownKey),
        ("rsa4096=refused", UnknownKey),
        ("ed448=flagged", UnknownKey),
        ("p256=blocked", UnknownState),
        ("p256=warn", UnknownState),
        ("p256=flagged,p256=flagged", RepeatedKey),
        ("rsa=refused,p256=flagged,rsa=allowed", RepeatedKey),
        (",", Syntax),
        ("p256", Syntax),
        ("p256=flagged=refused", Syntax),
        ("p256=", Syntax),
        ("=refused", Syntax),
        ("p256=flagged,", Syntax),
        ("p256=flagged,,rsa=refused", Syntax),
        ("P256=flagged", Syntax),
        ("p256=Refused", Syntax),
        ("RSA2048=refused", Syntax),
        ("p256=flagged, rsa=refused", Syntax),
        (" p256=flagged", Syntax),
    ]) {
        let err = start(&mut db, Some(value), None, seed, at(0))
            .await
            .config();
        assert_eq!(err, ConfigError::SignatureAlgorithms(rule), "{value:?}");
        let shown = format!("{err} {err:?}");
        assert!(
            shown.starts_with("SKYOAUTH_SIGNATURE_ALGORITHMS "),
            "{shown}"
        );
        assert!(value.len() < 3 || !shown.contains(value.trim()), "{shown}");
    }
    assert!(!has_row(&pool).await);
    assert_unchanged("a malformed setting", &before, &ledger(&pool).await);
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// Nothing usable

/// `ed25519` and `p256` both `refused`, whatever the other keys, and all
/// six `refused`, refuse the start before any connection, with or without
/// an acknowledgement: on a fresh database no row is inserted, and a row a
/// start already wrote is left as it was (each would narrow it).
#[tokio::test]
async fn a65_neg_a_policy_that_leaves_nothing_usable_refuses_the_start() {
    let mut fresh = TestDb::create().await;
    let fresh_pool = fresh.pool().await;
    let (mut db, pool, _) = started(None).await;
    let before = (ledger(&fresh_pool).await, ledger(&pool).await);
    for (seed, (value, reason)) in (2..).zip([
        ("ed25519=refused,p256=refused", NothingUsable::Identities),
        ("p256=refused,ed25519=refused", NothingUsable::Identities),
        (
            "ed25519=refused,p256=refused,p384=flagged,p521=flagged,rsa=flagged,rsa2048=flagged",
            NothingUsable::Identities,
        ),
        (
            "ed25519=refused,p256=refused,p384=refused,p521=refused,rsa=refused,rsa2048=refused",
            NothingUsable::Everything,
        ),
        (
            "rsa2048=refused,rsa=refused,p521=refused,p384=refused,p256=refused,ed25519=refused",
            NothingUsable::Everything,
        ),
    ]) {
        for (target, acknowledge) in [(&mut fresh, None), (&mut db, Some("initial;x;y"))] {
            let err = start(target, Some(value), acknowledge, seed, at(10))
                .await
                .config();
            assert_eq!(err, ConfigError::NothingUsable(reason), "{value}");
            let shown = err.to_string();
            assert!(
                shown.starts_with("SKYOAUTH_SIGNATURE_ALGORITHMS leaves nothing usable: it "),
                "{shown}"
            );
            assert!(!shown.contains(value), "{shown}");
        }
    }
    assert!(!has_row(&fresh_pool).await);
    assert_unchanged(
        "nothing usable, fresh",
        &before.0,
        &ledger(&fresh_pool).await,
    );
    assert_unchanged("nothing usable, started", &before.1, &ledger(&pool).await);
    assert_eq!(stored(&pool).await, ALL_ALLOWED);
    fresh.drop([fresh_pool]).await;
    db.drop([pool]).await;
}

/// The controls: `ed25519` refused with `p256` allowed, or with `p256`
/// flagged and every other key refused (`flagged` is usable; the recovery
/// key is exempt), and either RSA size refused alone, all start; each is
/// mirrored, narrowing the row step by step.
#[tokio::test]
async fn a65_pos_refusing_ed25519_alone_or_one_rsa_size_still_starts() {
    for value in [
        "rsa=refused",
        "rsa2048=refused",
        "rsa=refused,rsa2048=refused",
    ] {
        let policy = read_config(Some(value), None).unwrap().policy;
        assert!(policy.check_usable().is_ok(), "{value}");
    }
    let (mut db, pool, _) = started(Some("ed25519=refused")).await;
    assert_eq!(
        stored(&pool).await,
        "ed25519=refused,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed"
    );
    let outcome = start(
        &mut db,
        Some("ed25519=refused,rsa2048=refused"),
        None,
        2,
        at(1),
    )
    .await
    .served();
    assert!(outcome.algorithms_changed_from.is_some());
    let only_p256 =
        "ed25519=refused,p256=flagged,p384=refused,p521=refused,rsa=refused,rsa2048=refused";
    let outcome = start(&mut db, Some(only_p256), None, 3, at(2))
        .await
        .served();
    assert!(outcome.algorithms_changed_from.is_some());
    assert_eq!(stored(&pool).await, only_p256);
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// The mirror

/// A restart that changes the policy, the sink and the mode writes the
/// canonical text at the same revision with `change_sink`, `mirror` and
/// then `change_algorithms`, each by `system` on the instance with its
/// revision kept; a restart that changes the policy alone appends one
/// `change_algorithms` event.
#[tokio::test]
async fn a65_pos_a_changed_policy_is_mirrored_after_the_other_events_at_the_same_revision() {
    let (mut db, pool, instance_id) = started(None).await;
    let changed = Deployment {
        single_actor_mode: true,
        sink: MirroredSink::Configured { digest: [0x5a; 32] },
    };
    let outcome = start_with(
        &mut db,
        &changed,
        Some("p256=flagged,rsa2048=refused"),
        None,
        2,
        at(5),
    )
    .await
    .served();
    assert_eq!(
        outcome.changed_columns(),
        [
            "single_actor_mode",
            "audit_sink_config_digest",
            "signature_algorithm_policy"
        ]
    );
    assert_eq!(
        outcome
            .algorithms_changed_from
            .as_ref()
            .map(AlgorithmPolicy::canonical)
            .as_deref(),
        Some(ALL_ALLOWED)
    );
    assert_eq!(
        stored(&pool).await,
        "ed25519=allowed,p256=flagged,p384=allowed,p521=allowed,rsa=allowed,rsa2048=refused"
    );
    let row = registry::get_instance_security_policy(&pool).await.unwrap();
    assert_eq!((row.revision, outcome.mirror.revision), (1, 1));
    let create = system_event("instance_security_policy.create", &instance_id, None, 0);
    assert_eq!(
        policy_events(&pool).await,
        [
            create.clone(),
            system_event(
                "instance_security_policy.change_sink",
                &instance_id,
                Some(1),
                5
            ),
            system_event("instance_security_policy.mirror", &instance_id, Some(1), 5),
            system_event(
                "instance_security_policy.change_algorithms",
                &instance_id,
                Some(1),
                5
            ),
        ]
    );
    // The policy alone, narrowed further.
    let outcome = start_with(
        &mut db,
        &changed,
        Some("p256=flagged,rsa2048=refused,rsa=flagged"),
        None,
        3,
        at(6),
    )
    .await
    .served();
    assert_eq!(outcome.changed_columns(), ["signature_algorithm_policy"]);
    let events = policy_events(&pool).await;
    assert_eq!(events.len(), 5);
    assert_eq!(
        events[4],
        system_event(
            "instance_security_policy.change_algorithms",
            &instance_id,
            Some(1),
            6
        )
    );
    assert_eq!(
        stored(&pool).await,
        "ed25519=allowed,p256=flagged,p384=allowed,p521=allowed,rsa=flagged,rsa2048=refused"
    );
    let row = registry::get_instance_security_policy(&pool).await.unwrap();
    assert_eq!(row.revision, 1);
    db.drop([pool]).await;
}

/// A restart configured as the row already is, the same keys spelled in
/// another order or as the full canonical text included, writes no row
/// and appends no event.
#[tokio::test]
async fn a65_neg_an_unchanged_policy_writes_nothing() {
    let (mut db, pool, _) = started(Some("p256=flagged,rsa2048=refused")).await;
    let canonical =
        "ed25519=allowed,p256=flagged,p384=allowed,p521=allowed,rsa=allowed,rsa2048=refused";
    assert_eq!(stored(&pool).await, canonical);
    let before = ledger(&pool).await;
    for (seed, value) in [
        (2, "p256=flagged,rsa2048=refused"),
        (3, "rsa2048=refused,p256=flagged"),
        (4, canonical),
        (5, "rsa2048=refused,p256=flagged,ed25519=allowed"),
    ] {
        let outcome = start(&mut db, Some(value), None, seed, at(seed))
            .await
            .served();
        assert_eq!(
            (
                outcome.changed_columns().len(),
                outcome.algorithms_changed_from,
                outcome.acknowledgement
            ),
            (0, None, Acknowledgement::NotSet),
            "{value}"
        );
        assert_unchanged(value, &before, &ledger(&pool).await);
    }
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// The RSA size

/// The base64url text (no padding) of `bytes`.
fn b64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            let index = usize::try_from((n >> (18 - 6 * i)) & 63).unwrap();
            out.push(char::from(ALPHABET[index]));
        }
    }
    out
}

/// An `RS256` JWK `kid` whose odd modulus has exactly `bits` bits (its
/// first octet holds the top bit), `e` 65537. Not a product of primes:
/// the parser checks the size, the leading octet and the parity only.
fn rsa_jwk(kid: &str, bits: usize) -> Value {
    let mut n = vec![0xa5_u8; bits.div_ceil(8)];
    n[0] = 1 << ((bits - 1) % 8);
    *n.last_mut().unwrap() |= 1;
    json!({"kty": "RSA", "kid": kid, "alg": "RS256", "n": b64(&n), "e": "AQAB"})
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|&value| value.to_owned()).collect()
}

fn object(value: Value) -> JsonObject {
    match value {
        Value::Object(map) => map,
        other => panic!("not an object: {other}"),
    }
}

/// [`started`] with `algorithms`, then the tenant [`TENANT`] with the
/// keyset [`KEYSET`], the instance bootstrapped by `adm_first` (instance
/// `security_admin`), adopting the mirrored row, and `adm_trust`, the
/// `trust_admin` of [`TENANT`]; `widening_second_approver` stays off, so
/// a gated write applies at once.
async fn instance(algorithms: Option<&str>) -> (TestDb, PgPool) {
    let (db, pool, instance_id) = started(algorithms).await;
    registry::test_support::create_tenant(
        &pool,
        &NewTenant {
            id: TENANT.into(),
            name: "Example".into(),
            secret_namespace: "ns_a".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_trust_keyset(
        &pool,
        &NewTrustKeyset {
            id: KEYSET.into(),
            tenant_id: TENANT.into(),
            name: "upstream-keys".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: &instance_id,
            admin_id: "adm_first",
            credential_id: "crd_first",
            public_identity: FIRST_KEY,
            trust_anchor_ref: "deployment/operator-ca",
            binding_id: "rb_first",
            recovery_public_key: &[0x11; 32],
            audit_event_id: "aud_bootstrap",
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    registry::test_support::create_admin_identity(
        &pool,
        &NewAdminIdentity {
            id: "adm_trust".into(),
            status: Status::Enabled,
            created_at: at(0),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_credential(
        &pool,
        &NewAdminCredential {
            id: "crd_trust".into(),
            admin_id: "adm_trust".into(),
            public_identity: TRUST_KEY.into(),
            trust_anchor_ref: "deployment/operator-ca".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_role_binding(
        &pool,
        &NewAdminRoleBinding {
            id: "rb_trust".into(),
            admin_id: "adm_trust".into(),
            role: AdminRole::TrustAdmin,
            tenant_id: Some(TENANT.into()),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    (db, pool)
}

/// The submission of `adm_trust` as operation `op` (event `evt_<op>`).
fn submission<'a>(op: &'a str, event: &'a str, now: SystemTime) -> Submission<'a> {
    Submission {
        public_identity: TRUST_KEY,
        acknowledge_widening: true,
        operation_id: op,
        event_id: event,
        now,
    }
}

/// Stage A of an upload, as the wiring will run it: the default allowed
/// algorithms.
async fn upload(keys: Vec<Value>) -> Result<ValidatedKeyset, KeysetWriteError> {
    validate_upload(json!({ "keys": keys }), DEFAULT_ALLOWED_ALGORITHMS).await
}

/// Stage B: the gated create of the enabled version `id` with `keys` by
/// `adm_trust`, applied at once (the gate is off).
async fn create_version(pool: &PgPool, id: &str, keys: &ValidatedKeyset) {
    let op = format!("op_{id}");
    let event = format!("evt_{id}");
    let provenance = object(json!({"uploaded_by": "adm_trust", "file": "keys.jwks.json"}));
    let mut transaction = pool.begin().await.unwrap();
    let outcome = submit_create_version(
        &mut transaction,
        &submission(&op, &event, at(20)),
        &NewKeysetVersion {
            id,
            tenant_id: TENANT,
            keyset_id: KEYSET,
            keys,
            effective_at: at(0),
            expires_at: None,
            status: Status::Enabled,
            provenance: &provenance,
        },
        DEFAULT_ALLOWED_ALGORITHMS,
    )
    .await;
    transaction.commit().await.unwrap();
    assert!(
        matches!(outcome, Ok(Gated::Applied(_))),
        "{id}: {outcome:?}"
    );
}

/// A modulus of exactly 2048 bits is `rsa2048`, of 2049 or 3072 bits
/// `rsa`, on the uploaded key; the same keys, stored as one version each
/// through the gated create and read back, derive the same keys from the
/// stored text, and the start's per-key count of enabled versions reads
/// them so (`RS256` names both sizes: the key, not its `alg`, decides).
#[tokio::test]
async fn a65_pos_exactly_2048_bits_is_rsa2048_and_2049_or_3072_is_rsa_on_upload_and_stored() {
    let (mut db, pool) = instance(None).await;
    let sizes = [
        ("kv_2048", 2048, PolicyKey::Rsa2048),
        ("kv_2049", 2049, PolicyKey::Rsa),
        ("kv_3072", 3072, PolicyKey::Rsa),
    ];
    let all = upload(
        sizes
            .iter()
            .map(|&(id, bits, _)| rsa_jwk(id, bits))
            .collect(),
    )
    .await
    .unwrap();
    let derived: Vec<PolicyKey> = all.keys().iter().map(|k| k.key().policy_key()).collect();
    assert_eq!(
        derived,
        [PolicyKey::Rsa2048, PolicyKey::Rsa, PolicyKey::Rsa]
    );
    for &(id, bits, expected) in &sizes {
        let one = upload(vec![rsa_jwk(id, bits)]).await.unwrap();
        assert_eq!(one.keys()[0].key().policy_key(), expected, "{bits}");
        create_version(&pool, id, &one).await;
    }
    let stored_versions =
        registry::list_trust_keyset_versions(&pool, TENANT, KEYSET, Page::first(MAX_PAGE_SIZE))
            .await
            .unwrap();
    assert_eq!(stored_versions.len(), sizes.len());
    for version in &stored_versions {
        let &(_, bits, expected) = sizes.iter().find(|s| s.0 == version.id).unwrap();
        let text = serde_json::to_vec(&version.public_jwks).unwrap();
        let reread = parse_stored(&text).unwrap();
        assert_eq!(reread.keys()[0].key().policy_key(), expected, "{bits}");
    }
    let (_, runtime) = db.runtime_pool(1).await;
    let counts = registry::count_keyset_versions_by_policy_key(&runtime, BOUND)
        .await
        .unwrap();
    assert_eq!(
        counts,
        PolicyKeyCounts {
            versions: [(PolicyKey::Rsa, 2), (PolicyKey::Rsa2048, 1)].into(),
            unreadable: 0,
        }
    );
    db.drop([pool, runtime]).await;
}

/// A 2047-bit modulus is refused at upload by the existing size floor
/// (`RSA_MIN_MODULUS_BITS`), with every key `allowed`: the policy is not
/// what refuses it, and nothing is written.
#[tokio::test]
async fn a65_neg_a_2047_bit_modulus_is_refused_by_the_size_floor_not_the_policy() {
    let (db, pool) = instance(Some(ALL_ALLOWED)).await;
    assert_eq!(stored(&pool).await, ALL_ALLOWED);
    let before = ledger(&pool).await;
    for keys in [
        vec![rsa_jwk("k", 2047)],
        vec![rsa_jwk("ok", 2048), rsa_jwk("k", 2047)],
    ] {
        let index = keys.len() - 1;
        match upload(keys).await {
            Err(KeysetWriteError::Upload(JwkSetError::Key { index: i, error })) if i == index => {
                assert_eq!(error, JwkError::RsaModulusTooSmall { bits: 2047 });
            }
            other => panic!("expected the size floor's refusal, got {other:?}"),
        }
    }
    assert_unchanged("a 2047-bit upload", &before, &ledger(&pool).await);
    db.drop([pool]).await;
}

/// With only `rsa2048` refused, `RS256` and `PS256` still name the larger
/// RSA keys, so a trust source naming them is created through the gated
/// writer and stored with them (slice 2 refuses an RSA name only when both
/// RSA keys are refused).
#[tokio::test]
async fn a65_pos_rs256_stays_a_source_name_when_only_rsa2048_is_refused() {
    let (db, pool) = instance(Some("rsa2048=refused")).await;
    assert_eq!(
        stored(&pool).await,
        "ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=refused"
    );
    let new = NewTrustSource {
        id: "src_uploaded".into(),
        tenant_id: TENANT.into(),
        name: "uploaded".into(),
        kind: TrustSourceKind::UploadedJwks,
        exact_issuer: "https://ci.example".into(),
        discovery_url: None,
        jwks_keyset_id: Some(KEYSET.into()),
        cluster_id: None,
        token_review_endpoint: None,
        ca_bundle_ref: None,
        ca_fingerprint: None,
        reviewer_credential_ref: None,
        review_timeout_ms: None,
        audiences: strings(&["https://skyoauth.example"]),
        algorithms: Some(strings(&["RS256", "PS256"])),
        proof_bounds: object(json!({"max_ttl_s": 600})),
        assertion_profile: AssertionProfile::OnDemandJwt,
        stale_revocation_acknowledged: None,
        replay_mode: ReplayMode::SingleUse,
        status: Status::Enabled,
    };
    let mut transaction = pool.begin().await.unwrap();
    let outcome = submit_create_source(
        &mut transaction,
        &submission("op_src", "evt_src", at(20)),
        &new,
    )
    .await;
    transaction.commit().await.unwrap();
    let Ok(Gated::Applied(source)) = outcome else {
        panic!("expected the create applied, got {outcome:?}");
    };
    assert_eq!(source.algorithms, Some(strings(&["RS256", "PS256"])));
    assert_eq!(
        registry::get_trust_source(&pool, TENANT, "src_uploaded")
            .await
            .unwrap()
            .algorithms,
        Some(strings(&["RS256", "PS256"]))
    );
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// W1

/// A start that widens `p256` from `refused` to `allowed` without an
/// acknowledgement, or with one that is not byte for byte the one it
/// prints (case, padding, the origin, `initial` after a change), is
/// refused, writes nothing, and prints `<event>;<from>;<to>` with the
/// latest `change_algorithms` event.
#[tokio::test]
async fn a65_neg_an_unacknowledged_widening_is_refused_before_any_write() {
    let (mut db, pool, _) = narrowed().await;
    let latest = latest_change(&pool).await.unwrap();
    let expected = ack(&latest, NO_P256, ALL_ALLOWED);
    let before = ledger(&pool).await;
    for (seed, acknowledge) in [
        (3, None),
        (4, Some(expected.to_uppercase())),
        (5, Some(format!("{expected} "))),
        (6, Some(format!(" {expected}"))),
        (7, Some(ack("initial", NO_P256, ALL_ALLOWED))),
        (8, Some(ack(&latest, ALL_ALLOWED, ALL_ALLOWED))),
        (9, Some(ack(&latest, NO_P256, NO_P256))),
        (10, Some(latest.clone())),
    ] {
        let refused = start(&mut db, None, acknowledge.as_deref(), seed, at(20)).await;
        assert_eq!(
            refused.not_acknowledged(),
            (vec![PolicyKey::P256], expected.clone()),
            "{acknowledge:?}"
        );
        assert_unchanged("an unacknowledged widening", &before, &ledger(&pool).await);
    }
    assert_eq!(stored(&pool).await, NO_P256);
    db.drop([pool]).await;
}

/// The acknowledgement a refused start printed passes the next start: the
/// row is widened, at the same revision, with one `change_algorithms`
/// event by `system`; a later start with the same variables finds nothing
/// to widen, ignores the value and writes nothing.
#[tokio::test]
async fn a65_pos_an_acknowledged_widening_passes_one_start_audited_as_system() {
    let (mut db, pool, instance_id) = narrowed().await;
    let (_, printed) = start(&mut db, Some(""), None, 3, at(20))
        .await
        .not_acknowledged();
    let outcome = start(&mut db, Some(""), Some(&printed), 4, at(30))
        .await
        .served();
    assert_eq!(outcome.acknowledgement, Acknowledgement::Applied);
    assert_eq!(
        outcome
            .algorithms_changed_from
            .as_ref()
            .map(AlgorithmPolicy::canonical)
            .as_deref(),
        Some(NO_P256)
    );
    assert_eq!(stored(&pool).await, ALL_ALLOWED);
    assert_eq!(
        policy_events(&pool).await.last().unwrap(),
        &system_event(
            "instance_security_policy.change_algorithms",
            &instance_id,
            Some(1),
            30
        )
    );
    let row = registry::get_instance_security_policy(&pool).await.unwrap();
    assert_eq!(row.revision, 1);
    let before = ledger(&pool).await;
    let again = start(&mut db, Some(""), Some(&printed), 5, at(40))
        .await
        .served();
    assert_eq!(
        (again.algorithms_changed_from, again.acknowledgement),
        (None, Acknowledgement::Ignored)
    );
    assert_unchanged("a start after the widening", &before, &ledger(&pool).await);
    db.drop([pool]).await;
}

/// The first change after a start inserted the row with `p256` refused,
/// before any `change_algorithms` event: a widening is refused, writing
/// nothing, and prints `initial;<from>;<to>`; that acknowledgement applies
/// it, with one `change_algorithms` event by `system`. `initial` passes
/// only before the first change: the row narrowed back, it is refused and
/// the printed acknowledgement names the latest change's event.
#[tokio::test]
async fn a65_pos_the_first_change_after_the_initial_row_is_acknowledged_as_initial() {
    let (mut db, pool, instance_id) = started(Some("p256=refused")).await;
    assert_eq!(stored(&pool).await, NO_P256);
    assert_eq!(latest_change(&pool).await, None);
    assert_eq!(INITIAL_EVENT, "initial");
    let initial = ack(INITIAL_EVENT, NO_P256, ALL_ALLOWED);
    assert_eq!(initial, format!("initial;{NO_P256};{ALL_ALLOWED}"));
    let before = ledger(&pool).await;
    let refused = start(&mut db, None, None, 2, at(10)).await;
    assert_eq!(
        refused.not_acknowledged(),
        (vec![PolicyKey::P256], initial.clone())
    );
    assert_unchanged(
        "an unacknowledged first change",
        &before,
        &ledger(&pool).await,
    );
    let outcome = start(&mut db, None, Some(&initial), 3, at(20))
        .await
        .served();
    assert_eq!(outcome.acknowledgement, Acknowledgement::Applied);
    assert_eq!(
        outcome
            .algorithms_changed_from
            .as_ref()
            .map(AlgorithmPolicy::canonical)
            .as_deref(),
        Some(NO_P256)
    );
    assert_eq!(stored(&pool).await, ALL_ALLOWED);
    assert_eq!(
        policy_events(&pool).await,
        [
            system_event("instance_security_policy.create", &instance_id, None, 0),
            system_event(
                "instance_security_policy.change_algorithms",
                &instance_id,
                Some(1),
                20
            ),
        ]
    );
    let row = registry::get_instance_security_policy(&pool).await.unwrap();
    assert_eq!(row.revision, 1);
    // Narrowed back: `initial` no longer passes.
    start(&mut db, Some("p256=refused"), None, 4, at(30))
        .await
        .served();
    let latest = latest_change(&pool).await.unwrap();
    let before = ledger(&pool).await;
    let replayed = start(&mut db, None, Some(&initial), 5, at(40)).await;
    assert_eq!(
        replayed.not_acknowledged(),
        (vec![PolicyKey::P256], ack(&latest, NO_P256, ALL_ALLOWED))
    );
    assert_unchanged("a replayed initial", &before, &ledger(&pool).await);
    db.drop([pool]).await;
}

/// An acknowledgement of a move to another destination is refused: to a
/// wider one than configured, to a narrower one, and of another key's
/// widening; each refusal writes nothing and prints the configured move's.
#[tokio::test]
async fn a65_neg_an_acknowledgement_for_another_destination_is_refused() {
    let (mut db, pool, _) = narrowed().await;
    let latest = latest_change(&pool).await.unwrap();
    let to_all = ack(&latest, NO_P256, ALL_ALLOWED);
    let to_flagged = ack(&latest, NO_P256, P256_FLAGGED);
    let before = ledger(&pool).await;
    for (seed, configured, acknowledge, expected) in [
        // Configured narrower than acknowledged.
        (3, "p256=flagged", to_all.as_str(), to_flagged.as_str()),
        // Configured wider than acknowledged.
        (4, "", to_flagged.as_str(), to_all.as_str()),
    ] {
        let refused = start(&mut db, Some(configured), Some(acknowledge), seed, at(20)).await;
        assert_eq!(refused.not_acknowledged().1, expected, "{configured:?}");
        assert_unchanged(configured, &before, &ledger(&pool).await);
    }
    // Configured to widen another key as well: the acknowledgement of the
    // p256 move alone does not cover it.
    let narrower = start(&mut db, Some("p256=refused,rsa=refused"), None, 5, at(30))
        .await
        .served();
    assert!(narrower.algorithms_changed_from.is_some());
    let latest = latest_change(&pool).await.unwrap();
    let rsa_and_p256 =
        "ed25519=allowed,p256=refused,p384=allowed,p521=allowed,rsa=refused,rsa2048=allowed";
    let before = ledger(&pool).await;
    let refused = start(
        &mut db,
        Some("p256=refused"),
        Some(&ack(&latest, rsa_and_p256, ALL_ALLOWED)),
        6,
        at(40),
    )
    .await;
    assert_eq!(
        refused.not_acknowledged(),
        (vec![PolicyKey::Rsa], ack(&latest, rsa_and_p256, NO_P256))
    );
    assert_unchanged("another key's widening", &before, &ledger(&pool).await);
    db.drop([pool]).await;
}

/// A second visit to the same text: a widening applied with its
/// acknowledgement, the row narrowed back by another start, then a start
/// with the same variables is refused (its acknowledgement named the
/// event the narrowing superseded), writes nothing, and prints one that
/// names the narrowing's event. The narrowing's start runs on a clock
/// behind the widening's (a replica's clock): the event named is the one
/// with the highest `sequence`, not the latest timestamp.
#[tokio::test]
async fn a65_neg_a_replayed_acknowledgement_is_refused() {
    let (mut db, pool, _) = narrowed().await;
    let first = latest_change(&pool).await.unwrap();
    let acknowledgement = ack(&first, NO_P256, ALL_ALLOWED);
    let widened = start(&mut db, None, Some(&acknowledgement), 3, at(20))
        .await
        .served();
    assert_eq!(widened.acknowledgement, Acknowledgement::Applied);
    start(&mut db, Some("p256=refused"), None, 4, at(15))
        .await
        .served();
    let narrowing = latest_change(&pool).await.unwrap();
    assert_ne!(narrowing, first);
    let change_times: Vec<i64> = policy_events(&pool)
        .await
        .iter()
        .filter(|event| event.1 == "instance_security_policy.change_algorithms")
        .map(|event| event.7)
        .collect();
    assert_eq!(change_times, [10, 20, 15], "in sequence order");
    let before = ledger(&pool).await;
    let replayed = start(&mut db, None, Some(&acknowledgement), 5, at(40)).await;
    assert_eq!(
        replayed.not_acknowledged(),
        (vec![PolicyKey::P256], ack(&narrowing, NO_P256, ALL_ALLOWED))
    );
    assert_unchanged("a replayed acknowledgement", &before, &ledger(&pool).await);
    assert_eq!(stored(&pool).await, NO_P256);
    db.drop([pool]).await;
}

/// Two starts with the same widening and acknowledgement, both blocked
/// behind a transaction that holds the row, apply it once: one widens
/// and appends one `change_algorithms` event, the other then finds
/// nothing to widen and ignores the value.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a65_pos_racing_starts_apply_an_acknowledged_widening_once() {
    let (mut db, pool, _) = narrowed().await;
    let first = latest_change(&pool).await.unwrap();
    let acknowledgement = ack(&first, NO_P256, ALL_ALLOWED);
    let configured = read_config(None, Some(&acknowledgement)).unwrap();
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM instance_security_policy FOR UPDATE")
        .execute(&mut *holder)
        .await
        .unwrap();
    let holder_pid = backend_pid(&mut holder).await;
    let mut racers = Vec::new();
    let mut pids = Vec::new();
    for seed in [3, 4] {
        let (_, runtime) = db.runtime_pool(1).await;
        let mut connection = runtime.acquire().await.unwrap();
        pids.push(backend_pid(&mut connection).await);
        drop(connection);
        let configured = configured.clone();
        racers.push(tokio::spawn(async move {
            let outcome = mirror::sync_with_algorithms(
                &runtime,
                &PLAIN,
                &configured,
                &SequentialIds::with_seed(seed),
                at(20),
                BOUND,
            )
            .await;
            runtime.close().await;
            outcome
        }));
    }
    wait_until_blocked(&pool, &pids, holder_pid).await;
    holder.commit().await.unwrap();
    let mut outcomes = Vec::new();
    for racer in racers {
        let outcome = racer.await.unwrap().unwrap();
        outcomes.push((
            outcome.acknowledgement,
            outcome
                .algorithms_changed_from
                .as_ref()
                .map(AlgorithmPolicy::canonical),
        ));
    }
    outcomes.sort_by_key(|(acknowledgement, _)| *acknowledgement == Acknowledgement::Ignored);
    assert_eq!(
        outcomes,
        [
            (Acknowledgement::Applied, Some(NO_P256.to_owned())),
            (Acknowledgement::Ignored, None),
        ]
    );
    assert_eq!(stored(&pool).await, ALL_ALLOWED);
    let changes = policy_events(&pool)
        .await
        .iter()
        .filter(|event| event.1 == "instance_security_policy.change_algorithms")
        .count();
    assert_eq!(changes, 2, "the narrowing and one widening");
    db.drop([pool]).await;
}

/// The acknowledgement a step of
/// [`a65_pos_flagged_to_allowed_and_a_narrowing_need_no_acknowledgement`]
/// sets.
#[derive(Debug, Clone, Copy)]
enum StepAcknowledgement {
    /// The variable unset.
    Unset,
    /// `initial` after a change: stale, matching nothing.
    Stale,
    /// The latest change's event with this step's own `<from>` and `<to>`:
    /// what a widening of this move would need.
    OfThisMove,
}

/// `flagged` to `allowed` removes a warning, not a refusal: it applies
/// without an acknowledgement; so does every narrowing (`allowed` to
/// `flagged` or `refused`, `flagged` to `refused`). An acknowledgement set
/// on such a start, stale or naming this very move, is ignored and the
/// change still applies; so is one set on the first start, which inserts
/// the row and widens nothing.
#[tokio::test]
async fn a65_pos_flagged_to_allowed_and_a_narrowing_need_no_acknowledgement() {
    let canonical = |setting: &str| read_config(Some(setting), None).unwrap().policy.canonical();
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let first = "p256=flagged,rsa=flagged";
    let outcome = start(
        &mut db,
        Some(first),
        Some(&ack(INITIAL_EVENT, ALL_ALLOWED, &canonical(first))),
        1,
        at(0),
    )
    .await
    .served();
    assert!(outcome.mirror.created, "{outcome:?}");
    assert_eq!(
        (outcome.acknowledgement, outcome.algorithms_changed_from),
        (Acknowledgement::Ignored, None)
    );
    assert_eq!(stored(&pool).await, canonical(first));
    let mut from = canonical(first);
    for (seed, configured, acknowledge) in [
        // flagged to allowed: p256, then rsa.
        (2, "rsa=flagged", StepAcknowledgement::Unset),
        (3, "", StepAcknowledgement::Stale),
        // allowed to flagged, then flagged to refused and allowed to refused.
        (4, "p384=flagged", StepAcknowledgement::Stale),
        (
            5,
            "p384=refused,p521=refused",
            StepAcknowledgement::OfThisMove,
        ),
    ] {
        let to = canonical(configured);
        let value = match acknowledge {
            StepAcknowledgement::Unset => None,
            StepAcknowledgement::Stale => Some(ack(INITIAL_EVENT, &from, &to)),
            StepAcknowledgement::OfThisMove => {
                let latest = latest_change(&pool).await.unwrap();
                Some(ack(&latest, &from, &to))
            }
        };
        let outcome = start(&mut db, Some(configured), value.as_deref(), seed, at(seed))
            .await
            .served();
        let expected = match acknowledge {
            StepAcknowledgement::Unset => Acknowledgement::NotSet,
            StepAcknowledgement::Stale | StepAcknowledgement::OfThisMove => {
                Acknowledgement::Ignored
            }
        };
        assert_eq!(outcome.acknowledgement, expected, "{configured:?}");
        assert_eq!(
            outcome
                .algorithms_changed_from
                .as_ref()
                .map(AlgorithmPolicy::canonical),
            Some(from),
            "{configured:?}"
        );
        assert_eq!(stored(&pool).await, to, "{configured:?}");
        from = to;
    }
    db.drop([pool]).await;
}

/// `refused` to `flagged` accepts requests that failed before, so it is a
/// widening: refused without the acknowledgement, writing nothing, and
/// applied with the one the refusal printed.
#[tokio::test]
async fn a65_neg_refused_to_flagged_is_a_widening() {
    let (mut db, pool, _) = narrowed().await;
    let before = ledger(&pool).await;
    let (keys, printed) = start(&mut db, Some("p256=flagged"), None, 3, at(20))
        .await
        .not_acknowledged();
    assert_eq!(keys, [PolicyKey::P256]);
    let latest = latest_change(&pool).await.unwrap();
    assert_eq!(printed, ack(&latest, NO_P256, P256_FLAGGED));
    assert_unchanged("refused to flagged", &before, &ledger(&pool).await);
    let outcome = start(&mut db, Some("p256=flagged"), Some(&printed), 4, at(30))
        .await
        .served();
    assert_eq!(outcome.acknowledgement, Acknowledgement::Applied);
    assert_eq!(stored(&pool).await, P256_FLAGGED);
    let state = AlgorithmPolicy::parse_canonical(&stored(&pool).await)
        .unwrap()
        .state(PolicyKey::P256);
    assert_eq!(state, AlgorithmState::Flagged);
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// The grant

/// The runtime role holds `UPDATE` on `signature_algorithm_policy`, as the
/// grants file lists it, and the mirror's change commits as that role.
#[tokio::test]
async fn a65_pos_the_runtime_role_may_update_the_policy_column() {
    let (mut db, pool, _) = started(None).await;
    let (_, runtime) = db.runtime_pool(1).await;
    let (may_update, may_update_instance_id): (bool, bool) = sqlx::query_as(
        "SELECT has_column_privilege('instance_security_policy', \
         'signature_algorithm_policy', 'UPDATE'), \
         has_column_privilege('instance_security_policy', 'instance_id', 'UPDATE')",
    )
    .fetch_one(&runtime)
    .await
    .unwrap();
    assert_eq!((may_update, may_update_instance_id), (true, false));
    let outcome = mirror::sync_with_algorithms(
        &runtime,
        &PLAIN,
        &read_config(Some("rsa2048=flagged"), None).unwrap(),
        &SequentialIds::with_seed(2),
        at(10),
        BOUND,
    )
    .await
    .unwrap();
    assert_eq!(outcome.changed_columns(), ["signature_algorithm_policy"]);
    assert_eq!(
        stored(&pool).await,
        "ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=flagged"
    );
    db.drop([pool, runtime]).await;
}

/// With the column's `UPDATE` revoked from the runtime role, the mirror's
/// change is refused by the database (`42501`) and writes nothing; the
/// grants step gives it back and the same start then applies.
#[tokio::test]
async fn a65_neg_without_the_column_grant_the_mirror_writes_nothing() {
    let (mut db, pool, _) = started(None).await;
    let (_, runtime) = db.runtime_pool(1).await;
    let role = db.runtime_role_name();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "REVOKE UPDATE (signature_algorithm_policy) ON instance_security_policy FROM {role}"
    )))
    .execute(&pool)
    .await
    .unwrap();
    let configured = read_config(Some("rsa2048=flagged"), None).unwrap();
    let before = ledger(&pool).await;
    let refused = mirror::sync_with_algorithms(
        &runtime,
        &PLAIN,
        &configured,
        &SequentialIds::with_seed(2),
        at(10),
        BOUND,
    )
    .await;
    match refused {
        Err(MirrorError::Store(RegistryError::Other(err))) if is_insufficient_privilege(&err) => {}
        other => panic!("expected 42501, got {other:?}"),
    }
    assert_unchanged("a write without the grant", &before, &ledger(&pool).await);
    assert_eq!(stored(&pool).await, ALL_ALLOWED);
    db.runtime_role().await;
    let outcome = mirror::sync_with_algorithms(
        &runtime,
        &PLAIN,
        &configured,
        &SequentialIds::with_seed(3),
        at(20),
        BOUND,
    )
    .await
    .unwrap();
    assert_eq!(outcome.changed_columns(), ["signature_algorithm_policy"]);
    db.drop([pool, runtime]).await;
}

// ---------------------------------------------------------------------------
// The stored text

/// The column's `CHECK` (`0002`), by its name.
const POLICY_CHECK: &str = "instance_security_policy_signature_algorithm_policy_check";

/// Texts that are not a canonical policy: empty, a setting (a key not
/// named), the keys out of order, an unknown state, another case, a
/// trailing comma or line feed.
const NOT_CANONICAL: [&str; 7] = [
    "",
    "p256=refused",
    "p256=refused,ed25519=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed",
    "ed25519=allowed,p256=blocked,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed",
    "ed25519=allowed,P256=refused,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed",
    "ed25519=allowed,p256=refused,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed,",
    "ed25519=allowed,p256=refused,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed\n",
];

/// Whether `result` is the column `CHECK`'s refusal: SQLSTATE `23514`
/// naming [`POLICY_CHECK`].
fn refused_by_the_check(result: Result<sqlx::postgres::PgQueryResult, sqlx::Error>) -> bool {
    let Err(err) = result else {
        return false;
    };
    err.as_database_error().is_some_and(|db| {
        db.code().as_deref() == Some("23514") && db.constraint() == Some(POLICY_CHECK)
    })
}

/// The column's `CHECK` admits only a canonical text: an insert of the row
/// with another text, on a fresh database, and an update of a mirrored
/// row to one, each as the runtime role (the server's, which holds the
/// column's `UPDATE`) and as the database owner, are refused (`23514`,
/// naming the constraint) and write nothing.
#[tokio::test]
async fn a65_neg_the_column_check_admits_only_a_canonical_text() {
    let mut fresh = TestDb::create().await;
    let fresh_pool = fresh.pool().await;
    let (_, fresh_runtime) = fresh.runtime_pool(1).await;
    let (mut db, pool, _) = started(Some("p256=refused")).await;
    let (_, runtime) = db.runtime_pool(1).await;
    let before = (ledger(&fresh_pool).await, ledger(&pool).await);
    for text in NOT_CANONICAL {
        for role in [&fresh_runtime, &fresh_pool] {
            let inserted = sqlx::query(
                "INSERT INTO instance_security_policy (instance_id, signature_algorithm_policy) \
                 VALUES ('019a9f3c-5b2e-7c41-9d8e-0123456789ab', $1)",
            )
            .bind(text)
            .execute(role)
            .await;
            assert!(refused_by_the_check(inserted), "insert {text:?}");
        }
        for role in [&runtime, &pool] {
            let updated =
                sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
                    .bind(text)
                    .execute(role)
                    .await;
            assert!(refused_by_the_check(updated), "update {text:?}");
        }
    }
    assert!(!has_row(&fresh_pool).await);
    assert_unchanged("a refused insert", &before.0, &ledger(&fresh_pool).await);
    assert_unchanged("a refused update", &before.1, &ledger(&pool).await);
    assert_eq!(stored(&pool).await, NO_P256);
    fresh.drop([fresh_pool, fresh_runtime]).await;
    db.drop([pool, runtime]).await;
}

/// A stored text that is not canonical, reachable only with the column's
/// `CHECK` dropped by hand (the database owner's DDL, in the setup only),
/// is read as no policy, never as the default or as a setting: every start
/// is refused with `UnreadableAlgorithmPolicy`, whether it configures the
/// default, the setting's own reading of the text, a narrowing or a
/// widening with an acknowledgement, and writes nothing; the error does
/// not repeat the stored text.
#[tokio::test]
async fn a65_neg_an_unreadable_stored_policy_refuses_the_start_and_writes_nothing() {
    let (mut db, pool, _) = started(None).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE instance_security_policy DROP CONSTRAINT {POLICY_CHECK}"
    )))
    .execute(&pool)
    .await
    .unwrap();
    let mut seed = 2;
    for text in NOT_CANONICAL {
        sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
            .bind(text)
            .execute(&pool)
            .await
            .unwrap();
        let before = ledger(&pool).await;
        for (algorithms, acknowledge) in [
            (None, None),
            (Some("p256=refused"), None),
            (Some("ed25519=refused"), None),
            (None, Some(ack(INITIAL_EVENT, NO_P256, ALL_ALLOWED))),
        ] {
            let refused = start(&mut db, algorithms, acknowledge.as_deref(), seed, at(seed)).await;
            seed += 1;
            match refused {
                Started::Mirror(err @ MirrorError::UnreadableAlgorithmPolicy) => {
                    let shown = format!("{err} {err:?}");
                    for leaked in ["p256=", "blocked", "P256"] {
                        assert!(!shown.contains(leaked), "{shown}");
                    }
                }
                other => panic!("{text:?}, {algorithms:?}: expected unreadable, got {other:?}"),
            }
            assert_unchanged(text, &before, &ledger(&pool).await);
        }
        assert_eq!(stored(&pool).await, text);
    }
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// Defaults

/// The row's columns are pinned: the policy is one `text` column, not
/// null, whose default is every key `allowed`. A start that sets neither
/// variable inserts that text and only the `create` event; a start with
/// the variable unset, empty or the default text, a start of a caller that
/// names no policy (`mirror::sync`), and a matching acknowledgement left
/// set, write nothing; a row that bootstrap inserts, with no start before
/// it, holds the default too.
#[tokio::test]
async fn a65_pos_the_default_policy_changes_nothing() {
    let (mut db, pool, instance_id) = started(None).await;
    let columns: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT column_name::text, data_type::text, is_nullable::text, column_default::text \
         FROM information_schema.columns \
         WHERE table_schema = current_schema() AND table_name = 'instance_security_policy' \
         ORDER BY ordinal_position",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let names: Vec<&str> = columns.iter().map(|c| c.0.as_str()).collect();
    assert_eq!(
        names,
        [
            "instance_id",
            "widening_second_approver",
            "single_actor_mode",
            "audit_sink_config_digest",
            "audit_sink_validated_at",
            "signature_algorithm_policy",
            "revision",
        ]
    );
    assert_eq!(
        columns[5],
        (
            "signature_algorithm_policy".into(),
            "text".into(),
            "NO".into(),
            Some(format!("'{ALL_ALLOWED}'::text")),
        )
    );
    assert_eq!(DEFAULT_CANONICAL, ALL_ALLOWED);
    let row: (bool, bool, Option<Vec<u8>>, bool, String, i64) = sqlx::query_as(
        "SELECT widening_second_approver, single_actor_mode, audit_sink_config_digest, \
         audit_sink_validated_at IS NULL, signature_algorithm_policy, revision \
         FROM instance_security_policy",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row, (false, false, None, true, ALL_ALLOWED.into(), 1));
    assert_eq!(
        policy_events(&pool).await,
        [system_event(
            "instance_security_policy.create",
            &instance_id,
            None,
            0
        )]
    );
    let before = ledger(&pool).await;
    for (seed, value) in [(2, None), (3, Some("")), (4, Some(ALL_ALLOWED))] {
        let outcome = start(&mut db, value, None, seed, at(seed)).await.served();
        assert_eq!(
            (
                outcome.changed_columns().len(),
                outcome.acknowledgement,
                outcome.algorithms_changed_from
            ),
            (0, Acknowledgement::NotSet, None),
            "{value:?}"
        );
        assert_unchanged("a default start", &before, &ledger(&pool).await);
    }
    let ignored = start(
        &mut db,
        None,
        Some(&ack("initial", NO_P256, ALL_ALLOWED)),
        5,
        at(5),
    )
    .await
    .served();
    assert_eq!(ignored.acknowledgement, Acknowledgement::Ignored);
    let (_, runtime) = db.runtime_pool(1).await;
    let plain = mirror::sync(&runtime, &PLAIN, &SequentialIds::with_seed(6), at(6), BOUND)
        .await
        .unwrap();
    assert!(plain.changed_columns().is_empty());
    assert_unchanged("a default start", &before, &ledger(&pool).await);
    db.drop([pool, runtime]).await;

    // Bootstrap with no start before it inserts the row with the default.
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: "019a9f3c-5b2e-7c41-9d8e-0123456789ab",
            admin_id: "adm_first",
            credential_id: "crd_first",
            public_identity: FIRST_KEY,
            trust_anchor_ref: "deployment/operator-ca",
            binding_id: "rb_first",
            recovery_public_key: &[0x11; 32],
            audit_event_id: "aud_bootstrap",
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    assert_eq!(stored(&pool).await, ALL_ALLOWED);
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// Slice 1b: the key algorithm columns

/// The recovery key of the instances of slice 1b's tests (epoch 1), and the
/// new recovery key a restore rotates to.
const RECOVERY_SEED: [u8; 32] = [0x65; 32];
const NEW_RECOVERY_SEED: [u8; 32] = [0x66; 32];

/// The DER `SubjectPublicKeyInfo` prefix of an Ed25519 key (RFC 8410); the
/// key's 32 bytes follow.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The DER `SubjectPublicKeyInfo` of the Ed25519 key of `seed`, a valid
/// point.
fn ed25519_spki(seed: u8) -> Vec<u8> {
    let key = SigningKey::from_bytes(&[seed; 32]).verifying_key();
    [&ED25519_SPKI_PREFIX[..], &key.to_bytes()[..]].concat()
}

/// The DER `SubjectPublicKeyInfo` of the P-256 key of RFC 6979 A.2.5, in
/// its one accepted (uncompressed) form.
fn p256_spki() -> Vec<u8> {
    const PREFIX: [u8; 27] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    ];
    const POINT: [u8; 64] = [
        0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d,
        0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2,
        0x9f, 0xb6, 0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56,
        0x28, 0xbc, 0x64, 0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94,
        0xd4, 0x46, 0x22, 0x99,
    ];
    [&PREFIX[..], &POINT[..]].concat()
}

/// [`started`] with the default policy, then the instance bootstrapped by
/// `adm_first` ([`FIRST_KEY`], an identity string: its credential records
/// `ed25519`) with the recovery key of [`RECOVERY_SEED`], returned with the
/// instance ID.
async fn recoverable() -> (TestDb, PgPool, String) {
    let (db, pool, instance_id) = started(None).await;
    let recovery_public_key = SigningKey::from_bytes(&RECOVERY_SEED)
        .verifying_key()
        .to_bytes();
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: &instance_id,
            admin_id: "adm_first",
            credential_id: "crd_first",
            public_identity: FIRST_KEY,
            trust_anchor_ref: "deployment/operator-ca",
            binding_id: "rb_first",
            recovery_public_key: &recovery_public_key,
            audit_event_id: "aud_bootstrap",
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    (db, pool, instance_id)
}

/// An audited request of the instance `security_admin` ([`FIRST_KEY`]).
fn security_admin(ids: &SequentialIds, now: SystemTime) -> AdminRequest<'_> {
    AdminRequest {
        public_identity: FIRST_KEY,
        ids,
        now,
    }
}

/// A resource server created by the instance `security_admin` on `pool`,
/// committed: its generated ID.
async fn resource_server(pool: &PgPool, ids: &SequentialIds) -> String {
    let mut transaction = pool.begin().await.unwrap();
    let created = admin::create_resource_server(
        &mut transaction,
        &security_admin(ids, at(1)),
        &ResourceServerCreate {
            audience: "https://api.a65.example".into(),
            name: "A65 API".into(),
            allowed_profiles: vec![Profile::Wif],
            scopes: vec!["projects:read".into()],
            constraint_versions: vec![],
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    created.row.id
}

/// The SQLSTATE and the constraint of a refused statement; `None` if it
/// applied.
fn refusal(
    result: Result<sqlx::postgres::PgQueryResult, sqlx::Error>,
) -> Option<(String, Option<String>)> {
    let err = result.err()?;
    let db = err
        .as_database_error()
        .unwrap_or_else(|| panic!("not a database error: {err}"));
    Some((
        db.code().unwrap_or_default().into_owned(),
        db.constraint().map(str::to_owned),
    ))
}

/// The refusal of the `CHECK` `constraint`: `23514` naming it.
fn check(constraint: &str) -> Option<(String, Option<String>)> {
    Some(("23514".into(), Some(constraint.into())))
}

/// The refusal of a `NOT NULL` column: `23502`.
fn not_null() -> Option<(String, Option<String>)> {
    Some(("23502".into(), None))
}

/// The refusal of an immutability trigger: `SK001`.
fn immutable() -> Option<(String, Option<String>)> {
    Some(("SK001".into(), None))
}

/// The texts no key algorithm column admits: another case, an algorithm
/// the identities do not accept, a trailing space, the empty text.
const NOT_AN_IDENTITY_ALGORITHM: [&str; 5] = ["Ed25519", "P256", "p384", "ed25519 ", ""];

/// The stored `key_algorithm` of the credential `id`. Read-only SQL: the
/// registry's `AdminCredential` does not carry the column.
async fn credential_algorithm(pool: &PgPool, id: &str) -> String {
    sqlx::query_scalar("SELECT key_algorithm FROM admin_credential WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The stored `credential_key_algorithm` of the operation `id`. Read-only
/// SQL: the registry returns no operation row with it.
async fn challenge_algorithm(pool: &PgPool, id: &str) -> Option<String> {
    sqlx::query_scalar(
        "SELECT credential_key_algorithm FROM administrative_operation WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// `admin_credential.key_algorithm` and
/// `resource_server_checker.key_algorithm` admit exactly `ed25519` and
/// `p256`, byte for byte, and have no default: an insert by the database
/// owner of another case, `p384`, a trailing space or the empty text is
/// refused by the column's named `CHECK` (`23514`), and one of `NULL` or
/// one that leaves the column out by its `NOT NULL` (`23502`); nothing is
/// written. The same inserts of `ed25519` and of `p256` apply.
#[tokio::test]
async fn a65_neg_a_key_algorithm_column_admits_only_ed25519_or_p256_and_has_no_default() {
    let (db, pool, _) = recoverable().await;
    let server = resource_server(&pool, &SequentialIds::with_seed(651)).await;
    let credential = |algorithm: &str| {
        format!(
            "INSERT INTO admin_credential \
             (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) \
             VALUES ('crd_raw_{n}', 'adm_first', 'spki-sha256:raw-{n}', {algorithm}, \
             'deployment/operator-ca', 'enabled')",
            n = algorithm.len()
        )
    };
    let checker = |algorithm: &str| {
        format!(
            "INSERT INTO resource_server_checker \
             (id, resource_server_id, public_mtls_identity, key_algorithm, status) \
             VALUES ('chk_raw_{n}', '{server}', 'spki-sha256:raw-{n}', {algorithm}, 'enabled')",
            n = algorithm.len()
        )
    };
    let tables = [
        (
            &credential as &dyn Fn(&str) -> String,
            "admin_credential_key_algorithm_check",
        ),
        (&checker, "resource_server_checker_key_algorithm_check"),
    ];
    let before = ledger(&pool).await;
    for (insert, constraint) in tables {
        for text in NOT_AN_IDENTITY_ALGORITHM {
            let sql = insert(&format!("'{text}'"));
            let refused = refusal(sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&pool).await);
            assert_eq!(refused, check(constraint), "{constraint}: {text:?}");
        }
        let sql = insert("NULL");
        let refused = refusal(sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&pool).await);
        assert_eq!(refused, not_null(), "{constraint}: NULL");
    }
    // No default: an insert that leaves the column out.
    for sql in [
        "INSERT INTO admin_credential (id, admin_id, public_identity, trust_anchor_ref, status) \
         VALUES ('crd_raw', 'adm_first', 'spki-sha256:raw', 'deployment/operator-ca', 'enabled')"
            .to_owned(),
        format!(
            "INSERT INTO resource_server_checker \
             (id, resource_server_id, public_mtls_identity, status) \
             VALUES ('chk_raw', '{server}', 'spki-sha256:raw', 'enabled')"
        ),
    ] {
        let refused = refusal(
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql.clone()))
                .execute(&pool)
                .await,
        );
        assert_eq!(refused, not_null(), "{sql}");
    }
    assert_unchanged("a refused key algorithm", &before, &ledger(&pool).await);
    // The controls: both canonical names apply.
    for (insert, constraint) in tables {
        for text in ["'ed25519'", "'p256'"] {
            let sql = insert(text);
            let applied = refusal(sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&pool).await);
            assert_eq!(applied, None, "{constraint}: {text}");
        }
    }
    db.drop([pool]).await;
}

/// `administrative_operation.credential_key_algorithm` admits `NULL`,
/// `ed25519` or `p256`, and a value only on an `operator_restoration`: on a
/// restoration row another case, `p384`, a trailing space or the empty
/// text is refused by `administrative_operation_credential_key_algorithm_check`,
/// and on a row of another kind any value, a canonical one included, by
/// `administrative_operation_credential_key_algorithm_kind_check` (each
/// `23514`); nothing is written. The controls apply: a restoration row
/// with each canonical name or `NULL`, another kind with `NULL`.
#[tokio::test]
async fn a65_neg_a_challenge_algorithm_is_canonical_and_only_on_a_restoration() {
    let (db, pool, _) = recoverable().await;
    let operation = |id: &str, kind: &str, algorithm: &str| {
        format!(
            "INSERT INTO administrative_operation (id, actor_id, kind, request_digest, \
             expected_revision, immutable_plan, outcome, audit_id, credential_key_algorithm) \
             VALUES ('{id}', 'deployment_operator', '{kind}', sha256('{id}'), 1, '{{}}', \
             'issued', 'aud_bootstrap', {algorithm})"
        )
    };
    let execute =
        async |sql: String| refusal(sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&pool).await);
    let before = ledger(&pool).await;
    for text in NOT_AN_IDENTITY_ALGORITHM {
        let sql = operation("op_raw", OPERATOR_RESTORATION, &format!("'{text}'"));
        assert_eq!(
            execute(sql).await,
            check("administrative_operation_credential_key_algorithm_check"),
            "{text:?}"
        );
    }
    for kind in ["tenant.create", "route_bundle_approval"] {
        for text in ["'ed25519'", "'p256'"] {
            assert_eq!(
                execute(operation("op_raw", kind, text)).await,
                check("administrative_operation_credential_key_algorithm_kind_check"),
                "{kind}: {text}"
            );
        }
    }
    assert_unchanged(
        "a refused challenge algorithm",
        &before,
        &ledger(&pool).await,
    );
    for (id, kind, algorithm) in [
        ("op_ed25519", OPERATOR_RESTORATION, "'ed25519'"),
        ("op_p256", OPERATOR_RESTORATION, "'p256'"),
        ("op_null", OPERATOR_RESTORATION, "NULL"),
        ("op_other", "tenant.create", "NULL"),
    ] {
        assert_eq!(execute(operation(id, kind, algorithm)).await, None, "{id}");
    }
    db.drop([pool]).await;
}

/// An operator credential records the algorithm of its key: one enrolled
/// from an identity string (bootstrap's and the test-support writer's,
/// which have no key) records `ed25519`; one enrolled from a DER key
/// records the algorithm derived from that key, `ed25519` or `p256`. A
/// rotation to a P-256 key, the new credential enrolled and the old one
/// revoked, records `p256` on the new credential and leaves the revoked
/// one's `ed25519` as it was.
#[tokio::test]
async fn a65_pos_an_operator_credential_records_the_algorithm_of_its_key() {
    let (db, pool, _) = recoverable().await;
    registry::test_support::create_admin_identity(
        &pool,
        &NewAdminIdentity {
            id: "adm_ops".into(),
            status: Status::Enabled,
            created_at: at(1),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_credential(
        &pool,
        &NewAdminCredential {
            id: "crd_string".into(),
            admin_id: "adm_ops".into(),
            public_identity: TRUST_KEY.into(),
            trust_anchor_ref: "deployment/operator-ca".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let from_key = async |id: &str, der: Vec<u8>| {
        registry::test_support::create_admin_credential_from_key(
            &pool,
            &NewAdminCredentialKey {
                id: id.into(),
                admin_id: "adm_ops".into(),
                public_key_der: der,
                trust_anchor_ref: "deployment/operator-ca".into(),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    };
    from_key("crd_ed25519", ed25519_spki(0x61)).await;
    // The rotation: the P-256 key enrolled, then the Ed25519 one revoked.
    from_key("crd_p256", p256_spki()).await;
    registry::test_support::revoke_admin_credential(&pool, "crd_ed25519", at(2))
        .await
        .unwrap();
    for (id, expected) in [
        ("crd_first", "ed25519"),
        ("crd_string", "ed25519"),
        ("crd_ed25519", "ed25519"),
        ("crd_p256", "p256"),
    ] {
        assert_eq!(credential_algorithm(&pool, id).await, expected, "{id}");
    }
    db.drop([pool]).await;
}

/// A checker created through the audited writer, as the runtime role (the
/// server's), records the algorithm of its key beside the identity
/// derived from it; a key rotation to a P-256 key rewrites both, in the
/// row returned and in the row read back; a status-only update keeps the
/// rotated algorithm.
#[tokio::test]
async fn a65_pos_a_checker_records_its_key_algorithm_and_a_rotation_rewrites_it() {
    let (mut db, pool, _) = recoverable().await;
    let ids = SequentialIds::with_seed(654);
    let server = resource_server(&pool, &ids).await;
    let (_, runtime) = db.runtime_pool(1).await;
    let mut transaction = runtime.begin().await.unwrap();
    let created = admin::create_resource_server_checker(
        &mut transaction,
        &security_admin(&ids, at(2)),
        &CheckerCreate {
            resource_server_id: server,
            public_key_der: ed25519_spki(0x62),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    assert_eq!(created.row.key_algorithm, KeyAlgorithm::Ed25519);
    let id = created.row.id.clone();
    let mut revision = created.row.revision;
    let mut identity = created.row.public_mtls_identity.clone();
    for (key, status, expected) in [
        (Some(p256_spki()), Status::Enabled, KeyAlgorithm::P256),
        (None, Status::Disabled, KeyAlgorithm::P256),
    ] {
        let rotates = key.is_some();
        let mut transaction = runtime.begin().await.unwrap();
        let updated = admin::update_resource_server_checker(
            &mut transaction,
            &security_admin(&ids, at(3)),
            &id,
            revision,
            &CheckerChanges {
                public_key_der: key,
                status,
            },
        )
        .await
        .unwrap();
        transaction.commit().await.unwrap();
        assert_eq!(updated.row.key_algorithm, expected, "{status:?}");
        assert_eq!(
            updated.row.public_mtls_identity != identity,
            rotates,
            "{status:?}"
        );
        let stored = registry::get_resource_server_checker(&pool, &id)
            .await
            .unwrap();
        assert_eq!(stored, updated.row);
        revision = updated.row.revision;
        identity = updated.row.public_mtls_identity;
    }
    let stored: String =
        sqlx::query_scalar("SELECT key_algorithm FROM resource_server_checker WHERE id = $1")
            .bind(&id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, "p256");
    db.drop([pool, runtime]).await;
}

/// The plan of a restoration of `instance_id` at epoch 1, without its
/// `public_identity` (the issue derives it from the DER key): the
/// replacement `adm_new`, `crd_new`, `rb_new` and the new recovery key.
fn restoration_plan(instance_id: &str) -> JsonObject {
    let new_key = SigningKey::from_bytes(&NEW_RECOVERY_SEED)
        .verifying_key()
        .to_bytes();
    let hex: String = new_key.iter().map(|b| format!("{b:02x}")).collect();
    object(json!({
        "instance_id": instance_id,
        "recovery_key_epoch": 1,
        "admin_id": "adm_new",
        "credential_id": "crd_new",
        "binding_id": "rb_new",
        "trust_anchor_ref": "deployment/operator-ca",
        "new_recovery_public_key": hex,
    }))
}

/// Issues the challenge `id` for the replacement key `der` in
/// `transaction`, as the transport's `issue_challenge` does: `M`, signed by
/// the recovery key of [`RECOVERY_SEED`], as the workstation would.
async fn issue_signed(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    instance_id: &str,
    id: &str,
    der: &[u8],
) -> Vec<u8> {
    let plan = restoration_plan(instance_id);
    let audit = format!("aud_{id}");
    let challenge = registry::issue_recovery_challenge(
        transaction,
        &ChallengeIssue {
            operation_id: id,
            kind: OPERATOR_RESTORATION,
            plan: &plan,
            credential_public_key_der: der,
            ttl: DEFAULT_CHALLENGE_TTL,
            now: at(10),
            audit_event_id: &audit,
        },
    )
    .await
    .unwrap();
    SigningKey::from_bytes(&RECOVERY_SEED)
        .sign(&challenge.challenge)
        .to_bytes()
        .to_vec()
}

/// The restore's event IDs and its time, inside every challenge's TTL.
fn restore_request() -> RestoreRequest<'static> {
    RestoreRequest {
        audit_event_id: "aud_restore",
        rotation_audit_event_id: "aud_rotate",
        now: at(20),
    }
}

/// A challenge issued from the replacement's DER key, as the runtime role,
/// records the key's algorithm on its row, `ed25519` or `p256`; the
/// preview passes and the restore enrolls the replacement credential with
/// that algorithm, the bootstrapped credential (revoked by the restore)
/// keeping its own.
#[tokio::test]
async fn a65_pos_a_restore_enrolls_the_algorithm_its_challenge_recorded() {
    for (der, expected) in [(ed25519_spki(0x63), "ed25519"), (p256_spki(), "p256")] {
        let (mut db, pool, instance_id) = recoverable().await;
        let (_, runtime) = db.runtime_pool(1).await;
        let mut transaction = runtime.begin().await.unwrap();
        let signature = issue_signed(&mut transaction, &instance_id, "op_1", &der).await;
        transaction.commit().await.unwrap();
        assert_eq!(
            challenge_algorithm(&pool, "op_1").await.as_deref(),
            Some(expected)
        );
        let response = SignedRecoveryResponse {
            operation_id: "op_1",
            signature: &signature,
        };
        let mut transaction = runtime.begin().await.unwrap();
        registry::preview_recovery_response(&mut transaction, &response, at(20))
            .await
            .unwrap();
        let restored = registry::restore_operator(&mut transaction, &response, &restore_request())
            .await
            .unwrap();
        transaction.commit().await.unwrap();
        assert_eq!(restored.credential_id, "crd_new");
        assert_eq!(restored.revoked_credential_ids, ["crd_first"]);
        assert_eq!(credential_algorithm(&pool, "crd_new").await, expected);
        assert_eq!(credential_algorithm(&pool, "crd_first").await, "ed25519");
        db.drop([pool, runtime]).await;
    }
}

/// Writes the restoration challenge `id` for the replacement key `der`
/// by other means, with no `credential_key_algorithm`: the row a real
/// issue writes (issued in a transaction that is then rolled back, so its
/// digest, hash and `M` are the library's), inserted by the database owner
/// with the columns an insert written before slice 1b lists, so the column
/// is `NULL`, and its audit reference the bootstrap's event. Returns the
/// recovery key's signature over its `M`. No test-support setter writes
/// such a row.
async fn insert_null_challenge(pool: &PgPool, instance_id: &str, id: &str, der: &[u8]) -> Vec<u8> {
    let mut transaction = pool.begin().await.unwrap();
    let signature = issue_signed(&mut transaction, instance_id, id, der).await;
    let row: (Vec<u8>, i64, String, Vec<u8>, i64) = sqlx::query_as(
        "SELECT request_digest, expected_revision, immutable_plan::text, challenge_hash, \
         (extract(epoch FROM expires_at) * 1000000)::bigint \
         FROM administrative_operation WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    transaction.rollback().await.unwrap();
    let (digest, revision, plan, hash, expires_us) = row;
    sqlx::query(
        "INSERT INTO administrative_operation (id, actor_id, kind, request_digest, \
         expected_revision, immutable_plan, challenge_hash, expires_at, outcome, audit_id) \
         VALUES ($1, 'deployment_operator', $2, $3, $4, $5::jsonb, $6, \
         timestamptz 'epoch' + $7 * interval '1 microsecond', 'issued', 'aud_bootstrap')",
    )
    .bind(id)
    .bind(OPERATOR_RESTORATION)
    .bind(digest)
    .bind(revision)
    .bind(plan)
    .bind(hash)
    .bind(expires_us)
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(challenge_algorithm(pool, id).await, None);
    signature
}

/// `result` is the restore's or the preview's
/// `NotRestorable(KeyAlgorithm)`.
#[track_caller]
fn not_restorable_key_algorithm<T: std::fmt::Debug>(result: Result<T, RestoreError>, what: &str) {
    match result {
        Err(RestoreError::NotRestorable(NotRestorableReason::KeyAlgorithm)) => {}
        other => panic!("{what}: expected NotRestorable(KeyAlgorithm), got {other:?}"),
    }
}

/// A challenge whose row records no replacement key algorithm (`NULL`,
/// written by other means; its signature, binding and encoding are good)
/// is refused by the preview and by the restore as
/// `NotRestorable(KeyAlgorithm)`, and over the deployment-local transport
/// as `{"error":"not_restorable"}`: the restore's savepoint, its consume
/// included, rolls back, the caller's transaction stays usable and
/// commits nothing of it, the challenge stays unconsumed and nothing is
/// written anywhere. A challenge then issued from the same P-256 key
/// restores, as the control.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a65_neg_a_challenge_without_a_key_algorithm_is_not_restorable_and_writes_nothing() {
    let (mut db, pool, instance_id) = recoverable().await;
    let signature = insert_null_challenge(&pool, &instance_id, "op_null", &p256_spki()).await;
    let response = SignedRecoveryResponse {
        operation_id: "op_null",
        signature: &signature,
    };
    let (_, runtime) = db.runtime_pool(2).await;
    let before = ledger(&pool).await;
    let mut transaction = runtime.begin().await.unwrap();
    not_restorable_key_algorithm(
        registry::preview_recovery_response(&mut transaction, &response, at(20)).await,
        "preview",
    );
    not_restorable_key_algorithm(
        registry::restore_operator(&mut transaction, &response, &restore_request()).await,
        "restore",
    );
    // The savepoint rolled back: the caller's transaction is usable and
    // holds no consume.
    let consumed: bool = sqlx::query_scalar(
        "SELECT consumed_at IS NOT NULL FROM administrative_operation WHERE id = 'op_null'",
    )
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert!(!consumed);
    transaction.commit().await.unwrap();
    assert_unchanged(
        "a restore without an algorithm",
        &before,
        &ledger(&pool).await,
    );
    #[cfg(unix)]
    {
        let hex: String = signature.iter().map(|b| format!("{b:02x}")).collect();
        let server = wire::Server::start(&runtime, at(20)).await;
        for op in ["preview", "restore"] {
            let line = format!(
                "{{\"op\":\"{op}\",\"operation_id\":\"op_null\",\"signature\":\"{hex}\"}}\n"
            );
            assert_eq!(
                server.exchange(line.into_bytes()).await,
                b"{\"error\":\"not_restorable\"}\n",
                "{op}"
            );
        }
        server.stop().await;
        assert_unchanged(
            "a wire restore without an algorithm",
            &before,
            &ledger(&pool).await,
        );
    }
    // The control: the same replacement, issued for real, restores.
    let mut transaction = runtime.begin().await.unwrap();
    let good = issue_signed(&mut transaction, &instance_id, "op_real", &p256_spki()).await;
    transaction.commit().await.unwrap();
    let mut transaction = runtime.begin().await.unwrap();
    registry::restore_operator(
        &mut transaction,
        &SignedRecoveryResponse {
            operation_id: "op_real",
            signature: &good,
        },
        &restore_request(),
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    assert_eq!(credential_algorithm(&pool, "crd_new").await, "p256");
    db.drop([pool, runtime]).await;
}

/// A recorded operator key algorithm is written by an insert and never
/// changed: the runtime role holds `INSERT` but not `UPDATE` on
/// `admin_credential.key_algorithm` and
/// `administrative_operation.credential_key_algorithm`, and its updates of
/// either, to another value, the same one or `NULL`, are refused with
/// `42501`; the database owner's are refused by the tables' immutability
/// triggers (`SK001`), a `NULL` challenge set to a value included (such a
/// row cannot be repaired, only replaced by a new issue). Nothing is
/// written.
#[tokio::test]
async fn a65_neg_a_recorded_operator_key_algorithm_is_never_updated() {
    let (mut db, pool, instance_id) = recoverable().await;
    let mut transaction = pool.begin().await.unwrap();
    issue_signed(&mut transaction, &instance_id, "op_1", &p256_spki()).await;
    transaction.commit().await.unwrap();
    insert_null_challenge(&pool, &instance_id, "op_null", &p256_spki()).await;
    let (_, runtime) = db.runtime_pool(1).await;
    let privileges: Vec<(String, String, bool, bool)> = sqlx::query_as(
        "SELECT t, c, has_column_privilege(t, c, 'INSERT'), has_column_privilege(t, c, 'UPDATE') \
         FROM (VALUES ('admin_credential', 'key_algorithm'), \
         ('administrative_operation', 'credential_key_algorithm')) AS v(t, c)",
    )
    .fetch_all(&runtime)
    .await
    .unwrap();
    assert_eq!(
        privileges,
        [
            (
                "admin_credential".into(),
                "key_algorithm".into(),
                true,
                false
            ),
            (
                "administrative_operation".into(),
                "credential_key_algorithm".into(),
                true,
                false
            ),
        ]
    );
    let updates = [
        "UPDATE admin_credential SET key_algorithm = 'p256' WHERE id = 'crd_first'",
        "UPDATE admin_credential SET key_algorithm = key_algorithm WHERE id = 'crd_first'",
        "UPDATE admin_credential SET key_algorithm = NULL WHERE id = 'crd_first'",
        "UPDATE administrative_operation SET credential_key_algorithm = 'ed25519', \
         revision = revision + 1 WHERE id = 'op_1'",
        "UPDATE administrative_operation SET credential_key_algorithm = credential_key_algorithm, \
         revision = revision + 1 WHERE id = 'op_1'",
        "UPDATE administrative_operation SET credential_key_algorithm = NULL, \
         revision = revision + 1 WHERE id = 'op_1'",
        "UPDATE administrative_operation SET credential_key_algorithm = 'p256', \
         revision = revision + 1 WHERE id = 'op_null'",
    ];
    let before = ledger(&pool).await;
    for sql in updates {
        let err = sqlx::query(sql).execute(&runtime).await.unwrap_err();
        assert!(is_insufficient_privilege(&err), "runtime {sql}: {err}");
    }
    // The owner: every change of value is the trigger's, which runs before
    // the column's `NOT NULL` (an update to the same value is no change).
    for sql in [updates[0], updates[2], updates[3], updates[5], updates[6]] {
        let refused = refusal(sqlx::query(sql).execute(&pool).await);
        assert_eq!(refused, immutable(), "owner {sql}");
    }
    assert_unchanged(
        "an update of a recorded algorithm",
        &before,
        &ledger(&pool).await,
    );
    assert_eq!(credential_algorithm(&pool, "crd_first").await, "ed25519");
    assert_eq!(
        challenge_algorithm(&pool, "op_1").await.as_deref(),
        Some("p256")
    );
    db.drop([pool, runtime]).await;
}

/// A checker's key algorithm is rotatable with its identity: the runtime
/// role holds `UPDATE` on `resource_server_checker.key_algorithm` next to
/// `public_mtls_identity` (not on `id` or `resource_server_id`), and its
/// update of both commits; no immutability trigger names the column, so
/// the database owner's update of it applies too.
#[tokio::test]
async fn a65_pos_the_runtime_role_may_update_a_checkers_key_algorithm_with_its_identity() {
    let (mut db, pool, _) = recoverable().await;
    let ids = SequentialIds::with_seed(658);
    let server = resource_server(&pool, &ids).await;
    let mut transaction = pool.begin().await.unwrap();
    let created = admin::create_resource_server_checker(
        &mut transaction,
        &security_admin(&ids, at(2)),
        &CheckerCreate {
            resource_server_id: server,
            public_key_der: ed25519_spki(0x64),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    let (_, runtime) = db.runtime_pool(1).await;
    let privileges: Vec<(String, bool)> = sqlx::query_as(
        "SELECT c, has_column_privilege('resource_server_checker', c, 'UPDATE') \
         FROM unnest(ARRAY['id', 'resource_server_id', 'public_mtls_identity', \
         'key_algorithm']) AS c",
    )
    .fetch_all(&runtime)
    .await
    .unwrap();
    assert_eq!(
        privileges,
        [
            ("id".into(), false),
            ("resource_server_id".into(), false),
            ("public_mtls_identity".into(), true),
            ("key_algorithm".into(), true),
        ]
    );
    for (role, identity, algorithm) in [
        (&runtime, "spki-sha256:a65-rotated", "p256"),
        (&pool, "spki-sha256:a65-rotated-again", "ed25519"),
    ] {
        sqlx::query(
            "UPDATE resource_server_checker SET public_mtls_identity = $2, key_algorithm = $3, \
             revision = revision + 1 WHERE id = $1",
        )
        .bind(&created.row.id)
        .bind(identity)
        .bind(algorithm)
        .execute(role)
        .await
        .unwrap();
        let stored = registry::get_resource_server_checker(&pool, &created.row.id)
            .await
            .unwrap();
        assert_eq!(stored.public_mtls_identity, identity);
        assert_eq!(stored.key_algorithm.as_str(), algorithm);
    }
    db.drop([pool, runtime]).await;
}

/// The deployment-local transport served on a socket of its own, for the
/// wire half of
/// `a65_neg_a_challenge_without_a_key_algorithm_is_not_restorable_and_writes_nothing`
/// (a copy of `harness::local_transport_wire`'s server, which is private
/// to that module).
#[cfg(unix)]
mod wire {
    use std::{
        io::{Read as _, Write as _},
        os::unix::{fs::PermissionsExt as _, net::UnixStream},
        path::PathBuf,
        sync::{
            Arc,
            atomic::{AtomicU32, Ordering},
        },
        time::{Duration, SystemTime},
    };

    use skyoauth_service::{
        ids::test_support::SequentialIds, local_transport::LocalTransport, operation::Clock,
        persistence::PgPool,
    };
    use tokio::{sync::oneshot, task::JoinHandle};

    /// A clock that stays at one time.
    struct FixedClock(SystemTime);

    impl Clock for FixedClock {
        fn now(&self) -> SystemTime {
            self.0
        }
    }

    pub(super) struct Server {
        dir: PathBuf,
        path: PathBuf,
        shutdown: oneshot::Sender<()>,
        task: JoinHandle<()>,
    }

    impl Server {
        /// Serves a transport on `pool` with a clock fixed at `now`.
        pub(super) async fn start(pool: &PgPool, now: SystemTime) -> Self {
            static COUNTER: AtomicU32 = AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!(
                "skyoauth-a65-wire-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            let transport = LocalTransport::new(
                pool.clone(),
                Arc::new(FixedClock(now)),
                Arc::new(SequentialIds::with_seed(65)),
                None,
            );
            let listener = transport.bind(&dir.join("local.sock")).await.unwrap();
            let path = listener.path().to_path_buf();
            let (shutdown, stopped) = oneshot::channel::<()>();
            let task = tokio::spawn(listener.serve(async move {
                let _ = stopped.await;
            }));
            Self {
                dir,
                path,
                shutdown,
                task,
            }
        }

        /// Writes `bytes`, ends the stream, and returns the reply.
        pub(super) async fn exchange(&self, bytes: Vec<u8>) -> Vec<u8> {
            let path = self.path.clone();
            tokio::task::spawn_blocking(move || {
                let mut stream = UnixStream::connect(path).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(20)))
                    .unwrap();
                stream.write_all(&bytes).unwrap();
                stream.shutdown(std::net::Shutdown::Write).unwrap();
                let mut received = Vec::new();
                stream.read_to_end(&mut received).unwrap();
                received
            })
            .await
            .unwrap()
        }

        pub(super) async fn stop(self) {
            let _ = self.shutdown.send(());
            tokio::time::timeout(Duration::from_secs(30), self.task)
                .await
                .unwrap()
                .unwrap();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}
