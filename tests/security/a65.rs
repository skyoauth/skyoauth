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
//! **A65's M1a stage is `implemented`**: these tests, those of
//! `security::a65_hermetic` and of the three modules named below are its
//! evidence. It covers slices 1a, 1b and the refusal half of slice 2: what
//! slices 1a and 1b build (the policy, its mirror, the columns) and the
//! refusals and flagged-use events of slice 2 (every surface that enrolls,
//! uploads, re-enables, approves or restores a key), and of slice 4 the
//! `blocked` state: the setting and the stored text naming it, the widening
//! out of it, its refusal of new use, and (`security::a65_served`) its
//! refusal of an enrolled operator credential's requests. Not covered here:
//! the approve's check of a blocked requester and the start's WARN lines
//! (the service's own tests), and the policy's enforcement on a client's
//! key at the TLS handshake (no handshake reads the policy).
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
//! Three more modules hold tests of the stage, on Linux on x86_64,
//! aarch64 and riscv64 only (their own module docs say what each covers):
//! `security::a65_issue`, a recovery challenge's issue for a replacement
//! key whose algorithm a start refused, at library level
//! (`ChallengeError::AlgorithmRefused`) and over the deployment-local
//! socket (`invalid_request`), on this module's stage and its socket
//! server ([`wire`]); `security::a65_server_start`, the built server
//! binary's start (`SKYOAUTH_SERVICE_BIN`): a malformed and a
//! nothing-usable setting refused without listening or writing, a
//! narrowing mirrored at restart, a widening refused without its
//! acknowledgement and applied with exactly it; and `security::a65_served`,
//! on that module's stage with `ed25519` refused, the built operator
//! (`SKYOAUTH_OPERATOR_BIN`) refused over the served routes at an operator
//! enrollment and credential add, a checker create and a keyset version
//! upload of an Ed25519 key, and over the built server's socket at a
//! challenge issue, each with a P-256 control.
//!
//! The same behaviour is tested at service level, which claims no
//! scenario (layout §6 "Still open", item 3): the unit tests of
//! `algorithm_policy` and `persistence::config`, `service/tests/jwk.rs`,
//! `policy_mirror.rs`, `serve_policy_mirror.rs` (the server binary's exit
//! and log lines; `security::a65_server_start` repeats the exits and the
//! writes, not the lines), `registry_trust.rs`,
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

use super::{
    ledger::{assert_unchanged, ledger},
    rsa_fixture::{b64, rsa},
};

/// The tenant of the keysets and sources.
const TENANT: &str = "ten_a";
/// The keyset of the uploads and of the `uploaded_jwks` source.
const KEYSET: &str = "ks_a";
/// The keys of the bootstrapped operator and of the tenant's `trust_admin`.
const FIRST_KEY: &str = "spki-sha256:a65-first";
const TRUST_KEY: &str = "spki-sha256:a65-trust";

/// The canonical texts the tests name.
pub(super) const ALL_ALLOWED: &str =
    "ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";
pub(super) const NO_P256: &str =
    "ed25519=allowed,p256=refused,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";
const P256_FLAGGED: &str =
    "ed25519=allowed,p256=flagged,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";

/// The fixed clock origin, in microseconds from the Unix epoch.
const T0: u64 = 1_790_000_000_000_000;

/// The bound of a start's mirror transaction (the server passes its
/// acquire timeout). Only the race waits, and only for the test's holder.
const BOUND: Duration = Duration::from_secs(30);

pub(super) fn at(micros: u64) -> SystemTime {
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

/// Each of the six keys alone in each of the four states is read as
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
        for state in ["allowed", "flagged", "refused", "blocked"] {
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
        ("p256=block", UnknownState),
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

/// An `RS256` [`rsa`] JWK `kid` whose odd modulus has exactly `bits` bits.
fn rsa_jwk(kid: &str, bits: usize) -> Value {
    rsa(kid, "RS256", bits)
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
        proof_bounds: object(json!({"max_lifetime_seconds": 600})),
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

/// Texts that are not a canonical policy: empty, a repeated key, the keys
/// out of order, an unknown state, another case, a trailing comma or line
/// feed.
const NOT_CANONICAL: [&str; 7] = [
    "",
    "ed25519=allowed,p256=refused,p256=refused,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed",
    "p256=refused,ed25519=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed",
    "ed25519=allowed,p256=warn,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed",
    "ed25519=allowed,P256=refused,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed",
    "ed25519=allowed,p256=refused,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed,",
    "ed25519=allowed,p256=refused,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed\n",
];

/// A text in canonical form that lacks first-release keys. The column's
/// `CHECK` names no key, so it admits it; the service reads it as no policy.
const MISSING_KEYS: &str = "p256=refused";

/// The canonical text with `p256` `blocked` (slice 4).
const STORED_BLOCKED: &str =
    "ed25519=allowed,p256=blocked,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";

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

/// A stored text that is not canonical, or lacks a first-release key, is
/// read as no policy (every one but the latter reachable only with the
/// column's `CHECK` dropped by hand, the database owner's DDL, in the setup
/// only), never as the default or as a setting: every start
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
    for text in NOT_CANONICAL.into_iter().chain([MISSING_KEYS]) {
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

/// A stored `blocked` row, with the column's `CHECK` in place, is read as
/// the policy it says: a start that configures the same writes nothing,
/// and every start that moves `p256` out of `blocked`, to `allowed`,
/// `flagged` or `refused`, is refused as an unacknowledged widening of
/// exactly `p256` and writes nothing, an acknowledgement of another
/// transition included. The acknowledgement the refusal prints applies it,
/// audited as `system`.
#[tokio::test]
async fn a65_neg_leaving_a_stored_blocked_policy_needs_the_acknowledgement() {
    let (mut db, pool, instance_id) = started(None).await;
    // The CHECK admits the text: this update must succeed.
    sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
        .bind(STORED_BLOCKED)
        .execute(&pool)
        .await
        .unwrap();
    let before = ledger(&pool).await;
    let same = start(&mut db, Some("p256=blocked"), None, 2, at(10))
        .await
        .served();
    assert_eq!(
        (same.algorithms_changed_from, same.acknowledgement),
        (None, Acknowledgement::NotSet)
    );
    let wrong = ack(INITIAL_EVENT, NO_P256, ALL_ALLOWED);
    for (seed, (algorithms, acknowledge)) in (3..).zip([
        (None, None),
        (Some("p256=flagged"), None),
        (Some("p256=refused"), None),
        (None, Some(wrong.as_str())),
    ]) {
        let (keys, _) = start(&mut db, algorithms, acknowledge, seed, at(seed))
            .await
            .not_acknowledged();
        assert_eq!(keys, [PolicyKey::P256], "{algorithms:?}");
    }
    assert_unchanged("a stored blocked policy", &before, &ledger(&pool).await);
    assert_eq!(stored(&pool).await, STORED_BLOCKED);

    let (_, printed) = start(&mut db, None, None, 7, at(20))
        .await
        .not_acknowledged();
    assert_eq!(printed, ack(INITIAL_EVENT, STORED_BLOCKED, ALL_ALLOWED));
    let outcome = start(&mut db, None, Some(&printed), 8, at(30))
        .await
        .served();
    assert_eq!(outcome.acknowledgement, Acknowledgement::Applied);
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
pub(super) const RECOVERY_SEED: [u8; 32] = [0x65; 32];
pub(super) const NEW_RECOVERY_SEED: [u8; 32] = [0x66; 32];

/// The DER `SubjectPublicKeyInfo` prefix of an Ed25519 key (RFC 8410); the
/// key's 32 bytes follow.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The DER `SubjectPublicKeyInfo` of the Ed25519 key of `seed`, a valid
/// point.
pub(super) fn ed25519_spki(seed: u8) -> Vec<u8> {
    let key = SigningKey::from_bytes(&[seed; 32]).verifying_key();
    [&ED25519_SPKI_PREFIX[..], &key.to_bytes()[..]].concat()
}

/// The DER `SubjectPublicKeyInfo` of the P-256 key of RFC 6979 A.2.5, in
/// its one accepted (uncompressed) form.
pub(super) fn p256_spki() -> Vec<u8> {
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
pub(super) async fn recoverable() -> (TestDb, PgPool, String) {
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
            constraint_versions: vec![json!({"version": 1, "dimensions": {}})],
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
pub(super) async fn challenge_algorithm(pool: &PgPool, id: &str) -> Option<String> {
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
pub(super) fn restoration_plan(instance_id: &str) -> JsonObject {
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
        "new_recovery_key_algorithm": "ed25519",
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
pub(super) mod wire {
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

    pub(in crate::security) struct Server {
        dir: PathBuf,
        path: PathBuf,
        shutdown: oneshot::Sender<()>,
        task: JoinHandle<()>,
    }

    impl Server {
        /// Serves a transport on `pool` with a clock fixed at `now`.
        pub(in crate::security) async fn start(pool: &PgPool, now: SystemTime) -> Self {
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
        pub(in crate::security) async fn exchange(&self, bytes: Vec<u8>) -> Vec<u8> {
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

        pub(in crate::security) async fn stop(self) {
            let _ = self.shutdown.send(());
            tokio::time::timeout(Duration::from_secs(30), self.task)
                .await
                .unwrap()
                .unwrap();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

// ---------------------------------------------------------------------------
// Slice 2: the refusals and the flagged-use events of the identity surfaces
//
// Slice 2 (#311) enforces the policy at every key entry and use
// (`docs/proposals/signature-algorithm-policy.md`, sections 4 and 5), and
// these tests cover its identity surfaces: a checker's create, rotation and
// re-enable (`admin::create_resource_server_checker`,
// `admin::update_resource_server_checker`), an operator enrollment and
// credential add at the request and at the approval (`admin::enroll_operator`,
// `admin::add_operator_credential`, `operation::approve_operation` and
// `approve_operation_with_flagged_event`), the restore and its preview
// (`registry::restore_operator`, `restore_operator_with_flagged_event`,
// `registry::preview_recovery_response`, and the deployment-local transport)
// and bootstrap (`registry::bootstrap_instance` with an `InstanceBootstrap`,
// and the transport). The policy is always set by a start
// ([`restart`], the startup mirror `mirror::sync_with_algorithms` as the
// runtime role): every move here is a narrowing (allowed to flagged or
// refused, flagged to refused), which needs no acknowledgement. Every
// refusal is checked against the checks the code orders before it (they
// keep their own errors), against the wire form where one exists
// (`admin_http::from_admin_write` and `from_approval`; the served routes are
// `security::a65_served`'s; the local socket's bytes for the restore, its
// preview and bootstrap), against `security::ledger` (no
// row and no audit event anywhere) and, for a write that draws IDs, against
// its generator (no ID taken). The flagged-use events are read with
// read-only SQL ([`logged_since`]).
//
// Not here: the WARN lines (`signature_algorithm.refused`,
// `signature_algorithm.flagged`). This package has no tracing subscriber
// to capture them (its manifest lists neither `tracing` nor
// `tracing-subscriber`); `service/tests/log_capture` and the service tests
// that use it (`operator_approval.rs`, `registry_bootstrap.rs`,
// `registry_recovery.rs`, `admin_workload.rs`) assert them.

use skyoauth_service::{
    admin::{AdminWriteError, Audited, Enrolled, OperatorKey, RoleBindingCreate},
    admin_http::{AdminHttpError, from_admin_write, from_approval},
    identity::canonical_public_identity,
    ids::{IdGenerator, IdKind},
    operation::{
        Applied, ApprovalEcho, ApprovalError, ApprovalIds, ApprovalScope, Clock, PendingOperation,
        PreparedApproval, approve_operation, approve_operation_with_flagged_event,
        prepare_approval, submit_widening_toggle,
    },
    persistence::registry::{
        AdminCredential, AuditActor, BootstrapError, BootstrapOutcome, InstanceBootstrap,
        RecoveryKeyAlgorithm, ResourceServerChecker, restore_operator_with_flagged_event,
    },
};

use super::ledger::audit_head;

/// The key of `adm_sec`, the second instance `security_admin`: the
/// approver of the gated writes ([`second_security_admin`]).
const SEC_KEY: &str = "spki-sha256:a65-sec";

/// The trust anchor reference of every credential enrolled here.
const ANCHOR: &str = "deployment/operator-ca";

/// The canonical text with only `ed25519` refused.
pub(super) const NO_ED25519: &str =
    "ed25519=refused,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";

/// The audit actions of a new use of a flagged key (section 4).
const CREDENTIAL_FLAGGED: &str = "admin_credential.use_flagged_algorithm";
const CHECKER_FLAGGED: &str = "resource_server_checker.use_flagged_algorithm";

/// Three more valid P-256 points (x, then y), besides the `Q` of
/// [`p256_spki`] (RFC 6979 A.2.5): the curve's base point `G` (SEC 2,
/// FIPS 186-4; the key of the private scalar 1), `-Q` and `-G` (the same x
/// and `p - y`), each checked on the curve outside this code.
const P256_G: [u8; 64] = [
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
];
const P256_MINUS_Q: [u8; 64] = [
    0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d, 0x68,
    0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2, 0x9f, 0xb6,
    0x86, 0xfc, 0x01, 0xee, 0xf7, 0x47, 0x43, 0x67, 0x5b, 0xe5, 0x16, 0x16, 0xa9, 0xd7, 0x43, 0x9b,
    0x0d, 0x0e, 0x4d, 0xf4, 0xd2, 0x81, 0x60, 0xae, 0x88, 0x5c, 0x3d, 0x6b, 0x2b, 0xb9, 0xdd, 0x66,
];
const P256_MINUS_G: [u8; 64] = [
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
    0xb0, 0x1c, 0xbd, 0x1c, 0x01, 0xe5, 0x80, 0x65, 0x71, 0x18, 0x14, 0xb5, 0x83, 0xf0, 0x61, 0xe9,
    0xd4, 0x31, 0xcc, 0xa9, 0x94, 0xce, 0xa1, 0x31, 0x34, 0x49, 0xbf, 0x97, 0xc8, 0x40, 0xae, 0x0a,
];

/// The DER `SubjectPublicKeyInfo` of the P-256 key at `point`, in the
/// accepted (uncompressed) form: [`p256_spki`]'s prefix, then the point.
fn p256_spki_of(point: &[u8; 64]) -> Vec<u8> {
    [&p256_spki()[..27], &point[..]].concat()
}

/// Bytes that are no `SubjectPublicKeyInfo` at all: [`p256_spki`] one
/// octet short, so a structural refusal of a P-256 key.
fn malformed_spki() -> Vec<u8> {
    let mut der = p256_spki();
    der.pop();
    der
}

/// `bytes` in lowercase hexadecimal, the local socket's form.
pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A start of the server with `algorithms` at `at(micros)` with the event
/// IDs of `seed`: a narrowing, applied with no acknowledgement; the row
/// then holds `expected`.
pub(super) async fn restart(
    db: &mut TestDb,
    pool: &PgPool,
    algorithms: &str,
    expected: &str,
    seed: u64,
    micros: u64,
) {
    let outcome = start(db, Some(algorithms), None, seed, at(micros))
        .await
        .served();
    assert_eq!(outcome.acknowledgement, Acknowledgement::NotSet);
    assert_eq!(stored(pool).await, expected);
}

/// A clock that stays at one time.
struct At(SystemTime);

impl Clock for At {
    fn now(&self) -> SystemTime {
        self.0
    }
}

/// The status and the code an admin HTTP route answers with for `err`.
fn on_the_wire(err: AdminHttpError) -> (u16, &'static str) {
    (err.status().as_u16(), err.code().as_str())
}

/// `result` is the error whose `Debug` is `expected`.
#[track_caller]
fn refused_as<T: std::fmt::Debug, E: std::fmt::Debug>(result: Result<T, E>, expected: &str) {
    match result {
        Ok(value) => panic!("expected {expected}, got Ok({value:?})"),
        Err(err) => assert_eq!(format!("{err:?}"), expected),
    }
}

/// `ids` (of `seed`) gave no ID of any kind an identity write draws: its
/// next one of each is a fresh generator's first.
#[track_caller]
fn no_id_taken(ids: &SequentialIds, seed: u64) {
    let fresh = SequentialIds::with_seed(seed);
    for kind in [
        IdKind::Checker,
        IdKind::AdminIdentity,
        IdKind::AdminCredential,
        IdKind::AdminRoleBinding,
        IdKind::AuditEvent,
        IdKind::AdministrativeOperation,
    ] {
        assert_eq!(
            ids.new_id(kind).unwrap(),
            fresh.new_id(kind).unwrap(),
            "{kind:?}"
        );
    }
}

/// The `n`th ID of `kind` of a fresh generator of `seed`.
fn nth_id(seed: u64, kind: IdKind, n: usize) -> String {
    let ids = SequentialIds::with_seed(seed);
    (0..n).map(|_| ids.new_id(kind).unwrap()).last().unwrap()
}

/// A checker create by the instance `security_admin` at `at(micros)`, in
/// a transaction committed either way (the write's savepoint rolls back on
/// a refusal).
async fn create_checker(
    pool: &PgPool,
    ids: &SequentialIds,
    micros: u64,
    server: &str,
    der: Vec<u8>,
    status: Status,
) -> Result<Audited<ResourceServerChecker>, AdminWriteError> {
    let mut transaction = pool.begin().await.unwrap();
    let result = admin::create_resource_server_checker(
        &mut transaction,
        &security_admin(ids, at(micros)),
        &CheckerCreate {
            resource_server_id: server.into(),
            public_key_der: der,
            status,
        },
    )
    .await;
    transaction.commit().await.unwrap();
    result
}

/// An update of the checker `id` at `revision` (a rotation when `key` is
/// set) by the instance `security_admin`, as [`create_checker`].
async fn update_checker(
    pool: &PgPool,
    ids: &SequentialIds,
    micros: u64,
    (id, revision): (&str, i64),
    key: Option<Vec<u8>>,
    status: Status,
) -> Result<Audited<ResourceServerChecker>, AdminWriteError> {
    let mut transaction = pool.begin().await.unwrap();
    let result = admin::update_resource_server_checker(
        &mut transaction,
        &security_admin(ids, at(micros)),
        id,
        revision,
        &CheckerChanges {
            public_key_der: key,
            status,
        },
    )
    .await;
    transaction.commit().await.unwrap();
    result
}

/// A disable of the checker `id` at `revision`, as [`create_checker`].
async fn disable_checker(
    pool: &PgPool,
    ids: &SequentialIds,
    micros: u64,
    (id, revision): (&str, i64),
) -> Result<Audited<ResourceServerChecker>, AdminWriteError> {
    let mut transaction = pool.begin().await.unwrap();
    let result = admin::disable_resource_server_checker(
        &mut transaction,
        &security_admin(ids, at(micros)),
        id,
        revision,
    )
    .await;
    transaction.commit().await.unwrap();
    result
}

/// An operator credential of the DER key `der` and [`ANCHOR`].
fn operator_key(der: Vec<u8>) -> OperatorKey {
    OperatorKey {
        public_key_der: der,
        trust_anchor_ref: ANCHOR.into(),
    }
}

/// An enrollment by `request`'s operator, in a transaction committed
/// either way.
async fn enroll(
    pool: &PgPool,
    request: &AdminRequest<'_>,
    key: &OperatorKey,
    acknowledge_widening: bool,
) -> Result<Gated<Enrolled>, AdminWriteError> {
    let mut transaction = pool.begin().await.unwrap();
    let result = admin::enroll_operator(&mut transaction, request, key, acknowledge_widening).await;
    transaction.commit().await.unwrap();
    result
}

/// A credential add (a rotation) of `admin_id`, acknowledged, as
/// [`enroll`].
async fn add_credential(
    pool: &PgPool,
    request: &AdminRequest<'_>,
    admin_id: &str,
    key: &OperatorKey,
) -> Result<Gated<Audited<AdminCredential>>, AdminWriteError> {
    let mut transaction = pool.begin().await.unwrap();
    let result =
        admin::add_operator_credential(&mut transaction, request, admin_id, key, true).await;
    transaction.commit().await.unwrap();
    result
}

/// The pending operation of a gated write that went pending.
#[track_caller]
fn pending<T: std::fmt::Debug>(result: Result<Gated<T>, AdminWriteError>) -> PendingOperation {
    match result {
        Ok(Gated::Pending(pending)) => pending,
        other => panic!("not pending: {other:?}"),
    }
}

/// The write of a gated write applied at once.
#[track_caller]
fn applied<T: std::fmt::Debug>(result: Result<Gated<T>, AdminWriteError>) -> T {
    match result {
        Ok(Gated::Applied(written)) => written,
        other => panic!("not applied: {other:?}"),
    }
}

/// `adm_sec`, a second instance `security_admin` ([`SEC_KEY`], `crd_sec`,
/// `rb_sec`), written with the bare registry writers.
async fn second_security_admin(pool: &PgPool) {
    registry::test_support::create_admin_identity(
        pool,
        &NewAdminIdentity {
            id: "adm_sec".into(),
            status: Status::Enabled,
            created_at: at(0),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_credential(
        pool,
        &NewAdminCredential {
            id: "crd_sec".into(),
            admin_id: "adm_sec".into(),
            public_identity: SEC_KEY.into(),
            trust_anchor_ref: ANCHOR.into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: "rb_sec".into(),
            admin_id: "adm_sec".into(),
            role: AdminRole::SecurityAdmin,
            tenant_id: None,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

/// Turns `widening_second_approver` on through the second-approver flow:
/// `adm_first` requests it at `at(micros)` and `adm_sec` approves it a
/// microsecond later (`single_actor_mode` stays off). A gated write then
/// goes pending.
async fn gate_on(pool: &PgPool, micros: u64) {
    let revision = registry::get_instance_security_policy(pool)
        .await
        .unwrap()
        .revision;
    let mut transaction = pool.begin().await.unwrap();
    let toggle = submit_widening_toggle(
        &mut transaction,
        &Submission {
            public_identity: FIRST_KEY,
            acknowledge_widening: true,
            operation_id: "op_gate",
            event_id: "evt_op_gate",
            now: at(micros),
        },
        revision,
        true,
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    let Gated::Pending(toggle) = toggle else {
        panic!("the toggle is not pending: {toggle:?}");
    };
    approve(pool, SEC_KEY, &toggle, micros + 1, None)
        .await
        .unwrap();
    let policy = registry::get_instance_security_policy(pool).await.unwrap();
    assert!(policy.widening_second_approver && !policy.single_actor_mode);
}

/// The approver's echo of `pending`.
fn echo(pending: &PendingOperation) -> ApprovalEcho {
    ApprovalEcho {
        request_digest: pending.request_digest,
        expected_revision: pending.expected_revision,
    }
}

/// Approves `prepared` by the operator of `key` with `echo` and `clock`,
/// in a transaction committed either way: through
/// `approve_operation_with_flagged_event` with the flagged-use event ID
/// `flagged`, or through `approve_operation` (`None`). The approval's IDs
/// are `appr_<op>`, `evt_appr_<op>` and `evt_write_<op>` (a refused
/// approval writes none of them).
async fn approve_prepared(
    pool: &PgPool,
    key: &str,
    prepared: &PreparedApproval,
    echo: &ApprovalEcho,
    clock: &At,
    flagged: Option<&str>,
) -> Result<Applied, ApprovalError> {
    let op = prepared.operation_id();
    let (approve_operation_id, approve_event_id, write_event_id) = (
        format!("appr_{op}"),
        format!("evt_appr_{op}"),
        format!("evt_write_{op}"),
    );
    let ids = ApprovalIds {
        approve_operation_id: &approve_operation_id,
        approve_event_id: &approve_event_id,
        write_event_id: &write_event_id,
    };
    let scope = ApprovalScope::Instance;
    let mut transaction = pool.begin().await.unwrap();
    let result = match flagged {
        Some(flagged) => {
            approve_operation_with_flagged_event(
                &mut transaction,
                key,
                scope,
                prepared,
                echo,
                &ids,
                flagged,
                clock,
            )
            .await
        }
        None => approve_operation(&mut transaction, key, scope, prepared, echo, &ids, clock).await,
    };
    transaction.commit().await.unwrap();
    result
}

/// The preparation (instance path, the default algorithms) of `op` by the
/// operator of `key` at `at(micros)`.
async fn prepare(
    pool: &PgPool,
    key: &str,
    op: &str,
    micros: u64,
) -> Result<PreparedApproval, ApprovalError> {
    prepare_approval(
        pool,
        key,
        ApprovalScope::Instance,
        op,
        DEFAULT_ALLOWED_ALGORITHMS,
        at(micros),
    )
    .await
}

/// Prepares and approves `pending` by the operator of `key` at
/// `at(micros)`, as [`approve_prepared`].
async fn approve(
    pool: &PgPool,
    key: &str,
    pending: &PendingOperation,
    micros: u64,
    flagged: Option<&str>,
) -> Result<Applied, ApprovalError> {
    let prepared = prepare(pool, key, &pending.id, micros).await?;
    approve_prepared(
        pool,
        key,
        &prepared,
        &echo(pending),
        &At(at(micros)),
        flagged,
    )
    .await
}

/// The operation `id`'s outcome and whether it is consumed. Read-only SQL.
pub(super) async fn operation_state(pool: &PgPool, id: &str) -> (String, bool) {
    sqlx::query_as(
        "SELECT outcome, consumed_at IS NOT NULL FROM administrative_operation WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// An audit event as these tests read it: ID, actor, action, object,
/// previous and new revision, tenant, outcome.
type Logged = (
    String,
    String,
    String,
    String,
    Option<i64>,
    Option<i64>,
    Option<String>,
    String,
);

/// The audit events after the sequence `after`, in chain order. Read-only
/// SQL.
async fn logged_since(pool: &PgPool, after: i64) -> Vec<Logged> {
    sqlx::query_as(
        "SELECT id, actor, action, object_id, previous_revision, new_revision, tenant_id, \
         outcome FROM audit_event WHERE sequence > $1 ORDER BY sequence",
    )
    .bind(after)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// [`logged_since`] `*head`, which then moves to the chain's head.
async fn since(pool: &PgPool, head: &mut i64) -> Vec<Logged> {
    let logged = logged_since(pool, *head).await;
    *head = audit_head(pool).await;
    logged
}

/// Every flagged-use event, of any entity, in chain order.
async fn flagged_uses(pool: &PgPool) -> Vec<Logged> {
    logged_since(pool, 0)
        .await
        .into_iter()
        .filter(|event| event.2.ends_with(".use_flagged_algorithm"))
        .collect()
}

fn actions(logged: &[Logged]) -> Vec<&str> {
    logged.iter().map(|event| event.2.as_str()).collect()
}

/// The flagged-use event `id` of `action` on `object` by the operator
/// `actor`: an instance event, no revisions, outcome `success` (section 4).
fn flagged_use(id: &str, action: &str, actor: &str, object: &str) -> Logged {
    (
        id.into(),
        AuditActor::Operator(actor.into()).canonical_json(),
        action.into(),
        object.into(),
        None,
        None,
        None,
        "success".into(),
    )
}

/// A checker create and rotation to a refused key are refused
/// (`AlgorithmRefused`, 400 `invalid_request`), enabled or disabled,
/// writing nothing and taking no ID; the checks the writers make first keep
/// their errors under the narrowed policy (`Unauthorized`, the key's own
/// `PublicKey`, the stored row's `NotFound` and `StaleRevision`). The stored
/// checker stays as it was, and its rotation to an allowed key applies.
#[tokio::test]
async fn a65_neg_a_checker_created_or_rotated_to_a_refused_key_is_refused_and_writes_nothing() {
    let (mut db, pool, _) = recoverable().await;
    let setup = SequentialIds::with_seed(6601);
    let server = resource_server(&pool, &setup).await;
    let (_, runtime) = db.runtime_pool(1).await;
    let checker = create_checker(
        &runtime,
        &setup,
        2,
        &server,
        ed25519_spki(0x71),
        Status::Enabled,
    )
    .await
    .unwrap()
    .row;
    let target = (checker.id.as_str(), checker.revision);
    restart(&mut db, &pool, "p256=refused", NO_P256, 2, 10).await;
    let before = ledger(&pool).await;
    let ids = SequentialIds::with_seed(6602);

    // First the authorization, the key's own checks and the stored row.
    let stranger = AdminRequest {
        public_identity: TRUST_KEY,
        ids: &ids,
        now: at(11),
    };
    let mut transaction = runtime.begin().await.unwrap();
    let new = CheckerCreate {
        resource_server_id: server.clone(),
        public_key_der: p256_spki(),
        status: Status::Enabled,
    };
    let rotation = CheckerChanges {
        public_key_der: Some(p256_spki()),
        status: Status::Enabled,
    };
    refused_as(
        admin::create_resource_server_checker(&mut transaction, &stranger, &new).await,
        "Unauthorized",
    );
    refused_as(
        admin::update_resource_server_checker(
            &mut transaction,
            &stranger,
            target.0,
            target.1,
            &rotation,
        )
        .await,
        "Unauthorized",
    );
    transaction.commit().await.unwrap();
    let enabled = Status::Enabled;
    refused_as(
        create_checker(&runtime, &ids, 11, &server, malformed_spki(), enabled).await,
        "PublicKey(Truncated)",
    );
    refused_as(
        update_checker(&runtime, &ids, 11, target, Some(malformed_spki()), enabled).await,
        "PublicKey(Truncated)",
    );
    refused_as(
        update_checker(
            &runtime,
            &ids,
            11,
            ("chk_missing", 1),
            Some(p256_spki()),
            enabled,
        )
        .await,
        "Registry(NotFound)",
    );
    let stale = (target.0, target.1 + 1);
    refused_as(
        update_checker(&runtime, &ids, 11, stale, Some(p256_spki()), enabled).await,
        "Registry(StaleRevision)",
    );

    // Then the policy: a create and a rotation, enabled or disabled.
    for status in [Status::Enabled, Status::Disabled] {
        let created = create_checker(&runtime, &ids, 12, &server, p256_spki(), status).await;
        let err = created.as_ref().unwrap_err();
        assert_eq!(on_the_wire(from_admin_write(err)), (400, "invalid_request"));
        refused_as(created, "AlgorithmRefused");
        let rotated = update_checker(&runtime, &ids, 12, target, Some(p256_spki()), status).await;
        let err = rotated.as_ref().unwrap_err();
        assert_eq!(on_the_wire(from_admin_write(err)), (400, "invalid_request"));
        refused_as(rotated, "AlgorithmRefused");
    }
    assert_unchanged("a refused checker key", &before, &ledger(&pool).await);
    no_id_taken(&ids, 6602);
    let stored = registry::get_resource_server_checker(&pool, target.0)
        .await
        .unwrap();
    assert_eq!(stored, checker);

    // The control: the same rotation to an allowed key applies.
    let control = SequentialIds::with_seed(6603);
    let rotated = update_checker(
        &runtime,
        &control,
        13,
        target,
        Some(ed25519_spki(0x72)),
        enabled,
    )
    .await
    .unwrap();
    assert_eq!(rotated.row.key_algorithm, KeyAlgorithm::Ed25519);
    assert_ne!(
        rotated.row.public_mtls_identity,
        checker.public_mtls_identity
    );
    db.drop([pool, runtime]).await;
}

/// A disabled checker whose stored key is on a refused algorithm is not
/// re-enabled: a status-only re-enable and one that presents the same key
/// again are each `AlgorithmRefused` (400 `invalid_request`), writing
/// nothing and taking no ID; a stale revision is still `StaleRevision`.
/// What is not a new use applies: a status-only update that keeps it
/// disabled, the status-only update and the disable of a checker of that
/// algorithm enabled before the narrowing (it keeps working, U2), and a
/// re-enable that rotates to an allowed key.
#[tokio::test]
async fn a65_neg_a_checker_re_enabled_under_a_narrowed_set_is_refused_and_writes_nothing() {
    let (mut db, pool, _) = recoverable().await;
    let setup = SequentialIds::with_seed(6611);
    let server = resource_server(&pool, &setup).await;
    let (_, runtime) = db.runtime_pool(1).await;
    let enabled = Status::Enabled;
    let off = create_checker(&runtime, &setup, 2, &server, p256_spki(), enabled)
        .await
        .unwrap()
        .row;
    let off = disable_checker(&runtime, &setup, 3, (&off.id, off.revision))
        .await
        .unwrap()
        .row;
    let on = create_checker(&runtime, &setup, 4, &server, p256_spki_of(&P256_G), enabled)
        .await
        .unwrap()
        .row;
    restart(&mut db, &pool, "p256=refused", NO_P256, 2, 10).await;
    let before = ledger(&pool).await;
    let ids = SequentialIds::with_seed(6612);
    let target = (off.id.as_str(), off.revision);
    refused_as(
        update_checker(&runtime, &ids, 11, (target.0, target.1 - 1), None, enabled).await,
        "Registry(StaleRevision)",
    );
    for key in [None, Some(p256_spki())] {
        let again = key.is_some();
        let result = update_checker(&runtime, &ids, 11, target, key, enabled).await;
        let err = result.as_ref().unwrap_err();
        assert_eq!(
            on_the_wire(from_admin_write(err)),
            (400, "invalid_request"),
            "{again}"
        );
        refused_as(result, "AlgorithmRefused");
    }
    assert_unchanged("a refused re-enable", &before, &ledger(&pool).await);
    no_id_taken(&ids, 6612);
    let stored = registry::get_resource_server_checker(&pool, &off.id)
        .await
        .unwrap();
    assert_eq!(stored, off);

    // Not a new use: these apply under the same policy.
    let control = SequentialIds::with_seed(6613);
    let kept = update_checker(&runtime, &control, 12, target, None, Status::Disabled)
        .await
        .unwrap()
        .row;
    assert_eq!(
        (kept.status, kept.key_algorithm),
        (Status::Disabled, KeyAlgorithm::P256)
    );
    let on = update_checker(&runtime, &control, 13, (&on.id, on.revision), None, enabled)
        .await
        .unwrap()
        .row;
    assert_eq!((on.status, on.key_algorithm), (enabled, KeyAlgorithm::P256));
    let on = disable_checker(&runtime, &control, 14, (&on.id, on.revision))
        .await
        .unwrap()
        .row;
    assert_eq!(on.status, Status::Disabled);
    let allowed = Some(ed25519_spki(0x73));
    let back = update_checker(
        &runtime,
        &control,
        15,
        (&kept.id, kept.revision),
        allowed,
        enabled,
    )
    .await
    .unwrap()
    .row;
    assert_eq!(
        (back.status, back.key_algorithm),
        (enabled, KeyAlgorithm::Ed25519)
    );
    db.drop([pool, runtime]).await;
}

/// The default policy refuses nothing: Ed25519 and P-256 checkers are
/// created, rotated each to the other, disabled and re-enabled, with no
/// flagged-use event. Then, with either identity algorithm refused, every
/// write that puts the other one to a new use still applies (a create,
/// enabled or disabled; a rotation away from the refused key; a re-enable
/// of a disabled checker of the other algorithm), and a checker of the
/// refused algorithm enabled before the narrowing keeps its status-only
/// update and its disable; nothing is flagged.
#[tokio::test]
async fn a65_pos_under_a_refused_key_every_other_checker_key_is_still_created_and_rotated() {
    // The defaults.
    let (mut db, pool, _) = recoverable().await;
    let ids = SequentialIds::with_seed(6621);
    let server = resource_server(&pool, &ids).await;
    let (_, runtime) = db.runtime_pool(1).await;
    let enabled = Status::Enabled;
    assert_eq!(stored(&pool).await, ALL_ALLOWED);
    for (micros, first, second) in [
        (2, ed25519_spki(0x74), p256_spki()),
        (10, p256_spki_of(&P256_G), ed25519_spki(0x75)),
    ] {
        let row = create_checker(&runtime, &ids, micros, &server, first, enabled)
            .await
            .unwrap()
            .row;
        let algorithm = row.key_algorithm;
        let row = update_checker(
            &runtime,
            &ids,
            micros + 1,
            (&row.id, row.revision),
            Some(second),
            enabled,
        )
        .await
        .unwrap()
        .row;
        assert_ne!(row.key_algorithm, algorithm);
        let row = disable_checker(&runtime, &ids, micros + 2, (&row.id, row.revision))
            .await
            .unwrap()
            .row;
        let row = update_checker(
            &runtime,
            &ids,
            micros + 3,
            (&row.id, row.revision),
            None,
            enabled,
        )
        .await
        .unwrap()
        .row;
        assert_eq!(row.status, enabled);
    }
    assert_eq!(flagged_uses(&pool).await, []);
    db.drop([pool, runtime]).await;

    // Either identity algorithm refused: the other one is still enrolled.
    for (algorithms, canonical, refused_key, refused, other) in [
        (
            "p256=refused",
            NO_P256,
            p256_spki(),
            KeyAlgorithm::P256,
            KeyAlgorithm::Ed25519,
        ),
        (
            "ed25519=refused",
            NO_ED25519,
            ed25519_spki(0x76),
            KeyAlgorithm::Ed25519,
            KeyAlgorithm::P256,
        ),
    ] {
        let other_key = |n: u8| match other {
            KeyAlgorithm::P256 if n == 0 => p256_spki(),
            KeyAlgorithm::P256 if n == 1 => p256_spki_of(&P256_G),
            KeyAlgorithm::P256 if n == 2 => p256_spki_of(&P256_MINUS_Q),
            KeyAlgorithm::P256 => p256_spki_of(&P256_MINUS_G),
            _ => ed25519_spki(0x80 + n),
        };
        let (mut db, pool, _) = recoverable().await;
        let ids = SequentialIds::with_seed(6622);
        let server = resource_server(&pool, &ids).await;
        let (_, runtime) = db.runtime_pool(1).await;
        let old = create_checker(&runtime, &ids, 2, &server, refused_key, enabled)
            .await
            .unwrap()
            .row;
        let away = create_checker(&runtime, &ids, 2, &server, other_key(9), enabled)
            .await
            .unwrap()
            .row;
        let away = update_checker(
            &runtime,
            &ids,
            3,
            (&away.id, away.revision),
            None,
            Status::Disabled,
        )
        .await
        .unwrap()
        .row;
        restart(&mut db, &pool, algorithms, canonical, 2, 10).await;
        for (n, status) in [(0, enabled), (1, Status::Disabled)] {
            let row = create_checker(&runtime, &ids, 11, &server, other_key(n), status)
                .await
                .unwrap()
                .row;
            assert_eq!(
                (row.key_algorithm, row.status),
                (other, status),
                "{algorithms}"
            );
        }
        // The old checker keeps working, and rotates away from its key.
        let old = update_checker(&runtime, &ids, 12, (&old.id, old.revision), None, enabled)
            .await
            .unwrap()
            .row;
        assert_eq!(old.key_algorithm, refused, "{algorithms}");
        let old = disable_checker(&runtime, &ids, 13, (&old.id, old.revision))
            .await
            .unwrap()
            .row;
        let old = update_checker(
            &runtime,
            &ids,
            14,
            (&old.id, old.revision),
            Some(other_key(2)),
            enabled,
        )
        .await
        .unwrap()
        .row;
        assert_eq!(
            (old.key_algorithm, old.status),
            (other, enabled),
            "{algorithms}"
        );
        let away = update_checker(&runtime, &ids, 15, (&away.id, away.revision), None, enabled)
            .await
            .unwrap()
            .row;
        assert_eq!(
            (away.key_algorithm, away.status),
            (other, enabled),
            "{algorithms}"
        );
        assert_eq!(flagged_uses(&pool).await, [], "{algorithms}");
        db.drop([pool, runtime]).await;
    }
}

/// An operator enrollment and a credential add whose key is on a refused
/// algorithm are refused at the request, `AlgorithmRefused` (400
/// `invalid_request`), applied at once (the gate off) or pending (on):
/// before any ID (none is taken), so no operation exists and nothing is
/// written. The request's earlier checks keep their errors: the
/// authorization, the gate's acknowledgement, the key's own check, the
/// trust anchor reference and the operator of a credential add. An
/// Ed25519 enrollment under the same policy goes pending.
#[tokio::test]
async fn a65_neg_an_operator_enrollment_or_credential_add_with_a_refused_key_is_refused_at_request()
{
    let (mut db, pool, _) = recoverable().await;
    second_security_admin(&pool).await;
    let (_, runtime) = db.runtime_pool(1).await;
    restart(&mut db, &pool, "p256=refused", NO_P256, 2, 10).await;
    let p256 = operator_key(p256_spki());
    for (gated, seed) in [(false, 6631), (true, 6632)] {
        if gated {
            gate_on(&pool, 20).await;
        }
        let ids = SequentialIds::with_seed(seed);
        let request = security_admin(&ids, at(30));
        let stranger = AdminRequest {
            public_identity: TRUST_KEY,
            ids: &ids,
            now: at(30),
        };
        let before = ledger(&pool).await;
        refused_as(
            enroll(&runtime, &stranger, &p256, true).await,
            "Unauthorized",
        );
        refused_as(
            enroll(&runtime, &request, &p256, false).await,
            "WideningNotAcknowledged",
        );
        refused_as(
            enroll(&runtime, &request, &operator_key(malformed_spki()), true).await,
            "PublicKey(Truncated)",
        );
        let unnamed = OperatorKey {
            public_key_der: p256_spki(),
            trust_anchor_ref: "operator ca".into(),
        };
        refused_as(
            enroll(&runtime, &request, &unnamed, true).await,
            "InvalidTrustAnchorRef",
        );
        refused_as(
            add_credential(&runtime, &request, "adm_missing", &p256).await,
            "Registry(NotFound)",
        );
        let enrolled = enroll(&runtime, &request, &p256, true).await;
        let err = enrolled.as_ref().unwrap_err();
        assert_eq!(
            on_the_wire(from_admin_write(err)),
            (400, "invalid_request"),
            "{gated}"
        );
        refused_as(enrolled, "AlgorithmRefused");
        let added = add_credential(&runtime, &request, "adm_first", &p256).await;
        let err = added.as_ref().unwrap_err();
        assert_eq!(
            on_the_wire(from_admin_write(err)),
            (400, "invalid_request"),
            "{gated}"
        );
        refused_as(added, "AlgorithmRefused");
        assert_unchanged("a refused operator key", &before, &ledger(&pool).await);
        no_id_taken(&ids, seed);
    }
    // The control: an Ed25519 key, under the same policy, goes pending.
    let ids = SequentialIds::with_seed(6633);
    let request = security_admin(&ids, at(31));
    pending(enroll(&runtime, &request, &operator_key(ed25519_spki(0x77)), true).await);
    db.drop([pool, runtime]).await;
}

/// The approval of a pending enrollment or credential add reads the policy
/// again: requested while P-256 was allowed and prepared then, approved
/// after a narrowing, each is `Operator(AlgorithmRefused)`, 409
/// `not_approvable`, through either approve entry point and after a fresh
/// preparation; nothing is written and the operation stays pending and
/// unconsumed. The approval's earlier checks keep their errors
/// (`SelfApproval`, `EchoMismatch`), and an Ed25519 enrollment requested
/// with them is approved.
#[tokio::test]
async fn a65_neg_an_operator_approval_after_a_narrowing_is_not_approvable_and_the_operation_stays_pending()
 {
    let (mut db, pool, _) = recoverable().await;
    second_security_admin(&pool).await;
    gate_on(&pool, 2).await;
    let (_, runtime) = db.runtime_pool(1).await;
    let ids = SequentialIds::with_seed(6641);
    let request = security_admin(&ids, at(5));
    let p256_enroll = pending(enroll(&runtime, &request, &operator_key(p256_spki()), true).await);
    let p256_key = operator_key(p256_spki_of(&P256_MINUS_Q));
    let p256_add = pending(add_credential(&runtime, &request, "adm_first", &p256_key).await);
    let ed_key = operator_key(ed25519_spki(0x78));
    let ed_enroll = pending(enroll(&runtime, &request, &ed_key, true).await);
    let mut prepared = Vec::new();
    for op in [&p256_enroll, &p256_add, &ed_enroll] {
        prepared.push(prepare(&runtime, SEC_KEY, &op.id, 6).await.unwrap());
    }
    restart(&mut db, &pool, "p256=refused", NO_P256, 3, 10).await;
    let before = ledger(&pool).await;

    let clock = At(at(11));
    refused_as(
        approve_prepared(
            &runtime,
            FIRST_KEY,
            &prepared[0],
            &echo(&p256_enroll),
            &clock,
            Some("evt_flag"),
        )
        .await,
        "SelfApproval",
    );
    let wrong = ApprovalEcho {
        expected_revision: p256_enroll.expected_revision + 1,
        ..echo(&p256_enroll)
    };
    refused_as(
        approve_prepared(
            &runtime,
            SEC_KEY,
            &prepared[0],
            &wrong,
            &clock,
            Some("evt_flag"),
        )
        .await,
        "EchoMismatch",
    );
    for (op, prepared) in [(&p256_enroll, &prepared[0]), (&p256_add, &prepared[1])] {
        for flagged in [Some("evt_flag"), None] {
            let approved =
                approve_prepared(&runtime, SEC_KEY, prepared, &echo(op), &clock, flagged).await;
            let err = approved.as_ref().unwrap_err();
            assert_eq!(on_the_wire(from_approval(err)), (409, "not_approvable"));
            refused_as(approved, "Operator(AlgorithmRefused)");
        }
        refused_as(
            approve(&runtime, SEC_KEY, op, 12, Some("evt_flag")).await,
            "Operator(AlgorithmRefused)",
        );
        assert_eq!(
            operation_state(&pool, &op.id).await,
            ("pending".into(), false)
        );
    }
    assert_unchanged("a refused approval", &before, &ledger(&pool).await);

    // The control: the Ed25519 enrollment is approved; the others stay
    // pending.
    let applied = approve_prepared(
        &runtime,
        SEC_KEY,
        &prepared[2],
        &echo(&ed_enroll),
        &At(at(13)),
        Some("evt_flag_ed"),
    )
    .await
    .unwrap();
    assert!(
        matches!(applied, Applied::OperatorEnrolled { .. }),
        "{applied:?}"
    );
    assert_eq!(
        operation_state(&pool, &ed_enroll.id).await,
        ("applied".into(), true)
    );
    for op in [&p256_enroll, &p256_add] {
        assert_eq!(
            operation_state(&pool, &op.id).await,
            ("pending".into(), false)
        );
    }
    db.drop([pool, runtime]).await;
}

/// Role bindings carry no key: with P-256 refused, a binding of an
/// operator whose one credential is a P-256 key (enrolled before the
/// narrowing) is created, disabled and re-enabled at once with the gate
/// off, and with it on its pending create and re-enable are approved, the
/// re-enable by that operator itself, a `security_admin` by then, whose
/// P-256 credential keeps working (U2). No refusal and no flagged-use
/// event.
#[tokio::test]
async fn a65_pos_role_binding_and_enable_operations_are_unaffected_by_a_refused_key() {
    let (mut db, pool, _) = recoverable().await;
    second_security_admin(&pool).await;
    let (_, runtime) = db.runtime_pool(1).await;
    let ids = SequentialIds::with_seed(6651);
    let key = operator_key(p256_spki());
    let enrolled = applied(enroll(&runtime, &security_admin(&ids, at(2)), &key, true).await);
    let target = enrolled.identity.row.id;
    restart(&mut db, &pool, "p256=refused", NO_P256, 2, 10).await;
    let mut head = audit_head(&pool).await;

    // The gate off: applied at once.
    let auditor = RoleBindingCreate {
        admin_id: target.clone(),
        role: AdminRole::Auditor,
        tenant_id: None,
    };
    let mut transaction = runtime.begin().await.unwrap();
    let binding = admin::create_role_binding(
        &mut transaction,
        &security_admin(&ids, at(11)),
        &auditor,
        true,
    )
    .await;
    let binding = applied(binding).row;
    let binding = admin::disable_role_binding(
        &mut transaction,
        &security_admin(&ids, at(12)),
        &binding.id,
        binding.revision,
    )
    .await
    .unwrap()
    .row;
    let binding = admin::enable_role_binding(
        &mut transaction,
        &security_admin(&ids, at(13)),
        &binding.id,
        binding.revision,
        true,
    )
    .await;
    let binding = applied(binding).row;
    transaction.commit().await.unwrap();
    assert_eq!(binding.status, Status::Enabled);
    assert_eq!(
        actions(&since(&pool, &mut head).await),
        [
            "admin_role_binding.create",
            "admin_role_binding.disable",
            "admin_role_binding.enable"
        ]
    );

    // The gate on: pending, then approved.
    gate_on(&pool, 20).await;
    let admin_role = RoleBindingCreate {
        admin_id: target.clone(),
        role: AdminRole::SecurityAdmin,
        tenant_id: None,
    };
    let mut transaction = runtime.begin().await.unwrap();
    let created = admin::create_role_binding(
        &mut transaction,
        &security_admin(&ids, at(21)),
        &admin_role,
        true,
    )
    .await;
    transaction.commit().await.unwrap();
    let created = pending(created);
    let applied_create = approve(&runtime, SEC_KEY, &created, 22, Some("evt_flag_create"))
        .await
        .unwrap();
    assert!(
        matches!(&applied_create, Applied::OperatorRoleBinding(row) if row.admin_id == target),
        "{applied_create:?}"
    );
    let mut transaction = runtime.begin().await.unwrap();
    let binding = admin::disable_role_binding(
        &mut transaction,
        &security_admin(&ids, at(23)),
        &binding.id,
        binding.revision,
    )
    .await
    .unwrap()
    .row;
    let enable = admin::enable_role_binding(
        &mut transaction,
        &security_admin(&ids, at(24)),
        &binding.id,
        binding.revision,
        true,
    )
    .await;
    transaction.commit().await.unwrap();
    let enable = pending(enable);
    let approver = canonical_public_identity(&p256_spki()).unwrap();
    let Applied::OperatorRoleBinding(enabled) =
        approve(&runtime, &approver, &enable, 25, Some("evt_flag_enable"))
            .await
            .unwrap()
    else {
        panic!("not a binding");
    };
    assert_eq!((enabled.id, enabled.status), (binding.id, Status::Enabled));
    for op in [&created, &enable] {
        assert_eq!(
            operation_state(&pool, &op.id).await,
            ("applied".into(), true)
        );
    }
    assert_eq!(flagged_uses(&pool).await, []);
    db.drop([pool, runtime]).await;
}

/// A challenge issued for a P-256 replacement while P-256 was allowed is
/// not restorable once a start refuses it: the preview, the restore and
/// the restore that names a flagged-use event ID are each
/// `NotRestorable(KeyAlgorithm)`, and over the deployment-local transport
/// `{"error":"not_restorable"}`; a bad signature is still
/// `NotRestorable(BadSignature)` (step 3 before step 5). The restore's
/// savepoint, its consume included, rolls back: the challenge stays
/// unconsumed and nothing is written. A challenge then issued for an
/// Ed25519 replacement restores.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a65_neg_a_restore_whose_key_is_refused_is_not_restorable_on_preview_and_restore_and_writes_nothing()
 {
    let (mut db, pool, instance_id) = recoverable().await;
    let (_, runtime) = db.runtime_pool(2).await;
    let mut transaction = runtime.begin().await.unwrap();
    let signature = issue_signed(&mut transaction, &instance_id, "op_1", &p256_spki()).await;
    transaction.commit().await.unwrap();
    assert_eq!(
        challenge_algorithm(&pool, "op_1").await.as_deref(),
        Some("p256")
    );
    restart(&mut db, &pool, "p256=refused", NO_P256, 2, 15).await;
    let response = SignedRecoveryResponse {
        operation_id: "op_1",
        signature: &signature,
    };
    let mut bad = signature.clone();
    bad[0] ^= 1;
    let forged = SignedRecoveryResponse {
        operation_id: "op_1",
        signature: &bad,
    };
    let before = ledger(&pool).await;
    let mut transaction = runtime.begin().await.unwrap();
    refused_as(
        registry::preview_recovery_response(&mut transaction, &forged, at(20)).await,
        "NotRestorable(BadSignature)",
    );
    refused_as(
        registry::restore_operator(&mut transaction, &forged, &restore_request()).await,
        "NotRestorable(BadSignature)",
    );
    not_restorable_key_algorithm(
        registry::preview_recovery_response(&mut transaction, &response, at(20)).await,
        "preview",
    );
    not_restorable_key_algorithm(
        registry::restore_operator(&mut transaction, &response, &restore_request()).await,
        "restore",
    );
    not_restorable_key_algorithm(
        restore_operator_with_flagged_event(
            &mut transaction,
            &response,
            &restore_request(),
            "aud_flagged",
        )
        .await,
        "restore with a flagged-use event ID",
    );
    let consumed: bool = sqlx::query_scalar(
        "SELECT consumed_at IS NOT NULL FROM administrative_operation WHERE id = 'op_1'",
    )
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert!(!consumed);
    transaction.commit().await.unwrap();
    assert_unchanged("a refused restore", &before, &ledger(&pool).await);
    #[cfg(unix)]
    {
        let server = wire::Server::start(&runtime, at(20)).await;
        for op in ["preview", "restore"] {
            let line = format!(
                "{{\"op\":\"{op}\",\"operation_id\":\"op_1\",\"signature\":\"{}\"}}\n",
                hex(&signature)
            );
            assert_eq!(
                server.exchange(line.into_bytes()).await,
                b"{\"error\":\"not_restorable\"}\n",
                "{op}"
            );
        }
        server.stop().await;
        assert_unchanged("a refused wire restore", &before, &ledger(&pool).await);
    }
    assert_eq!(
        operation_state(&pool, "op_1").await,
        ("issued".into(), false)
    );

    // The control: an Ed25519 replacement, issued under the same policy,
    // restores.
    let mut transaction = runtime.begin().await.unwrap();
    let good = issue_signed(&mut transaction, &instance_id, "op_2", &ed25519_spki(0x79)).await;
    transaction.commit().await.unwrap();
    let mut transaction = runtime.begin().await.unwrap();
    let restored = registry::restore_operator(
        &mut transaction,
        &SignedRecoveryResponse {
            operation_id: "op_2",
            signature: &good,
        },
        &restore_request(),
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    assert_eq!(restored.flagged_audit_event, None);
    assert_eq!(credential_algorithm(&pool, "crd_new").await, "ed25519");
    db.drop([pool, runtime]).await;
}

/// The bootstrap of `instance_id` by `adm_first` (`crd_first`, `rb_first`)
/// with the credential key `der` and the recovery key `recovery`, at
/// `at(1)`.
fn instance_bootstrap<'a>(
    instance_id: &'a str,
    der: &'a [u8],
    recovery: &'a [u8],
) -> InstanceBootstrap<'a> {
    InstanceBootstrap {
        instance_id,
        admin_id: "adm_first",
        credential_id: "crd_first",
        credential_public_key_der: der,
        trust_anchor_ref: ANCHOR,
        binding_id: "rb_first",
        recovery_key_algorithm: RecoveryKeyAlgorithm::Ed25519,
        recovery_public_key: recovery,
        audit_event_id: "aud_bootstrap",
        now: at(1),
    }
}

/// `request` in a transaction of its own, committed on `Ok` and rolled
/// back on `Err` (bootstrap's contract).
async fn bootstrap(
    pool: &PgPool,
    request: &InstanceBootstrap<'_>,
) -> Result<BootstrapOutcome, BootstrapError> {
    let mut transaction = pool.begin().await.unwrap();
    let result = bootstrap_instance(&mut transaction, request).await;
    if result.is_ok() {
        transaction.commit().await.unwrap();
    } else {
        transaction.rollback().await.unwrap();
    }
    result
}

/// Bootstrap with a credential key the mirrored policy refuses is
/// `AlgorithmRefused`, and over the deployment-local transport
/// `{"error":"invalid_request"}`, writing nothing, bootstrap still open:
/// after the input's own checks (a malformed key is the input's encode
/// error) and after the policy row's (another instance ID is
/// `InstanceIdMismatch`). An Ed25519 key then bootstraps under the same
/// policy, and once closed a P-256 bootstrap is `AlreadyClosed` (closure
/// first). The WARN `signature_algorithm.refused` is not asserted here
/// (see the section's notes).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a65_neg_a_bootstrap_with_a_refused_key_is_an_invalid_request() {
    let (mut db, pool, instance_id) = narrowed().await;
    let (_, runtime) = db.runtime_pool(2).await;
    let recovery = SigningKey::from_bytes(&RECOVERY_SEED)
        .verifying_key()
        .to_bytes();
    let p256 = p256_spki();
    let other_instance = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
    assert_ne!(instance_id, other_instance);
    let before = ledger(&pool).await;
    let malformed = malformed_spki();
    let result = bootstrap(
        &runtime,
        &instance_bootstrap(&instance_id, &malformed, &recovery),
    )
    .await;
    assert!(
        matches!(result, Err(BootstrapError::Store(RegistryError::Other(_)))),
        "{result:?}"
    );
    refused_as(
        bootstrap(
            &runtime,
            &instance_bootstrap(other_instance, &p256, &recovery),
        )
        .await,
        "InstanceIdMismatch",
    );
    refused_as(
        bootstrap(
            &runtime,
            &instance_bootstrap(&instance_id, &p256, &recovery),
        )
        .await,
        "AlgorithmRefused",
    );
    assert_unchanged("a refused bootstrap", &before, &ledger(&pool).await);
    #[cfg(unix)]
    {
        let server = wire::Server::start(&runtime, at(20)).await;
        let line = format!(
            "{{\"op\":\"bootstrap\",\"instance_id\":\"{instance_id}\",\"credential_spki\":\"{}\",\
             \"trust_anchor_ref\":\"{ANCHOR}\",\"recovery_key_algorithm\":\"ed25519\",\
             \"recovery_public_key\":\"{}\"}}\n",
            hex(&p256),
            hex(&recovery)
        );
        assert_eq!(
            server.exchange(line.into_bytes()).await,
            b"{\"error\":\"invalid_request\"}\n"
        );
        server.stop().await;
        assert_unchanged("a refused wire bootstrap", &before, &ledger(&pool).await);
    }

    // The control: an Ed25519 key bootstraps; then closure comes first.
    let ed25519 = ed25519_spki(0x7a);
    let outcome = bootstrap(
        &runtime,
        &instance_bootstrap(&instance_id, &ed25519, &recovery),
    )
    .await
    .unwrap();
    assert_eq!(outcome.credential_id, "crd_first");
    assert_eq!(credential_algorithm(&pool, "crd_first").await, "ed25519");
    refused_as(
        bootstrap(
            &runtime,
            &instance_bootstrap(&instance_id, &p256, &recovery),
        )
        .await,
        "AlreadyClosed",
    );
    db.drop([pool, runtime]).await;
}

/// The local socket's restore of the P-256 challenge `op_1`, issued under
/// the default policy, after a start with `algorithms` (`None`: none):
/// the preview's and the restore's reply lines and the events the restore
/// wrote.
#[cfg(unix)]
async fn wire_restore(algorithms: Option<&str>) -> (Vec<u8>, Vec<u8>, Vec<Logged>) {
    let (mut db, pool, instance_id) = recoverable().await;
    let (_, runtime) = db.runtime_pool(2).await;
    let mut transaction = runtime.begin().await.unwrap();
    let signature = issue_signed(&mut transaction, &instance_id, "op_1", &p256_spki()).await;
    transaction.commit().await.unwrap();
    if let Some(algorithms) = algorithms {
        restart(&mut db, &pool, algorithms, P256_FLAGGED, 2, 15).await;
    }
    let head = audit_head(&pool).await;
    let server = wire::Server::start(&runtime, at(20)).await;
    let mut replies = Vec::new();
    for op in ["preview", "restore"] {
        let line = format!(
            "{{\"op\":\"{op}\",\"operation_id\":\"op_1\",\"signature\":\"{}\"}}\n",
            hex(&signature)
        );
        replies.push(server.exchange(line.into_bytes()).await);
    }
    server.stop().await;
    let logged = logged_since(&pool, head).await;
    db.drop([pool, runtime]).await;
    let restore = replies.pop().unwrap();
    (replies.pop().unwrap(), restore, logged)
}

/// With P-256 flagged, each write that puts a P-256 key to a new use
/// applies with exactly one more event, `<entity>.use_flagged_algorithm`,
/// last, by the write's actor, on the object that now uses the key,
/// outcome `success`, no revisions: a checker create, a rotation to the
/// key and a re-enable (each with the request generator's next ID), but no
/// status-only update, rotation to the same key or disable; an enrollment
/// and a credential add applied at once; an approved enrollment (after the
/// write's two events, before the consume, with the ID the approval
/// names); a restore over the local socket (after its two events, the
/// transport's third ID). A pending request and an Ed25519 key write none.
/// The bodies are unchanged: each write returns its own event, and the
/// socket's preview and restore lines are byte for byte those of the same
/// restore with every key allowed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a65_pos_a_flagged_key_writes_one_use_event_only_when_the_write_applies() {
    let (mut db, pool, _) = recoverable().await;
    second_security_admin(&pool).await;
    let setup = SequentialIds::with_seed(6661);
    let server = resource_server(&pool, &setup).await;
    let (_, runtime) = db.runtime_pool(1).await;
    restart(&mut db, &pool, "p256=flagged", P256_FLAGGED, 2, 10).await;
    let mut head = audit_head(&pool).await;
    let seed = 6662;
    let ids = SequentialIds::with_seed(seed);
    // The audit event IDs `ids` gives, in step.
    let audit = SequentialIds::with_seed(seed);
    let next = || audit.new_id(IdKind::AuditEvent).unwrap();
    let enabled = Status::Enabled;
    let by_first =
        |id: &str, action: &str, object: &str| flagged_use(id, action, "adm_first", object);

    // Checkers.
    let created = create_checker(&runtime, &ids, 11, &server, p256_spki(), enabled)
        .await
        .unwrap();
    let logged = since(&pool, &mut head).await;
    assert_eq!(
        actions(&logged),
        ["resource_server_checker.create", CHECKER_FLAGGED]
    );
    let (own, flagged) = (next(), next());
    assert_eq!(
        (created.event.id, created.event.action),
        (own, "resource_server_checker.create".to_owned())
    );
    assert_eq!(
        logged[1],
        by_first(&flagged, CHECKER_FLAGGED, &created.row.id)
    );
    let ed = create_checker(&runtime, &ids, 12, &server, ed25519_spki(0x7b), enabled)
        .await
        .unwrap();
    next();
    assert_eq!(
        actions(&since(&pool, &mut head).await),
        ["resource_server_checker.create"]
    );
    let g = p256_spki_of(&P256_G);
    let mut row = ed.row;
    for (micros, key, status, new_use) in [
        (13, Some(g.clone()), enabled, true),
        (14, None, enabled, false),
        (15, Some(g.clone()), enabled, false),
        (16, None, Status::Disabled, false),
        (17, None, enabled, true),
    ] {
        let written = update_checker(&runtime, &ids, micros, (&row.id, row.revision), key, status)
            .await
            .unwrap();
        let logged = since(&pool, &mut head).await;
        assert_eq!(written.event.id, next(), "{micros}");
        assert_eq!(logged[0].0, written.event.id, "{micros}");
        assert_ne!(written.event.action, CHECKER_FLAGGED, "{micros}");
        if new_use {
            assert_eq!(logged.len(), 2, "{micros}");
            assert_eq!(
                logged[1],
                by_first(&next(), CHECKER_FLAGGED, &row.id),
                "{micros}"
            );
        } else {
            assert_eq!(logged.len(), 1, "{micros}: {logged:?}");
        }
        row = written.row;
    }
    assert_eq!(row.key_algorithm, KeyAlgorithm::P256);

    // Operators, the gate off: applied at once.
    let enrolled = applied(
        enroll(
            &runtime,
            &security_admin(&ids, at(20)),
            &operator_key(p256_spki()),
            true,
        )
        .await,
    );
    let logged = since(&pool, &mut head).await;
    assert_eq!(
        actions(&logged),
        [
            "admin_identity.create",
            "admin_credential.create",
            CREDENTIAL_FLAGGED
        ]
    );
    assert_eq!(enrolled.identity.event.id, next());
    assert_eq!(enrolled.credential.event.id, next());
    assert_eq!(enrolled.credential.event.action, "admin_credential.create");
    let credential = enrolled.credential.row.id;
    assert_eq!(
        logged[2],
        by_first(&next(), CREDENTIAL_FLAGGED, &credential)
    );
    let added = applied(
        add_credential(
            &runtime,
            &security_admin(&ids, at(21)),
            &enrolled.identity.row.id,
            &operator_key(p256_spki_of(&P256_MINUS_Q)),
        )
        .await,
    );
    let logged = since(&pool, &mut head).await;
    assert_eq!(
        actions(&logged),
        ["admin_credential.create", CREDENTIAL_FLAGGED]
    );
    assert_eq!(added.event.id, next());
    assert_eq!(
        logged[1],
        by_first(&next(), CREDENTIAL_FLAGGED, &added.row.id)
    );
    applied(
        enroll(
            &runtime,
            &security_admin(&ids, at(22)),
            &operator_key(ed25519_spki(0x7c)),
            true,
        )
        .await,
    );
    assert_eq!(
        actions(&since(&pool, &mut head).await),
        ["admin_identity.create", "admin_credential.create"]
    );

    // The gate on: nothing at the request, the event at the approval.
    gate_on(&pool, 30).await;
    head = audit_head(&pool).await;
    let request = security_admin(&ids, at(31));
    let op = pending(
        enroll(
            &runtime,
            &request,
            &operator_key(p256_spki_of(&P256_G)),
            true,
        )
        .await,
    );
    assert_eq!(
        actions(&since(&pool, &mut head).await),
        ["administrative_operation.create"]
    );
    let Applied::OperatorEnrolled { credential, .. } =
        approve(&runtime, SEC_KEY, &op, 32, Some("evt_flag_op"))
            .await
            .unwrap()
    else {
        panic!("not an enrollment");
    };
    let logged = since(&pool, &mut head).await;
    assert_eq!(
        actions(&logged),
        [
            "administrative_operation.approve",
            "admin_identity.create",
            "admin_credential.create",
            CREDENTIAL_FLAGGED
        ]
    );
    assert_eq!(
        logged[3],
        by_first("evt_flag_op", CREDENTIAL_FLAGGED, &credential.id)
    );
    assert_eq!(
        operation_state(&pool, &op.id).await,
        ("applied".into(), true)
    );
    assert_eq!(flagged_uses(&pool).await.len(), 6);
    db.drop([pool, runtime]).await;

    // A restore over the local socket: the same lines as with every key
    // allowed, and the one event more.
    #[cfg(unix)]
    {
        let (preview, restore, allowed) = wire_restore(None).await;
        let (flagged_preview, flagged_restore, flagged) = wire_restore(Some("p256=flagged")).await;
        assert_eq!(flagged_preview, preview);
        assert_eq!(flagged_restore, restore);
        assert!(
            restore.starts_with(b"{\"admin_id\":\"adm_new\""),
            "{restore:?}"
        );
        assert_eq!(
            actions(&allowed),
            ["admin_identity.restore", "recovery_state.rotate_key"]
        );
        assert_eq!(
            actions(&flagged),
            [
                "admin_identity.restore",
                "recovery_state.rotate_key",
                CREDENTIAL_FLAGGED
            ]
        );
        assert_eq!(
            flagged[2],
            flagged_use(
                &nth_id(65, IdKind::AuditEvent, 3),
                CREDENTIAL_FLAGGED,
                "recovery_key:1",
                "crd_new"
            )
        );
    }
}

/// No flagged-use event without an applied write that puts the flagged key
/// to a new use: bootstrap with a flagged P-256 key writes its one event
/// only (`recovery_state.create`); with the gate on, a pending enrollment
/// and a pending credential add write their `administrative_operation.create`
/// only, and an issue for a flagged replacement its own event only; a write
/// the policy accepted but that is refused after (a checker whose key
/// another checker has, `AlreadyExists`; an approval at its operation's
/// expiry, `Expired` after the write in its savepoint) and, once a start
/// refuses P-256, a refused approval and a refused checker create, write
/// nothing. The one flagged-use event is that of the one checker created.
#[tokio::test]
async fn a65_neg_no_flagged_use_event_on_a_pending_a_refused_or_a_bootstrap_write() {
    // Bootstrap on a row whose first start flagged P-256.
    let (db, pool, instance_id) = started(Some("p256=flagged")).await;
    assert_eq!(stored(&pool).await, P256_FLAGGED);
    let head = audit_head(&pool).await;
    let recovery = SigningKey::from_bytes(&RECOVERY_SEED)
        .verifying_key()
        .to_bytes();
    let p256 = p256_spki();
    bootstrap(&pool, &instance_bootstrap(&instance_id, &p256, &recovery))
        .await
        .unwrap();
    assert_eq!(
        actions(&logged_since(&pool, head).await),
        ["recovery_state.create"]
    );
    assert_eq!(credential_algorithm(&pool, "crd_first").await, "p256");
    db.drop([pool]).await;

    let (mut db, pool, instance_id) = recoverable().await;
    second_security_admin(&pool).await;
    let setup = SequentialIds::with_seed(6671);
    let server = resource_server(&pool, &setup).await;
    let (_, runtime) = db.runtime_pool(1).await;
    restart(&mut db, &pool, "p256=flagged", P256_FLAGGED, 2, 10).await;
    let checker = create_checker(&runtime, &setup, 11, &server, p256_spki(), Status::Enabled)
        .await
        .unwrap();
    let flagged = flagged_uses(&pool).await;
    assert_eq!(actions(&flagged), [CHECKER_FLAGGED]);
    assert_eq!(flagged[0].3, checker.row.id);
    gate_on(&pool, 12).await;
    let mut head = audit_head(&pool).await;

    // Pending: the operation's event only.
    let ids = SequentialIds::with_seed(6672);
    let request = security_admin(&ids, at(13));
    let enrollment = pending(enroll(&runtime, &request, &operator_key(p256_spki()), true).await);
    assert_eq!(
        actions(&since(&pool, &mut head).await),
        ["administrative_operation.create"]
    );
    let key = operator_key(p256_spki_of(&P256_G));
    let rotation = pending(add_credential(&runtime, &request, "adm_first", &key).await);
    assert_eq!(
        actions(&since(&pool, &mut head).await),
        ["administrative_operation.create"]
    );
    // An issue: its own event only.
    let mut transaction = runtime.begin().await.unwrap();
    issue_signed(
        &mut transaction,
        &instance_id,
        "op_issue",
        &p256_spki_of(&P256_MINUS_Q),
    )
    .await;
    transaction.commit().await.unwrap();
    let logged = since(&pool, &mut head).await;
    assert_eq!(logged.len(), 1, "{logged:?}");
    assert!(
        !logged[0].2.ends_with(".use_flagged_algorithm"),
        "{logged:?}"
    );

    // Accepted by the policy, refused after: nothing.
    let before = ledger(&pool).await;
    let taken = create_checker(&runtime, &ids, 14, &server, p256_spki(), Status::Enabled).await;
    assert!(
        matches!(
            taken,
            Err(AdminWriteError::Registry(
                RegistryError::AlreadyExists { .. }
            ))
        ),
        "{taken:?}"
    );
    let prepared = prepare(&runtime, SEC_KEY, &enrollment.id, 14)
        .await
        .unwrap();
    let late = At(enrollment.expires_at);
    refused_as(
        approve_prepared(
            &runtime,
            SEC_KEY,
            &prepared,
            &echo(&enrollment),
            &late,
            Some("evt_flag_late"),
        )
        .await,
        "NotApprovable(Expired)",
    );
    assert_unchanged(
        "a write refused after the policy",
        &before,
        &ledger(&pool).await,
    );

    // Refused by the policy: nothing.
    restart(&mut db, &pool, "p256=refused", NO_P256, 3, 15).await;
    let before = ledger(&pool).await;
    refused_as(
        approve(&runtime, SEC_KEY, &rotation, 16, Some("evt_flag_refused")).await,
        "Operator(AlgorithmRefused)",
    );
    refused_as(
        create_checker(
            &runtime,
            &ids,
            16,
            &server,
            p256_spki_of(&P256_G),
            Status::Enabled,
        )
        .await,
        "AlgorithmRefused",
    );
    assert_unchanged("a refused write", &before, &ledger(&pool).await);
    for op in [&enrollment, &rotation] {
        assert_eq!(
            operation_state(&pool, &op.id).await,
            ("pending".into(), false)
        );
    }
    assert_eq!(flagged_uses(&pool).await, flagged);
    db.drop([pool, runtime]).await;
}

// --- keyset, trust source and policy-unavailable refusals (slice 2) ---
//
// Slice 2's enforcement at the keyset version and trust source entries
// (`docs/proposals/signature-algorithm-policy.md`, sections 2 and 5): a key
// or a name the row's policy refuses, at a direct write (400
// `invalid_request`) and at the approval of a plan requested before a
// narrowing (409 `not_approvable`, the operation left pending), and a
// stored policy the service cannot read (`PolicyUnavailable`, 503
// `auth_unavailable` with `Retry-After`). Every refusal is checked against
// the ledger: nothing written. The policy is set only by a start's mirror
// (`start`, `mirror::sync_with_algorithms` as the runtime role), and the
// HTTP answer is the admin API's own mapping (`admin_http::from_*`); no
// route is served. A version on another
// keyset's path (404) is the route's, covered by
// `service/tests/admin_http_keysets.rs`, and not repeated here.

/// The key of `adm_sec`, the second instance `security_admin` of
/// [`ks_gated`]: the approver of every operation there.
const KS_SEC_KEY: &str = "spki-sha256:a65-sec";

/// The admin API's bodies the refusals below answer with.
const KS_INVALID_REQUEST: &str = r#"{"error":"invalid_request"}"#;
const KS_NOT_APPROVABLE: &str = r#"{"error":"not_approvable"}"#;
const KS_AUTH_UNAVAILABLE: &str = r#"{"error":"auth_unavailable"}"#;

/// A P-256 JWK `kid`: key A (RFC 7517 appendix A.1) or, with `key_b`, key
/// B (the RFC 6979 A.2.5 point of [`p256_spki`]); with `alg`, `ES256`,
/// without, no `alg` member.
fn ks_p256(kid: &str, key_b: bool, alg: bool) -> Value {
    let (x, y) = if key_b {
        let spki = p256_spki();
        (b64(&spki[27..59]), b64(&spki[59..91]))
    } else {
        (
            "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4".to_owned(),
            "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM".to_owned(),
        )
    };
    let mut jwk = json!({"kty": "EC", "kid": kid, "crv": "P-256", "x": x, "y": y});
    if alg {
        jwk["alg"] = json!("ES256");
    }
    jwk
}

/// [`rsa_jwk`] with the modulus filled with `fill` instead: a key of the
/// same size that is not the same key.
fn ks_rsa(kid: &str, bits: usize, fill: u8) -> Value {
    let mut n = vec![fill; bits.div_ceil(8)];
    n[0] = 1 << ((bits - 1) % 8);
    *n.last_mut().unwrap() |= 1;
    json!({"kty": "RSA", "kid": kid, "alg": "RS256", "n": b64(&n), "e": "AQAB"})
}

/// The approval's clock, fixed by the test.
struct KsClock(SystemTime);

impl skyoauth_service::operation::Clock for KsClock {
    fn now(&self) -> SystemTime {
        self.0
    }
}

/// What the admin API answers for a refusal: status, body and
/// `Retry-After`.
fn ks_http(err: skyoauth_service::admin_http::AdminHttpError) -> (u16, String, Option<u32>) {
    (err.status().as_u16(), err.body(), err.retry_after())
}

/// 400 `invalid_request`, no `Retry-After`.
fn ks_invalid_request() -> (u16, String, Option<u32>) {
    (400, KS_INVALID_REQUEST.into(), None)
}

/// 409 `not_approvable`, no `Retry-After`.
fn ks_not_approvable() -> (u16, String, Option<u32>) {
    (409, KS_NOT_APPROVABLE.into(), None)
}

/// 503 `auth_unavailable` with `Retry-After: 1`.
fn ks_auth_unavailable() -> (u16, String, Option<u32>) {
    (503, KS_AUTH_UNAVAILABLE.into(), Some(1))
}

/// The written row of a gated write applied at once.
#[track_caller]
fn ks_applied<T: std::fmt::Debug, E: std::fmt::Debug>(outcome: Result<Gated<T>, E>) -> T {
    match outcome {
        Ok(Gated::Applied(row)) => row,
        other => panic!("expected the write applied, got {other:?}"),
    }
}

/// The operation of a gated write that went pending.
#[track_caller]
fn ks_pending_op<T: std::fmt::Debug, E: std::fmt::Debug>(
    outcome: Result<Gated<T>, E>,
) -> skyoauth_service::operation::PendingOperation {
    match outcome {
        Ok(Gated::Pending(pending)) => pending,
        other => panic!("expected a pending operation, got {other:?}"),
    }
}

/// The index and the rule of a key refusal inside
/// [`KeysetWriteError::Upload`].
#[track_caller]
fn ks_key_refusal(err: &KeysetWriteError) -> (usize, JwkError) {
    match err {
        KeysetWriteError::Upload(JwkSetError::Key { index, error }) => (*index, *error),
        other => panic!("expected a key refusal, got {other:?}"),
    }
}

/// The echo of `pending`, as its request stored it.
fn ks_echo(
    pending: &skyoauth_service::operation::PendingOperation,
) -> skyoauth_service::operation::ApprovalEcho {
    skyoauth_service::operation::ApprovalEcho {
        request_digest: pending.request_digest,
        expected_revision: pending.expected_revision,
    }
}

/// Prepares (one microsecond before `now`) and approves the operation `op`
/// on `scope` by `adm_sec` with `echo`, the clock at `now`, and commits
/// whatever the outcome, so a refusal also shows that the approval's
/// savepoint left nothing behind.
async fn ks_approve(
    pool: &PgPool,
    scope: skyoauth_service::operation::ApprovalScope<'_>,
    op: &str,
    echo: &skyoauth_service::operation::ApprovalEcho,
    now: SystemTime,
) -> Result<skyoauth_service::operation::Applied, skyoauth_service::operation::ApprovalError> {
    use skyoauth_service::operation::{ApprovalIds, approve_operation, prepare_approval};
    let prepared = prepare_approval(
        pool,
        KS_SEC_KEY,
        scope,
        op,
        DEFAULT_ALLOWED_ALGORITHMS,
        now - Duration::from_micros(1),
    )
    .await?;
    let (approve_operation_id, approve_event_id, write_event_id) = (
        format!("appr_{op}"),
        format!("evt_appr_{op}"),
        format!("evt_write_{op}"),
    );
    let mut transaction = pool.begin().await.unwrap();
    let outcome = approve_operation(
        &mut transaction,
        KS_SEC_KEY,
        scope,
        &prepared,
        echo,
        &ApprovalIds {
            approve_operation_id: &approve_operation_id,
            approve_event_id: &approve_event_id,
            write_event_id: &write_event_id,
        },
        &KsClock(now),
    )
    .await;
    transaction.commit().await.unwrap();
    outcome
}

/// Whether the operation `op` is still pending: neither consumed nor
/// revoked. Read-only SQL.
async fn ks_still_pending(pool: &PgPool, op: &str) -> bool {
    sqlx::query_scalar(
        "SELECT consumed_at IS NULL AND revoked_at IS NULL \
         FROM administrative_operation WHERE id = $1",
    )
    .bind(op)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// [`instance`] with `algorithms`, then `adm_sec` ([`KS_SEC_KEY`]), a second
/// instance `security_admin`, and `widening_second_approver` turned on
/// through the flow (`adm_first` requests the toggle, `adm_sec` approves
/// it): every keyset and source request of `adm_trust` then goes pending,
/// and `adm_sec` approves it.
async fn ks_gated(algorithms: Option<&str>) -> (TestDb, PgPool) {
    use skyoauth_service::operation::{ApprovalScope, submit_widening_toggle};
    let (db, pool) = instance(algorithms).await;
    registry::test_support::create_admin_identity(
        &pool,
        &NewAdminIdentity {
            id: "adm_sec".into(),
            status: Status::Enabled,
            created_at: at(0),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_credential(
        &pool,
        &NewAdminCredential {
            id: "crd_sec".into(),
            admin_id: "adm_sec".into(),
            public_identity: KS_SEC_KEY.into(),
            trust_anchor_ref: "deployment/operator-ca".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_role_binding(
        &pool,
        &NewAdminRoleBinding {
            id: "rb_sec".into(),
            admin_id: "adm_sec".into(),
            role: AdminRole::SecurityAdmin,
            tenant_id: None,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let revision = registry::get_instance_security_policy(&pool)
        .await
        .unwrap()
        .revision;
    let mut transaction = pool.begin().await.unwrap();
    let toggle = submit_widening_toggle(
        &mut transaction,
        &Submission {
            public_identity: FIRST_KEY,
            acknowledge_widening: true,
            operation_id: "op_gate",
            event_id: "evt_op_gate",
            now: at(1),
        },
        revision,
        true,
    )
    .await;
    transaction.commit().await.unwrap();
    let toggle = ks_pending_op(toggle);
    ks_approve(
        &pool,
        ApprovalScope::Instance,
        &toggle.id,
        &ks_echo(&toggle),
        at(2),
    )
    .await
    .unwrap();
    let policy = registry::get_instance_security_policy(&pool).await.unwrap();
    assert_eq!(
        (policy.widening_second_approver, policy.single_actor_mode),
        (true, false)
    );
    (db, pool)
}

/// The gated create of the version `id` of [`KEYSET`] with `keys` and
/// `status`, by `adm_trust` as the operation `op` (event `evt_<op>`) at
/// `now`, validated against the default algorithms; committed whatever the
/// outcome (a refusal's savepoint is rolled back, so nothing of it
/// commits).
async fn ks_create(
    pool: &PgPool,
    op: &str,
    id: &str,
    keys: &ValidatedKeyset,
    status: Status,
    now: SystemTime,
) -> Result<Gated<registry::TrustKeysetVersion>, KeysetWriteError> {
    let event = format!("evt_{op}");
    let provenance = object(json!({"uploaded_by": "adm_trust", "file": "keys.jwks.json"}));
    let mut transaction = pool.begin().await.unwrap();
    let outcome = submit_create_version(
        &mut transaction,
        &submission(op, &event, now),
        &NewKeysetVersion {
            id,
            tenant_id: TENANT,
            keyset_id: KEYSET,
            keys,
            effective_at: at(0),
            expires_at: None,
            status,
            provenance: &provenance,
        },
        DEFAULT_ALLOWED_ALGORITHMS,
    )
    .await;
    transaction.commit().await.unwrap();
    outcome
}

/// The gated enable of the version `id` at `revision`, by `adm_trust` as
/// the operation `op` at `now`; committed whatever the outcome.
async fn ks_enable(
    pool: &PgPool,
    op: &str,
    id: &str,
    revision: i64,
    now: SystemTime,
) -> Result<Gated<registry::TrustKeysetVersion>, KeysetWriteError> {
    let event = format!("evt_{op}");
    let mut transaction = pool.begin().await.unwrap();
    let outcome = skyoauth_service::trust::submit_enable_version(
        &mut transaction,
        &submission(op, &event, now),
        TENANT,
        id,
        revision,
    )
    .await;
    transaction.commit().await.unwrap();
    outcome
}

/// An enabled `uploaded_jwks` source `id` of [`TENANT`] on [`KEYSET`],
/// named `id`, naming `algorithms`.
fn ts_source(id: &str, algorithms: &[&str]) -> NewTrustSource {
    NewTrustSource {
        id: id.into(),
        tenant_id: TENANT.into(),
        name: id.into(),
        kind: TrustSourceKind::UploadedJwks,
        exact_issuer: format!("https://{id}.ci.example"),
        discovery_url: None,
        jwks_keyset_id: Some(KEYSET.into()),
        cluster_id: None,
        token_review_endpoint: None,
        ca_bundle_ref: None,
        ca_fingerprint: None,
        reviewer_credential_ref: None,
        review_timeout_ms: None,
        audiences: strings(&["https://skyoauth.example"]),
        algorithms: Some(strings(algorithms)),
        proof_bounds: object(json!({"max_lifetime_seconds": 600})),
        assertion_profile: AssertionProfile::OnDemandJwt,
        stale_revocation_acknowledged: None,
        replay_mode: ReplayMode::SingleUse,
        status: Status::Enabled,
    }
}

/// The changes that echo every mutable member of `stored`.
fn ts_echo(stored: &registry::TrustSource) -> registry::TrustSourceChanges {
    registry::TrustSourceChanges {
        name: stored.name.clone(),
        exact_issuer: stored.exact_issuer.clone(),
        discovery_url: stored.discovery_url.clone(),
        token_review_endpoint: stored.token_review_endpoint.clone(),
        ca_bundle_ref: stored.ca_bundle_ref.clone(),
        ca_fingerprint: stored.ca_fingerprint.clone(),
        reviewer_credential_ref: stored.reviewer_credential_ref.clone(),
        review_timeout_ms: stored.review_timeout_ms,
        audiences: stored.audiences.clone(),
        algorithms: stored.algorithms.clone(),
        proof_bounds: stored.proof_bounds.clone(),
        assertion_profile: stored.assertion_profile,
        stale_revocation_acknowledged: stored.stale_revocation_acknowledged,
        replay_mode: stored.replay_mode,
        status: stored.status,
    }
}

/// The source `id` of [`TENANT`] as stored.
async fn ts_stored(pool: &PgPool, id: &str) -> registry::TrustSource {
    registry::get_trust_source(pool, TENANT, id).await.unwrap()
}

/// The gated create of `new` by `adm_trust` as the operation `op` at
/// `now`; committed whatever the outcome.
async fn ts_create(
    pool: &PgPool,
    op: &str,
    new: &NewTrustSource,
    now: SystemTime,
) -> Result<Gated<registry::TrustSource>, skyoauth_service::trust::SourceWriteError> {
    let event = format!("evt_{op}");
    let mut transaction = pool.begin().await.unwrap();
    let outcome = submit_create_source(&mut transaction, &submission(op, &event, now), new).await;
    transaction.commit().await.unwrap();
    outcome
}

/// The gated update of the source `id` at `revision` to `changes`, by
/// `adm_trust` as the operation `op` at `now`; committed whatever the
/// outcome.
async fn ts_update(
    pool: &PgPool,
    op: &str,
    (id, revision): (&str, i64),
    changes: &registry::TrustSourceChanges,
    now: SystemTime,
) -> Result<Gated<registry::TrustSource>, skyoauth_service::trust::SourceWriteError> {
    let event = format!("evt_{op}");
    let mut transaction = pool.begin().await.unwrap();
    let outcome = skyoauth_service::trust::submit_update_source(
        &mut transaction,
        &submission(op, &event, now),
        TENANT,
        id,
        revision,
        changes,
    )
    .await;
    transaction.commit().await.unwrap();
    outcome
}

/// Whether `err` is the policy's refusal of a trust source name: the
/// member `algorithms`, reason `Refused`.
fn ts_refused(err: &skyoauth_service::trust::SourceWriteError) -> bool {
    use skyoauth_service::trust::{ALGORITHMS, AlgorithmNameReason, SourceWriteError};
    matches!(
        err,
        SourceWriteError::AlgorithmName {
            member,
            reason: AlgorithmNameReason::Refused,
        } if *member == ALGORITHMS
    )
}

/// With `p256` refused by a start between the writes, a direct keyset
/// version create (`widening_second_approver` off: applied at once) of a
/// P-256 key is refused as `AlgorithmNotAllowed(ES256)` with its `alg` and
/// `NoAllowedAlgorithm` without one, the first refused key named by its
/// index (a set with an allowed RSA key before it), an enabled and a
/// disabled create alike; the re-enable of a disabled version stored with
/// such a key before the narrowing is refused the same way. Each is 400
/// `invalid_request` and writes nothing. The structural checks come first:
/// an empty version ID (D27) is the `0004` check's refusal, and an enable
/// at another revision or of a version that does not exist is
/// `StaleRevision` or `NotFound`, whatever the policy. The control: an
/// enable of an enabled P-256 version is no new use and applies.
#[tokio::test]
async fn a65_neg_a_keyset_create_or_enable_with_no_allowed_algorithm_is_refused_and_writes_nothing()
{
    use skyoauth_service::admin_http::from_keyset_write;
    use skyoauth_service::jwk::Algorithm;
    let (mut db, pool) = instance(None).await;
    // Before the narrowing: an enabled version of key A, and two disabled
    // versions of key B, with and without `alg`.
    let on = upload(vec![ks_p256("a", false, true)]).await.unwrap();
    ks_applied(ks_create(&pool, "op_on", "kv_on", &on, Status::Enabled, at(20)).await);
    for (op, id, alg) in [
        ("op_off_alg", "kv_off_alg", true),
        ("op_off_bare", "kv_off_bare", false),
    ] {
        let keys = upload(vec![ks_p256("b", true, alg)]).await.unwrap();
        ks_applied(ks_create(&pool, op, id, &keys, Status::Disabled, at(20)).await);
    }
    start(&mut db, Some("p256=refused"), None, 2, at(30))
        .await
        .served();
    assert_eq!(stored(&pool).await, NO_P256);
    let before = ledger(&pool).await;
    let es256 = JwkError::AlgorithmNotAllowed(Algorithm::Es256);
    let bare = JwkError::NoAllowedAlgorithm;
    for (keys, status, expected) in [
        (vec![ks_p256("k", true, true)], Status::Enabled, (0, es256)),
        (vec![ks_p256("k", true, false)], Status::Enabled, (0, bare)),
        (
            vec![rsa_jwk("k1", 3072), ks_p256("k2", true, true)],
            Status::Enabled,
            (1, es256),
        ),
        (vec![ks_p256("k", true, false)], Status::Disabled, (0, bare)),
    ] {
        // Stage A knows no policy: the upload passes.
        let keys = upload(keys).await.unwrap();
        let err = ks_create(&pool, "op_new", "kv_new", &keys, status, at(40))
            .await
            .unwrap_err();
        assert_eq!(ks_key_refusal(&err), expected, "{status:?}");
        assert_eq!(ks_http(from_keyset_write(&err)), ks_invalid_request());
    }
    for (id, expected) in [("kv_off_alg", es256), ("kv_off_bare", bare)] {
        let err = ks_enable(&pool, "op_enable", id, 1, at(40))
            .await
            .unwrap_err();
        assert_eq!(ks_key_refusal(&err), (0, expected), "{id}");
        assert_eq!(ks_http(from_keyset_write(&err)), ks_invalid_request());
    }
    // The structural checks first, whatever the policy.
    let refused_key = upload(vec![ks_p256("k", true, true)]).await.unwrap();
    match ks_create(&pool, "op_new", "", &refused_key, Status::Enabled, at(40)).await {
        Err(KeysetWriteError::Registry(RegistryError::Invariant {
            constraint: Some("trust_keyset_version_id_check"),
            ..
        })) => {}
        other => panic!("expected the version ID check, got {other:?}"),
    }
    for (id, revision) in [("kv_off_alg", 2), ("kv_none", 1)] {
        match ks_enable(&pool, "op_enable", id, revision, at(40)).await {
            Err(KeysetWriteError::Registry(RegistryError::StaleRevision)) if revision == 2 => {}
            Err(KeysetWriteError::Registry(RegistryError::NotFound)) if revision == 1 => {}
            other => panic!("{id}: expected the target's refusal, got {other:?}"),
        }
    }
    assert_unchanged(
        "a refused keyset create or enable",
        &before,
        &ledger(&pool).await,
    );
    // The control: an enable of an enabled version is no new use.
    let again = ks_applied(ks_enable(&pool, "op_on_again", "kv_on", 1, at(50)).await);
    assert_eq!((again.status, again.revision), (Status::Enabled, 2));
    db.drop([pool]).await;
}

/// With `widening_second_approver` on, a keyset version create (key A, no
/// `alg`) and the enable of a disabled version (key B, `ES256`) are
/// requested and left pending; a start then refuses `p256`. Approving
/// either is refused by the approval's own read of the policy row,
/// `ApprovalError::Keyset` with the key's refusal, 409 `not_approvable`:
/// nothing is written and both operations stay pending. A mismatched echo
/// is refused before the policy is read (`EchoMismatch`), and a request
/// made after the narrowing is refused at once with 400.
#[tokio::test]
async fn a65_neg_a_gated_keyset_approval_after_a_narrowing_is_not_approvable() {
    use skyoauth_service::admin_http::{from_approval, from_keyset_write};
    use skyoauth_service::jwk::Algorithm;
    use skyoauth_service::operation::{ApprovalEcho, ApprovalError, ApprovalScope};
    let scope = ApprovalScope::Tenant(TENANT);
    let (mut db, pool) = ks_gated(None).await;
    let key_b = upload(vec![ks_p256("b", true, true)]).await.unwrap();
    let off =
        ks_pending_op(ks_create(&pool, "op_off", "kv_off", &key_b, Status::Disabled, at(10)).await);
    ks_approve(&pool, scope, &off.id, &ks_echo(&off), at(11))
        .await
        .unwrap();
    let enable = ks_pending_op(ks_enable(&pool, "op_enable", "kv_off", 1, at(20)).await);
    let key_a = upload(vec![ks_p256("a", false, false)]).await.unwrap();
    let create = ks_pending_op(
        ks_create(
            &pool,
            "op_create",
            "kv_new",
            &key_a,
            Status::Enabled,
            at(20),
        )
        .await,
    );
    start(&mut db, Some("p256=refused"), None, 2, at(30))
        .await
        .served();
    assert_eq!(stored(&pool).await, NO_P256);
    let before = ledger(&pool).await;
    let wrong = ApprovalEcho {
        expected_revision: create.expected_revision + 1,
        ..ks_echo(&create)
    };
    match ks_approve(&pool, scope, &create.id, &wrong, at(40)).await {
        Err(ApprovalError::EchoMismatch) => {}
        other => panic!("expected EchoMismatch, got {other:?}"),
    }
    for (pending, expected) in [
        (&create, JwkError::NoAllowedAlgorithm),
        (&enable, JwkError::AlgorithmNotAllowed(Algorithm::Es256)),
    ] {
        let err = ks_approve(&pool, scope, &pending.id, &ks_echo(pending), at(40))
            .await
            .unwrap_err();
        match &err {
            ApprovalError::Keyset(inner) => {
                assert_eq!(ks_key_refusal(inner), (0, expected), "{}", pending.id);
            }
            other => panic!("{}: expected a keyset refusal, got {other:?}", pending.id),
        }
        assert_eq!(ks_http(from_approval(&err)), ks_not_approvable());
        assert!(ks_still_pending(&pool, &pending.id).await, "{}", pending.id);
    }
    assert_unchanged(
        "a keyset approval after a narrowing",
        &before,
        &ledger(&pool).await,
    );
    // A request after the narrowing: refused at once, 400.
    let err = ks_create(&pool, "op_late", "kv_late", &key_a, Status::Enabled, at(50))
        .await
        .unwrap_err();
    assert_eq!(ks_key_refusal(&err), (0, JwkError::NoAllowedAlgorithm));
    assert_eq!(ks_http(from_keyset_write(&err)), ks_invalid_request());
    assert_unchanged(
        "a keyset request after a narrowing",
        &before,
        &ledger(&pool).await,
    );
    db.drop([pool]).await;
}

/// `rsa2048` refused alone: a keyset version create of a 2048-bit RSA key,
/// and the re-enable of a disabled one stored before the narrowing, are
/// refused as `RsaSizeRefused` (400, nothing written), although its `alg`,
/// `RS256`, stays allowed; 2049- and 3072-bit keys still pass both ways.
/// The reverse split, `rsa` refused alone, refuses the 2049- and 3072-bit
/// keys and passes the 2048-bit one. With both refused, the key is
/// `AlgorithmNotAllowed(RS256)`: its name no longer verifies anything.
#[tokio::test]
async fn a65_pos_a_refused_rsa_size_refuses_that_size_alone_in_a_keyset() {
    use skyoauth_service::admin_http::from_keyset_write;
    use skyoauth_service::jwk::Algorithm;
    for (refused, refused_bits, passing_bits) in [
        ("rsa2048=refused", &[2048][..], &[2049, 3072][..]),
        ("rsa=refused", &[2049, 3072][..], &[2048][..]),
    ] {
        let (mut db, pool) = instance(None).await;
        // Before the narrowing: a disabled version of each size.
        for bits in [2048, 2049, 3072] {
            let keys = upload(vec![rsa_jwk(&format!("off{bits}"), bits)])
                .await
                .unwrap();
            let (op, id) = (format!("op_off{bits}"), format!("kv_off{bits}"));
            ks_applied(ks_create(&pool, &op, &id, &keys, Status::Disabled, at(20)).await);
        }
        start(&mut db, Some(refused), None, 2, at(30))
            .await
            .served();
        let before = ledger(&pool).await;
        for &bits in refused_bits {
            let keys = upload(vec![ks_rsa(&format!("new{bits}"), bits, 0x5a)])
                .await
                .unwrap();
            let id = format!("kv_new{bits}");
            let err = ks_create(&pool, "op_new", &id, &keys, Status::Enabled, at(40))
                .await
                .unwrap_err();
            assert_eq!(
                ks_key_refusal(&err),
                (0, JwkError::RsaSizeRefused),
                "{refused}: create {bits}"
            );
            assert_eq!(ks_http(from_keyset_write(&err)), ks_invalid_request());
            let err = ks_enable(&pool, "op_enable", &format!("kv_off{bits}"), 1, at(40))
                .await
                .unwrap_err();
            assert_eq!(
                ks_key_refusal(&err),
                (0, JwkError::RsaSizeRefused),
                "{refused}: enable {bits}"
            );
        }
        assert_unchanged(refused, &before, &ledger(&pool).await);
        for &bits in passing_bits {
            let keys = upload(vec![ks_rsa(&format!("new{bits}"), bits, 0x5a)])
                .await
                .unwrap();
            let (op, id) = (format!("op_new{bits}"), format!("kv_new{bits}"));
            let created =
                ks_applied(ks_create(&pool, &op, &id, &keys, Status::Enabled, at(50)).await);
            assert_eq!(created.status, Status::Enabled, "{refused}: create {bits}");
            let (op, id) = (format!("op_enable{bits}"), format!("kv_off{bits}"));
            let enabled = ks_applied(ks_enable(&pool, &op, &id, 1, at(50)).await);
            assert_eq!(enabled.status, Status::Enabled, "{refused}: enable {bits}");
        }
        db.drop([pool]).await;
    }
    // Both sizes refused: the key's algorithm itself is refused.
    let (db, pool) = instance(Some("rsa=refused,rsa2048=refused")).await;
    let before = ledger(&pool).await;
    for bits in [2048, 3072] {
        let keys = upload(vec![rsa_jwk("k", bits)]).await.unwrap();
        let err = ks_create(&pool, "op_new", "kv_new", &keys, Status::Enabled, at(40))
            .await
            .unwrap_err();
        assert_eq!(
            ks_key_refusal(&err),
            (0, JwkError::AlgorithmNotAllowed(Algorithm::Rs256)),
            "{bits}"
        );
    }
    assert_unchanged("both RSA sizes refused", &before, &ledger(&pool).await);
    db.drop([pool]).await;
}

/// With `p256` refused by a start after the sources were written, a direct
/// trust source create (applied at once) naming `ES256`, alone or after an
/// allowed name, and an update that adds `ES256` are refused as
/// `AlgorithmName { member: "algorithms", reason: Refused }`, 400, writing
/// nothing; an unknown name in the same list is refused first as
/// `Unknown`, and an update at another revision as `StaleRevision`. The
/// echo rule: an update that echoes the stored `ES256` (a rename) and a
/// disable-only update apply. The RSA-name rule: under `rsa2048` refused
/// alone an update adds `RS256`; once both RSA sizes are refused, a create
/// naming `RS256` or `PS256` and an update adding `PS256` are refused,
/// while an update echoing the stored `RS256` still applies.
#[tokio::test]
async fn a65_neg_a_trust_source_create_or_update_naming_a_refused_algorithm_is_refused() {
    use skyoauth_service::admin_http::from_source_write;
    use skyoauth_service::trust::{AlgorithmNameReason, SourceWriteError};
    let (mut db, pool) = instance(None).await;
    ks_applied(
        ts_create(
            &pool,
            "op_a",
            &ts_source("src_a", &["ES256", "EdDSA"]),
            at(20),
        )
        .await,
    );
    ks_applied(ts_create(&pool, "op_b", &ts_source("src_b", &["EdDSA"]), at(20)).await);
    start(&mut db, Some("p256=refused"), None, 2, at(30))
        .await
        .served();
    assert_eq!(stored(&pool).await, NO_P256);
    let (a, b) = (
        ts_stored(&pool, "src_a").await,
        ts_stored(&pool, "src_b").await,
    );
    let before = ledger(&pool).await;
    for names in [&["ES256"][..], &["EdDSA", "ES256"][..]] {
        let err = ts_create(&pool, "op_c", &ts_source("src_c", names), at(40))
            .await
            .unwrap_err();
        assert!(ts_refused(&err), "create {names:?}: {err:?}");
        assert_eq!(ks_http(from_source_write(&err)), ks_invalid_request());
    }
    let adds = registry::TrustSourceChanges {
        algorithms: Some(strings(&["EdDSA", "ES256"])),
        ..ts_echo(&b)
    };
    let err = ts_update(&pool, "op_u", ("src_b", b.revision), &adds, at(40))
        .await
        .unwrap_err();
    assert!(ts_refused(&err), "update: {err:?}");
    assert_eq!(ks_http(from_source_write(&err)), ks_invalid_request());
    // The structural checks first: an unknown name, the stored revision.
    let unknown = |err: &SourceWriteError| {
        matches!(
            err,
            SourceWriteError::AlgorithmName {
                reason: AlgorithmNameReason::Unknown,
                ..
            }
        )
    };
    let err = ts_create(
        &pool,
        "op_c",
        &ts_source("src_c", &["none", "ES256"]),
        at(40),
    )
    .await
    .unwrap_err();
    assert!(unknown(&err), "create: {err:?}");
    let adds_unknown = registry::TrustSourceChanges {
        algorithms: Some(strings(&["EdDSA", "none", "ES256"])),
        ..ts_echo(&b)
    };
    let err = ts_update(&pool, "op_u", ("src_b", b.revision), &adds_unknown, at(40))
        .await
        .unwrap_err();
    assert!(unknown(&err), "update: {err:?}");
    match ts_update(&pool, "op_u", ("src_b", b.revision + 1), &adds, at(40)).await {
        Err(SourceWriteError::Registry(RegistryError::StaleRevision)) => {}
        other => panic!("expected StaleRevision, got {other:?}"),
    }
    assert_unchanged("a refused trust source name", &before, &ledger(&pool).await);
    // The echo rule: the stored `ES256` is never refused.
    let renamed = registry::TrustSourceChanges {
        name: "src_a_renamed".into(),
        ..ts_echo(&a)
    };
    let a = ks_applied(ts_update(&pool, "op_echo", ("src_a", a.revision), &renamed, at(50)).await);
    assert_eq!(a.algorithms, Some(strings(&["ES256", "EdDSA"])));
    let disable = registry::TrustSourceChanges {
        status: Status::Disabled,
        ..ts_echo(&a)
    };
    let a =
        ks_applied(ts_update(&pool, "op_disable", ("src_a", a.revision), &disable, at(51)).await);
    assert_eq!(a.status, Status::Disabled);
    db.drop([pool]).await;

    // The RSA names verify both sizes: refused only when both are.
    let (mut db, pool) = instance(Some("rsa2048=refused")).await;
    ks_applied(ts_create(&pool, "op_d", &ts_source("src_d", &["EdDSA"]), at(20)).await);
    let d = ts_stored(&pool, "src_d").await;
    let add_rs256 = registry::TrustSourceChanges {
        algorithms: Some(strings(&["EdDSA", "RS256"])),
        ..ts_echo(&d)
    };
    let d =
        ks_applied(ts_update(&pool, "op_rs256", ("src_d", d.revision), &add_rs256, at(21)).await);
    assert_eq!(d.algorithms, Some(strings(&["EdDSA", "RS256"])));
    start(
        &mut db,
        Some("rsa=refused,rsa2048=refused"),
        None,
        2,
        at(30),
    )
    .await
    .served();
    let before = ledger(&pool).await;
    for names in [&["RS256"][..], &["PS256"][..]] {
        let err = ts_create(&pool, "op_e", &ts_source("src_e", names), at(40))
            .await
            .unwrap_err();
        assert!(ts_refused(&err), "create {names:?}: {err:?}");
        assert_eq!(ks_http(from_source_write(&err)), ks_invalid_request());
    }
    let add_ps256 = registry::TrustSourceChanges {
        algorithms: Some(strings(&["EdDSA", "RS256", "PS256"])),
        ..ts_echo(&d)
    };
    let err = ts_update(&pool, "op_ps256", ("src_d", d.revision), &add_ps256, at(40))
        .await
        .unwrap_err();
    assert!(ts_refused(&err), "update: {err:?}");
    assert_unchanged("both RSA sizes refused", &before, &ledger(&pool).await);
    let renamed = registry::TrustSourceChanges {
        name: "src_d_renamed".into(),
        ..ts_echo(&d)
    };
    let d = ks_applied(ts_update(&pool, "op_echo", ("src_d", d.revision), &renamed, at(50)).await);
    assert_eq!(d.algorithms, Some(strings(&["EdDSA", "RS256"])));
    db.drop([pool]).await;
}

/// With `widening_second_approver` on, a trust source create naming
/// `ES256` and an update adding it to a stored source are requested and
/// left pending; a start then refuses `p256`. Approving either is refused
/// by the approval's own read of the policy row,
/// `ApprovalError::Source(AlgorithmName { .. Refused })`, 409
/// `not_approvable`: nothing is written and both stay pending. A
/// mismatched echo is refused before the policy is read. The control: a
/// create pending since before the narrowing that names only `EdDSA`
/// still approves.
#[tokio::test]
async fn a65_neg_a_gated_trust_source_approval_after_a_narrowing_is_not_approvable() {
    use skyoauth_service::admin_http::from_approval;
    use skyoauth_service::operation::{Applied, ApprovalEcho, ApprovalError, ApprovalScope};
    let scope = ApprovalScope::Tenant(TENANT);
    let (mut db, pool) = ks_gated(None).await;
    let first =
        ks_pending_op(ts_create(&pool, "op_a", &ts_source("src_a", &["EdDSA"]), at(10)).await);
    ks_approve(&pool, scope, &first.id, &ks_echo(&first), at(11))
        .await
        .unwrap();
    let a = ts_stored(&pool, "src_a").await;
    let create = ks_pending_op(
        ts_create(
            &pool,
            "op_create",
            &ts_source("src_p", &["EdDSA", "ES256"]),
            at(20),
        )
        .await,
    );
    let adds = registry::TrustSourceChanges {
        algorithms: Some(strings(&["EdDSA", "ES256"])),
        ..ts_echo(&a)
    };
    let update =
        ks_pending_op(ts_update(&pool, "op_update", ("src_a", a.revision), &adds, at(20)).await);
    let plain =
        ks_pending_op(ts_create(&pool, "op_plain", &ts_source("src_q", &["EdDSA"]), at(20)).await);
    start(&mut db, Some("p256=refused"), None, 2, at(30))
        .await
        .served();
    assert_eq!(stored(&pool).await, NO_P256);
    let before = ledger(&pool).await;
    let wrong = ApprovalEcho {
        expected_revision: update.expected_revision + 1,
        ..ks_echo(&update)
    };
    match ks_approve(&pool, scope, &update.id, &wrong, at(40)).await {
        Err(ApprovalError::EchoMismatch) => {}
        other => panic!("expected EchoMismatch, got {other:?}"),
    }
    for pending in [&create, &update] {
        let err = ks_approve(&pool, scope, &pending.id, &ks_echo(pending), at(40))
            .await
            .unwrap_err();
        match &err {
            ApprovalError::Source(inner) if ts_refused(inner) => {}
            other => panic!("{}: expected a refused name, got {other:?}", pending.id),
        }
        assert_eq!(ks_http(from_approval(&err)), ks_not_approvable());
        assert!(ks_still_pending(&pool, &pending.id).await, "{}", pending.id);
    }
    assert_unchanged(
        "a trust source approval after a narrowing",
        &before,
        &ledger(&pool).await,
    );
    assert_eq!(ts_stored(&pool, "src_a").await, a);
    // The control: a plan naming no refused algorithm still approves.
    match ks_approve(&pool, scope, &plain.id, &ks_echo(&plain), at(50)).await {
        Ok(Applied::Source(source)) => assert_eq!(source.algorithms, Some(strings(&["EdDSA"]))),
        other => panic!("expected the plain create applied, got {other:?}"),
    }
    db.drop([pool]).await;
}

/// A stored `blocked` row refuses new use by the writes as `refused` does:
/// a P-256 keyset version create is 400 `invalid_request` and a trust
/// source naming `ES256` too, and the approval of a P-256 create requested
/// before is 409 `not_approvable`, the operation left pending; nothing is
/// written. The control: a source naming only `EdDSA` is still requested.
#[tokio::test]
async fn a65_neg_a_stored_blocked_policy_refuses_new_use_by_writes_and_approvals() {
    use skyoauth_service::admin_http::{from_approval, from_keyset_write, from_source_write};
    use skyoauth_service::operation::{ApprovalError, ApprovalScope};
    let scope = ApprovalScope::Tenant(TENANT);
    let (db, pool) = ks_gated(None).await;
    let key_a = upload(vec![ks_p256("a", false, false)]).await.unwrap();
    let pending = ks_pending_op(
        ks_create(
            &pool,
            "op_create",
            "kv_new",
            &key_a,
            Status::Enabled,
            at(20),
        )
        .await,
    );
    // The CHECK admits the text: this update must succeed.
    sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
        .bind(STORED_BLOCKED)
        .execute(&pool)
        .await
        .unwrap();
    let before = ledger(&pool).await;
    let err = ks_create(&pool, "op_k1", "kv_k1", &key_a, Status::Enabled, at(40))
        .await
        .unwrap_err();
    assert_eq!(ks_key_refusal(&err), (0, JwkError::NoAllowedAlgorithm));
    assert_eq!(ks_http(from_keyset_write(&err)), ks_invalid_request());
    let err = ts_create(&pool, "op_s1", &ts_source("src_s1", &["ES256"]), at(40))
        .await
        .unwrap_err();
    assert!(ts_refused(&err), "{err:?}");
    assert_eq!(ks_http(from_source_write(&err)), ks_invalid_request());
    let err = ks_approve(&pool, scope, &pending.id, &ks_echo(&pending), at(40))
        .await
        .unwrap_err();
    match &err {
        ApprovalError::Keyset(inner) => {
            assert_eq!(ks_key_refusal(inner), (0, JwkError::NoAllowedAlgorithm));
        }
        other => panic!("expected a keyset refusal, got {other:?}"),
    }
    assert_eq!(ks_http(from_approval(&err)), ks_not_approvable());
    assert!(ks_still_pending(&pool, &pending.id).await);
    assert_unchanged("a stored blocked policy", &before, &ledger(&pool).await);
    assert_eq!(stored(&pool).await, STORED_BLOCKED);
    ks_pending_op(ts_create(&pool, "op_s2", &ts_source("src_s2", &["EdDSA"]), at(50)).await);
    db.drop([pool]).await;
}

/// A stored policy text the service cannot read (not canonical; reachable
/// only with the column's `CHECK` dropped by the database owner, in the
/// setup) is no policy at all, never the default: with
/// `widening_second_approver` on, a keyset version create and enable and a
/// trust source create and widening update are each refused with
/// `PolicyUnavailable`, and so is the approval of each such operation
/// requested before (`ApprovalError::PolicyUnavailable`): every one 503
/// `auth_unavailable` with `Retry-After`, nothing written, the operations
/// left pending. The structural checks come first (an empty version ID, a
/// mismatched echo). A disable-only source update, which needs no policy,
/// still applies.
#[tokio::test]
async fn a65_neg_an_unreadable_policy_refuses_every_key_entry_with_policy_unavailable() {
    use skyoauth_service::admin_http::{from_approval, from_keyset_write, from_source_write};
    use skyoauth_service::operation::{ApprovalEcho, ApprovalError, ApprovalScope};
    use skyoauth_service::trust::SourceWriteError;
    let scope = ApprovalScope::Tenant(TENANT);
    let (db, pool) = ks_gated(None).await;
    // Stored before: a disabled version of key B and the source `src_a`.
    let key_b = upload(vec![ks_p256("b", true, true)]).await.unwrap();
    let off =
        ks_pending_op(ks_create(&pool, "op_off", "kv_off", &key_b, Status::Disabled, at(10)).await);
    ks_approve(&pool, scope, &off.id, &ks_echo(&off), at(11))
        .await
        .unwrap();
    let first =
        ks_pending_op(ts_create(&pool, "op_a", &ts_source("src_a", &["EdDSA"]), at(10)).await);
    ks_approve(&pool, scope, &first.id, &ks_echo(&first), at(11))
        .await
        .unwrap();
    let a = ts_stored(&pool, "src_a").await;
    // Pending before: one operation of each kind.
    let key_a = upload(vec![ks_p256("a", false, true)]).await.unwrap();
    let adds = registry::TrustSourceChanges {
        algorithms: Some(strings(&["EdDSA", "ES384"])),
        ..ts_echo(&a)
    };
    let pending = [
        ks_pending_op(
            ks_create(
                &pool,
                "op_create",
                "kv_new",
                &key_a,
                Status::Enabled,
                at(20),
            )
            .await,
        ),
        ks_pending_op(ks_enable(&pool, "op_enable", "kv_off", 1, at(20)).await),
        ks_pending_op(ts_create(&pool, "op_src", &ts_source("src_p", &["EdDSA"]), at(20)).await),
        ks_pending_op(ts_update(&pool, "op_update", ("src_a", a.revision), &adds, at(20)).await),
    ];
    // The text the service cannot read, as the database owner.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE instance_security_policy DROP CONSTRAINT {POLICY_CHECK}"
    )))
    .execute(&pool)
    .await
    .unwrap();
    let unreadable = NOT_CANONICAL[3];
    sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
        .bind(unreadable)
        .execute(&pool)
        .await
        .unwrap();
    let before = ledger(&pool).await;
    // The requests.
    let refused = [
        ks_create(&pool, "op_k1", "kv_k1", &key_a, Status::Enabled, at(40)).await,
        ks_create(&pool, "op_k2", "kv_k2", &key_a, Status::Disabled, at(40)).await,
        ks_enable(&pool, "op_k3", "kv_off", 1, at(40)).await,
    ];
    for outcome in refused {
        let err = outcome.unwrap_err();
        assert!(
            matches!(err, KeysetWriteError::PolicyUnavailable),
            "{err:?}"
        );
        assert_eq!(ks_http(from_keyset_write(&err)), ks_auth_unavailable());
    }
    let refused = [
        ts_create(&pool, "op_s1", &ts_source("src_s1", &["EdDSA"]), at(40)).await,
        ts_update(&pool, "op_s2", ("src_a", a.revision), &adds, at(40)).await,
    ];
    for outcome in refused {
        let err = outcome.unwrap_err();
        assert!(
            matches!(err, SourceWriteError::PolicyUnavailable),
            "{err:?}"
        );
        assert_eq!(ks_http(from_source_write(&err)), ks_auth_unavailable());
    }
    // The approvals.
    for operation in &pending {
        let err = ks_approve(&pool, scope, &operation.id, &ks_echo(operation), at(40))
            .await
            .unwrap_err();
        assert!(
            matches!(err, ApprovalError::PolicyUnavailable),
            "{}: {err:?}",
            operation.id
        );
        assert_eq!(ks_http(from_approval(&err)), ks_auth_unavailable());
        assert!(
            ks_still_pending(&pool, &operation.id).await,
            "{}",
            operation.id
        );
    }
    // The structural checks first.
    match ks_create(&pool, "op_k4", "", &key_a, Status::Enabled, at(40)).await {
        Err(KeysetWriteError::Registry(RegistryError::Invariant {
            constraint: Some("trust_keyset_version_id_check"),
            ..
        })) => {}
        other => panic!("expected the version ID check, got {other:?}"),
    }
    let wrong = ApprovalEcho {
        expected_revision: pending[0].expected_revision + 1,
        ..ks_echo(&pending[0])
    };
    match ks_approve(&pool, scope, &pending[0].id, &wrong, at(40)).await {
        Err(ApprovalError::EchoMismatch) => {}
        other => panic!("expected EchoMismatch, got {other:?}"),
    }
    assert_unchanged("an unreadable policy", &before, &ledger(&pool).await);
    assert_eq!(stored(&pool).await, unreadable);
    // A disable-only update needs no policy: it applies.
    let disable = registry::TrustSourceChanges {
        status: Status::Disabled,
        ..ts_echo(&a)
    };
    let disabled =
        ks_applied(ts_update(&pool, "op_disable", ("src_a", a.revision), &disable, at(50)).await);
    assert_eq!(disabled.status, Status::Disabled);
    db.drop([pool]).await;
}
