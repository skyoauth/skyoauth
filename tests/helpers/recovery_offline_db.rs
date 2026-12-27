//! `recovery_offline_db`: the database half of the A64 `recovery-offline`
//! chain (docs/testing/conformance-layout.md §5 Q6), an example target of
//! `skyoauth-scenarios` with `test = false` (`tests/Cargo.toml`): a test
//! helper run as a process, never shipped and never a test target. The
//! served binary reads the system clock and takes no injected one; this
//! helper calls the registry's own `issue_recovery_challenge` and
//! `restore_operator` with the caller's `now`, so the chain's clock is the
//! challenge's `issued_at`, carried between the jobs with the artifacts.
//! The `skyoauth-operator` package keeps no dependency on the service: the
//! chain's tests (its `recovery_offline` target) and the workflow run this
//! helper as a process.
//!
//! The admin URL is `SKYOAUTH_IT_DATABASE_URL` (a role with `CREATEDB` and
//! `CREATEROLE`, as for the `pg` target). Commands, each printing its
//! result on standard output and any error on standard error:
//!
//! - `emit --database DB --instance-id ID --operation-id OP --issued-at
//!   MICROS --out DIR`: creates the database `DB` (UTF8, from
//!   `template0`), migrates it, bootstraps the instance `ID` with the
//!   TEST-ONLY recovery key `recovery` (epoch 1) at `MICROS`, issues the
//!   restoration challenge `OP` at `MICROS` with the default TTL, and
//!   writes three new files to the existing directory `DIR`: `challenge`
//!   (the `issue_challenge` reply line, as the deployment-local transport
//!   writes it), `instance` (`{"instance_id":…,"recovery_key_epoch":1}`)
//!   and `clock` (`{"issued_at":MICROS}`). The database also holds the
//!   tenant `ten_a64` with a `single_use` trust source and one consumed
//!   proof of it (replay key digest of 32 bytes `a6`), so that the dump
//!   carries a consumption. With `--recovery-key-file FILE` and
//!   `--new-recovery-key-file FILE`, given together, the recovery key of
//!   epoch 1 and the plan's new recovery key are those hybrid pairs
//!   (`mldsa87+p384`), each read from its public key file (the format
//!   `skyoauth-operator keygen` writes to `--public-out`), in place of the
//!   Ed25519 keys `recovery` and `other`.
//! - `consume --database DB --digest HEX --at MICROS`: consumes the proof
//!   of that source with that replay key digest at `MICROS`; prints
//!   `consumed`, or `replay`.
//! - `bootstrap --database DB --instance-id ID --at MICROS`: attempts a
//!   bootstrap of another operator (other IDs, the replacement's SPKI);
//!   prints `bootstrapped`, or exits 1 with `refused: <the error's Debug
//!   text>`.
//! - `restore --database DB --response FILE --at MICROS`: runs
//!   `restore_operator` on the response artifact `FILE` at `MICROS`, in a
//!   `READ COMMITTED` transaction committed on success; prints the
//!   replacement, the revoked IDs and the new epoch, or exits 1 with
//!   `refused: <the error's Debug text>`.
//! - `clone --template DB --database NEW`: `CREATE DATABASE NEW TEMPLATE
//!   DB`, under the `pg` harness's advisory lock, so concurrent clones of
//!   one template wait for each other.
//! - `fresh --database DB`: a migrated database with its runtime role
//!   `DB_runtime` and a login `DB_login` that inherits it (as the `pg`
//!   harness's `TestDb::runtime_login_url` makes them); prints the login's
//!   URL, for the served binary's `SKYOAUTH_DATABASE_URL`.
//! - `drop --database DB`: drops `DB`, if it exists.
//! - `drop-fresh --database DB`: drops `DB` and the two roles of `fresh`,
//!   if they exist.
//!
//! `emit`, `clone` and `fresh` fail and change nothing when `DB` exists,
//! and one that fails later removes only what it created.
//!
//! A database name is lowercase ASCII letters, digits and underscores, so
//! it needs no quoting. Exit 0 on success, 1 for a refused restore, 2 for
//! anything else (a usage error, a database error, a refused issue).
//!
//! The keys are the public halves of
//! `tests/conformance/fixtures/_recovery/recovery.test-key.json`: the
//! bootstrap's operator credential is the Ed25519 SPKI of `other`, the
//! replacement's that of `rfc8032_test1`, the recovery key of epoch 1 is
//! `recovery` and the plan's new recovery key is `other`, unless `emit` is
//! given the pairs' public key files. No seed or key file is read.

use std::{
    collections::{BTreeMap, hash_map::RandomState},
    fs::OpenOptions,
    hash::BuildHasher as _,
    io::Write as _,
    path::{Path, PathBuf},
    process::ExitCode,
    str::FromStr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde_json::{Value, json};
use skyoauth_operator::recovery::parse_public_key_file;
use skyoauth_scenarios::pg::{IT_DATABASE_URL_VAR, drop_database, login_url};
use skyoauth_service::persistence::{
    self, DatabaseConfig, PgPool,
    registry::{
        AssertionProfile, BootstrapError, ChallengeIssue, Consumption, DEFAULT_CHALLENGE_TTL,
        EgressPurpose, InstanceBootstrap, JsonObject, NewConsumedAssertion,
        NewEgressAllowlistEntry, NewTenant, NewTrustSource, OPERATOR_RESTORATION,
        RecoveryKeyAlgorithm, ReplayMode, RestoreError, RestoreRequest, SignedRecoveryResponse,
        Status, TrustSourceKind, bootstrap_instance, consume_assertion, issue_recovery_challenge,
        restore_operator, test_support,
    },
};
use sqlx::{AssertSqlSafe, Connection, PgConnection, postgres::PgConnectOptions};

/// The committed TEST-ONLY recovery keys; only their public halves are
/// read.
const TEST_KEYS: &str = include_str!("../conformance/fixtures/_recovery/recovery.test-key.json");

/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo` (RFC 8410), before
/// the 32-byte key.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The trust anchor of both credentials.
const TRUST_ANCHOR: &str = "deployment/operator-ca";

/// The tenant and `single_use` source of the consumed proof the dump
/// carries.
const TENANT: &str = "ten_a64";
const SOURCE: &str = "src_a64";

/// That proof's replay key digest, and how long its row is kept.
const CONSUMED_DIGEST: [u8; 32] = [0xa6; 32];
const RETENTION: Duration = Duration::from_secs(600);

/// The `pg` harness's advisory lock key (`tests/src/pg.rs`), which also
/// serializes the copies of a template here.
const TEMPLATE_LOCK_KEY: i64 = 0x736b_796f_6175_7468;

/// A failure: exit 1 (`Refused`) or 2.
enum Failure {
    Refused(String),
    Error(String),
}

impl<E: std::fmt::Display> From<E> for Failure {
    fn from(err: E) -> Self {
        Self::Error(err.to_string())
    }
}

type Outcome = Result<String, Failure>;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    match runtime.block_on(run(&arguments)) {
        Ok(printed) => {
            print!("{printed}");
            ExitCode::SUCCESS
        }
        Err(Failure::Refused(message)) => {
            println!("refused: {message}");
            ExitCode::from(1)
        }
        Err(Failure::Error(message)) => {
            eprintln!("recovery_offline_db: {message}");
            ExitCode::from(2)
        }
    }
}

async fn run(arguments: &[String]) -> Outcome {
    let Some((command, rest)) = arguments.split_first() else {
        return Err(Failure::Error("usage: a command".into()));
    };
    let flags = Flags::parse(rest)?;
    let admin = std::env::var(IT_DATABASE_URL_VAR)
        .ok()
        .filter(|url| !url.is_empty())
        .ok_or_else(|| Failure::Error(format!("{IT_DATABASE_URL_VAR} must be set")))?;
    match command.as_str() {
        "emit" => emit(&admin, &flags).await,
        "restore" => restore(&admin, &flags).await,
        "consume" => consume(&admin, &flags).await,
        "bootstrap" => bootstrap(&admin, &flags).await,
        "clone" => clone(&admin, &flags).await,
        "fresh" => fresh(&admin, &flags).await,
        "drop" => drop_all(&admin, &flags, false).await,
        "drop-fresh" => drop_all(&admin, &flags, true).await,
        other => Err(Failure::Error(format!("unknown command {other}"))),
    }
}

/// `--flag VALUE` pairs, each flag once.
struct Flags(BTreeMap<String, String>);

impl Flags {
    fn parse(rest: &[String]) -> Result<Self, Failure> {
        let mut flags = BTreeMap::new();
        for pair in rest.chunks(2) {
            let [flag, value] = pair else {
                return Err(Failure::Error(format!("{} takes a value", pair[0])));
            };
            let Some(name) = flag.strip_prefix("--") else {
                return Err(Failure::Error(format!("{flag} is not a flag")));
            };
            if flags.insert(name.to_owned(), value.clone()).is_some() {
                return Err(Failure::Error(format!("{flag} is given twice")));
            }
        }
        Ok(Self(flags))
    }

    fn optional(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    fn get(&self, name: &str) -> Result<&str, Failure> {
        self.0
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| Failure::Error(format!("--{name} is required")))
    }

    /// A database name: lowercase letters, digits and underscores.
    fn database(&self, name: &str) -> Result<&str, Failure> {
        let value = self.get(name)?;
        let plain = !value.is_empty()
            && value.len() <= 50
            && (value.bytes()).all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if plain {
            Ok(value)
        } else {
            Err(Failure::Error(format!(
                "--{name} is not a plain database name"
            )))
        }
    }

    /// Whole microseconds since the Unix epoch, as a time.
    fn time(&self, name: &str) -> Result<SystemTime, Failure> {
        let micros: u64 = (self.get(name)?.parse())
            .map_err(|_| Failure::Error(format!("--{name} is not a number of microseconds")))?;
        Ok(UNIX_EPOCH + Duration::from_micros(micros))
    }
}

/// The public key of the test key `name`, 32 bytes.
fn public_key(name: &str) -> Vec<u8> {
    let keys: Value = serde_json::from_str(TEST_KEYS).expect("the test key file");
    let key = (keys["keys"].as_array().expect("keys"))
        .iter()
        .find(|key| key["name"] == name)
        .unwrap_or_else(|| panic!("no test key {name}"));
    let public = from_hex(key["public_key"].as_str().expect("public_key")).expect("hex");
    assert_eq!(public.len(), 32);
    public
}

/// A recovery key: its algorithm and its public encoding.
type RecoveryKey = (RecoveryKeyAlgorithm, Vec<u8>);

/// The recovery keys of `emit`: the key of epoch 1 and the plan's new key,
/// the Ed25519 keys `recovery` and `other`, or the pairs of the public key
/// files `--recovery-key-file` and `--new-recovery-key-file`.
fn emit_keys(flags: &Flags) -> Result<(RecoveryKey, RecoveryKey), Failure> {
    let ed25519 = |name| (RecoveryKeyAlgorithm::Ed25519, public_key(name));
    match (
        flags.optional("recovery-key-file"),
        flags.optional("new-recovery-key-file"),
    ) {
        (None, None) => Ok((ed25519("recovery"), ed25519("other"))),
        (Some(recovery), Some(new)) => Ok((pair_key(recovery)?, pair_key(new)?)),
        _ => Err(Failure::Error(
            "--recovery-key-file and --new-recovery-key-file are given together or not at all"
                .into(),
        )),
    }
}

/// The hybrid pair of the public key file at `path`, checked by the
/// workstation's parser of that format.
fn pair_key(path: &str) -> Result<RecoveryKey, Failure> {
    let key = parse_public_key_file(&std::fs::read(path)?)
        .map_err(|err| Failure::Error(format!("{path} is not a public key file: {err:?}")))?;
    Ok((RecoveryKeyAlgorithm::MlDsa87P384, key.as_bytes().to_vec()))
}

/// The Ed25519 `SubjectPublicKeyInfo` of the test key `name`.
fn spki(name: &str) -> Vec<u8> {
    [&ED25519_SPKI_PREFIX[..], &public_key(name)].concat()
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn micros(time: SystemTime) -> i64 {
    i64::try_from(time.duration_since(UNIX_EPOCH).unwrap().as_micros()).unwrap()
}

fn config(admin: &str, database: &str) -> Result<DatabaseConfig, Failure> {
    let connect = PgConnectOptions::from_str(admin)?.database(database);
    Ok(DatabaseConfig::new(
        connect,
        None,
        2,
        Duration::from_secs(10),
    )?)
}

async fn execute(conn: &mut PgConnection, statement: String) -> Result<(), Failure> {
    sqlx::raw_sql(AssertSqlSafe(statement))
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Runs `statement`, a `CREATE DATABASE {database} …`. A name that is
/// taken (SQLSTATE `42P04`) is reported in words of its own, as the
/// server's are in its locale.
async fn create(conn: &mut PgConnection, database: &str, statement: String) -> Result<(), Failure> {
    match sqlx::raw_sql(AssertSqlSafe(statement))
        .execute(&mut *conn)
        .await
    {
        Ok(_) => Ok(()),
        Err(sqlx::Error::Database(err)) if err.code().as_deref() == Some("42P04") => {
            Err(Failure::Error(format!(
                "database {database} already exists (SQLSTATE 42P04)"
            )))
        }
        Err(err) => Err(err.into()),
    }
}

/// Creates `database` from `template0`: an error, with nothing changed,
/// when it exists.
async fn create_database(admin: &str, database: &str) -> Result<(), Failure> {
    let mut conn = PgConnection::connect(admin).await?;
    create(
        &mut conn,
        database,
        format!("CREATE DATABASE {database} TEMPLATE template0 ENCODING 'UTF8'"),
    )
    .await?;
    conn.close().await?;
    Ok(())
}

async fn migrated(admin: &str, database: &str) -> Result<PgPool, Failure> {
    let pool = persistence::connect(&config(admin, database)?).await?;
    persistence::migrate(&pool).await?;
    Ok(pool)
}

/// Drops `database` and then `roles`, those a command created before it
/// failed.
async fn remove(admin: &str, database: &str, roles: &[String]) -> Result<(), Failure> {
    let mut conn = PgConnection::connect(admin).await?;
    drop_database(&mut conn, database).await?;
    for role in roles {
        execute(&mut conn, format!("DROP ROLE IF EXISTS {role}")).await?;
    }
    conn.close().await?;
    Ok(())
}

/// Writes `text` to the new file `name` in `dir`.
fn write_new(dir: &Path, name: &str, text: &str) -> Result<PathBuf, Failure> {
    let path = dir.join(name);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    file.write_all(text.as_bytes())?;
    Ok(path)
}

async fn emit(admin: &str, flags: &Flags) -> Outcome {
    let database = flags.database("database")?;
    let instance_id = flags.get("instance-id")?;
    let operation_id = flags.get("operation-id")?;
    let issued_at = flags.time("issued-at")?;
    let out = PathBuf::from(flags.get("out")?);
    if !out.is_dir() {
        return Err(Failure::Error("--out is not a directory".into()));
    }
    let keys = emit_keys(flags)?;
    create_database(admin, database).await?;
    let issued = issue(
        admin,
        database,
        (instance_id, operation_id),
        &keys,
        issued_at,
        &out,
    )
    .await;
    if issued.is_err() {
        remove(admin, database, &[]).await?;
    }
    issued
}

/// The steps of `emit` in the database it just created: `keys` are the
/// recovery key of epoch 1 and the plan's new key.
async fn issue(
    admin: &str,
    database: &str,
    (instance_id, operation_id): (&str, &str),
    (recovery, new): &(RecoveryKey, RecoveryKey),
    issued_at: SystemTime,
    out: &Path,
) -> Outcome {
    let pool = migrated(admin, database).await?;

    let first = spki("other");
    let mut tx = pool.begin().await?;
    bootstrap_instance(
        &mut tx,
        &InstanceBootstrap {
            instance_id,
            admin_id: "adm_a64_first",
            credential_id: "crd_a64_first",
            credential_public_key_der: &first,
            trust_anchor_ref: TRUST_ANCHOR,
            binding_id: "rb_a64_first",
            recovery_key_algorithm: recovery.0,
            recovery_public_key: &recovery.1,
            audit_event_id: "aud_a64_bootstrap",
            now: issued_at,
        },
    )
    .await
    .map_err(|err| Failure::Error(format!("bootstrap: {err:?}")))?;
    tx.commit().await?;

    consumed_proof(&pool, issued_at).await?;

    let plan = match json!({
        "instance_id": instance_id,
        "recovery_key_epoch": 1,
        "admin_id": "adm_a64_restored",
        "credential_id": "crd_a64_restored",
        "binding_id": "rb_a64_restored",
        "trust_anchor_ref": TRUST_ANCHOR,
        "new_recovery_key_algorithm": new.0.name(),
        "new_recovery_public_key": to_hex(&new.1),
    }) {
        Value::Object(plan) => plan,
        _ => unreachable!(),
    };
    let replacement = spki("rfc8032_test1");
    let mut tx = pool.begin().await?;
    let issued = issue_recovery_challenge(
        &mut tx,
        &ChallengeIssue {
            operation_id,
            kind: OPERATOR_RESTORATION,
            plan: &plan,
            credential_public_key_der: &replacement,
            ttl: DEFAULT_CHALLENGE_TTL,
            now: issued_at,
            audit_event_id: "aud_a64_issue",
        },
    )
    .await
    .map_err(|err| Failure::Error(format!("issue: {err:?}")))?;
    tx.commit().await?;
    pool.close().await;

    // The `issue_challenge` reply line: serde_json's compact output, its
    // members in the transport's order (local_transport.v1.json).
    let line = format!(
        "{{\"operation_id\":{},\"expires_at\":{},\"expected_revision\":{},\"challenge\":\"{}\"}}\n",
        serde_json::to_string(&issued.operation_id)?,
        micros(issued.expires_at),
        issued.expected_revision,
        to_hex(&issued.challenge),
    );
    write_new(out, "challenge", &line)?;
    let instance = json!({ "instance_id": instance_id, "recovery_key_epoch": 1 });
    write_new(out, "instance", &format!("{instance}\n"))?;
    let clock = json!({ "issued_at": micros(issued_at) });
    write_new(out, "clock", &format!("{clock}\n"))?;
    Ok(format!(
        "issued: {}\nissued_at: {}\nexpires_at: {}\n",
        issued.operation_id,
        micros(issued_at),
        micros(issued.expires_at)
    ))
}

/// The tenant, its `single_use` source and one consumed proof of it.
async fn consumed_proof(pool: &PgPool, at: SystemTime) -> Result<(), Failure> {
    test_support::create_tenant(
        pool,
        &NewTenant {
            id: TENANT.into(),
            name: "Example".into(),
            secret_namespace: format!("ns_{TENANT}"),
            status: Status::Enabled,
        },
    )
    .await
    .map_err(|err| Failure::Error(format!("tenant: {err:?}")))?;
    let issuer = "https://token.actions.githubusercontent.com";
    let discovery = format!("{issuer}/.well-known/openid-configuration");
    // The database takes a source only for an allowed destination.
    test_support::create_egress_allowlist_entry(
        pool,
        &NewEgressAllowlistEntry {
            id: "egr_a64".into(),
            purpose: EgressPurpose::OidcDiscovery,
            exact_destination: discovery.clone(),
            status: Status::Enabled,
        },
    )
    .await
    .map_err(|err| Failure::Error(format!("egress entry: {err:?}")))?;
    test_support::create_trust_source(
        pool,
        &NewTrustSource {
            id: SOURCE.into(),
            tenant_id: TENANT.into(),
            name: "github".into(),
            kind: TrustSourceKind::OidcDiscovery,
            exact_issuer: issuer.into(),
            discovery_url: Some(discovery),
            jwks_keyset_id: None,
            cluster_id: None,
            token_review_endpoint: None,
            ca_bundle_ref: None,
            ca_fingerprint: None,
            reviewer_credential_ref: None,
            review_timeout_ms: None,
            audiences: vec!["https://skyoauth.example".into()],
            algorithms: Some(vec!["RS256".into()]),
            proof_bounds: JsonObject::new(),
            assertion_profile: AssertionProfile::OnDemandJwt,
            stale_revocation_acknowledged: None,
            replay_mode: ReplayMode::SingleUse,
            status: Status::Enabled,
        },
    )
    .await
    .map_err(|err| Failure::Error(format!("trust source: {err:?}")))?;
    match consume_assertion(pool, &proof(CONSUMED_DIGEST.to_vec(), at)).await {
        Ok(Consumption::Consumed) => Ok(()),
        other => Err(Failure::Error(format!("consume: {other:?}"))),
    }
}

fn proof(digest: Vec<u8>, at: SystemTime) -> NewConsumedAssertion {
    NewConsumedAssertion {
        tenant_id: TENANT.into(),
        trust_source_id: SOURCE.into(),
        replay_key_digest: digest,
        digest_key_version: "v1".into(),
        consumed_at: at,
        retain_until: at + RETENTION,
    }
}

async fn consume(admin: &str, flags: &Flags) -> Outcome {
    let database = flags.database("database")?;
    let digest = from_hex(flags.get("digest")?)
        .ok_or_else(|| Failure::Error("--digest is not hex".into()))?;
    let at = flags.time("at")?;
    let pool = persistence::connect(&config(admin, database)?).await?;
    let consumed = consume_assertion(&pool, &proof(digest, at)).await;
    pool.close().await;
    match consumed {
        Ok(Consumption::Consumed) => Ok("consumed\n".into()),
        Ok(Consumption::Replay) => Ok("replay\n".into()),
        Err(err) => Err(Failure::Error(format!("consume: {err:?}"))),
    }
}

async fn bootstrap(admin: &str, flags: &Flags) -> Outcome {
    let database = flags.database("database")?;
    let instance_id = flags.get("instance-id")?;
    let at = flags.time("at")?;
    let pool = persistence::connect(&config(admin, database)?).await?;
    let mut tx = pool.begin().await?;
    let outcome = bootstrap_instance(
        &mut tx,
        &InstanceBootstrap {
            instance_id,
            admin_id: "adm_a64_second",
            credential_id: "crd_a64_second",
            credential_public_key_der: &spki("rfc8032_test1"),
            trust_anchor_ref: TRUST_ANCHOR,
            binding_id: "rb_a64_second",
            recovery_key_algorithm: RecoveryKeyAlgorithm::Ed25519,
            recovery_public_key: &public_key("other"),
            audit_event_id: "aud_a64_second_bootstrap",
            now: at,
        },
    )
    .await;
    let result = match outcome {
        Ok(_) => {
            tx.commit().await?;
            Ok("bootstrapped\n".into())
        }
        Err(err) => {
            tx.rollback().await?;
            Err(match err {
                BootstrapError::AlreadyClosed => Failure::Refused(format!("{err:?}")),
                other => Failure::Error(format!("bootstrap: {other:?}")),
            })
        }
    };
    pool.close().await;
    result
}

async fn restore(admin: &str, flags: &Flags) -> Outcome {
    let database = flags.database("database")?;
    let at = flags.time("at")?;
    let text = std::fs::read_to_string(flags.get("response")?)?;
    let response: Value = serde_json::from_str(&text)?;
    let operation_id = (response["operation_id"].as_str())
        .ok_or_else(|| Failure::Error("the response has no operation_id".into()))?;
    let signature = (response["signature"].as_str())
        .and_then(from_hex)
        .ok_or_else(|| Failure::Error("the response has no hex signature".into()))?;
    let pool = persistence::connect(&config(admin, database)?).await?;
    let mut tx = pool.begin().await?;
    let restored = restore_operator(
        &mut tx,
        &SignedRecoveryResponse {
            operation_id,
            signature: &signature,
        },
        &RestoreRequest {
            audit_event_id: "aud_a64_restore",
            rotation_audit_event_id: "aud_a64_rotate",
            now: at,
        },
    )
    .await;
    let restored = match restored {
        Ok(restored) => {
            tx.commit().await?;
            restored
        }
        Err(err) => {
            tx.rollback().await?;
            pool.close().await;
            return Err(match err {
                RestoreError::NotRestorable(_) | RestoreError::RecoveryKeyUnchanged => {
                    Failure::Refused(format!("{err:?}"))
                }
                other => Failure::Error(format!("restore: {other:?}")),
            });
        }
    };
    pool.close().await;
    Ok(format!(
        "restored: {}\nadmin_id: {}\ncredential_id: {}\nbinding_id: {}\nrevoked_credential_ids: {}\nrecovery_key_epoch: {}\n",
        operation_id,
        restored.admin_id,
        restored.credential_id,
        restored.binding_id,
        restored.revoked_credential_ids.join(","),
        restored.recovery_key_epoch,
    ))
}

async fn clone(admin: &str, flags: &Flags) -> Outcome {
    let template = flags.database("template")?;
    let database = flags.database("database")?;
    let mut conn = PgConnection::connect(admin).await?;
    execute(
        &mut conn,
        format!("SELECT pg_advisory_lock({TEMPLATE_LOCK_KEY})"),
    )
    .await?;
    let created = create(
        &mut conn,
        database,
        format!("CREATE DATABASE {database} TEMPLATE {template}"),
    )
    .await;
    execute(
        &mut conn,
        format!("SELECT pg_advisory_unlock({TEMPLATE_LOCK_KEY})"),
    )
    .await?;
    conn.close().await?;
    created?;
    Ok(format!("cloned: {database}\n"))
}

async fn fresh(admin: &str, flags: &Flags) -> Outcome {
    let database = flags.database("database")?;
    create_database(admin, database).await?;
    let mut roles = Vec::new();
    let made = runtime_login(admin, database, &mut roles).await;
    if made.is_err() {
        remove(admin, database, &roles).await?;
    }
    made
}

/// The steps of `fresh` in the database it just created; each role it
/// creates is added to `roles`.
async fn runtime_login(admin: &str, database: &str, roles: &mut Vec<String>) -> Outcome {
    let pool = migrated(admin, database).await?;
    let runtime = format!("{database}_runtime");
    let login = format!("{database}_login");
    // Hex digits only, so the URL needs no escaping; random per run.
    let password = format!("{:016x}", RandomState::new().hash_one(&login));
    let mut conn =
        PgConnection::connect_with(&PgConnectOptions::from_str(admin)?.database(database)).await?;
    execute(&mut conn, format!("CREATE ROLE {runtime} NOLOGIN")).await?;
    roles.push(runtime.clone());
    persistence::check_runtime_role(&pool, &runtime).await?;
    persistence::apply_runtime_privileges(&pool, &runtime).await?;
    execute(
        &mut conn,
        format!("CREATE ROLE {login} LOGIN PASSWORD '{password}'"),
    )
    .await?;
    roles.push(login.clone());
    execute(&mut conn, format!("GRANT {runtime} TO {login}")).await?;
    conn.close().await?;
    pool.close().await;
    Ok(format!(
        "{}\n",
        login_url(admin, database, &login, &password)
    ))
}

/// `drop` (`fresh` false): the database alone; `drop-fresh`: it and the
/// two roles that `fresh` made with it.
async fn drop_all(admin: &str, flags: &Flags, fresh: bool) -> Outcome {
    let database = flags.database("database")?;
    let roles = if fresh {
        vec![format!("{database}_login"), format!("{database}_runtime")]
    } else {
        Vec::new()
    };
    remove(admin, database, &roles).await?;
    Ok(format!("dropped: {database}\n"))
}
