//! A64's remote scoped write against the Linux service (tasks §8 row A64:
//! "scoped remote writes ... work without ... key export into pod"; layout
//! §5 Q6: "Remote writes run a full positive against the Linux service"):
//! the built `skyoauth-operator` on an operator's workstation writes, over
//! mutual TLS, to the built `skyoauth-service` run as a separate Linux
//! server process, as a tenant's `trust_admin` holding only its own
//! software key file.
//!
//! **Evidence for A64's M1a stage**, which is `implemented`, on its
//! `scenarios-pg/x86_64` leg. The hermetic TTL boundary is
//! `security::a64_hermetic`; the
//! offline signing, the seed file's checks and the captured request bytes
//! of the enrollment and the local requests are `cli::a64` of the
//! operator's `operator` target; the offline recovery chain and its
//! recovery seed scan are the operator's `recovery_offline` target. None of
//! that is repeated here: these tests are the remote write path and the
//! operator's TLS client key on the service's side.
//!
//! **The stage** ([`remote`]): `security::a65_server_start`'s installation
//! (a fresh, migrated database; the server's whole environment, no variable
//! of the test's) and its server started with `RUST_LOG=debug`, its log
//! (its standard output) kept whole ([`serve_logged`], read to the server's
//! exit after a `SIGTERM` stop). Its standard error is read too, but a
//! running server writes nothing there, so no assertion rests on it. Then,
//! with no SQL
//! write: the built operator's `bootstrap` over the deployment-local socket
//! with [`SECURITY_ADMIN`]'s key (an instance `security_admin`), and, by
//! that operator over the admin listener (`remote`, mutual TLS), two
//! tenants, the enrollment of [`TRUST_ADMIN`]'s key under the other client
//! CA and its `trust_admin` binding in the first tenant only. The gate is
//! off, as the first start leaves it, so an authorized write applies at
//! once. Every `remote` run goes through `security::a22_binary`'s
//! `Workstation` (the leaf's certificate and PEM private key in a private
//! directory, mode 0600); it and the `bootstrap` run by `run_checked` (an
//! empty environment, printable ASCII, no path or endpoint printed), and
//! every run's standard output and error are kept ([`Remote::output`]).
//!
//! **Read back** with read-only SQL: the stored principal, the audit events
//! after a head, the credential of a key's canonical public identity
//! (`harness::admin_tls::credential_identity`), and every row of every
//! table of the database as text, with each `bytea` value's bytes besides
//! ([`dump`]). "Nothing written" is `security::ledger`.
//!
//! **The binaries.** `SKYOAUTH_SERVICE_BIN` and `SKYOAUTH_OPERATOR_BIN`
//! must both be set, so these tests fail, never skip, without them.
//!
//! Not here: an approve against the served binary
//! (`security::a64_remote_approve`, on this stage), "unsupported adapter
//! fails explicitly" (the operator's `cli::a64` and `signature` tests), the
//! refusal of a private key as `--public-key` (`cli::a64`) and the
//! SoftHSM2/PKCS#11 adapter (due before the first release).

use std::{
    cell::RefCell,
    collections::HashMap,
    ffi::OsString,
    fs,
    io::{BufRead as _, BufReader, Read},
    process::{Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use skyoauth_service::persistence::PgPool;
use sqlx::AssertSqlSafe;

use super::{
    a22_binary::{Run, Workstation, refused, without_steps},
    a48_chain_fixture::{hex, operator},
    a48_server_start::{Server, service_bin},
    a65_server_start::{Installation, stop},
    ledger::{assert_unchanged, ledger},
    tls_fixture::{CLIENT_CA_2_REF, CLIENT_CA_REF},
};
use crate::harness::{
    admin_tls::{credential_identity, spki},
    local_client_round_trip::{operator_bin, run_checked},
};

/// The bootstrapped instance `security_admin`, under `client_ca`.
pub(super) const SECURITY_ADMIN: &str = "client_ed25519";
/// The tenant's `trust_admin`, enrolled under `client_ca_2`: the operator
/// of the scoped writes.
const TRUST_ADMIN: &str = "client_ca2_ed25519";
/// The seed of the bootstrap's TEST-ONLY recovery key (its public key is
/// all the bootstrap takes).
const RECOVERY_SEED: [u8; 32] = [0x64; 32];
/// The names of the two tenants and of the workload principals.
const TENANT: &str = "a64-scoped";
const OTHER_TENANT: &str = "a64-other";
const WORKLOAD: &str = "a64-workload";
const REFUSED_WORKLOAD: &str = "a64-refused-workload";
const REFUSED_TENANT: &str = "a64-refused-tenant";
/// The server's log level: the most it logs short of `trace`.
const LOG_LEVEL: &str = "debug";

/// A bound on the start, so a server that never listens fails the test;
/// never reached by a passing run.
const START_GUARD: Duration = Duration::from_secs(60);
/// The log lines kept for a failed start.
const LOG_TAIL: usize = 50;

/// The steps of a `--verbose` run whose request was answered 403 after the
/// instance read.
const AT_THE_REQUEST_403: [&str; 4] = ["instance read", "response 200", "request", "response 403"];

/// The DER of an Ed25519 PKCS #8 private key before its 32-byte seed
/// (RFC 8410 sections 7 and 10.3): the fixture leaves' key files.
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

// ---------------------------------------------------------------------------
// The server, its whole log kept

/// The server's standard output and standard error, line by line as read,
/// and their readers.
struct ServerLog {
    bytes: Arc<Mutex<Vec<u8>>>,
    readers: Vec<JoinHandle<()>>,
}

impl ServerLog {
    /// The whole log, once the server has exited: the readers have read
    /// both pipes to their end.
    fn finish(self) -> Vec<u8> {
        for reader in self.readers {
            reader.join().expect("a log reader");
        }
        Arc::try_unwrap(self.bytes).unwrap().into_inner().unwrap()
    }
}

/// Starts the server with `variables` and no other environment, both its
/// output streams piped and kept as raw bytes: the server, the admin
/// listener's address (its `admin listener listening` line's `addr=`) and
/// the log.
fn serve_logged(variables: &HashMap<&'static str, OsString>) -> (Server, String, ServerLog) {
    let mut command = Command::new(service_bin());
    command
        .env_clear()
        .envs(variables)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut server = Server(command.spawn().expect("the server starts"));
    let pipes: [Box<dyn Read + Send>; 2] = [
        Box::new(server.0.stdout.take().expect("the piped output")),
        Box::new(server.0.stderr.take().expect("the piped error")),
    ];
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let (sent, lines) = mpsc::channel();
    let readers = pipes
        .into_iter()
        .map(|pipe| {
            let (bytes, sent) = (Arc::clone(&bytes), sent.clone());
            // Reads to the end, so that the server never blocks on a full
            // pipe; whole lines, raw, so that no byte is lost to UTF-8.
            std::thread::spawn(move || {
                let mut reader = BufReader::new(pipe);
                let mut line = Vec::new();
                // A read error is not the end of the log: the thread
                // panics, and `finish` fails on the join.
                while reader
                    .read_until(b'\n', &mut line)
                    .expect("reading the server's output")
                    > 0
                {
                    bytes.lock().unwrap().extend_from_slice(&line);
                    let _ = sent.send(String::from_utf8_lossy(&line).into_owned());
                    line.clear();
                }
            })
        })
        .collect();
    drop(sent);
    let deadline = Instant::now() + START_GUARD;
    let mut tail = std::collections::VecDeque::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let read: String = match lines.recv_timeout(left) {
            Ok(read) if !left.is_zero() => read,
            _ => panic!("the server did not listen: {tail:#?}"),
        };
        if read.contains("admin listener listening") {
            let address = read
                .split_whitespace()
                .find_map(|word| word.strip_prefix("addr="))
                .unwrap_or_else(|| panic!("no address: {read}"))
                .to_owned();
            return (server, address, ServerLog { bytes, readers });
        }
        if tail.len() == LOG_TAIL {
            tail.pop_front();
        }
        tail.push_back(read);
    }
}

// ---------------------------------------------------------------------------
// The stage

/// The served installation, bootstrapped, with its two tenants and the
/// tenant's `trust_admin`.
pub(super) struct Remote {
    pub(super) installation: Installation,
    pub(super) server: Server,
    log: ServerLog,
    pub(super) security_admin: Workstation,
    pub(super) trust_admin: Workstation,
    /// The `trust_admin`'s operator ID.
    pub(super) trust_admin_id: String,
    /// The admin listener's address and the instance's ID.
    pub(super) address: String,
    pub(super) instance_id: String,
    /// The tenant it administers, and the other tenant.
    pub(super) tenant: String,
    pub(super) other_tenant: String,
    /// Every operator run's standard output and standard error, in order.
    pub(super) output: RefCell<Vec<u8>>,
}

/// See the module docs: the stage.
pub(super) async fn remote() -> Remote {
    let installation = Installation::new().await;
    let mut variables = installation.variables(None, None);
    variables.insert("RUST_LOG", OsString::from(LOG_LEVEL));
    let (server, address, log) = tokio::task::spawn_blocking(move || serve_logged(&variables))
        .await
        .unwrap();
    let (instance_id, _, _) = installation.policy().await.expect("the start's row");
    let output = RefCell::new(Vec::new());

    let key = file(
        &installation,
        "first.der",
        spki(&installation.tls, SECURITY_ADMIN).as_ref(),
    );
    let recovery = hex(&SigningKey::from_bytes(&RECOVERY_SEED)
        .verifying_key()
        .to_bytes());
    let run = local(
        &installation,
        "bootstrap",
        &[
            "--instance-id",
            &instance_id,
            "--credential-spki",
            &key,
            "--trust-anchor",
            CLIENT_CA_REF,
            "--recovery-key",
            &recovery,
        ],
    );
    keep(&output, &run);
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let tls = &installation.tls;
    let security_admin = Workstation::at(tls, &address, &instance_id, SECURITY_ADMIN);
    let trust_admin = Workstation::at(tls, &address, &instance_id, TRUST_ADMIN);
    let mut remote = Remote {
        server,
        log,
        security_admin,
        trust_admin,
        address,
        instance_id,
        trust_admin_id: String::new(),
        tenant: String::new(),
        other_tenant: String::new(),
        output,
        installation,
    };
    let [tenant, other_tenant] = [TENANT, OTHER_TENANT].map(|name| {
        let flags = ["--name", name, "--status", "enabled"];
        let tenant = remote.applied(&remote.security_admin, &["tenants", "create"], &flags);
        text(&tenant, "id").to_owned()
    });
    let trust_key = file(
        &remote.installation,
        "trust.der",
        spki(&remote.installation.tls, TRUST_ADMIN).as_ref(),
    );
    let enrolled = remote.applied(
        &remote.security_admin,
        &["operators", "enroll"],
        &[
            "--public-key",
            &trust_key,
            "--trust-anchor-ref",
            CLIENT_CA_2_REF,
            "--acknowledge-widening",
        ],
    );
    let trust_admin_id = text(&enrolled["operator"], "id").to_owned();
    let binding = remote.applied(
        &remote.security_admin,
        &["operator-roles", "create"],
        &[
            "--operator",
            &trust_admin_id,
            "--role",
            "trust_admin",
            "--tenant",
            &tenant,
            "--acknowledge-widening",
        ],
    );
    assert_eq!(
        (&binding["role"], &binding["tenant_id"], &binding["status"]),
        (&json!("trust_admin"), &json!(tenant), &json!("enabled")),
        "{binding}"
    );
    remote.trust_admin_id = trust_admin_id;
    remote.tenant = tenant;
    remote.other_tenant = other_tenant;
    remote
}

impl Remote {
    pub(super) fn pool(&self) -> &PgPool {
        &self.installation.pool
    }

    /// `remote WORDS` with `flags` by `who`: the run, kept.
    pub(super) fn run(&self, who: &Workstation, words: &[&str], flags: &[&str]) -> Run {
        let run = who.run(words, flags);
        keep(&self.output, &run);
        run
    }

    /// `remote WORDS` with `flags` and `--json` by `who`, which must apply
    /// (exit 0, nothing on standard error, `"result":"applied"`): the
    /// object it answered, without `result`.
    pub(super) fn applied(&self, who: &Workstation, words: &[&str], flags: &[&str]) -> Value {
        let flags = [flags, &["--json"]].concat();
        let run = self.run(who, words, &flags);
        assert_eq!(
            (run.code, run.stderr.as_str()),
            (0, ""),
            "{words:?}: {run:?}"
        );
        let mut object: Value = serde_json::from_str(&run.stdout).unwrap();
        let result = object.as_object_mut().unwrap().remove("result");
        assert_eq!(result, Some(json!("applied")), "{words:?}: {run:?}");
        object
    }

    /// The `trust_admin`'s create of the enabled workload `name` in
    /// `tenant`: its flags.
    pub(super) fn workload<'a>(tenant: &'a str, name: &'a str) -> [&'a str; 6] {
        ["--tenant", tenant, "--name", name, "--status", "enabled"]
    }

    /// Stops the server (`SIGTERM`, exit 0) and drops the database: the
    /// server's whole log.
    pub(super) async fn finish(self) -> Vec<u8> {
        stop(self.server);
        let log = self.log.finish();
        self.installation.finish().await;
        log
    }
}

/// Appends `run`'s standard output and standard error to `output`.
fn keep(output: &RefCell<Vec<u8>>, run: &Run) {
    let mut output = output.borrow_mut();
    output.extend_from_slice(run.stdout.as_bytes());
    output.extend_from_slice(run.stderr.as_bytes());
}

/// The file `name` of the installation's private directory holding
/// `bytes`: its path.
pub(super) fn file(installation: &Installation, name: &str, bytes: &[u8]) -> String {
    let path = installation.files.file(name, "");
    fs::write(&path, bytes).unwrap();
    path.to_str().unwrap().to_owned()
}

/// The built operator's online `command` over the installation's socket
/// (`--socket`, `--service-uid` of the socket's owner), then `rest`.
fn local(installation: &Installation, command: &str, rest: &[&str]) -> Run {
    use std::os::unix::fs::MetadataExt as _;
    let uid = fs::symlink_metadata(&installation.socket).unwrap().uid();
    let mut arguments: Vec<OsString> = vec![
        command.into(),
        "--socket".into(),
        installation.socket.clone().into_os_string(),
        "--service-uid".into(),
        uid.to_string().into(),
    ];
    arguments.extend(rest.iter().map(OsString::from));
    let (code, stdout, stderr) = run_checked(&operator_bin(), &arguments, command);
    Run {
        code,
        stdout,
        stderr,
    }
}

pub(super) fn text<'a>(object: &'a Value, name: &str) -> &'a str {
    object[name]
        .as_str()
        .unwrap_or_else(|| panic!("no {name}: {object}"))
}

// ---------------------------------------------------------------------------
// Read-only SQL

/// An audit event as read here: tenant, actor, action, object, outcome.
pub(super) type Event = (Option<String>, String, String, String, String);

/// Every audit event after the sequence `head`, in chain order.
pub(super) async fn events_after(pool: &PgPool, head: i64) -> Vec<Event> {
    sqlx::query_as(
        "SELECT tenant_id, actor, action, object_id, outcome FROM audit_event \
         WHERE sequence > $1 ORDER BY sequence",
    )
    .bind(head)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The stored principals named `name`: (id, tenant, kind, status).
async fn principals(pool: &PgPool, name: &str) -> Vec<(String, String, String, String)> {
    sqlx::query_as("SELECT id, tenant_id, kind, status FROM principal WHERE name = $1 ORDER BY id")
        .bind(name)
        .fetch_all(pool)
        .await
        .unwrap()
}

/// The credentials whose canonical public identity is `identity`:
/// (operator, trust anchor reference, status).
pub(super) async fn credentials_of(pool: &PgPool, identity: &str) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT admin_id, trust_anchor_ref, status FROM admin_credential \
         WHERE public_identity = $1 ORDER BY id",
    )
    .bind(identity)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Every row of every table outside PostgreSQL's own schemas, as its text
/// (`table: row`, one a line), then each `bytea` value's own bytes: a row's
/// text holds them only as hexadecimal, so what is stored there as text
/// would be missed. Fails if it does not see the tables a credential, a
/// principal and an audit event are written to.
async fn dump(pool: &PgPool) -> Vec<u8> {
    let tables: Vec<(String, String)> = sqlx::query_as(
        "SELECT n.nspname::text, c.relname::text FROM pg_catalog.pg_class c \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         WHERE c.relkind IN ('r', 'p') \
         AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
         AND n.nspname NOT LIKE 'pg\\_toast%' \
         ORDER BY 1, 2",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    for written in ["admin_credential", "audit_event", "principal"] {
        assert!(
            tables.iter().any(|(_, table)| table == written),
            "the dump does not see the table {written}"
        );
    }
    let mut dump = Vec::new();
    for (schema, table) in tables {
        for name in [&schema, &table] {
            assert!(
                name.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "an unexpected name {name:?}"
            );
        }
        let rows: Vec<String> = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT t::text FROM \"{schema}\".\"{table}\" t"
        )))
        .fetch_all(pool)
        .await
        .unwrap();
        for row in rows {
            dump.extend_from_slice(format!("{table}: {row}\n").as_bytes());
        }
        let columns: Vec<String> = sqlx::query_scalar(
            "SELECT a.attname::text FROM pg_catalog.pg_attribute a \
             WHERE a.attrelid = pg_catalog.to_regclass($1) AND a.attnum > 0 \
             AND NOT a.attisdropped AND a.atttypid = 'bytea'::regtype \
             ORDER BY a.attnum",
        )
        .bind(format!("\"{schema}\".\"{table}\""))
        .fetch_all(pool)
        .await
        .unwrap();
        for column in columns {
            assert!(
                column
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "an unexpected name {column:?}"
            );
            let values: Vec<Vec<u8>> = sqlx::query_scalar(AssertSqlSafe(format!(
                "SELECT \"{column}\" FROM \"{schema}\".\"{table}\" WHERE \"{column}\" IS NOT NULL"
            )))
            .fetch_all(pool)
            .await
            .unwrap();
            for value in values {
                dump.extend_from_slice(format!("{table}.{column}: ").as_bytes());
                dump.extend_from_slice(&value);
                dump.push(b'\n');
            }
        }
    }
    dump
}

// ---------------------------------------------------------------------------
// The scan for private key bytes

/// The private secrets of the Ed25519 fixture leaf `leaf`, from the key
/// file its workstation holds: its seed, and its PKCS #8 DER (the PEM
/// section's body). The DER's base64 does not hold the seed's base64: the
/// seed is at byte 16, not at a multiple of 3.
fn private_secrets(installation: &Installation, leaf: &str) -> [(String, Vec<u8>); 2] {
    let der = installation.tls.private_key(leaf).secret_der().to_vec();
    assert_eq!(
        (der.len(), &der[..16]),
        (48, &ED25519_PKCS8_PREFIX[..]),
        "{leaf}: not an Ed25519 PKCS #8 key"
    );
    [
        (format!("{leaf} seed"), der[16..].to_vec()),
        (format!("{leaf} PKCS#8"), der),
    ]
}

/// `bytes` in base64 with `alphabet`, padded with `=` when `pad` (RFC 4648
/// sections 4 and 5).
fn base64(bytes: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n =
            (chunk.iter().enumerate()).fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(char::from(alphabet[(n >> (18 - 6 * i) & 63) as usize]));
        }
        if pad {
            out.push_str(&"=="[..3 - chunk.len()]);
        }
    }
    out
}

/// Each encoding of `secret` the scan looks for: raw, lowercase and
/// uppercase hexadecimal, base64 and base64url, padded and not.
fn encodings(secret: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let hex = hex(secret);
    vec![
        ("raw", secret.to_vec()),
        ("lowercase hex", hex.clone().into_bytes()),
        ("uppercase hex", hex.to_uppercase().into_bytes()),
        ("base64", base64(secret, STANDARD, true).into_bytes()),
        (
            "unpadded base64",
            base64(secret, STANDARD, false).into_bytes(),
        ),
        ("base64url", base64(secret, URL_SAFE, true).into_bytes()),
        (
            "unpadded base64url",
            base64(secret, URL_SAFE, false).into_bytes(),
        ),
    ]
}

/// Whether `haystack` holds `needle`.
fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Which of `secrets` `bytes` holds, in which encoding: "<name> as
/// <encoding>" each.
fn found(bytes: &[u8], secrets: &[(String, Vec<u8>)]) -> Vec<String> {
    let mut found = Vec::new();
    for (name, secret) in secrets {
        for (encoding, needle) in encodings(secret) {
            if holds(bytes, &needle) {
                found.push(format!("{name} as {encoding}"));
            }
        }
    }
    found
}

// ---------------------------------------------------------------------------
// The tests

/// The tenant's `trust_admin`, holding only its own key file, creates a
/// workload principal in its tenant with `remote principals create`
/// against the served binary: exit 0, the principal applied with the
/// requested tenant, name, kind and status, stored as answered (read-only
/// SQL) and read back as the same JSON object by `remote principals get`. The write
/// is audited for the operator's key: exactly one event is appended,
/// `principal.create` on the principal in the tenant, `success`, whose actor
/// is the operator of the one credential registered for the canonical
/// public identity of the key the workstation presented (enrolled under
/// `client_ca_2`'s reference, enabled), not the bootstrapped
/// `security_admin`.
#[tokio::test(flavor = "multi_thread")]
async fn a64_pos_a_scoped_remote_write_applies_on_the_served_binary_audited_for_the_operators_key()
{
    let remote = remote().await;
    let identity = credential_identity(&remote.installation.tls, TRUST_ADMIN);
    let credentials = credentials_of(remote.pool(), &identity).await;
    assert_eq!(
        credentials,
        [(
            remote.trust_admin_id.clone(),
            CLIENT_CA_2_REF.to_owned(),
            "enabled".to_owned()
        )],
        "the key's one credential"
    );
    let security_identity = credential_identity(&remote.installation.tls, SECURITY_ADMIN);
    let security_admins = credentials_of(remote.pool(), &security_identity).await;
    assert_eq!(security_admins.len(), 1, "{security_admins:?}");
    assert_ne!(security_admins[0].0, remote.trust_admin_id);

    let head = ledger(remote.pool()).await.head;
    let flags = Remote::workload(&remote.tenant, WORKLOAD);
    let principal = remote.applied(&remote.trust_admin, &["principals", "create"], &flags);
    for (member, value) in [
        ("tenant_id", json!(remote.tenant)),
        ("name", json!(WORKLOAD)),
        ("kind", json!("workload")),
        ("status", json!("enabled")),
    ] {
        assert_eq!(principal[member], value, "{member}: {principal}");
    }
    let id = text(&principal, "id").to_owned();
    assert_eq!(
        principals(remote.pool(), WORKLOAD).await,
        [(
            id.clone(),
            remote.tenant.clone(),
            "workload".to_owned(),
            "enabled".to_owned()
        )]
    );
    let run = remote.run(
        &remote.trust_admin,
        &["principals", "get"],
        &["--tenant", &remote.tenant, "--principal", &id, "--json"],
    );
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let mut read: Value = serde_json::from_str(&run.stdout).unwrap();
    let result = read.as_object_mut().unwrap().remove("result");
    assert_eq!((result, &read), (Some(json!("ok")), &principal), "{run:?}");

    assert_eq!(
        events_after(remote.pool(), head).await,
        [(
            Some(remote.tenant.clone()),
            operator(&remote.trust_admin_id),
            "principal.create".to_owned(),
            id,
            "success".to_owned()
        )]
    );
    remote.finish().await;
}

/// A write outside the `trust_admin`'s scope is refused by the served
/// binary and writes nothing: the same workload create in the other tenant
/// (its role is bound to one tenant), a tenant create (an instance
/// `security_admin`'s write) and a `security_admin` binding for itself (an
/// escalation of its own role). Each, with `--verbose`, is exit 1 `refused
/// by the server: forbidden`, nothing on standard output, after exactly the
/// steps `instance read`, `response 200`, `request`, `response 403`: the
/// request was sent over the connection the key authenticated, and the
/// server refused it. The ledger (every table, the audit chain head) is
/// unchanged by each, and no principal or tenant of the refused names is
/// stored. The controls: the same create with only `--tenant` changed to its
/// own tenant applies, one `principal.create` event by the operator; and
/// the same `security_admin` binding request by the instance
/// `security_admin` applies.
#[tokio::test(flavor = "multi_thread")]
async fn a64_neg_a_remote_write_outside_the_operators_scope_is_refused_and_writes_nothing() {
    let remote = remote().await;
    let other = Remote::workload(&remote.other_tenant, REFUSED_WORKLOAD);
    let new_tenant = ["--name", REFUSED_TENANT, "--status", "enabled"];
    let escalation = [
        "--operator",
        &remote.trust_admin_id,
        "--role",
        "security_admin",
        "--acknowledge-widening",
    ];
    for (words, flags) in [
        (["principals", "create"], &other[..]),
        (["tenants", "create"], &new_tenant[..]),
        (["operator-roles", "create"], &escalation[..]),
    ] {
        let command = words.join(" ");
        let before = ledger(remote.pool()).await;
        let flags = [flags, &["--verbose"]].concat();
        let (steps, rest) = without_steps(remote.run(&remote.trust_admin, &words, &flags));
        assert_eq!(steps, AT_THE_REQUEST_403, "{command}: {rest:?}");
        assert_eq!(rest, refused(&command, "forbidden"), "{command}");
        assert_unchanged(&command, &before, &ledger(remote.pool()).await);
    }
    assert_eq!(principals(remote.pool(), REFUSED_WORKLOAD).await, []);
    let tenants: i64 = sqlx::query_scalar("SELECT count(*) FROM tenant WHERE name = $1")
        .bind(REFUSED_TENANT)
        .fetch_one(remote.pool())
        .await
        .unwrap();
    assert_eq!(tenants, 0);
    let roles: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM admin_role_binding WHERE admin_id = $1 AND role = 'security_admin'",
    )
    .bind(&remote.trust_admin_id)
    .fetch_one(remote.pool())
    .await
    .unwrap();
    assert_eq!(roles, 0);

    // The control: the same create in its own tenant.
    let head = ledger(remote.pool()).await.head;
    let own = Remote::workload(&remote.tenant, REFUSED_WORKLOAD);
    let principal = remote.applied(&remote.trust_admin, &["principals", "create"], &own);
    assert_eq!(principal["tenant_id"], json!(remote.tenant), "{principal}");
    let events = events_after(remote.pool(), head).await;
    let events: Vec<(&str, &str)> = events
        .iter()
        .map(|(_, actor, action, _, _)| (actor.as_str(), action.as_str()))
        .collect();
    let actor = operator(&remote.trust_admin_id);
    assert_eq!(events, [(actor.as_str(), "principal.create")]);
    // And the refused binding, by a caller who may write it.
    let binding = remote.applied(
        &remote.security_admin,
        &["operator-roles", "create"],
        &escalation,
    );
    assert_eq!(binding["role"], json!("security_admin"), "{binding}");
    remote.finish().await;
}

/// No private key bytes of either operator's key, the seed or its PKCS #8
/// DER, raw, as lowercase or uppercase hexadecimal, or as base64 or
/// base64url, padded or not, reach the service's side or the operator's
/// output, after the stage, a scoped write and a refused write (both with
/// `--verbose`) and a read: not in the database (every row of every table
/// as text and each `bytea` value's bytes, [`dump`]), not in the server's whole log at `debug` (its
/// standard output, read to its exit) and not in what the operator runs
/// printed.
/// Each haystack is shown to be the one meant: the dump holds the
/// `trust_admin`'s credential identity and the principal's ID, the log the
/// listener's start line and the principal's insert (the write's handling
/// is logged at `debug`), the output the principal's ID. The control: the
/// key file the workstation holds is found to hold its PKCS #8 as base64,
/// and each encoding of each secret planted in each haystack's middle is
/// found, so a scan that reads nothing, or an encoding it misses, fails; and
/// a marker stored as base64 text in a `bytea` column of a table made for it
/// is read by the same dump.
#[tokio::test(flavor = "multi_thread")]
async fn a64_neg_no_private_key_bytes_reach_the_served_database_log_or_output() {
    // Each encoding is pinned to fixed vectors (RFC 4648), so a wrong
    // alphabet, case or padding fails here, not as a scan that finds
    // nothing. In the order of [`encodings`], the raw bytes first.
    for (input, expected) in [
        (
            &[0xfb, 0xff, 0xbf][..],
            ["fbffbf", "FBFFBF", "+/+/", "+/+/", "-_-_", "-_-_"],
        ),
        (&[0xfb][..], ["fb", "FB", "+w==", "+w", "-w==", "-w"]),
    ] {
        let produced: Vec<Vec<u8>> = encodings(input).into_iter().map(|(_, e)| e).collect();
        assert_eq!(produced[0], input, "raw");
        let text: Vec<&[u8]> = produced[1..].iter().map(Vec::as_slice).collect();
        assert_eq!(text, expected.map(str::as_bytes), "{input:02x?}");
    }
    let remote = remote().await;
    let mut secrets = Vec::new();
    for leaf in [SECURITY_ADMIN, TRUST_ADMIN] {
        secrets.extend(private_secrets(&remote.installation, leaf));
        // The control: the PEM key file the workstation holds is the key
        // whose secrets these are.
        let pem = remote.installation.tls.private_key_pem(leaf);
        let in_file = found(pem.as_bytes(), &secrets);
        assert!(
            in_file.contains(&format!("{leaf} PKCS#8 as base64")),
            "{leaf}: {in_file:?}"
        );
    }

    let flags = [
        &Remote::workload(&remote.tenant, WORKLOAD)[..],
        &["--verbose", "--json"],
    ]
    .concat();
    let run = remote.run(&remote.trust_admin, &["principals", "create"], &flags);
    assert_eq!(run.code, 0, "{run:?}");
    let (_, run) = without_steps(run);
    assert_eq!(run.stderr, "", "{run:?}");
    let principal: Value = serde_json::from_str(&run.stdout).unwrap();
    let id = text(&principal, "id").to_owned();
    let refused_flags = [
        &Remote::workload(&remote.other_tenant, REFUSED_WORKLOAD)[..],
        &["--verbose"],
    ]
    .concat();
    let run = remote.run(
        &remote.trust_admin,
        &["principals", "create"],
        &refused_flags,
    );
    let (_, run) = without_steps(run);
    assert_eq!(run, refused("principals create", "forbidden"));
    let run = remote.run(
        &remote.trust_admin,
        &["principals", "get"],
        &["--tenant", &remote.tenant, "--principal", &id],
    );
    assert_eq!(run.code, 0, "{run:?}");

    let identity = credential_identity(&remote.installation.tls, TRUST_ADMIN);
    // The control for the dump's read: base64 text in a `bytea` column.
    let marker = base64(b"a64 dump control", STANDARD, true);
    sqlx::query("CREATE TABLE a64_dump_control (held bytea)")
        .execute(remote.pool())
        .await
        .unwrap();
    sqlx::query("INSERT INTO a64_dump_control VALUES ($1)")
        .bind(marker.as_bytes())
        .execute(remote.pool())
        .await
        .unwrap();
    let database = dump(remote.pool()).await;
    let output = remote.output.borrow().clone();
    let log = remote.finish().await;
    for (what, haystack, shown) in [
        (
            "the database",
            &database,
            vec![identity.as_str(), id.as_str(), marker.as_str()],
        ),
        (
            "the server log",
            &log,
            vec!["admin listener listening", "INSERT INTO principal"],
        ),
        ("the operator's output", &output, vec![id.as_str()]),
    ] {
        for public in shown {
            assert!(
                holds(haystack, public.as_bytes()),
                "{what} holds no {public}"
            );
        }
        assert_eq!(found(haystack, &secrets), Vec::<String>::new(), "{what}");
        // The control: each encoding of each secret, planted in the middle.
        let middle = haystack.len() / 2;
        for (name, secret) in &secrets {
            for (encoding, needle) in encodings(secret) {
                let planted = [&haystack[..middle], &needle, &haystack[middle..]].concat();
                let seen = found(&planted, &secrets);
                assert!(
                    seen.contains(&format!("{name} as {encoding}")),
                    "{what}: {name} as {encoding}: {seen:?}"
                );
            }
        }
    }
}
