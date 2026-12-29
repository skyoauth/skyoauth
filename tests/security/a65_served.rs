//! A65 over the served routes: the built `skyoauth-service` started with
//! `SKYOAUTH_SIGNATURE_ALGORITHMS=ed25519=refused`, and the built
//! `skyoauth-operator` over its deployment-local socket and its admin
//! listener (`docs/proposals/signature-algorithm-policy.md`, slice 2: the
//! policy refuses a refused algorithm for new use at every enrollment and
//! upload surface; tasks §8 row A65, "a refused key at each enrollment,
//! upload ... and trust source write"). [`super::a65`] drives the same
//! refusals on the library calls and their wire mapping
//! (`admin_http::from_admin_write`, `from_keyset_write`); here the routes,
//! the listener and the CLI are the binaries' own.
//!
//! **Tests of A65's `implemented` M1a stage.**
//!
//! **The stage** ([`served`]): [`super::a65_server_start`]'s installation,
//! its server started with `ed25519` refused (the row mirrors the
//! canonical text at its creation), then `bootstrap` over the socket with
//! `client_p256`'s key (P-256, allowed; the Ed25519 recovery key is exempt,
//! section 5), the bootstrapped operator an instance `security_admin`.
//! Every write is a `remote` command of the built operator as that operator
//! (`security::a22_binary::Workstation`), over real mutual TLS; the gate is
//! off as the first start leaves it, so an allowed write applies at once.
//! The keyset's tenant, the keyset parent (its admin route is not under
//! test here) and the operator's `trust_admin` binding in that tenant are
//! seeded with the registry's bare writers before the ledger is first read.
//!
//! **The contract** (`docs/contracts/public-api.md`): an operator
//! enrollment's or credential add's key "whose algorithm the signature
//! algorithm policy refuses" is 400 `invalid_request`; a checker create's
//! the same, "checked after the authorization"; a keyset version create
//! with "a key the deployment's signature algorithm policy refuses" is 400
//! `invalid_request` and writes nothing. Each refused run is made with
//! `--verbose` and asserted to be exit 1 with the CLI's refusal
//! `refused by the server: invalid_request` after exactly the steps
//! `instance read`, `response 200`, `request`, `response 400`
//! ([`assert_invalid_request`]): the route's own request, answered 400.
//! "Nothing written" is `security::ledger` (every table and the audit chain
//! head), read around each refusal. Each refusal has a P-256 control right
//! after it, applied, whose stored key algorithm is read with read-only
//! SQL. The socket's `issue-challenge` of an Ed25519 replacement is the
//! proposal's "Local socket bootstrap and `issue_challenge`" row:
//! `invalid_request`.
//!
//! **The binaries.** `SKYOAUTH_SERVICE_BIN` and `SKYOAUTH_OPERATOR_BIN`
//! must both be set, so these tests fail, never skip, without them.

use std::{
    ffi::OsString,
    fs,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use skyoauth_operator::local::{CallError, ErrorCode};
use skyoauth_service::{
    algorithm_policy::{DEFAULT_CANONICAL, PolicyKey},
    jwk::parse_stored,
    persistence::{
        PgPool,
        registry::{
            self, AdminRole, MAX_PAGE_SIZE, NewAdminRoleBinding, NewTenant, NewTrustKeyset, Page,
            Status,
        },
    },
};

use super::{
    a22_binary::{Run, Workstation, refused, without_steps},
    a48_server_start::Server,
    a65::{NEW_RECOVERY_SEED, NO_ED25519, RECOVERY_SEED, challenge_algorithm, hex, p256_spki},
    a65_server_start::{Installation, stop},
    ledger::{assert_unchanged, ledger},
    tls_fixture::{CLIENT_CA_REF, DEFAULT_BUNDLES, exchanges, same_answer_modulo_date},
    wire_fixture::{assert_wire_error, spki_der, wire_error},
};
use crate::harness::{
    admin_tls::{Presentation, Request, client_config, spki},
    local_client_round_trip::{operator_bin, run_checked},
};

/// The policy the server is started with.
const ED25519_REFUSED: &str = "ed25519=refused";

/// The bootstrapped operator: a P-256 leaf under `client_ca`.
const FIRST: &str = "client_p256";
/// Ed25519 keys, refused: the enrollment's, and the credential add's.
const ED25519_ENROLLED: &str = "client_ed25519";
const ED25519_ADDED: &str = "client_rsa_ca_ed25519";
/// P-256 keys, the controls: the enrollment's, and the credential add's.
const P256_ENROLLED: &str = "client_rsa_ca_p256";
const P256_ADDED: &str = "client_p384_ca_p256";

/// Trust anchors with a second CA of Ed25519 leaves, under the one
/// reference: `client_ca` has a single one.
const BOTH_CAS: &[(&str, &[&str])] = &[(CLIENT_CA_REF, &["client_ca", "client_ca_rsa"])];

/// The tenant and keyset of the keyset version uploads.
const TENANT: &str = "ten_a65";
const KEYSET: &str = "ks_a65";

/// The steps of a `--verbose` run whose route request was answered 400.
const AT_THE_REQUEST_400: [&str; 4] = ["instance read", "response 200", "request", "response 400"];

/// The public Ed25519 key of the refused keyset uploads (RFC 8037
/// appendix A.2's).
const ED25519_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
/// The public P-256 key of the control's upload (RFC 7517 appendix A.1's).
const P256_X: &str = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4";
const P256_Y: &str = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM";

/// The running server with `ed25519` refused, bootstrapped.
struct Served {
    installation: Installation,
    server: Server,
    /// The bootstrapped operator's ID.
    admin: String,
    /// Its workstation over the admin listener.
    first: Workstation,
}

/// See the module docs: the stage.
async fn served() -> Served {
    served_with(Some(ED25519_REFUSED), NO_ED25519, DEFAULT_BUNDLES).await
}

/// [`served`] with the server started with `algorithms`, which the row
/// mirrors as `mirrored`, trusting `bundles`.
async fn served_with(
    algorithms: Option<&str>,
    mirrored: &str,
    bundles: &'static [(&'static str, &'static [&'static str])],
) -> Served {
    let mut installation = Installation::new().await;
    installation.bundles = bundles;
    let (server, address) = installation.serve(algorithms, None).await;
    let (instance_id, stored, revision) = installation.policy().await.unwrap();
    assert_eq!((stored.as_str(), revision), (mirrored, 1));
    let key = file(
        &installation,
        "first.der",
        spki(&installation.tls, FIRST).as_ref(),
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
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let admin = line_value(&run.stdout, "admin_id");
    let first = Workstation::at(&installation.tls, &address, &instance_id, FIRST);
    Served {
        installation,
        server,
        admin,
        first,
    }
}

impl Served {
    fn pool(&self) -> &PgPool {
        &self.installation.pool
    }

    async fn finish(self) {
        stop(self.server);
        self.installation.finish().await;
    }
}

/// The file `name` of the installation's private directory holding
/// `bytes`: its path.
fn file(installation: &Installation, name: &str, bytes: &[u8]) -> String {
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

/// The quoted string value of the line `name: "..."` of `stdout`.
fn line_value(stdout: &str, name: &str) -> String {
    let prefix = format!("{name}: ");
    stdout
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .and_then(|value| serde_json::from_str(value).ok())
        .unwrap_or_else(|| panic!("no {name}: {stdout}"))
}

/// `run`, made with `--verbose`, is `command`'s exit 1 `invalid_request`
/// after its route request was answered 400, and nothing else.
#[track_caller]
fn assert_invalid_request(run: Run, command: &str) {
    let (steps, rest) = without_steps(run);
    assert_eq!(steps, AT_THE_REQUEST_400, "{command}: {rest:?}");
    assert_eq!(rest, refused(command, "invalid_request"), "{command}");
}

/// The object of a successful `--json` run whose `result` is `applied`.
#[track_caller]
fn applied(run: &Run) -> Value {
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let mut object: Value = serde_json::from_str(&run.stdout).unwrap();
    let result = object.as_object_mut().unwrap().remove("result");
    assert_eq!(result, Some(json!("applied")), "{run:?}");
    object
}

/// `words` with `flags` and `--verbose` by `served.first`: refused 400
/// `invalid_request`, nothing written.
async fn refused_write(served: &Served, words: &[&str], flags: &[&str]) {
    let before = ledger(served.pool()).await;
    let mut flags = flags.to_vec();
    flags.push("--verbose");
    let command = words.join(" ");
    assert_invalid_request(served.first.run(words, &flags), &command);
    assert_unchanged(&command, &before, &ledger(served.pool()).await);
}

/// `words` with `flags` and `--json` by `served.first`: applied, the
/// object it answered.
fn applied_write(served: &Served, words: &[&str], flags: &[&str]) -> Value {
    let mut flags = flags.to_vec();
    flags.push("--json");
    applied(&served.first.run(words, &flags))
}

fn text<'a>(object: &'a Value, name: &str) -> &'a str {
    object[name]
        .as_str()
        .unwrap_or_else(|| panic!("no {name}: {object}"))
}

/// The stored key algorithm of the operator credential `id`. Read-only
/// SQL (`AdminCredential` does not carry it).
async fn credential_algorithm(pool: &PgPool, id: &str) -> String {
    sqlx::query_scalar("SELECT key_algorithm FROM admin_credential WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The stored key algorithm of the checker `id`. Read-only SQL.
async fn checker_algorithm(pool: &PgPool, id: &str) -> String {
    sqlx::query_scalar("SELECT key_algorithm FROM resource_server_checker WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// With `ed25519` refused, an operator enrollment of an Ed25519 key over
/// `POST /admin/v1/operators` (`remote operators enroll`, acknowledged) is
/// 400 `invalid_request` and writes nothing; the enrollment of a P-256 key
/// right after it applies, its credential recording `p256`. A credential
/// add of an Ed25519 key to that operator over
/// `POST /admin/v1/operators/{admin}/credentials` (`remote credentials
/// add`, acknowledged) is 400 `invalid_request` and writes nothing; the
/// add of a P-256 key applies, recording `p256`.
#[tokio::test(flavor = "multi_thread")]
async fn a65_neg_the_served_operator_enrollment_and_credential_add_of_a_refused_key_are_refused() {
    let served = served().await;
    let tls = &served.installation.tls;
    let key = |leaf: &str| {
        file(
            &served.installation,
            &format!("{leaf}.der"),
            spki(tls, leaf).as_ref(),
        )
    };
    let enroll = |file: &str| -> Vec<String> {
        [
            "--public-key",
            file,
            "--trust-anchor-ref",
            CLIENT_CA_REF,
            "--acknowledge-widening",
        ]
        .map(str::to_owned)
        .to_vec()
    };
    let words = ["operators", "enroll"];

    let refused_key = key(ED25519_ENROLLED);
    let flags = enroll(&refused_key);
    let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
    refused_write(&served, &words, &flags).await;
    let control_key = key(P256_ENROLLED);
    let flags = enroll(&control_key);
    let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
    let enrolled = applied_write(&served, &words, &flags);
    let operator = text(&enrolled["operator"], "id").to_owned();
    let credential = text(&enrolled["credential"], "id").to_owned();
    assert_eq!(
        credential_algorithm(served.pool(), &credential).await,
        "p256"
    );

    let words = ["credentials", "add"];
    for (leaf, refused) in [(ED25519_ADDED, true), (P256_ADDED, false)] {
        let key_file = key(leaf);
        let mut flags = vec!["--operator".to_owned(), operator.clone()];
        flags.extend(enroll(&key_file));
        let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
        if refused {
            refused_write(&served, &words, &flags).await;
        } else {
            let added = applied_write(&served, &words, &flags);
            assert_eq!(added["admin_id"], json!(operator), "{added}");
            let id = text(&added, "id");
            assert_eq!(credential_algorithm(served.pool(), id).await, "p256");
        }
    }
    served.finish().await;
}

/// With `ed25519` refused, a checker create of an Ed25519 key over
/// `POST /admin/v1/resource-servers/{rs}/checker-identities` (`remote
/// checkers create`, enabled and disabled alike) is 400 `invalid_request`
/// and writes nothing; the create of a P-256 key right after it applies,
/// recording `p256`. The resource server is created over its route first.
#[tokio::test(flavor = "multi_thread")]
async fn a65_neg_the_served_checker_create_of_a_refused_key_is_refused() {
    let served = served().await;
    let body = json!({
        "audience": "https://a65.example", "name": "A65 API", "allowed_profiles": ["wif"],
        "scopes": ["read"], "constraint_versions": [{"version": 1, "dimensions": {}}],
        "status": "enabled",
    });
    let body_file = file(
        &served.installation,
        "server.json",
        body.to_string().as_bytes(),
    );
    let server = applied_write(
        &served,
        &["resource-servers", "create"],
        &["--body", &body_file],
    );
    let server = text(&server, "id").to_owned();
    let words = ["checkers", "create"];
    let ed25519 = file(&served.installation, "checker-ed25519.der", &spki_der(0x65));
    for status in ["enabled", "disabled"] {
        let flags = [
            "--resource-server",
            &server,
            "--public-key",
            &ed25519,
            "--status",
            status,
        ];
        refused_write(&served, &words, &flags).await;
    }
    let p256 = file(&served.installation, "checker-p256.der", &p256_spki());
    let flags = [
        "--resource-server",
        &server,
        "--public-key",
        &p256,
        "--status",
        "enabled",
    ];
    let checker = applied_write(&served, &words, &flags);
    assert_eq!(checker["key_algorithm"], json!("p256"), "{checker}");
    assert_eq!(
        checker_algorithm(served.pool(), text(&checker, "id")).await,
        "p256"
    );
    served.finish().await;
}

/// Now, in microseconds since the epoch, to the second: the served
/// server reads the system clock, so a version's window is set from it.
fn now_micros() -> i64 {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    i64::try_from(seconds).unwrap() * 1_000_000
}

/// A create body of an enabled version of `keys`, valid from now for 30
/// days.
fn version_body(keys: Vec<Value>) -> String {
    let now = now_micros();
    let days = i64::try_from(Duration::from_secs(30 * 86_400).as_micros()).unwrap();
    json!({
        "public_jwks": {"keys": keys},
        "effective_at": now,
        "expires_at": now + days,
        "status": "enabled",
        "provenance": {"supplied_by": "a65"},
    })
    .to_string()
}

/// With `ed25519` refused, a keyset version create over
/// `POST /admin/v1/tenants/{tenant}/keysets/{keyset}/versions` (`remote
/// keyset-versions create`, acknowledged) whose key is Ed25519, with an
/// `EdDSA` `alg` and with none, is 400 `invalid_request` and writes
/// nothing; the create of a P-256 key right after it applies at once (the
/// gate is off), one version stored.
#[tokio::test(flavor = "multi_thread")]
async fn a65_neg_the_served_keyset_upload_of_a_refused_key_is_refused() {
    let served = served().await;
    let pool = served.pool();
    registry::test_support::create_tenant(
        pool,
        &NewTenant {
            id: TENANT.into(),
            name: "Tenant A65".into(),
            secret_namespace: "ns_a65".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_trust_keyset(
        pool,
        &NewTrustKeyset {
            id: KEYSET.into(),
            tenant_id: TENANT.into(),
            name: "keyset-a65".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: "rb_a65_trust".into(),
            admin_id: served.admin.clone(),
            role: AdminRole::TrustAdmin,
            tenant_id: Some(TENANT.into()),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let words = ["keyset-versions", "create"];
    let ed25519 = json!({"kty": "OKP", "crv": "Ed25519", "kid": "a65-ed25519", "x": ED25519_X});
    let mut with_alg = ed25519.clone();
    with_alg["alg"] = json!("EdDSA");
    for (name, key) in [("ed25519.json", ed25519), ("ed25519-alg.json", with_alg)] {
        let body = file(
            &served.installation,
            name,
            version_body(vec![key]).as_bytes(),
        );
        let flags = [
            "--tenant",
            TENANT,
            "--keyset",
            KEYSET,
            "--body",
            &body,
            "--acknowledge-widening",
        ];
        refused_write(&served, &words, &flags).await;
    }
    let p256 = json!({"kty": "EC", "crv": "P-256", "kid": "a65-p256", "x": P256_X, "y": P256_Y});
    let body = file(
        &served.installation,
        "p256.json",
        version_body(vec![p256]).as_bytes(),
    );
    let flags = [
        "--tenant",
        TENANT,
        "--keyset",
        KEYSET,
        "--body",
        &body,
        "--acknowledge-widening",
    ];
    let version = applied_write(&served, &words, &flags);
    assert_eq!(
        (&version["keyset_id"], &version["status"]),
        (&json!(KEYSET), &json!("enabled")),
        "{version}"
    );
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM trust_keyset_version")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(stored, 1);
    let versions =
        registry::list_trust_keyset_versions(pool, TENANT, KEYSET, Page::first(MAX_PAGE_SIZE))
            .await
            .unwrap();
    assert_eq!(versions.len(), 1);
    assert_eq!(json!(versions[0].id), version["id"]);
    let text = serde_json::to_vec(&versions[0].public_jwks).unwrap();
    let keys = parse_stored(&text).unwrap();
    let stored_keys: Vec<PolicyKey> = keys.keys().iter().map(|k| k.key().policy_key()).collect();
    assert_eq!(stored_keys, [PolicyKey::P256]);
    served.finish().await;
}

/// With `ed25519` refused, the built operator's `issue-challenge` over the
/// built server's socket for an Ed25519 replacement key is refused
/// `invalid_request` (exit 1, nothing on standard output, the CLI's refusal
/// and its note on the empty `--out` on standard error) and writes
/// nothing; the issue for a P-256 replacement right after it is issued,
/// its row recording `p256`.
#[tokio::test(flavor = "multi_thread")]
async fn a65_neg_the_served_socket_issue_of_a_refused_replacement_key_is_refused() {
    let served = served().await;
    let new_key = hex(&SigningKey::from_bytes(&NEW_RECOVERY_SEED)
        .verifying_key()
        .to_bytes());
    let issue = |name: &str, der: &[u8]| {
        let key = file(&served.installation, name, der);
        let out = served
            .installation
            .files
            .file(&format!("{name}.challenge"), "");
        fs::remove_file(&out).unwrap();
        local(
            &served.installation,
            "issue-challenge",
            &[
                "--credential-spki",
                &key,
                "--trust-anchor",
                CLIENT_CA_REF,
                "--new-recovery-key",
                &new_key,
                "--out",
                out.to_str().unwrap(),
            ],
        )
    };
    let before = ledger(served.pool()).await;
    let run = issue("replacement-ed25519.der", &spki_der(0x66));
    assert_eq!(
        run,
        Run {
            code: 1,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: refused ({}): {}\n--out was created and is left empty: \
                 remove it\n",
                ErrorCode::InvalidRequest.as_str(),
                CallError::Refused(ErrorCode::InvalidRequest)
            ),
        }
    );
    assert_unchanged(
        "a refused socket issue",
        &before,
        &ledger(served.pool()).await,
    );
    let run = issue("replacement-p256.der", &p256_spki());
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let id = line_value(&run.stdout, "operation_id");
    assert_eq!(
        challenge_algorithm(served.pool(), &id).await.as_deref(),
        Some("p256")
    );
    served.finish().await;
}

/// Slice 4: a server restarted with `p256` `blocked` refuses the
/// bootstrapped operator, whose credential is on a P-256 key and stays
/// enabled, at its reads and writes, writing nothing, with the answer a
/// disabled operator on an unblocked key gets: the same status, body bytes
/// and headers but `date`, and the same output of the CLI. Two operators on
/// Ed25519 keys, enrolled before, are served; one then disables the other.
#[tokio::test(flavor = "multi_thread")]
async fn a65_neg_a_blocked_credential_is_refused_over_the_listener_as_a_disabled_one_is() {
    let served = served_with(None, DEFAULT_CANONICAL, BOTH_CAS).await;
    let security_admin = |leaf: &str| {
        let key = file(
            &served.installation,
            &format!("{leaf}.der"),
            spki(&served.installation.tls, leaf).as_ref(),
        );
        let enrolled = applied_write(
            &served,
            &["operators", "enroll"],
            &[
                "--public-key",
                &key,
                "--trust-anchor-ref",
                CLIENT_CA_REF,
                "--acknowledge-widening",
            ],
        );
        let id = text(&enrolled["operator"], "id").to_owned();
        applied_write(
            &served,
            &["operator-roles", "create"],
            &[
                "--operator",
                &id,
                "--role",
                "security_admin",
                "--acknowledge-widening",
            ],
        );
        id
    };
    security_admin(ED25519_ENROLLED);
    let disabled_id = security_admin(ED25519_ADDED);

    let Served {
        installation,
        server,
        ..
    } = served;
    stop(server);
    let (server, address) = installation.serve(Some("p256=blocked"), None).await;
    let (instance_id, ..) = installation.policy().await.unwrap();
    let workstation = |leaf| Workstation::at(&installation.tls, &address, &instance_id, leaf);
    let (first, second) = (workstation(FIRST), workstation(ED25519_ENROLLED));
    let disabled = workstation(ED25519_ADDED);
    let list: &[&str] = &["operators", "list"];
    let create: &[&str] = &["tenants", "create"];
    let tenant: &[&str] = &["--name", "refused", "--status", "disabled"];
    // The controls: both Ed25519 operators are served, the one before it
    // is disabled.
    for workstation in [&second, &disabled] {
        let read = workstation.run(list, &[]);
        assert_eq!((read.code, read.stderr.as_str()), (0, ""), "{read:?}");
    }
    applied(&second.run(
        &["operators", "disable"],
        &["--operator", &disabled_id, "--json"],
    ));

    let before = ledger(&installation.pool).await;
    let runs = |who: &Workstation| [who.run(list, &[]), who.run(create, tenant)];
    let blocked = runs(&first);
    for run in &blocked {
        assert_eq!((run.code, run.stdout.as_str()), (1, ""), "{run:?}");
        assert!(
            run.stderr
                .contains("refused by the server: unauthenticated"),
            "{run:?}"
        );
    }
    assert_eq!(blocked, runs(&disabled));
    let answers = async |leaf| {
        let requests = vec![
            Request::get("/admin/v1/operators"),
            Request::post(
                "/admin/v1/tenants",
                br#"{"name":"refused","status":"disabled"}"#.to_vec(),
            )
            .header("Content-Type", "application/json"),
        ];
        let config = client_config(&installation.tls, Some(&Presentation::leaf(leaf)));
        exchanges(address.parse().unwrap(), config, requests)
            .await
            .into_iter()
            .map(Result::unwrap)
            .collect::<Vec<_>>()
    };
    let (blocked, disabled) = (answers(FIRST).await, answers(ED25519_ADDED).await);
    assert_eq!((blocked.len(), disabled.len()), (2, 2));
    for (blocked, disabled) in blocked.iter().zip(&disabled) {
        assert_wire_error(blocked, &wire_error("unauthenticated"), "blocked");
        same_answer_modulo_date(blocked, disabled)
            .unwrap_or_else(|diff| panic!("not the disabled operator's answer:\n{diff}"));
    }
    assert_unchanged(
        "a blocked and a disabled operator",
        &before,
        &ledger(&installation.pool).await,
    );
    // The blocked operator is still enabled: its key alone refuses it.
    let status: String = sqlx::query_scalar(
        "SELECT a.status FROM admin_identity a JOIN admin_credential c ON c.admin_id = a.id \
         WHERE c.key_algorithm = 'p256'",
    )
    .fetch_one(&installation.pool)
    .await
    .unwrap();
    assert_eq!(status, "enabled");
    stop(server);
    installation.finish().await;
}
