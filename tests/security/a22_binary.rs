//! A22 with the built `skyoauth-operator` binary against the real admin
//! listener: the remote reads of `docs/proposals/operator-cli-remote.md`
//! (S9b PR 1a), run as a process, answered by the service's own listener
//! over real mutual TLS on the stage of [`super::a22_tls`] (one fresh
//! database, the instance bootstrapped, `op_i1` seeded). The operator's own
//! tests (`operator/tests/cli/remote*.rs`) run the binary against a
//! canned in-process server, and `security::a22_tls` runs the harness's
//! client against the listener: nothing else joins the two, so a route, a
//! member name, a page's shape or an error code that the binary and the
//! service understand differently fails here.
//!
//! **The binary** is the file `SKYOAUTH_OPERATOR_BIN` names (the job builds
//! it: `harness::local_client_round_trip::operator_bin`, which fails when
//! the variable is unset, empty, not absolute or names no file, so no test
//! here passes without running the binary). Each run goes through coreutils
//! `timeout` with an empty environment, must exit with a code of 0 to 6 and
//! print printable ASCII only, and may print neither the endpoint, the
//! server name nor a path of the workstation's files.
//!
//! **The workstation**: a private directory with the server CA bundle, the
//! client leaf's certificate and its key (mode 0600, the running user's).
//! The binary connects to the listener's `127.0.0.1` address under the
//! server name `localhost`, with the instance ID the stage bootstrapped.
//! The fixture's good certificates are valid from 2026-01-01 to
//! 2126-01-01, and the binary reads the system clock.
//!
//! **A22 M1a.** Registered on A22's M1a stage (scope `operator`), which is
//! `implemented`: these tests are part of its evidence. The write commands
//! are the other `a22_binary*` modules'; this one has the reads and the
//! refusals at the instance read (an unenrolled chain, a revoked
//! credential, a disabled identity, a disabled role binding, another
//! instance ID), and the handshake's.
//!
//! **No request count.** No test counts the requests the listener saw
//! during a refused handshake: `ServedListener` has no counter (a
//! production hook would be needed), the reads write nothing to the ledger
//! or the audit chain, and a relay sees only ciphertext. A handshake
//! refusal ends before any HTTP, so the evidence is the operator's exact
//! alert message with an empty standard output, the unchanged ledger and
//! audit head, and a control read by a good leaf afterwards.

use std::{collections::BTreeSet, ffi::OsString, fs, os::unix::fs::PermissionsExt, path::PathBuf};

use serde_json::{Value, json};
use skyoauth_service::persistence::registry::{
    self, AdminRole, AdminRoleBindingChanges, AssertionProfile, EgressPurpose, JsonObject,
    NewAdminRoleBinding, NewEgressAllowlistEntry, NewTenant, NewTrustSource, ReplayMode, Status,
    TrustSourceKind,
};

use super::{
    a22_tls::{INSTANCE_ID, READS, Stage, stage},
    ledger::{assert_unchanged, ledger},
    tls_fixture::{CLIENT_CA_2_REF, CLIENT_CA_REF, PrivateDir},
    wire_fixture::{SeededOperation, at, seed_operation},
};
use crate::harness::{
    admin_tls::Fixture,
    local_client_round_trip::{operator_bin, run_checked},
};

/// The server name the binary checks the listener's certificate for.
const SERVER_NAME: &str = "localhost";

/// One run of the binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Run {
    pub(super) code: i32,
    pub(super) stdout: String,
    pub(super) stderr: String,
}

/// The operator's workstation for one client leaf: its files, and the
/// listener's endpoint.
pub(super) struct Workstation {
    _dir: PrivateDir,
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    endpoint: String,
    /// The `--instance-id` of its runs.
    instance: String,
    /// What no output may hold: the endpoint, the server name and the
    /// paths.
    hidden: Vec<String>,
}

impl Workstation {
    /// The workstation of `leaf` (a fixture leaf of the stage's TLS
    /// fixture), the listener of `stage` as its endpoint.
    fn new(stage: &Stage, leaf: &str) -> Self {
        Self::at(&stage.tls, stage.listener.address(), INSTANCE_ID, leaf)
    }

    /// The workstation of `leaf` of `tls`'s fixture for the listener at
    /// `address` of the instance `instance`.
    pub(super) fn at(
        tls: &Fixture,
        address: impl std::fmt::Display,
        instance: &str,
        leaf: &str,
    ) -> Self {
        let dir = PrivateDir::new();
        let ca = dir.file("ca.pem", tls.certificate_pem("server_ca"));
        let cert = dir.file("client.pem", tls.certificate_pem(leaf));
        let key = dir.file("client.key", tls.private_key_pem(leaf));
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let endpoint = address.to_string();
        let hidden = [
            endpoint.clone(),
            SERVER_NAME.to_owned(),
            ca.display().to_string(),
            cert.display().to_string(),
            key.display().to_string(),
        ]
        .to_vec();
        Self {
            _dir: dir,
            ca,
            cert,
            key,
            endpoint,
            instance: instance.to_owned(),
            hidden,
        }
    }

    /// `remote FAMILY COMMAND` of the binary with every connection flag,
    /// then `more`: the run, checked as the module's header says.
    pub(super) fn run(&self, words: &[&str], more: &[&str]) -> Run {
        self.run_as_instance(&self.instance, words, more)
    }

    /// [`Workstation::run`] with `--instance-id` `instance`.
    fn run_as_instance(&self, instance: &str, words: &[&str], more: &[&str]) -> Run {
        let mut arguments: Vec<OsString> = ["remote"].iter().map(OsString::from).collect();
        arguments.extend(words.iter().map(OsString::from));
        for (flag, value) in [
            ("--endpoint", self.endpoint.as_str()),
            ("--server-name", SERVER_NAME),
            ("--instance-id", instance),
        ] {
            arguments.extend([flag.into(), value.into()]);
        }
        for (flag, path) in [
            ("--ca", &self.ca),
            ("--cert", &self.cert),
            ("--key", &self.key),
        ] {
            arguments.extend([flag.into(), path.as_os_str().to_owned()]);
        }
        arguments.extend(more.iter().map(OsString::from));
        let run = run_binary(&arguments);
        for needle in &self.hidden {
            assert!(
                !run.stdout.contains(needle) && !run.stderr.contains(needle),
                "{needle:?} is printed: {run:?}"
            );
        }
        run
    }
}

/// Runs the binary with `arguments`: [`run_checked`] (under `timeout` with
/// an empty environment, an exit code of 0 to 6, printable ASCII only).
fn run_binary(arguments: &[OsString]) -> Run {
    let (code, stdout, stderr) = run_checked(&operator_bin(), arguments, "remote");
    Run {
        code,
        stdout,
        stderr,
    }
}

/// The stage with `client_ed25519` enrolled as an instance
/// `security_admin` under `client_ca`'s reference, and its workstation.
async fn enrolled() -> (Stage, Workstation) {
    let stage = stage().await;
    let sec = Some((AdminRole::SecurityAdmin, None));
    stage.enroll("client_ed25519", CLIENT_CA_REF, sec).await;
    let workstation = Workstation::new(&stage, "client_ed25519");
    (stage, workstation)
}

/// The binary's `remote operations get --operation op_i1 --json` against
/// the real listener prints the object the router answers for the same
/// request, as the command prints a read object with `--json`: the
/// answer's body with `"result":"ok"` as its last member, and a new line
/// (`operator/tests/cli/remote_reads.rs`), so a member the service names
/// differently from the operator, or a changed shape, fails the byte
/// comparison. Exit 0, nothing on standard error.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_reads_the_instance_operation_the_listener_serves() {
    let (stage, workstation) = enrolled().await;
    let uri = READS[1];
    let identity = stage.identity("client_ed25519");
    let router = stage.oneshot(Some(&identity), uri, &[]).await;
    assert_eq!(router.status, axum::http::StatusCode::OK, "{router:?}");
    let body = String::from_utf8(router.body.to_vec()).unwrap();
    let object: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(object["id"], "op_i1", "{body}");
    let head = body.strip_suffix('}').unwrap_or_else(|| panic!("{body}"));

    let run = workstation.run(&["operations", "get"], &["--operation", "op_i1", "--json"]);
    assert_eq!(
        run,
        Run {
            code: 0,
            stdout: format!("{head},\"result\":\"ok\"}}\n"),
            stderr: String::new(),
        }
    );
    stage.finish().await;
}

/// The next line of every run that exits 6 (`UNCHANGED_NEXT`).
pub(super) const UNCHANGED_NEXT: &str =
    "Nothing was changed by this command: it may be run again.\n";

/// A refusal of the server's catalogue is exit 1 with its code, nothing on
/// standard output.
pub(super) fn refused(command: &str, code: &str) -> Run {
    Run {
        code: 1,
        stdout: String::new(),
        stderr: format!("skyoauth-operator: remote {command}: refused by the server: {code}\n"),
    }
}

/// `remote operations list --json` pages of the real listener, followed
/// through `next` and `--after` as the operator sends them (`after` alone,
/// never a `limit`): 101 more instance operations than the stage's `op_i1`,
/// 102 in all, so the list is a first page of the default 100 and a second
/// of 2, in ID byte-wise order. Every page is one line of exactly
/// `{operations, next, result}`; the first page's `next` is its last ID,
/// which the binary sends back, and the second's is `null`.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_pages_through_the_operations_the_listener_serves() {
    const EXTRA: usize = 101;
    let (stage, workstation) = enrolled().await;
    for n in 0..EXTRA {
        let id = format!("op_p{n:03}");
        let Value::Object(plan) = serde_json::json!({"requester_credential_id": "crd_first"})
        else {
            unreachable!()
        };
        seed_operation(
            &stage.pool,
            &SeededOperation {
                id: &id,
                tenant: None,
                actor: "adm_first",
                kind: "instance_security_policy_update",
                plan,
                approves: None,
            },
        )
        .await;
    }
    // The pages, in order: the instance operations by ID byte-wise (the
    // lists' order, `docs/contracts/public-api.md`), a default page of
    // 100, then the 2 behind it.
    let mut expected: Vec<String> = (0..EXTRA).map(|n| format!("op_p{n:03}")).collect();
    expected.push("op_i1".to_owned());
    expected.sort();
    let mut pages: Vec<Vec<String>> = Vec::new();
    let mut nexts: Vec<Value> = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let mut more = vec!["--json"];
        if let Some(after) = &after {
            more.extend(["--after", after]);
        }
        let run = workstation.run(&["operations", "list"], &more);
        assert_eq!(run.code, 0, "{run:?}");
        assert_eq!(run.stderr, "", "{run:?}");
        assert_eq!(run.stdout.matches('\n').count(), 1, "one line: {run:?}");
        let page: Value = serde_json::from_str(&run.stdout).unwrap();
        let members: BTreeSet<&str> = page
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            members,
            BTreeSet::from(["next", "operations", "result"]),
            "{run:?}"
        );
        assert_eq!(page["result"], "ok");
        pages.push(
            page["operations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|operation| operation["id"].as_str().unwrap().to_owned())
                .collect(),
        );
        nexts.push(page["next"].clone());
        assert!(pages.len() <= 3, "the pages do not end: {nexts:?}");
        match page["next"].as_str() {
            Some(next) => after = Some(next.to_owned()),
            None => break,
        }
    }
    assert_eq!(
        pages,
        [expected[..100].to_vec(), expected[100..].to_vec()],
        "{nexts:?}"
    );
    assert_eq!(nexts, [json!(expected[99]), Value::Null]);
    stage.finish().await;
}

/// A chain no credential names is the server's 401: the instance read is
/// answered `unauthenticated`, so the command is exit 1 with that code
/// and nothing on standard output.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_with_an_unenrolled_certificate_is_refused_unauthenticated() {
    let stage = stage().await;
    let workstation = Workstation::new(&stage, "client_ed25519");
    let before = ledger(&stage.pool).await;
    let run = workstation.run(&["operations", "list"], &[]);
    assert_eq!(run, refused("operations list", "unauthenticated"));
    let run = workstation.run(&["operations", "get"], &["--operation", "op_i1"]);
    assert_eq!(run, refused("operations get", "unauthenticated"));
    assert_unchanged("the refused reads", &before, &ledger(&stage.pool).await);
    stage.finish().await;
}

/// Another installation's instance ID is exit 1 before any operation is
/// asked: the server's `instance_id` is not `--instance-id`, and neither
/// ID is printed (the run's checks cover the workstation's own strings;
/// the stage's ID is checked here).
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_with_another_instance_id_stops_at_the_identity() {
    const OTHER: &str = "019a9f3c-5b2e-7c41-9d8e-0000000b33f2";
    let (stage, workstation) = enrolled().await;
    let before = ledger(&stage.pool).await;
    for (words, more) in [
        (vec!["operations", "list"], vec![]),
        (vec!["operations", "get"], vec!["--operation", "op_i1"]),
    ] {
        let run = workstation.run_as_instance(OTHER, &words, &more);
        assert_eq!(
            run,
            Run {
                code: 1,
                stdout: String::new(),
                stderr: format!(
                    "skyoauth-operator: remote {} {}: the server's instance_id is not \
                     --instance-id: this endpoint is not the expected installation, or \
                     --instance-id is wrong\n",
                    words[0], words[1]
                ),
            }
        );
        assert!(!run.stderr.contains(INSTANCE_ID) && !run.stderr.contains(OTHER));
    }
    assert_unchanged("the mismatches", &before, &ledger(&stage.pool).await);
    stage.finish().await;
}

/// A leaf of another CA, enrolled as an instance `security_admin` all the
/// same, is refused in the handshake: the binary is exit 6 with the
/// operator's documented message naming the alert `UnknownCA`, its
/// next line, and nothing on standard output; the ledger is unchanged.
/// The control, `client_ed25519`, reads on the same listener afterwards.
/// (No request counter: the harness's own `a22_tls` refusals assert the
/// handshake's end, and nothing the binary prints is an answer.)
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_with_a_certificate_of_another_ca_ends_in_the_handshake() {
    let (stage, good) = enrolled().await;
    let sec = Some((AdminRole::SecurityAdmin, None));
    stage
        .enroll("client_unrelated_ca", CLIENT_CA_REF, sec)
        .await;
    let other = Workstation::new(&stage, "client_unrelated_ca");
    let before = ledger(&stage.pool).await;
    for words in [["operations", "list"], ["operations", "get"]] {
        let more: &[&str] = if words[1] == "get" {
            &["--operation", "op_i1"]
        } else {
            &[]
        };
        let run = other.run(&words, more);
        assert_eq!(
            run,
            Run {
                code: 6,
                stdout: String::new(),
                stderr: format!(
                    "skyoauth-operator: remote {} {}: the instance read was sent, but the \
                     server ended the connection with the TLS alert UnknownCA (a refused \
                     client certificate ends so)\n{UNCHANGED_NEXT}",
                    words[0], words[1]
                ),
            }
        );
    }
    assert_unchanged(
        "the refused handshakes",
        &before,
        &ledger(&stage.pool).await,
    );
    let run = good.run(&["operations", "list"], &["--json"]);
    assert_eq!(run.code, 0, "{run:?}");
    stage.finish().await;
}

/// A tenant's `trust_admin` reads its own tenant's trust sources through
/// the binary, and the same command with only `--tenant` changed is the
/// 403 of a tenant it does not hold (A49): `ten_zzz`, which does not
/// exist, and `ten_b`, which does, are each exit 1 `forbidden` for the list
/// and for the single read, with the ledger unchanged. The controls come
/// first: list and get of `ten_a`'s seeded source are exit 0 with that
/// source, so the refusal is the tenant's and not the role's or the
/// route's.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_of_a_tenant_trust_admin_on_another_tenant_is_forbidden() {
    let stage = stage().await;
    for tenant in ["ten_a", "ten_b"] {
        registry::test_support::create_tenant(
            &stage.pool,
            &NewTenant {
                id: tenant.into(),
                name: format!("Tenant {tenant}"),
                secret_namespace: tenant.replace("ten_", "ns_"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    registry::test_support::create_egress_allowlist_entry(
        &stage.pool,
        &NewEgressAllowlistEntry {
            id: "egr_a22_sources".into(),
            purpose: EgressPurpose::OidcDiscovery,
            exact_destination: "https://issuer.example/.well-known/openid-configuration".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_trust_source(
        &stage.pool,
        &NewTrustSource {
            id: "tsrc_a22".into(),
            tenant_id: "ten_a".into(),
            name: "a22-source-of-ten_a".into(),
            kind: TrustSourceKind::OidcDiscovery,
            exact_issuer: "https://issuer.example".into(),
            discovery_url: Some("https://issuer.example/.well-known/openid-configuration".into()),
            jwks_keyset_id: None,
            cluster_id: None,
            token_review_endpoint: None,
            ca_bundle_ref: None,
            ca_fingerprint: None,
            reviewer_credential_ref: None,
            review_timeout_ms: None,
            audiences: vec!["https://identity.example.com".into()],
            algorithms: Some(vec!["ES256".into()]),
            proof_bounds: JsonObject::new(),
            assertion_profile: AssertionProfile::OnDemandJwt,
            stale_revocation_acknowledged: None,
            replay_mode: ReplayMode::SingleUse,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let trust = Some((AdminRole::TrustAdmin, Some("ten_a")));
    stage.enroll("client_ed25519", CLIENT_CA_REF, trust).await;
    let workstation = Workstation::new(&stage, "client_ed25519");

    let run = workstation.run(&["trust-sources", "list"], &["--tenant", "ten_a", "--json"]);
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let page: Value = serde_json::from_str(&run.stdout).unwrap();
    let sources = page["sources"].as_array().unwrap();
    assert_eq!(sources.len(), 1, "{run:?}");
    assert_eq!(sources[0]["id"], "tsrc_a22", "{run:?}");
    let run = workstation.run(
        &["trust-sources", "get"],
        &["--tenant", "ten_a", "--source", "tsrc_a22", "--json"],
    );
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let source: Value = serde_json::from_str(&run.stdout).unwrap();
    assert_eq!(source["id"], "tsrc_a22", "{run:?}");

    let before = ledger(&stage.pool).await;
    for tenant in ["ten_zzz", "ten_b"] {
        let run = workstation.run(&["trust-sources", "list"], &["--tenant", tenant, "--json"]);
        assert_eq!(run, refused("trust-sources list", "forbidden"), "{tenant}");
        let run = workstation.run(
            &["trust-sources", "get"],
            &["--tenant", tenant, "--source", "tsrc_a22", "--json"],
        );
        assert_eq!(run, refused("trust-sources get", "forbidden"), "{tenant}");
    }
    assert_unchanged("the refused reads", &before, &ledger(&stage.pool).await);
    stage.finish().await;
}

// ---------------------------------------------------------------------------
// The levers: a revoked credential, a disabled identity, a disabled binding

/// The commands every lever test runs: the two operation reads and a write,
/// the gate's toggle on at the bootstrapped revision 1 (gated: with a
/// usable instance `security_admin` it is a 202 pending, public-api API-156).
const LEVER_COMMANDS: [(&[&str], &[&str]); 3] = [
    (&["operations", "list"], &[]),
    (&["operations", "get"], &["--operation", "op_i1"]),
    (
        &["instance-security-policy", "update"],
        &[
            "--widening-second-approver",
            "true",
            "--expected-revision",
            "1",
        ],
    ),
];

/// The stage with `client_ed25519` (the lever's operator) and
/// `client_ca2_ed25519` (the control, under the other CA) enrolled as
/// instance `security_admin`s, and their workstations; `client_ed25519`'s
/// two reads succeed first through the binary (exit 0).
async fn levered() -> (Stage, Workstation, Workstation) {
    let (stage, workstation) = enrolled().await;
    let sec = Some((AdminRole::SecurityAdmin, None));
    stage
        .enroll("client_ca2_ed25519", CLIENT_CA_2_REF, sec)
        .await;
    let control = Workstation::new(&stage, "client_ca2_ed25519");
    for (words, more) in &LEVER_COMMANDS[..2] {
        let run = workstation.run(words, more);
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    }
    (stage, workstation, control)
}

/// The connection's setup steps, in their order, before the instance read
/// (`docs/proposals/operator-cli-remote.md`, "Output and redaction":
/// resolve, connect, handshake, checks, instance read, request, response).
const SETUP_STEPS: [&str; 4] = ["resolve", "connect", "handshake", "checks"];

/// `run`, made with `--verbose`, without its step lines (`skyoauth-operator:
/// step: NAME`, the proposal's "Output and redaction": the step names and
/// the HTTP status), and its steps after the first connection's setup
/// ([`SETUP_STEPS`], skipped only as that prefix). Panics if a step other
/// than the instance read comes first after the setup: no request or
/// response may precede the identity read.
pub(super) fn without_steps(run: Run) -> (Vec<String>, Run) {
    const STEP: &str = "skyoauth-operator: step: ";
    let (steps, rest): (Vec<&str>, Vec<&str>) = run
        .stderr
        .split_inclusive('\n')
        .partition(|line| line.starts_with(STEP));
    let steps: Vec<String> = steps
        .iter()
        .map(|line| line[STEP.len()..].trim_end().to_owned())
        .collect();
    let setup = steps
        .iter()
        .zip(SETUP_STEPS)
        .take_while(|(step, expected)| step == expected)
        .count();
    let steps = steps[setup..].to_vec();
    assert!(
        steps.first().is_none_or(|step| step == "instance read"),
        "a step before the instance read, after the setup {:?}: {steps:?}",
        &SETUP_STEPS[..setup]
    );
    let rest = Run {
        stderr: rest.concat(),
        ..run
    };
    (steps, rest)
}

/// [`without_steps`] skips the setup steps only as the first connection's
/// prefix, keeps every step from the instance read on, and refuses a
/// request or a response that comes before the instance read.
#[test]
fn without_steps_keeps_everything_after_the_setup_and_refuses_an_early_request() {
    let run = |steps: &[&str]| Run {
        code: 1,
        stdout: String::new(),
        stderr: steps
            .iter()
            .map(|step| format!("skyoauth-operator: step: {step}\n"))
            .chain(["skyoauth-operator: refused\n".to_owned()])
            .collect(),
    };
    let full = [
        "resolve",
        "connect",
        "handshake",
        "checks",
        "instance read",
        "response 200",
        "request",
        "response 403",
    ];
    let (steps, rest) = without_steps(run(&full));
    assert_eq!(steps, full[4..]);
    assert_eq!(rest.stderr, "skyoauth-operator: refused\n");
    let (steps, _) = without_steps(run(&full[..3]));
    assert!(steps.is_empty(), "{steps:?}");
    for early in [
        &[
            "resolve",
            "connect",
            "handshake",
            "checks",
            "request",
            "response 200",
            "instance read",
        ][..],
        &[
            "resolve",
            "connect",
            "handshake",
            "checks",
            "response 200",
            "instance read",
        ],
        &[
            "request",
            "response 200",
            "resolve",
            "connect",
            "handshake",
            "checks",
            "instance read",
        ],
        &[
            "resolve",
            "connect",
            "handshake",
            "request",
            "instance read",
        ],
    ] {
        let refused = std::panic::catch_unwind(|| without_steps(run(early)));
        assert!(refused.is_err(), "{early:?} passed");
    }
}

/// Each of [`LEVER_COMMANDS`] run by `workstation` with `--verbose` is exit 1
/// refused `code`, nothing on standard output, at the step `steps` say,
/// with the ledger unchanged; then the control's toggle is the 202 pending
/// (exit 0), so the write refused was a well-formed one.
async fn assert_levered(
    stage: &Stage,
    workstation: &Workstation,
    control: &Workstation,
    code: &str,
    steps: &[&str],
) {
    let before = ledger(&stage.pool).await;
    for (words, more) in LEVER_COMMANDS {
        let more = [more, &["--verbose"]].concat();
        let (seen, run) = without_steps(workstation.run(words, &more));
        let command = words.join(" ");
        assert_eq!(seen, steps, "{command}: {run:?}");
        assert_eq!(run, refused(&command, code), "{command}");
    }
    assert_unchanged("the levered commands", &before, &ledger(&stage.pool).await);
    let (words, more) = LEVER_COMMANDS[2];
    let run = control.run(words, more);
    assert_eq!(run.code, 0, "{run:?}");
    assert!(
        run.stdout.starts_with("result: pending, not applied"),
        "{run:?}"
    );
}

/// The steps of a command whose instance read is answered `status`.
const fn at_the_instance_read(status: &str) -> [&str; 2] {
    ["instance read", status]
}

/// A revoked credential is the server's 401 through the binary: after
/// `client_ed25519`'s reads (exit 0), its credential `crd_client_ed25519`
/// is revoked (its identity and instance `security_admin` binding stay
/// enabled), and the two reads and the toggle are each exit 1
/// `unauthenticated` at the instance read (`--verbose`: the instance read,
/// then `response 401`; the write is never sent), nothing on standard
/// output, the ledger unchanged (public-api API-157: a peer naming no
/// usable credential is the 401 of no peer). The control,
/// `client_ca2_ed25519`, requests the same toggle (pending, exit 0).
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_with_a_revoked_credential_is_refused_unauthenticated() {
    let (stage, workstation, control) = levered().await;
    let revoked =
        registry::test_support::revoke_admin_credential(&stage.pool, "crd_client_ed25519", at(2))
            .await
            .unwrap();
    assert_eq!(revoked.status, Status::Disabled);
    assert!(revoked.revoked_at.is_some());
    let steps = at_the_instance_read("response 401");
    assert_levered(&stage, &workstation, &control, "unauthenticated", &steps).await;
    stage.finish().await;
}

/// A disabled admin identity is the server's 401 through the binary: after
/// `client_ed25519`'s reads, its identity `adm_client_ed25519` is disabled
/// (its credential and binding stay enabled), and the two reads and the
/// toggle are each exit 1 `unauthenticated` at the instance read, as for a
/// revoked credential, with the ledger unchanged and the control's toggle
/// pending.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_of_a_disabled_identity_is_refused_unauthenticated() {
    let (stage, workstation, control) = levered().await;
    let disabled =
        registry::test_support::disable_admin_identity(&stage.pool, "adm_client_ed25519")
            .await
            .unwrap();
    assert_eq!(disabled.status, Status::Disabled);
    let steps = at_the_instance_read("response 401");
    assert_levered(&stage, &workstation, &control, "unauthenticated", &steps).await;
    stage.finish().await;
}

/// A disabled role binding is the server's 403 through the binary, where the
/// refusal falls by what the operator still holds. After `client_ed25519`'s
/// reads, its only binding `rb_client_ed25519` (instance `security_admin`)
/// is disabled: the instance read needs a usable credential with any
/// enabled binding (public-api, `/admin/v1/instance-identity`), so the two
/// reads and the toggle are each exit 1 `forbidden` at the instance read
/// (`response 403`). It is then given an enabled instance `auditor` binding:
/// the instance read is answered 200, and each command's own request is the
/// 403 `forbidden` (the operation reads and the policy are an instance
/// `security_admin`'s). Each with nothing on standard output, the ledger
/// unchanged and the control's toggle pending.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_with_a_disabled_role_binding_is_refused_forbidden() {
    let (stage, workstation, control) = levered().await;
    let changes = AdminRoleBindingChanges {
        status: Status::Disabled,
    };
    let binding = registry::test_support::update_admin_role_binding(
        &stage.pool,
        "rb_client_ed25519",
        1,
        &changes,
    )
    .await
    .unwrap();
    assert_eq!((binding.status, binding.revision), (Status::Disabled, 2));
    let steps = at_the_instance_read("response 403");
    assert_levered(&stage, &workstation, &control, "forbidden", &steps).await;

    registry::test_support::create_admin_role_binding(
        &stage.pool,
        &NewAdminRoleBinding {
            id: "rb_client_ed25519_auditor".into(),
            admin_id: "adm_client_ed25519".into(),
            role: AdminRole::Auditor,
            tenant_id: None,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let steps = ["instance read", "response 200", "request", "response 403"];
    assert_levered(&stage, &workstation, &control, "forbidden", &steps).await;
    stage.finish().await;
}
