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
//! **A22 partial: no claim.** Like the TLS tests, these are registered on
//! A22's planned M1a stage and count for nothing until it says otherwise.
//! Reads only: the write commands are not tested here.
//!
//! **No request count.** No test counts the requests the listener saw
//! during a refused handshake: `ServedListener` has no counter (a
//! production hook would be needed), the reads write nothing to the ledger
//! or the audit chain, and a relay sees only ciphertext. A handshake
//! refusal ends before any HTTP, so the evidence is the operator's exact
//! alert message with an empty standard output, the unchanged ledger and
//! audit head, and a control read by a good leaf afterwards.

use std::{collections::BTreeSet, ffi::OsString, fs, os::unix::fs::PermissionsExt, path::PathBuf};

use serde_json::Value;
use skyoauth_service::persistence::registry::AdminRole;

use super::{
    a22_tls::{INSTANCE_ID, READS, Stage, stage},
    ledger::{assert_unchanged, ledger},
    tls_fixture::{CLIENT_CA_REF, PrivateDir},
    wire_fixture::{SeededOperation, seed_operation},
};
use crate::harness::local_client_round_trip::{operator_bin, run_checked};

/// The server name the binary checks the listener's certificate for.
const SERVER_NAME: &str = "localhost";

/// One run of the binary.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

/// The operator's workstation for one client leaf: its files, and the
/// listener's endpoint.
struct Workstation {
    _dir: PrivateDir,
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    endpoint: String,
    /// What no output may hold: the endpoint, the server name and the
    /// paths.
    hidden: Vec<String>,
}

impl Workstation {
    /// The workstation of `leaf` (a fixture leaf of the stage's TLS
    /// fixture), the listener of `stage` as its endpoint.
    fn new(stage: &Stage, leaf: &str) -> Self {
        let dir = PrivateDir::new();
        let ca = dir.file("ca.pem", stage.tls.certificate_pem("server_ca"));
        let cert = dir.file("client.pem", stage.tls.certificate_pem(leaf));
        let key = dir.file("client.key", stage.tls.private_key_pem(leaf));
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let endpoint = stage.listener.address().to_string();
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
            hidden,
        }
    }

    /// `remote FAMILY COMMAND` of the binary with every connection flag,
    /// then `more`: the run, checked as the module's header says.
    fn run(&self, words: &[&str], more: &[&str]) -> Run {
        self.run_as_instance(INSTANCE_ID, words, more)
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
const UNCHANGED_NEXT: &str = "Nothing was changed by this command: it may be run again.\n";

/// A refusal of the server's catalogue is exit 1 with its code, nothing on
/// standard output.
fn refused(command: &str, code: &str) -> Run {
    Run {
        code: 1,
        stdout: String::new(),
        stderr: format!("skyoauth-operator: remote {command}: refused by the server: {code}\n"),
    }
}

/// `remote operations list --json` pages of the real listener, followed
/// through `next` and `--after` as the operator sends them (`after` alone,
/// never a `limit`): 101 more instance operations than the default page of
/// 100 hold, so the list takes at least two pages. Every page is one line
/// of exactly `{operations, next, result}`; the pages together hold each
/// seeded operation (`op_i1` and the 101) once and nothing else; the last
/// page's `next` is `null`, and every other page's names its last
/// operation, which the binary sends back.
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
    let mut seen = BTreeSet::new();
    let mut pages = 0;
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
        let ids: Vec<String> = page["operations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|operation| operation["id"].as_str().unwrap().to_owned())
            .collect();
        assert!(!ids.is_empty(), "an empty page: {run:?}");
        for id in &ids {
            assert!(seen.insert(id.clone()), "{id} is listed twice");
        }
        pages += 1;
        assert!(pages <= EXTRA + 1, "the pages do not end");
        match page["next"].as_str() {
            Some(next) => {
                assert_eq!(next, ids.last().unwrap(), "{run:?}");
                after = Some(next.to_owned());
            }
            None => {
                assert!(page["next"].is_null(), "{run:?}");
                break;
            }
        }
    }
    assert!(pages >= 2, "{pages} page(s) of {} operations", seen.len());
    let mut expected: BTreeSet<String> = (0..EXTRA).map(|n| format!("op_p{n:03}")).collect();
    expected.insert("op_i1".to_owned());
    assert_eq!(seen, expected);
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

/// A tenant the instance does not hold is the 403 of any tenant that does
/// not exist (A49): an instance `security_admin` reading `ten_zzz`'s trust
/// sources, list and single, is exit 1 `forbidden`.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_on_a_tenant_that_does_not_exist_is_forbidden() {
    let (stage, workstation) = enrolled().await;
    let before = ledger(&stage.pool).await;
    let run = workstation.run(&["trust-sources", "list"], &["--tenant", "ten_zzz"]);
    assert_eq!(run, refused("trust-sources list", "forbidden"));
    let run = workstation.run(
        &["trust-sources", "get"],
        &["--tenant", "ten_zzz", "--source", "tsrc_1"],
    );
    assert_eq!(run, refused("trust-sources get", "forbidden"));
    assert_unchanged("the refused reads", &before, &ledger(&stage.pool).await);
    stage.finish().await;
}
