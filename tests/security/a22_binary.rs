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

use std::{ffi::OsString, fs, os::unix::fs::PermissionsExt, path::PathBuf};

use serde_json::Value;
use skyoauth_service::persistence::registry::AdminRole;

use super::{
    a22_tls::{INSTANCE_ID, READS, Stage, stage},
    tls_fixture::{CLIENT_CA_REF, PrivateDir},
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
        let mut arguments: Vec<OsString> = ["remote"].iter().map(OsString::from).collect();
        arguments.extend(words.iter().map(OsString::from));
        for (flag, value) in [
            ("--endpoint", self.endpoint.as_str()),
            ("--server-name", SERVER_NAME),
            ("--instance-id", INSTANCE_ID),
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
