//! The trust source writes (docs/proposals/operator-cli-remote.md, S9b PR
//! 1b-b: `remote trust-sources create`, `update` and `disable`), run as a
//! process.
//!
//! Portable: their usage errors (exit 2, before any file is read: the
//! files named do not exist, and a run would be exit 3), each write's own
//! flags, the write class's shortest waits, and the help. Unix: the
//! `--body` file's refusals, before any connection (3 for the file, 1 for
//! its syntax, 2 for a member a flag gives, 3 when the flags' members take
//! it over 64 KiB), and a file of exactly 64 KiB sent as it is; against
//! `exchange`'s in-process TLS server, the applied source and `result:
//! applied`, the pending operation with `result: pending, not applied`
//! first (`--json` too), each failure's exit code and lines (1 with its
//! hint, 5 with the reads that reconcile it), and exit 3 when the output
//! cannot be written, its line never saying applied. Every run is checked
//! as `super::remote::remote` checks one: the endpoint, a path and the key
//! file never printed.

use std::ffi::OsString;

use super::{
    HINT, Run,
    remote::{ENDPOINT, INSTANCE, remote, usage},
};

/// A file that does not exist: a usage error comes before it is read.
const NONE: &str = "no-such-file";

/// Each write, with the flags that make it parse.
const WRITES: [(&str, &[&str]); 3] = [
    ("create", &["--tenant", "ten_a", "--body", NONE]),
    (
        "update",
        &[
            "--tenant",
            "ten_a",
            "--source",
            "tsrc_1",
            "--body",
            NONE,
            "--expected-revision",
            "7",
        ],
    ),
    (
        "disable",
        &[
            "--tenant",
            "ten_a",
            "--source",
            "tsrc_1",
            "--expected-revision",
            "7",
        ],
    ),
];

/// `remote trust-sources WRITE` with CONN at `endpoint` and the files
/// `ca`, `cert` and `key`, then `more`.
fn write(command: &str, endpoint: &str, files: [&OsString; 3], more: &[&str]) -> Vec<OsString> {
    let mut arguments: Vec<OsString> = ["remote", "trust-sources", command, "--endpoint", endpoint]
        .iter()
        .map(OsString::from)
        .collect();
    for (flag, path) in ["--ca", "--cert", "--key"].into_iter().zip(files) {
        arguments.push(flag.into());
        arguments.push(path.clone());
    }
    arguments.extend(["--instance-id", INSTANCE].iter().map(OsString::from));
    arguments.extend(more.iter().map(OsString::from));
    arguments
}

/// [`write`] at [`ENDPOINT`] with files that do not exist.
fn unread(command: &str, more: &[&str]) -> Vec<OsString> {
    let none = OsString::from(NONE);
    write(command, ENDPOINT, [&none, &none, &none], more)
}

/// The run of a write whose flags parse: off Unix exit 2 with its fixed
/// text; on Unix exit 3, the first file read and missing.
fn parsed(command: &str) -> Run {
    if cfg!(unix) {
        Run {
            code: 3,
            stdout: String::new(),
            stderr: "skyoauth-operator: --ca: the file cannot be read (entity not found)\n"
                .to_owned(),
        }
    } else {
        Run {
            code: 2,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: remote trust-sources {command} needs a Unix system: the \
                 first release is Linux only\n{HINT}"
            ),
        }
    }
}

/// The flags of `command` in [`WRITES`].
fn flags_of(command: &str) -> Vec<&'static str> {
    WRITES
        .iter()
        .find(|(name, _)| *name == command)
        .unwrap()
        .1
        .to_vec()
}

// Mutants: a required flag of a write made optional; a flag of another
// write taken (`--body` or `--acknowledge-widening` by a disable,
// `--expected-revision` or `--source` by a create); the switch taking a
// value or given twice; `ExpectedRevision::parse` not called; a path value
// not checked.
#[test]
fn a_write_takes_its_own_flags() {
    for (command, flags) in WRITES {
        assert_eq!(
            remote(&unread(command, flags), &[]),
            parsed(command),
            "{command}"
        );
        for pair in flags.chunks(2) {
            let more: Vec<&str> = flags
                .chunks(2)
                .filter(|other| other[0] != pair[0])
                .flatten()
                .copied()
                .collect();
            assert_eq!(
                remote(&unread(command, &more), &[]),
                usage(&format!("{} is required", pair[0])),
                "{command} {}",
                pair[0]
            );
        }
        let mut more = flags.to_vec();
        more.push("--acknowledge-widening");
        let expected = if command == "disable" {
            usage("remote trust-sources disable has no flag --acknowledge-widening")
        } else {
            parsed(command)
        };
        assert_eq!(remote(&unread(command, &more), &[]), expected, "{command}");
        if command != "disable" {
            more.push("--acknowledge-widening");
            assert_eq!(
                remote(&unread(command, &more), &[]),
                usage("--acknowledge-widening is given more than once"),
                "{command}"
            );
            let mut valued = flags.to_vec();
            valued.extend(["--acknowledge-widening", "true"]);
            assert_eq!(
                remote(&unread(command, &valued), &[]),
                usage(&format!(
                    "argument {} is not a flag of remote trust-sources {command}",
                    valued.len() + 13
                )),
                "{command}"
            );
            let mut joined = flags.to_vec();
            joined.push("--acknowledge-widening=true");
            assert_eq!(
                remote(&unread(command, &joined), &[]),
                usage(&format!(
                    "argument {} is not a flag of remote trust-sources {command}",
                    joined.len() + 13
                )),
                "{command}"
            );
        }
    }
    for (command, flag, value) in [
        ("disable", "--body", NONE),
        ("create", "--expected-revision", "7"),
        ("create", "--source", "tsrc_1"),
        ("update", "--operation", "op_1"),
    ] {
        let mut more = flags_of(command);
        more.extend([flag, value]);
        assert_eq!(
            remote(&unread(command, &more), &[]),
            usage(&format!(
                "remote trust-sources {command} has no flag {flag}"
            )),
            "{command} {flag}"
        );
    }
    for revision in ["-1", "07", "+7", "9223372036854775808", "x"] {
        let more = [
            "--tenant",
            "ten_a",
            "--source",
            "tsrc_1",
            "--expected-revision",
            revision,
        ];
        let run = remote(&unread("disable", &more), &[]);
        assert_eq!(run.code, 2, "{revision}: {run:?}");
        assert!(
            run.stderr
                .starts_with("skyoauth-operator: --expected-revision is refused: "),
            "{revision}: {run:?}"
        );
    }
    for (flag, value) in [("--tenant", "Ten_a"), ("--source", "tsrc/1")] {
        let more = [
            "--tenant",
            if flag == "--tenant" { value } else { "ten_a" },
            "--source",
            if flag == "--source" { value } else { "tsrc_1" },
            "--expected-revision",
            "7",
        ];
        let run = remote(&unread("disable", &more), &[]);
        assert_eq!(run.code, 2, "{flag}: {run:?}");
        assert!(
            run.stderr
                .starts_with(&format!("skyoauth-operator: {flag} is refused: ")),
            "{flag}: {run:?}"
        );
    }
}

// Mutants: the update's or the disable's check of a stored revision
// dropped (`--expected-revision 0` taken, so a run would read the files);
// the check refusing 1.
#[test]
fn an_update_or_a_disable_needs_a_stored_revision() {
    for command in ["update", "disable"] {
        let mut flags = flags_of(command);
        let at = flags.len() - 1;
        flags[at] = "0";
        assert_eq!(
            remote(&unread(command, &flags), &[]),
            usage(
                "--expected-revision must be at least 1 for an update, enable or disable: a \
                 stored object starts at revision 1"
            ),
            "{command}"
        );
        flags[at] = "1";
        assert_eq!(
            remote(&unread(command, &flags), &[]),
            parsed(command),
            "{command}"
        );
    }
}

// Mutant: a write's waits of another class than the write class's (51 s at
// least).
#[test]
fn a_write_has_the_write_class_waits() {
    for (command, flags) in WRITES {
        for flag in ["--total-wait", "--idle-wait"] {
            let mut more = flags.to_vec();
            more.extend([flag, "50"]);
            assert_eq!(
                remote(&unread(command, &more), &[]),
                usage(&format!(
                    "{flag} is out of range: 51 to 1000000000 seconds for this command"
                )),
                "{command} {flag}"
            );
            let mut more = flags.to_vec();
            more.extend([flag, "51"]);
            assert_eq!(
                remote(&unread(command, &more), &[]),
                parsed(command),
                "{command} {flag}"
            );
        }
    }
}

// Mutant: the writes' lines dropped from the help.
#[test]
fn the_help_shows_the_source_writes() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote trust-sources create CONN --tenant ID\n      --body FILE \
         [--acknowledge-widening]",
        "skyoauth-operator remote trust-sources update CONN --tenant ID\n      --source ID \
         --body FILE --expected-revision N\n      [--acknowledge-widening]",
        "skyoauth-operator remote trust-sources disable CONN --tenant ID\n      --source ID \
         --expected-revision N",
        "result: pending, not applied: needs a\ndistinct security_admin's approval",
        "widening_not_acknowledged: review the write, then\nrepeat it with \
         --acknowledge-widening",
        "remote trust source write: applied, or pending and not applied",
        "--expected-revision is from 1, as a stored source starts at revision 1\n(0: exit 2, \
         before any connection).",
        "only\na create or an update with --acknowledge-widening is ever pending.",
        "A 2xx (success)\nstatus, whole or failed after its status line, to a create sent \
         without\n--acknowledge-widening (the service refuses every such create before\nwriting), \
         or a 202 to an update sent without it or to a disable (the\nservice applies those at \
         once or refuses them, never queues them),\ncontradicts the service: exit 5, and the \
         command is not run again before\nthe source and the tenant's open operations are read \
         and what was\nwritten is confirmed outside it. A create without \
         --acknowledge-widening\nwhose answer was lost before any 2xx status created nothing.",
        "A write\nwith --acknowledge-widening is run again only once the original request is\n\
         confirmed settled and to have neither applied nor queued the write (a\npending \
         proposal is listed only after its commit); if that cannot be\nestablished, it is not \
         run again.",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "trust-sources", "create", "--help"],
        vec![
            "remote",
            "trust-sources",
            "disable",
            "--tenant",
            "ten_a",
            "-h",
        ],
    ] {
        assert_eq!(remote(&arguments, &[]), help, "{arguments:?}");
    }
}

#[cfg(unix)]
mod unix {
    use std::{ffi::OsString, fs, os::unix::fs::symlink, path::Path, path::PathBuf};

    use serde_json::Value;
    use skyoauth_operator::remote::{Object, PathValue, recomputed_digest};

    use super::{ENDPOINT, HINT, INSTANCE, write};
    use crate::{
        cli::{
            Run,
            remote::{
                remote,
                unix::{Files, failed, tls_fixture},
            },
        },
        remote::exchange::{
            OTHER_INSTANCE, Reply, Script, Seen, Server, good_server, kept_identity, response,
        },
    };

    /// A body of the shared bodies (`tests/fixtures/admin_bodies.v1.json`).
    fn shared(name: &str) -> String {
        let text = fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/admin_bodies.v1.json"
        ))
        .unwrap();
        let fixture: Value = serde_json::from_str(&text).unwrap();
        fixture["bodies"][name].as_str().unwrap().to_owned()
    }

    /// The `--body` file's text, a synthetic one (the service refuses a body
    /// of only a `name`, 400: its own answer), for the escapes it holds:
    /// whitespace after it, which the appended members replace. Its
    /// `name`, escaped, has no whitespace or control character (as the
    /// service's table requires); an applied answer ([`source`]) holds it
    /// decoded.
    const FILE: &str = "{\"name\":\"jwks-\\u00e9-\\\"q\\\"-\\\\\"}\n";

    /// [`FILE`]'s member, as sent.
    const NAMED: &str = r#"{"name":"jwks-\u00e9-\"q\"-\\""#;

    /// The service's complete update body (`update_value`,
    /// `service/src/admin_http/sources.rs`), its `expected_revision` left
    /// to the command: a disable-only update of [`DISABLED`].
    const UPDATE_FILE: &str = r#"{"name":"issuer","exact_issuer":"https://issuer.example","discovery_url":"https://issuer.example/.well-known/openid-configuration","token_review_endpoint":null,"ca_bundle_ref":null,"ca_fingerprint":null,"reviewer_credential_ref":null,"review_timeout_ms":null,"audiences":["https://identity.example.com"],"algorithms":["RS256"],"proof_bounds":{"skew":1.5},"assertion_profile":"on_demand_jwt","stale_revocation_acknowledged":null,"replay_mode":"single_use","status":"disabled"}"#;

    /// The source [`UPDATE_FILE`] applied at revision 3 writes: its
    /// members, `tsrc_1` of `ten_a`, an `oidc_discovery` source at
    /// revision 4.
    const DISABLED: &str = r#"{"id":"tsrc_1","tenant_id":"ten_a","name":"issuer","kind":"oidc_discovery","exact_issuer":"https://issuer.example","discovery_url":"https://issuer.example/.well-known/openid-configuration","jwks_keyset_id":null,"cluster_id":null,"token_review_endpoint":null,"ca_bundle_ref":null,"ca_fingerprint":null,"reviewer_credential_ref":null,"review_timeout_ms":null,"audiences":["https://identity.example.com"],"algorithms":["RS256"],"proof_bounds":{"skew":1.5},"assertion_profile":"on_demand_jwt","stale_revocation_acknowledged":null,"replay_mode":"single_use","status":"disabled","revision":4}"#;

    /// The credential files and a `--body` file of `body` beside them.
    fn files(body: &[u8]) -> (Files, PathBuf) {
        let files = Files::new(&tls_fixture(), "client_ed25519");
        let path = files.ca.with_file_name("body.json");
        fs::write(&path, body).unwrap();
        (files, path)
    }

    /// The arguments of `remote trust-sources COMMAND` at `endpoint` with
    /// `files`, its flags (`--tenant ten_a`, and `--source tsrc_1` and,
    /// unless `more` gives it, `--expected-revision 3` but for a create:
    /// the shared source, at revision 4, is the answer of an update or a
    /// disable at 3), `more`, then the `--body` file at `body` (but for a
    /// disable).
    fn arguments(
        command: &str,
        endpoint: &str,
        files: &Files,
        body: &Path,
        more: &[&str],
    ) -> Vec<OsString> {
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let mut flags = vec!["--tenant", "ten_a"];
        if command != "create" {
            flags.extend(["--source", "tsrc_1"]);
            if !more.contains(&"--expected-revision") {
                flags.extend(["--expected-revision", "3"]);
            }
        }
        flags.extend(more);
        let mut arguments = write(command, endpoint, [&paths[0], &paths[1], &paths[2]], &flags);
        if command != "disable" {
            arguments.extend([OsString::from("--body"), body.into()]);
        }
        arguments
    }

    /// Runs `remote trust-sources COMMAND` (`more` after its flags) with the
    /// `--body` file `body` against a server answering the instance read,
    /// then `answer`: the run and what the server saw.
    fn run(command: &str, more: &[&str], body: &[u8], answer: Vec<u8>) -> (Run, Seen) {
        let fixture = tls_fixture();
        let (files, path) = files(body);
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(INSTANCE), answer]),
        ));
        let host = server.endpoint();
        let mut hidden = files.hidden.clone();
        hidden.extend([host.clone(), OTHER_INSTANCE.to_owned()]);
        let run = remote(&arguments(command, &host, &files, &path, more), &hidden);
        (run, server.seen())
    }

    /// Runs `remote trust-sources COMMAND` with the `--body` file `body` at
    /// an endpoint never reached: the refusals before any connection.
    fn refused(command: &str, more: &[&str], body: &[u8]) -> Run {
        let (files, path) = files(body);
        remote(
            &arguments(command, ENDPOINT, &files, &path, more),
            &files.hidden,
        )
    }

    /// The shared tenant operation's digest: a pending update at 7.
    const UPDATE_DIGEST: &str = "d7cLac5vpSjuqL2BMEMEdit0j_oRufgYL8-_rTIna54";

    /// The pending output of an operation of `digest` at
    /// `expected_revision`.
    fn pending_lines(digest: &str, expected_revision: i64) -> String {
        format!(
            "result: pending, not applied: needs a distinct security_admin's approval\n\
             operation_id: \"op_tenant_1\"\nrequest_digest: \"{digest}\"\n\
             expected_revision: {expected_revision}\nexpires_at: 1790086400123456\n"
        )
    }

    /// A complete create body (as `create_value`,
    /// `service/src/admin_http/sources.rs`), of an `uploaded_jwks` source:
    /// its `name` [`FILE`]'s, its strings escaped otherwise than the
    /// service writes them.
    const CREATE_FILE: &str = r#"{"name":"jwks-\u00e9-\"q\"-\\","kind":"uploaded_jwks","exact_issuer":"https:\/\/issuer.example\/a","discovery_url":null,"jwks_keyset_id":"tks_1","token_review_endpoint":null,"ca_bundle_ref":null,"ca_fingerprint":null,"reviewer_credential_ref":null,"review_timeout_ms":null,"audiences":["aud_a"],"algorithms":null,"proof_bounds":{"max_age_s":60},"assertion_profile":"reusable_jwt","stale_revocation_acknowledged":null,"replay_mode":"single_use","status":"en\u0061bled"}"#;

    /// The plan of a pending create of [`CREATE_FILE`] as the service
    /// renders it (`CreateSourcePlan::to_plan`,
    /// `service/src/operation/source_plan.rs`, in its canonical text):
    /// every member of the new source `tsrc_1`, its `name` [`FILE`]'s,
    /// decoded.
    const CREATE_PLAN: &str = r#"{"algorithms":null,"assertion_profile":"reusable_jwt","audiences":["aud_a"],"ca_bundle_ref":null,"ca_fingerprint":null,"cluster_id":null,"discovery_url":null,"exact_issuer":"https://issuer.example/a","id":"tsrc_1","jwks_keyset_id":"tks_1","kind":"uploaded_jwks","name":"jwks-é-\"q\"-\\","proof_bounds":"{\"max_age_s\":60}","replay_mode":"single_use","requester_credential_id":"crd_1","review_timeout_ms":null,"reviewer_credential_ref":null,"stale_revocation_acknowledged":null,"status":"enabled","tenant_id":"ten_a","token_review_endpoint":null}"#;

    /// The shared tenant operation, a pending `trust_source_update` at 7,
    /// or, for `trust_source_create`, as the service inserts a create's:
    /// expected revision 0, its plan [`CREATE_PLAN`] and its digest
    /// recomputed. The operation and its digest.
    fn operation(kind: &str) -> (String, String) {
        if kind == "trust_source_update" {
            return (shared("operation_tenant"), UPDATE_DIGEST.to_owned());
        }
        planned(kind, CREATE_PLAN)
    }

    /// The operation of [`operation`] of `kind` at expected revision 0,
    /// its plan `plan`, its digest recomputed, and that digest.
    fn planned(kind: &str, plan: &str) -> (String, String) {
        let update = shared("operation_tenant");
        let start = update.find(r#""plan":""#).unwrap() + r#""plan":""#.len();
        let end = update.find(r#"","outcome":"#).unwrap();
        let quoted = plan.replace('\\', r"\\").replace('"', r#"\""#);
        let other = format!("{}{quoted}{}", &update[..start], &update[end..])
            .replace("trust_source_update", kind)
            .replace(r#""expected_revision":7,"#, r#""expected_revision":0,"#);
        let tenant = PathValue::parse("ten_a").unwrap();
        let id = PathValue::parse("op_tenant_1").unwrap();
        let read = Object::operation(other.as_bytes(), Some(&tenant), &id).unwrap();
        let digest = recomputed_digest(&read).unwrap();
        (other.replace(UPDATE_DIGEST, &digest), digest)
    }

    /// [`operation`] as a pending answer.
    fn pending(kind: &str) -> String {
        format!(
            r#"{{"result":"pending","operation":{}}}"#,
            operation(kind).0
        )
    }

    /// The shared trust source, revision 4 (an update's or a disable's at
    /// 3), its `name` [`FILE`]'s, decoded.
    fn source() -> String {
        let source = shared("trust_source");
        let name = r#""name":"jwks é\t\"q\"""#;
        assert!(source.contains(name));
        source.replace(name, r#""name":"jwks-é-\"q\"-\\""#)
    }

    /// [`source`] as an applied answer.
    fn applied() -> String {
        format!(r#"{{"result":"applied","object":{}}}"#, source())
    }

    /// [`source`] as a create writes it (revision 1).
    fn created() -> String {
        let source = source();
        assert!(source.ends_with(r#","revision":4}"#));
        source.replace(r#","revision":4}"#, r#","revision":1}"#)
    }

    /// [`created`] as an applied answer.
    fn applied_created() -> String {
        format!(r#"{{"result":"applied","object":{}}}"#, created())
    }

    // Mutants: an applied answer printed in another form, `result` other
    // than `applied`, `--json` ignored; a pending answer printed as
    // applied, its result line not first, a member of the four missing or
    // another printed; the write's body, method or path wrong.
    #[test]
    fn each_write_prints_its_answer() {
        let (printed, seen) = run(
            "disable",
            &[],
            FILE.as_bytes(),
            response("200 OK", &applied()),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(printed.stderr.is_empty(), "{printed:?}");
        assert!(
            printed
                .stdout
                .starts_with("id: \"tsrc_1\"\ntenant_id: \"ten_a\"\n"),
            "{printed:?}"
        );
        assert!(
            printed
                .stdout
                .ends_with("status: \"disabled\"\nrevision: 4\nresult: applied\n"),
            "{printed:?}"
        );
        assert_eq!(printed.stdout.lines().count(), 22, "{printed:?}");
        assert_eq!(seen.requests.len(), 2);
        let request = &seen.requests[1];
        assert!(
            request.starts_with(b"PATCH /admin/v1/tenants/ten_a/trust-sources/tsrc_1 HTTP/1.1\r\n"),
            "{}",
            String::from_utf8_lossy(request)
        );
        assert!(request.ends_with(b"\r\n\r\n{\"status\":\"disabled\",\"expected_revision\":3}"));

        let (printed, seen) = run(
            "create",
            &["--json", "--acknowledge-widening"],
            FILE.as_bytes(),
            response("201 Created", &applied_created()),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
        let mut expected: Value = serde_json::from_str(&created()).unwrap();
        expected["result"] = "applied".into();
        assert_eq!(shown, expected);
        assert!(printed.stdout.ends_with(",\"result\":\"applied\"}\n"));
        let request = &seen.requests[1];
        assert!(
            request.starts_with(b"POST /admin/v1/tenants/ten_a/trust-sources HTTP/1.1\r\n"),
            "{}",
            String::from_utf8_lossy(request)
        );
        assert!(
            request
                .ends_with(format!("\r\n\r\n{NAMED},\"acknowledge_widening\":true}}").as_bytes())
        );

        let (printed, seen) = run(
            "update",
            &["--acknowledge-widening", "--expected-revision", "7"],
            FILE.as_bytes(),
            response("202 Accepted", &pending("trust_source_update")),
        );
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: pending_lines(UPDATE_DIGEST, 7),
                stderr: String::new(),
            }
        );
        let request = &seen.requests[1];
        assert!(request.starts_with(b"PATCH /admin/v1/tenants/ten_a/trust-sources/tsrc_1 "));
        assert!(
            request.ends_with(
                format!("\r\n\r\n{NAMED},\"expected_revision\":7,\"acknowledge_widening\":true}}")
                    .as_bytes()
            )
        );
        let (printed, _) = run(
            "update",
            &[
                "--json",
                "--acknowledge-widening",
                "--expected-revision",
                "7",
            ],
            FILE.as_bytes(),
            response("202 Accepted", &pending("trust_source_update")),
        );
        assert_eq!(
            printed.stdout,
            format!(
                "{{\"operation_id\":\"op_tenant_1\",\"request_digest\":\"{UPDATE_DIGEST}\",\
                 \"expected_revision\":7,\"expires_at\":1790086400123456,\
                 \"result\":\"pending\"}}\n"
            )
        );
        let (printed, _) = run(
            "create",
            &["--acknowledge-widening"],
            FILE.as_bytes(),
            response("202 Accepted", &pending("trust_source_create")),
        );
        let (_, digest) = operation("trust_source_create");
        assert_ne!(digest, UPDATE_DIGEST);
        let lines = pending_lines(&digest, 0);
        assert_eq!(printed.stdout, lines, "{printed:?}");
        assert!(!lines.contains("result: applied") && !lines.contains("created"));
    }

    // Mutants: an applied source's revision not checked, or off by one (a
    // create's 1, an update's or a disable's `--expected-revision` plus
    // one); a pending operation's expected revision not checked (a
    // create's 0, an update's `--expected-revision`). Each is exit 5 with
    // the reads that reconcile it, nothing on standard output.
    #[test]
    fn an_answer_at_another_revision_is_exit_5() {
        let other_create = format!(
            r#"{{"result":"pending","operation":{}}}"#,
            shared("operation_tenant").replace("trust_source_update", "trust_source_create")
        );
        let named = r#"\"source_id\":\"tsrc_1\""#;
        let update_at_7 = pending("trust_source_update");
        assert!(update_at_7.contains(named));
        let other_source = update_at_7.replace(named, r#"\"source_id\":\"tsrc_2\""#);
        for (command, more, answer, reconcile) in [
            // The source at 4: not a create's 1.
            (
                "create",
                &["--acknowledge-widening"][..],
                response("201 Created", &applied()),
                "Neither search is conclusive",
            ),
            // The source at 4: not one more than 4, nor than 2.
            (
                "update",
                &["--expected-revision", "4"][..],
                response("200 OK", &applied()),
                "the service applies only a disable-only update",
            ),
            (
                "disable",
                &["--expected-revision", "2"][..],
                response("200 OK", &applied()),
                "past it and disabled, the source is disabled",
            ),
            (
                "disable",
                &["--expected-revision", "7"][..],
                response("200 OK", &applied()),
                "past it and disabled, the source is disabled",
            ),
            // A create's operation at expected revision 7, not 0.
            (
                "create",
                &["--acknowledge-widening"][..],
                response("202 Accepted", &other_create),
                "Neither search is conclusive",
            ),
            // An update at 3 answered with the operation at 7.
            (
                "update",
                &["--acknowledge-widening"][..],
                response("202 Accepted", &pending("trust_source_update")),
                "whose plan holds --source (as source_id)",
            ),
            // An update at 7 answered with another source's operation.
            (
                "update",
                &["--acknowledge-widening", "--expected-revision", "7"][..],
                response("202 Accepted", &other_source),
                "whose plan holds --source (as source_id)",
            ),
        ] {
            let (printed, seen) = run(command, more, FILE.as_bytes(), answer);
            assert_eq!(printed.code, 5, "{command} {more:?}: {printed:?}");
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote trust-sources {command}: the write was sent, \
                     but its response is not of the route's shape\nReconcile first: "
                )),
                "{printed:?}"
            );
            assert!(printed.stderr.contains(reconcile), "{printed:?}");
            assert_eq!(seen.requests.len(), 2);
        }
    }

    // Mutants: a pending create's plan not compared with the body's
    // `name`, `kind`, `exact_issuer` or `status`, or compared before their
    // escapes are decoded; such a plan not exit 5, or its lines without the
    // reads that reconcile a create, or with a byte of the body.
    #[test]
    fn a_pending_create_of_another_plan_is_exit_5() {
        let answer = |plan: &str| {
            let (created, digest) = planned("trust_source_create", plan);
            let body = format!(r#"{{"result":"pending","operation":{created}}}"#);
            (response("202 Accepted", &body), digest)
        };
        let more = ["--acknowledge-widening"];
        let (planned_answer, digest) = answer(CREATE_PLAN);
        let (printed, _) = run("create", &more, CREATE_FILE.as_bytes(), planned_answer);
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: pending_lines(&digest, 0),
                stderr: String::new(),
            }
        );
        for (from, to) in [
            (r#"-\\""#, r#"-""#),
            (r#""kind":"uploaded_jwks""#, r#""kind":"oidc_discovery""#),
            (r#"issuer.example/a""#, r#"issuer.example/b""#),
            (r#""status":"enabled""#, r#""status":"disabled""#),
            (CREATE_PLAN, "null"),
        ] {
            let plan = CREATE_PLAN.replace(from, to);
            assert_ne!(plan, CREATE_PLAN);
            let (printed, seen) = run("create", &more, CREATE_FILE.as_bytes(), answer(&plan).0);
            assert_eq!(printed.code, 5, "{to}: {printed:?}");
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(
                printed.stderr.starts_with(
                    "skyoauth-operator: remote trust-sources create: the write was sent, but its \
                     response is not of the route's shape\nReconcile first: "
                ),
                "{printed:?}"
            );
            assert!(
                printed
                    .stderr
                    .contains("a pending trust_source_create whose plan holds the values"),
                "{printed:?}"
            );
            for needle in ["jwks-", "issuer.example", "tks_1", "aud_a", "max_age_s"] {
                assert!(!printed.stderr.contains(needle), "{needle}: {printed:?}");
            }
            assert_eq!(seen.requests.len(), 2);
        }
    }

    // Mutants: the `--body` file read without its checks (a symbolic link
    // followed, its size not capped, the cap off by one); its syntax fault
    // not exit 1, a flag's member in it not exit 2, a body over 64 KiB
    // with the members not exit 3; anything sent before these checks.
    #[test]
    fn a_body_the_client_refuses_is_never_sent() {
        let cap = 65_536;
        // Exactly 64 KiB: read, and sent as it is (without the flag, the
        // service's refusal is its answer).
        let mut exact = b"{\"a\":\"".to_vec();
        exact.resize(cap - 2, b'x');
        exact.extend_from_slice(b"\"}");
        let (printed, seen) = run(
            "create",
            &[],
            &exact,
            response(
                "422 Unprocessable Entity",
                r#"{"error":"widening_not_acknowledged"}"#,
            ),
        );
        assert_eq!(printed.code, 1, "{printed:?}");
        assert!(seen.requests[1].ends_with(&exact));
        let mut over = exact.clone();
        over.insert(1, b' ');
        assert_eq!(
            refused("create", &[], &over),
            failed(3, "--body: the file is larger than 65536 bytes")
        );
        // With the flag's member, over 64 KiB.
        assert_eq!(
            refused("create", &["--acknowledge-widening"], &exact),
            failed(
                3,
                "remote trust-sources create: --body: with the members its flags add, the body \
                 is larger than 65536 bytes"
            )
        );
        assert_eq!(
            refused("create", &[], b"{\"a\":1,\"a\":2}"),
            failed(
                1,
                "remote trust-sources create: --body: the file names a member twice in one \
                 object"
            )
        );
        assert_eq!(
            refused("update", &[], b"[]"),
            failed(
                1,
                "remote trust-sources update: --body: the file is not one JSON object"
            )
        );
        for (command, file, more, member) in [
            (
                "create",
                r#"{"acknowledge_widening":true}"#,
                &[][..],
                "acknowledge_widening, which only --acknowledge-widening gives",
            ),
            (
                "update",
                r#"{"acknowledge_widening":false}"#,
                &["--acknowledge-widening"][..],
                "acknowledge_widening, which only --acknowledge-widening gives",
            ),
            (
                "update",
                r#"{"expected_revision":7}"#,
                &[][..],
                "expected_revision, which --expected-revision gives",
            ),
        ] {
            assert_eq!(
                refused(command, more, file.as_bytes()),
                Run {
                    code: 2,
                    stdout: String::new(),
                    stderr: format!(
                        "skyoauth-operator: remote trust-sources {command}: --body: the file \
                         names {member}: take it out of the file\n{HINT}"
                    ),
                },
                "{command} {file}"
            );
        }
        // A symbolic link to a good file, and a missing file.
        let (files, path) = files(FILE.as_bytes());
        let link = path.with_file_name("link.json");
        symlink(&path, &link).unwrap();
        assert_eq!(
            remote(
                &arguments("create", ENDPOINT, &files, &link, &[]),
                &files.hidden
            ),
            failed(3, "--body: a symbolic link, not the file itself")
        );
        let missing = path.with_file_name("missing.json");
        assert_eq!(
            remote(
                &arguments("update", ENDPOINT, &files, &missing, &[]),
                &files.hidden
            ),
            failed(3, "--body: the file cannot be read (entity not found)")
        );
    }

    // Mutants: a refusal after the write printed without its hint, or with
    // another's (the widening hint for a create only, the stale hint for an
    // update only); an unknown outcome without the reads that reconcile it
    // (an update's without the open operations first), or as exit 6;
    // another instance written to; a
    // reconcile without the settlement caveat (the wait a minimum, not
    // proof), a plan match without its decode of plan and proof_bounds or
    // without --json, a create's without the rename warning or without the
    // independent confirmation; an acknowledged create's or update's last
    // clause (round 5: neither applied nor queued, else do not run it
    // again) dropped, or given to a write without the flag; an
    // acknowledged update's unchanged revision said to allow a retry; a
    // create without the flag told to search for what the service never
    // wrote.
    #[test]
    fn each_failure_of_a_write_has_its_exit_and_lines() {
        let body = FILE.as_bytes();
        for (command, answer, hint) in [
            (
                "create",
                response(
                    "422 Unprocessable Entity",
                    r#"{"error":"widening_not_acknowledged"}"#,
                ),
                "refused by the server: widening_not_acknowledged\nthis write widens access: \
                 review it, then repeat with --acknowledge-widening",
            ),
            (
                "update",
                response("409 Conflict", r#"{"error":"stale_revision"}"#),
                "refused by the server: stale_revision\nif an earlier attempt of this write may \
                 have committed, read the object and compare its revision and values before \
                 writing again (remote trust-sources get)",
            ),
            (
                "create",
                response("409 Conflict", r#"{"error":"conflict"}"#),
                "refused by the server: conflict\nif an earlier create may have committed, find \
                 it by its natural key (its name, in remote trust-sources list --tenant)",
            ),
            (
                "update",
                response("409 Conflict", r#"{"error":"conflict"}"#),
                "refused by the server: conflict",
            ),
            (
                "disable",
                response(
                    "422 Unprocessable Entity",
                    r#"{"error":"widening_not_acknowledged"}"#,
                ),
                "refused by the server: widening_not_acknowledged",
            ),
            (
                "update",
                response(
                    "422 Unprocessable Entity",
                    r#"{"error":"widening_not_acknowledged"}"#,
                ),
                "refused by the server: widening_not_acknowledged\nthis write widens access: \
                 review it, then repeat with --acknowledge-widening",
            ),
            (
                "disable",
                response("409 Conflict", r#"{"error":"stale_revision"}"#),
                "refused by the server: stale_revision\nif an earlier attempt of this write may \
                 have committed, read the object and compare its revision and values before \
                 writing again (remote trust-sources get)",
            ),
        ] {
            let (printed, seen) = run(command, &[], body, answer);
            assert_eq!(
                printed,
                failed(1, &format!("remote trust-sources {command}: {hint}")),
                "{command}"
            );
            assert_eq!(seen.requests.len(), 2);
        }
        // With the flag given, the hint to give it is not repeated.
        for command in ["create", "update"] {
            let (printed, _) = run(
                command,
                &["--acknowledge-widening"],
                body,
                response(
                    "422 Unprocessable Entity",
                    r#"{"error":"widening_not_acknowledged"}"#,
                ),
            );
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!(
                        "remote trust-sources {command}: refused by the server: \
                         widening_not_acknowledged"
                    )
                ),
                "{command}"
            );
        }

        // Each unknown outcome's reconcile: first let the request settle
        // (each read is its own snapshot, and the request may still be in
        // flight). Only a write with --acknowledge-widening can have left a
        // pending operation, and an equivalent one may be an earlier
        // command's, so it is checked, never called this attempt; a disable
        // is never gated.
        let settle = "\nReconcile first: wait until the request has settled, at least the \
                      write's request deadline (50 s at the listener's default bounds, longer \
                      where they are raised) plus --idle-wait after this command ended. That \
                      wait is a minimum, not proof: a COMMIT the database already received can \
                      still complete after the deadline, so repeat the reads below after a \
                      further wait, and run this command again only if both rounds agree. Then ";
        // A plan is JSON text in a string, its proof_bounds JSON text again:
        // both are decoded, and the body's members compared as values.
        // The list read with --json: the text output's escapes are not JSON.
        let matched = |adds: &str| {
            format!(
                "To match a plan, list with --json (the text output escapes other characters \
                 than printable ASCII in a form that is not JSON), decode plan (a JSON string) \
                 into an object, then its proof_bounds (JSON text again, where the body has an \
                 object), and compare each member of this body with the plan's member of the \
                 same name as JSON values, not as text (the plan adds {adds}). "
            )
        };
        // A create renamed since leaves its name free: the search by name
        // alone settles nothing.
        let renamed = " An empty search by name is inconclusive: an applied create can since \
                       have been given another name by an update (the list shows no history), \
                       so also look in that list for a source with this body's kind, \
                       exact_issuer and audiences under another name: it may be this create \
                       (an issuer is not unique): review it before writing.";
        // One update can change both the name and the audiences: neither
        // search settles it, so the retry waits on a confirmation from
        // outside the command.
        let unconfirmed = " Neither search is conclusive: an applied create that a later update \
                           changed in both its name and its audiences matches neither, so get \
                           independent confirmation outside this command (from the tenant's \
                           other operators and approvers) that no such source was created.";
        // Round 5: the list and the read can each precede a delayed
        // commit, and a pending proposal leaves no trace before it is
        // listed, so every acknowledged write ends on this confirmation.
        let unqueued = |left: &str| {
            format!(
                " Before running this command again, confirm that the original request has \
                 settled and that it neither applied nor queued the write: these reads can each \
                 precede a delayed commit, and a pending proposal appears in the operations list \
                 only after its commit ({left}). If that cannot be established, do not run this \
                 command again.\n"
            )
        };
        let listed = "list the tenant's open operations with remote operations list --tenant, \
                      every page (follow next), which prints each operation's actor_id, \
                      expected_revision, expires_at and plan: ";
        let equivalent = "is an equivalent proposal, perhaps of an earlier command: check its \
                          actor_id and expires_at before you rely on it or cancel it, and do \
                          not run this command again while it is pending. ";
        let found = "A source of that name with the values of this body means a create \
                     committed: do not run it again; with other values, another write made it: \
                     review before writing.";
        let source = "with remote trust-sources get (the same --tenant and --source)";
        let updated = "the update was not applied and may be run again; past it with the values \
                       sent, it committed: do not run it again; past it with other values, \
                       another write intervened: review before writing.\n";
        let server_error = || response("500 Internal Server Error", r#"{"error":"server_error"}"#);
        for (command, more, answer, reconcile) in [
            (
                "create",
                &[][..],
                server_error(),
                // Without the flag the service refuses every create before
                // it writes anything: nothing to reconcile.
                "\nWithout --acknowledge-widening the service refuses every trust source create \
                 before it writes anything, so nothing was created by this command and no \
                 operation is pending from it. If the create is intended, review it, then run it \
                 with --acknowledge-widening.\n"
                    .to_owned(),
            ),
            (
                "create",
                &["--acknowledge-widening"][..],
                server_error(),
                format!(
                    "{settle}{listed}a pending trust_source_create whose plan holds the values \
                     of this body {equivalent}{}Then find the source by its name in remote \
                     trust-sources list --tenant, every page. {found}{renamed}{unconfirmed}{}",
                    matched("id, tenant_id, cluster_id and requester_credential_id"),
                    unqueued("a pending create leaves no source")
                ),
            ),
            (
                "update",
                &[][..],
                server_error(),
                format!(
                    "{settle}read the source {source}. Without --acknowledge-widening the \
                     service applies only a disable-only update, refuses any other and leaves \
                     none pending, so no pending operation is from this command. Its revision \
                     still --expected-revision means {updated}"
                ),
            ),
            (
                "update",
                &["--acknowledge-widening"][..],
                server_error(),
                format!(
                    "{settle}{listed}a pending trust_source_update whose expected_revision is \
                     --expected-revision and whose plan holds --source (as source_id) and the \
                     values of this body {equivalent}{}Then read the source {source}: its \
                     revision still --expected-revision with no equivalent proposal means the \
                     update had not applied when read; past it with the values sent, it \
                     committed: do not run it again; past it with other values, another write \
                     intervened: review before writing.{}",
                    matched("source_id, changed and requester_credential_id"),
                    unqueued("a pending update leaves the revision unchanged")
                ),
            ),
            // A disable's lost answer (a 202 to it contradicts the service:
            // `a_status_the_service_never_answers_unacknowledged_is_exit_5`).
            (
                "disable",
                &[][..],
                server_error(),
                format!(
                    "{settle}read the source {source}: its revision still --expected-revision \
                     means the disable was not applied and may be run again; past it and \
                     disabled, the source is disabled (by this disable or by another write): do \
                     not run it again; past it and not disabled, another write intervened: \
                     review before writing. A disable is never gated: no pending operation is \
                     from it.\n"
                ),
            ),
        ] {
            let (printed, seen) = run(command, more, body, answer);
            assert_eq!(printed.code, 5, "{command} {more:?}: {printed:?}");
            assert_eq!(seen.requests.len(), 2);
            assert!(printed.stdout.is_empty());
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote trust-sources {command}: "
                )),
                "{printed:?}"
            );
            assert!(
                printed.stderr.ends_with(&reconcile),
                "{command} {more:?}: {printed:?}"
            );
            // Without the flag, nothing pending is attributed to it, and
            // no cancel is advised.
            if more.is_empty() {
                assert!(!printed.stderr.contains("cancel"), "{printed:?}");
                assert!(!printed.stderr.contains("this attempt"), "{printed:?}");
            }
            // Every text that reads: the wait alone proves nothing; the
            // reads are repeated before a retry. A create without the
            // flag has nothing to read: the service refused it unwritten.
            let unwritten = command == "create" && more.is_empty();
            assert_eq!(
                printed
                    .stderr
                    .contains("That wait is a minimum, not proof: a COMMIT"),
                !unwritten,
                "{printed:?}"
            );
            assert_eq!(
                printed
                    .stderr
                    .contains("nothing was created by this command"),
                unwritten,
                "{printed:?}"
            );
            // With the flag, a plan is matched decoded from the --json
            // list: plan, then its proof_bounds, compared as JSON values.
            let plan = !more.is_empty();
            for needle in [
                "list with --json",
                "decode plan (a JSON string)",
                "then its proof_bounds",
            ] {
                assert_eq!(
                    printed.stderr.contains(needle),
                    plan,
                    "{command} {more:?}: {printed:?}"
                );
            }
            // A create with the flag: its search by name alone is
            // inconclusive (renamed), and neither search settles it, so a
            // retry waits on an independent confirmation.
            let searched = command == "create" && plan;
            // Round 5: every acknowledged write, and only those, ends on
            // the confirmation that nothing was applied or queued.
            assert_eq!(
                printed
                    .stderr
                    .contains("that it neither applied nor queued the write"),
                plan,
                "{command} {more:?}: {printed:?}"
            );
            for needle in [
                "An empty search by name is inconclusive",
                "Neither search is conclusive",
                "independent confirmation outside this command",
            ] {
                assert_eq!(
                    printed.stderr.contains(needle),
                    searched,
                    "{command} {more:?}: {printed:?}"
                );
            }
        }
        // A 200 to a create: unknown, never printed as applied.
        let (printed, _) = run(
            "create",
            &["--acknowledge-widening"],
            body,
            response("200 OK", &applied_created()),
        );
        assert_eq!(printed.code, 5, "{printed:?}");
        assert!(printed.stdout.is_empty());

        let fixture = tls_fixture();
        let (files, path) = files(body);
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![
                kept_identity(OTHER_INSTANCE),
                response("201 Created", &applied_created()),
            ]),
        ));
        let host = server.endpoint();
        let mut hidden = files.hidden.clone();
        hidden.extend([host.clone(), OTHER_INSTANCE.to_owned()]);
        let printed = remote(&arguments("create", &host, &files, &path, &[]), &hidden);
        assert_eq!(
            printed,
            failed(
                1,
                "remote trust-sources create: the server's instance_id is not --instance-id: \
                 this endpoint is not the expected installation, or --instance-id is wrong"
            )
        );
        assert_eq!(server.seen().requests.len(), 1);
    }

    /// The reads and the confirmation of a contradicted write's hint.
    const RECONCILED: &str = " and the tenant's open operations with remote operations list \
                              --tenant --json (every page), and get independent confirmation \
                              outside this command (from the tenant's other operators and \
                              approvers) of what was applied or queued before any retry.\n";

    // Mutants: a 2xx (success) status to a create sent without
    // `--acknowledge-widening` (which the service refuses before it writes
    // anything), or the 202 (pending) status to an update sent without it
    // or to a disable (which the service applies at once or refuses, never
    // queues), whole or failed after its status, printed as applied or
    // pending, or given another hint (the lost answer's, which says nothing
    // was created or that nothing is pending from it), or a disable's
    // failure or hint named after --acknowledge-widening, which it does not
    // take; a 200 to such an update, or a status cut before its digits tell
    // it is 202, given this hint; the write not sent without the flag.
    #[test]
    fn a_status_the_service_never_answers_unacknowledged_is_exit_5() {
        let body = FILE.as_bytes();
        let created = format!(
            "skyoauth-operator: remote trust-sources create: the write was sent, but it was \
             answered with a 2xx (success) status without --acknowledge-widening, which the \
             service never does\nReconcile first: the service answered this create, sent \
             without --acknowledge-widening, with a 2xx (success) status, which it never does \
             (it refuses every unacknowledged trust source create), so its outcome is unknown. \
             Do not run this command again now: read the tenant's sources with remote \
             trust-sources list --tenant (every page, for this body's name){RECONCILED}"
        );
        let queued = format!(
            "skyoauth-operator: remote trust-sources update: the write was sent, but it was \
             answered with a pending (202) status without --acknowledge-widening, which the \
             service never does for this write\nReconcile first: the service answered this \
             write, sent without --acknowledge-widening, with a pending (202) status, which it \
             never does (it applies a disable and a disable-only update at once and refuses any \
             other unacknowledged update), so its outcome is unknown. Do not run this command \
             again now: read the source with remote trust-sources get (the same --tenant and \
             --source){RECONCILED}"
        );
        // A disable takes no flag: neither its failure nor its hint names one.
        let disabled = format!(
            "skyoauth-operator: remote trust-sources disable: the write was sent, but it was \
             answered with a pending (202) status, which the service never answers for this \
             write\nReconcile first: the service answered this disable with a pending (202) \
             status, which it never does (it applies every trust source disable at once), so \
             its outcome is unknown. Do not run this command again now: read the source with \
             remote trust-sources get (the same --tenant and --source){RECONCILED}"
        );
        let cut = |answer: Vec<u8>, at: usize| answer[..at].to_vec();
        let update_pending = || response("202 Accepted", &pending("trust_source_update"));
        for (command, more, answer, sent, stderr) in [
            (
                "create",
                &[][..],
                response("201 Created", &applied_created()),
                FILE.to_owned(),
                created.clone(),
            ),
            (
                "create",
                &[][..],
                response("202 Accepted", &pending("trust_source_create")),
                FILE.to_owned(),
                created.clone(),
            ),
            (
                "create",
                &[][..],
                cut(response("201 Created", &applied_created()), 60),
                FILE.to_owned(),
                created.clone(),
            ),
            (
                "update",
                &["--expected-revision", "7"][..],
                update_pending(),
                format!(r#"{NAMED},"expected_revision":7}}"#),
                queued.clone(),
            ),
            (
                "update",
                &[][..],
                cut(update_pending(), 12),
                format!(r#"{NAMED},"expected_revision":3}}"#),
                queued.clone(),
            ),
            (
                "disable",
                &[][..],
                update_pending(),
                r#"{"status":"disabled","expected_revision":3}"#.to_owned(),
                disabled.clone(),
            ),
            (
                "disable",
                &[][..],
                cut(update_pending(), 12),
                r#"{"status":"disabled","expected_revision":3}"#.to_owned(),
                disabled,
            ),
        ] {
            let (printed, seen) = run(command, more, body, answer);
            assert_eq!(
                printed,
                Run {
                    code: 5,
                    stdout: String::new(),
                    stderr,
                },
                "{command} {sent}"
            );
            assert_eq!(seen.requests.len(), 2);
            assert!(seen.requests[1].ends_with(format!("\r\n\r\n{sent}").as_bytes()));
        }
        // A 200 is the service's own to an unacknowledged update, and a
        // status cut at `20` may be one: the lost answer's reconcile.
        for answer in [
            cut(response("200 OK", &applied()), 40),
            cut(update_pending(), 11),
        ] {
            let (printed, _) = run("update", &[], body, answer);
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(
                printed
                    .stderr
                    .contains("so no pending operation is from this command"),
                "{printed:?}"
            );
            assert!(!printed.stderr.contains("pending (202)"), "{printed:?}");
        }
        // With the flag, the 202 is the pending update (exit 0).
        let (printed, _) = run(
            "update",
            &["--acknowledge-widening", "--expected-revision", "7"],
            body,
            update_pending(),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
    }

    /// [`FILE`] with the status `status`.
    fn with_status(status: &str) -> String {
        format!("{NAMED},\"status\":\"{status}\"}}\n")
    }

    // Mutants: any 2xx to an update sent without `--acknowledge-widening`
    // whose body sends the status `enabled` (every such update widens),
    // whole or failed after its status line, printed as applied or given
    // the 202's or a create's hint; one sent with the flag taken as the
    // contradiction.
    #[test]
    fn a_2xx_to_an_unacknowledged_update_to_enabled_is_exit_5() {
        let stderr = format!(
            "skyoauth-operator: remote trust-sources update: the write was sent, but it was \
             answered with a 2xx (success) status without --acknowledge-widening, which the \
             service never does\nReconcile first: the service answered this update to the \
             status enabled, sent without --acknowledge-widening, with a 2xx (success) status, \
             which it never does (it refuses every unacknowledged trust source update to \
             enabled), so its outcome is unknown. Do not run this command again now: read the \
             source with remote trust-sources get (the same --tenant and --source){RECONCILED}"
        );
        let enabled = applied().replace(r#""status":"disabled""#, r#""status":"enabled""#);
        let whole = response("200 OK", &enabled);
        let mut cut = whole.clone();
        cut.truncate(40);
        let queued = response("202 Accepted", &pending("trust_source_update"));
        let body = with_status("enabled");
        for answer in [whole.clone(), cut, queued] {
            let (printed, seen) = run("update", &[], body.as_bytes(), answer);
            assert_eq!(
                printed,
                Run {
                    code: 5,
                    stdout: String::new(),
                    stderr: stderr.clone(),
                }
            );
            assert_eq!(seen.requests.len(), 2);
        }
        let (printed, _) = run(
            "update",
            &["--acknowledge-widening"],
            body.as_bytes(),
            whole,
        );
        assert_eq!(printed.code, 0, "{printed:?}");
    }

    // Mutants: the service's complete update body to `disabled`, sent
    // without `--acknowledge-widening` (a disable-only update, applied at
    // once), given the contradiction of an update to `enabled`, or its 200
    // not printed as applied; its revision not appended.
    #[test]
    fn a_disable_only_full_update_is_applied_unacknowledged() {
        let (printed, seen) = run(
            "update",
            &[],
            format!("{UPDATE_FILE}\n").as_bytes(),
            response(
                "200 OK",
                &format!(r#"{{"result":"applied","object":{DISABLED}}}"#),
            ),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(printed.stderr.is_empty(), "{printed:?}");
        assert!(
            printed.stdout.starts_with(
                "id: \"tsrc_1\"\ntenant_id: \"ten_a\"\nname: \"issuer\"\nkind: \
                 \"oidc_discovery\"\n"
            ),
            "{printed:?}"
        );
        assert!(
            printed
                .stdout
                .ends_with("status: \"disabled\"\nrevision: 4\nresult: applied\n"),
            "{printed:?}"
        );
        let sent = format!(
            "\r\n\r\n{},\"expected_revision\":3}}",
            UPDATE_FILE.strip_suffix('}').unwrap()
        );
        assert_eq!(seen.requests.len(), 2);
        assert!(
            seen.requests[1].ends_with(sent.as_bytes()),
            "{}",
            String::from_utf8_lossy(&seen.requests[1])
        );
    }

    // Mutants: an applied source whose `name`, `kind`, `exact_issuer` or
    // `status` is not the body's printed as applied.
    #[test]
    fn an_applied_source_not_of_the_body_is_exit_5() {
        let source = created();
        let body = format!(
            "{NAMED},\"kind\":\"uploaded_jwks\",\"exact_issuer\":\"https://issuer.example/a\",\
             \"status\":\"disabled\"}}"
        );
        let answer = |source: &str| {
            response(
                "201 Created",
                &format!(r#"{{"result":"applied","object":{source}}}"#),
            )
        };
        let flag = ["--acknowledge-widening"];
        let (printed, _) = run("create", &flag, body.as_bytes(), answer(&source));
        assert_eq!(printed.code, 0, "{printed:?}");
        for (from, to) in [
            (r#""name":"jwks"#, r#""name":"Jwks"#),
            (r#""kind":"uploaded_jwks""#, r#""kind":"oidc_discovery""#),
            ("issuer.example/a", "issuer.example/b"),
            (r#""status":"disabled""#, r#""status":"enabled""#),
        ] {
            let other = source.replace(from, to);
            assert_ne!(other, source);
            let (printed, _) = run("create", &flag, body.as_bytes(), answer(&other));
            assert_eq!(printed.code, 5, "{to}: {printed:?}");
            assert!(printed.stdout.is_empty());
            assert!(
                printed.stderr.starts_with(
                    "skyoauth-operator: remote trust-sources create: the write was sent, but its \
                     response is not of the route's shape\nReconcile first: "
                ),
                "{printed:?}"
            );
        }
    }

    // Mutants: a write the server answered (applied or pending) whose
    // output cannot be written not exit 3, or without the line that says
    // what to read; that line saying applied or created.
    #[test]
    fn a_write_whose_output_fails_is_exit_3() {
        let fixture = tls_fixture();
        let (files, path) = files(FILE.as_bytes());
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![
                kept_identity(INSTANCE),
                response("202 Accepted", &pending("trust_source_create")),
            ]),
        ));
        let host = server.endpoint();
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_skyoauth-operator"))
            .args(arguments(
                "create",
                &host,
                &files,
                &path,
                &["--acknowledge-widening"],
            ))
            .stdin(std::process::Stdio::null())
            .stdout(writer)
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(server.seen().requests.len(), 2);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(3), "{stderr}");
        assert_eq!(
            stderr,
            format!(
                "skyoauth-operator: the output cannot be written ({})\nthe server answered the \
                 trust source write, but its output cannot be written: list the tenant's open \
                 operations (remote operations list) and read the trust source (remote \
                 trust-sources list or get) before writing again\n",
                std::io::ErrorKind::BrokenPipe
            )
        );
        assert!(!stderr.contains("applied") && !stderr.contains("created"));
    }

    /// The line after an answered write's output that cannot be written.
    const ANSWERED: &str = "the server answered the trust source write, but its output cannot \
                            be written: list the tenant's open operations (remote operations \
                            list) and read the trust source (remote trust-sources list or get) \
                            before writing again\n";

    /// Runs `remote trust-sources COMMAND` (`more` after its flags) against
    /// a server answering `answer`, with standard output a file open only
    /// for reading, and standard error a pipe or, when `both`, that file
    /// too: the exit code, standard error and the requests the server saw.
    fn run_unwritable(
        command: &str,
        more: &[&str],
        answer: Vec<u8>,
        both: bool,
    ) -> (Option<i32>, String, usize) {
        let fixture = tls_fixture();
        let (files, path) = files(FILE.as_bytes());
        let read_only = path.with_file_name("read-only.txt");
        fs::write(&read_only, b"").unwrap();
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(INSTANCE), answer]),
        ));
        let host = server.endpoint();
        let stderr = if both {
            std::process::Stdio::from(fs::File::open(&read_only).unwrap())
        } else {
            std::process::Stdio::piped()
        };
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_skyoauth-operator"))
            .args(arguments(command, &host, &files, &path, more))
            .stdin(std::process::Stdio::null())
            .stdout(fs::File::open(&read_only).unwrap())
            .stderr(stderr)
            .output()
            .unwrap();
        // Nothing reached the file.
        assert!(fs::read(&read_only).unwrap().is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        (output.status.code(), stderr, server.seen().requests.len())
    }

    // Mutants: the result written through standard output's lock (whose
    // `EBADF` `std` takes for success: exit 0, the result lost), or the
    // message through standard error's (exit 3 where no channel said the
    // write was answered: it must be 5).
    #[test]
    fn a_write_whose_output_is_read_only_is_exit_3_or_5() {
        for (command, more, answer) in [
            (
                "create",
                &["--acknowledge-widening"][..],
                response("201 Created", &applied_created()),
            ),
            (
                "create",
                &["--acknowledge-widening"][..],
                response("202 Accepted", &pending("trust_source_create")),
            ),
            (
                "update",
                &["--acknowledge-widening", "--expected-revision", "7"][..],
                response("202 Accepted", &pending("trust_source_update")),
            ),
            ("update", &[][..], response("200 OK", &applied())),
            ("disable", &[][..], response("200 OK", &applied())),
        ] {
            let case = format!("{command} {}", String::from_utf8_lossy(&answer[..12]));
            let (code, stderr, requests) = run_unwritable(command, more, answer.clone(), false);
            assert_eq!(requests, 2, "{case}");
            assert_eq!(code, Some(3), "{case}: {stderr}");
            assert!(
                stderr.starts_with("skyoauth-operator: the output cannot be written ("),
                "{case}: {stderr}"
            );
            assert!(
                stderr.ends_with(&format!(")\n{ANSWERED}")),
                "{case}: {stderr}"
            );
            assert_eq!(stderr.lines().count(), 2, "{case}: {stderr}");
            // Neither channel: the operator cannot know the write was
            // answered.
            let (code, stderr, requests) = run_unwritable(command, more, answer, true);
            assert_eq!(requests, 2, "{case}");
            assert_eq!(code, Some(5), "{case}: {stderr}");
        }
    }

    /// Runs `remote trust-sources COMMAND` (`more` after its flags) against
    /// a server answering `answer`, with standard output closed (a shell
    /// closes descriptor 1, then runs the binary in its place): its exit
    /// code, its standard error and the requests the server saw.
    fn run_closed(command: &str, more: &[&str], answer: Vec<u8>) -> (Option<i32>, String, usize) {
        let fixture = tls_fixture();
        let (files, path) = files(FILE.as_bytes());
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(INSTANCE), answer]),
        ));
        let host = server.endpoint();
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg("exec \"$0\" \"$@\" >&-")
            .arg(env!("CARGO_BIN_EXE_skyoauth-operator"))
            .args(arguments(command, &host, &files, &path, more))
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        (output.status.code(), stderr, server.seen().requests.len())
    }

    // An unknown outcome (exit 5) and a refusal after the write (exit 1)
    // print nothing on standard output, so an unusable one changes neither
    // their exit nor their lines. A closed descriptor 1 never reaches the
    // command (`std` opens `/dev/null` in its place before `main`), and a
    // run ends with only descriptors 0 to 2 open, so no run of the binary
    // makes the duplicate of an empty output fail: the mutants that
    // duplicate for zero bytes, or let a failed output lower a 5, survive
    // (the binary has no unit tests, `test = false`; docs/skyoauth-tasks.md,
    // "what 1b-b left open", (c)).
    #[test]
    fn a_failure_with_standard_output_closed_or_read_only_keeps_its_exit() {
        for (command, answer, exit) in [
            (
                "create",
                response("500 Internal Server Error", r#"{"error":"server_error"}"#),
                5,
            ),
            (
                "update",
                response("409 Conflict", r#"{"error":"stale_revision"}"#),
                1,
            ),
        ] {
            for (unusable, (code, stderr, requests)) in [
                ("closed", run_closed(command, &[], answer.clone())),
                (
                    "read-only",
                    run_unwritable(command, &[], answer.clone(), false),
                ),
            ] {
                assert_eq!(requests, 2, "{command} {unusable}");
                assert_eq!(code, Some(exit), "{command} {unusable}: {stderr}");
                assert!(
                    stderr.starts_with(&format!(
                        "skyoauth-operator: remote trust-sources {command}: "
                    )),
                    "{command} {unusable}: {stderr}"
                );
                assert!(
                    !stderr.contains("cannot be written"),
                    "{command} {unusable}: {stderr}"
                );
            }
        }
    }
}
