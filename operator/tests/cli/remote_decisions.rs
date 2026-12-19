//! The decisions (docs/proposals/operator-cli-remote.md, S9b PR 1b-a:
//! `remote operations approve`, `cancel` and `reject`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read: the
//! files named do not exist, and a run would be exit 3), the approve's
//! flags checked as canonical, each class's shortest waits, and the help.
//! Unix: against `exchange`'s in-process TLS server serving the two
//! connections in turn: the review lines on standard error, the answer and
//! `result: applied` (`--json` too), and each failure's exit code and
//! lines: 1 with its hint (`not_approvable`, `stale_revision`), 1 for a
//! review that does not match ("the decision was not sent"), 5 with the
//! read that reconciles it, 6 for another certificate on the second
//! connection, 3 with the line that it committed when its output cannot be
//! written, and 3 with nothing sent when its review cannot be written on
//! standard error (a closed pipe, or a file open read-only, whose `EBADF`
//! `std` would take for success; standard output working), or with its
//! message when standard error refuses the review alone (a UDP socket, the
//! review longer than a datagram). Every run is checked as
//! `super::remote::remote` checks one: the endpoint, a path and the key
//! file never printed.

use std::ffi::OsString;

use super::{
    HINT, Run,
    remote::{ENDPOINT, INSTANCE, remote, usage},
};

/// A file that does not exist: a usage error comes before it is read.
const NONE: &str = "no-such-file";

/// The digest of the instance operation of the shared bodies
/// (`tests/fixtures/admin_bodies.v1.json`).
const DIGEST: &str = "ADLXFPdej2fUMHet8yKrWYW7ghkwLoSe-DV2TB3L8x0";

/// Each decision, with the flags that make it parse.
const DECISIONS: [(&str, &[&str]); 3] = [
    (
        "approve",
        &[
            "--operation",
            "op_instance_1",
            "--request-digest",
            DIGEST,
            "--expected-revision",
            "7",
        ],
    ),
    ("cancel", &["--operation", "op_instance_1"]),
    ("reject", &["--operation", "op_instance_1"]),
];

/// `remote operations DECISION` with CONN at `endpoint` and the files
/// `ca`, `cert` and `key`, then `more`.
fn decision(command: &str, endpoint: &str, files: [&OsString; 3], more: &[&str]) -> Vec<OsString> {
    let mut arguments: Vec<OsString> = ["remote", "operations", command, "--endpoint", endpoint]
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

/// [`decision`] at [`ENDPOINT`] with files that do not exist.
fn unread(command: &str, more: &[&str]) -> Vec<OsString> {
    let none = OsString::from(NONE);
    decision(command, ENDPOINT, [&none, &none, &none], more)
}

/// The run of a decision whose flags parse: off Unix exit 2 with its fixed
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
                "skyoauth-operator: remote operations {command} needs a Unix system: the first \
                 release is Linux only\n{HINT}"
            ),
        }
    }
}

// Mutants: a required flag of a decision made optional; a flag of another
// command taken (`--request-digest` by a cancel); `RequestDigest::parse`
// or `ExpectedRevision::parse` not called; a decision of the trust
// sources taken.
#[test]
fn a_decision_takes_its_own_flags_each_canonical() {
    for (command, flags) in DECISIONS {
        let run = remote(&unread(command, flags), &[]);
        assert_eq!(run, parsed(command), "{command}");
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
        if command != "approve" {
            let mut more = flags.to_vec();
            more.extend(["--request-digest", DIGEST]);
            assert_eq!(
                remote(&unread(command, &more), &[]),
                usage(&format!(
                    "remote operations {command} has no flag --request-digest"
                )),
                "{command}"
            );
        }
    }
    let approve = |digest: &str, revision: &str| {
        unread(
            "approve",
            &[
                "--operation",
                "op_1",
                "--request-digest",
                digest,
                "--expected-revision",
                revision,
            ],
        )
    };
    for digest in [&DIGEST[..42], "ADLXFPdej2fUMHet8yKrWYW7ghkwLoSe-DV2TB3L8x1"] {
        assert_eq!(
            remote(&approve(digest, "7"), &[]),
            usage(
                "--request-digest is refused: not canonical unpadded base64url of 32 bytes (43 \
                 characters)"
            ),
            "{digest}"
        );
    }
    for revision in ["-1", "07", "9223372036854775808"] {
        assert_eq!(
            remote(&approve(DIGEST, revision), &[]),
            usage(
                "--expected-revision is refused: not an integer from 0 to 9223372036854775807 \
                 in its shortest decimal form"
            ),
            "{revision}"
        );
    }
    assert_eq!(
        remote(&["remote", "trust-sources", "approve"], &[]),
        usage("unknown remote trust-sources command (argument 3)")
    );
}

// Mutants: an approve's waits of the write class (or a read's), a cancel's
// of the approve class; a bound off by one.
#[test]
fn each_decision_takes_the_waits_of_its_class() {
    for (command, flags) in DECISIONS {
        let shortest = if command == "approve" { "131" } else { "51" };
        let under = if command == "approve" { "130" } else { "50" };
        for flag in ["--total-wait", "--idle-wait"] {
            let mut more = flags.to_vec();
            more.extend([flag, under]);
            assert_eq!(
                remote(&unread(command, &more), &[]),
                usage(&format!(
                    "{flag} is out of range: {shortest} to 1000000000 seconds for this command"
                )),
                "{command} {flag}"
            );
            let mut more = flags.to_vec();
            more.extend([flag, shortest]);
            assert_eq!(
                remote(&unread(command, &more), &[]),
                parsed(command),
                "{command} {flag}"
            );
        }
    }
}

// Mutant: the decisions' lines dropped from the help.
#[test]
fn the_help_shows_the_decisions() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote operations approve CONN [--tenant ID]\n      --operation ID \
         --request-digest DIGEST",
        "skyoauth-operator remote operations cancel|reject CONN [--tenant ID]",
        "review: NAME: VALUE",
        "Exit 6: the decision was not sent.\nExit 5: the decision was sent and its outcome is \
         unknown",
        "not_approvable: refused on the\noperation's stored state; it may still read pending, \
         as an expired one\ndoes: approve is refused, cancel and reject still work;",
        "another instance ID or an error of the catalogue: exit 1;\nany other failure: exit 6, \
         the decision not sent",
        "for a trust\nsource operation, a trust source of the tenant",
        "a review that\ncannot be written is exit 3, the decision not sent.",
        "6 nothing was changed: the request was not sent (a remote decision: the\ndecision was \
         not sent;",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    assert_eq!(
        remote(&["remote", "operations", "approve", "--help"], &[]),
        help
    );
}

#[cfg(unix)]
mod unix {
    use std::ffi::OsString;

    use skyoauth_operator::remote::{Object, PathValue, recomputed_digest};

    use super::{DECISIONS, DIGEST, INSTANCE, decision};
    use crate::{
        cli::{
            Run,
            remote::{
                UNCHANGED_NEXT, remote,
                unix::{Files, shared, tls_fixture},
            },
        },
        remote::exchange::{
            ClientAuth, OTHER_INSTANCE, Reply, Script, Seen, Server, good_server, kept_identity,
            response, server_config,
        },
    };

    /// The instance operation of the shared bodies, as the service writes
    /// it.
    fn operation() -> String {
        shared("operation_instance")
    }

    /// The approve's answer of the operation `id`: the policy of the shared
    /// bodies, as [`operation`]'s plan leaves it (S9b PR 3).
    fn approved(id: &str) -> String {
        format!(
            r#"{{"result":"applied","operation_id":"{id}","object":{}}}"#,
            shared("policy")
        )
    }

    /// The review lines of [`operation`].
    fn review() -> String {
        [
            "id: \"op_instance_1\"",
            "tenant_id: null",
            "actor_id: \"adm_requester\"",
            "kind: \"instance_security_policy_update\"",
            &format!("request_digest: \"{DIGEST}\""),
            "expected_revision: 7",
            "expires_at: 1790086400123456",
            "plan: \"{\\\"requester_credential_id\\\":\\\"crd_1\\\",\\\"widening_second_approver\\\":true}\"",
            "outcome: \"pending\"",
            "revision: 1",
        ]
        .iter()
        .map(|line| format!("skyoauth-operator: review: {line}\n"))
        .collect()
    }

    /// Runs `remote operations COMMAND` (`more` after CONN) against a
    /// server whose first connection answers the operation `read` and
    /// whose second (of another server certificate when `other`) answers
    /// `answer` after its instance read: the run and what the second
    /// connection saw.
    fn run(command: &str, more: &[&str], read: &str, answer: Vec<u8>, other: bool) -> (Run, Seen) {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let second = if other {
            server_config(
                &fixture,
                "server_localhost_ed25519",
                ClientAuth::Required,
                &[b"http/1.1"],
            )
        } else {
            good_server(&fixture)
        };
        let server = Server::start_each(vec![
            Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![kept_identity(INSTANCE), response("200 OK", read)]),
            ),
            Script::Tls(
                second,
                Reply::Exchanges(vec![kept_identity(INSTANCE), answer]),
            ),
        ]);
        let host = server.endpoint();
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let arguments = decision(command, &host, [&paths[0], &paths[1], &paths[2]], more);
        let mut hidden = files.hidden.clone();
        hidden.extend([host, OTHER_INSTANCE.to_owned()]);
        let run = remote(&arguments, &hidden);
        let mut seen = server.seen_each();
        (run, seen.remove(1))
    }

    // Mutants: the review not shown, or not first; the answer printed in
    // another form, `result` other than `applied`, `--json` ignored; an
    // approve's `result` member printed.
    #[test]
    fn each_decision_prints_its_review_then_its_answer() {
        // The policy is printed as received, its members in order.
        let policy = shared("policy");
        for (command, flags) in DECISIONS {
            let (answer, stdout, json) = match command {
                "approve" => (
                    approved("op_instance_1"),
                    format!("operation_id: \"op_instance_1\"\nobject: {policy}\nresult: applied\n"),
                    format!(
                        r#"{{"operation_id":"op_instance_1","object":{policy},"result":"applied"}}"#
                    ),
                ),
                "cancel" => (
                    r#"{"id":"op_instance_1","outcome":"cancelled"}"#.to_owned(),
                    "id: \"op_instance_1\"\noutcome: \"cancelled\"\nresult: applied\n".to_owned(),
                    r#"{"id":"op_instance_1","outcome":"cancelled","result":"applied"}"#.to_owned(),
                ),
                _ => (
                    r#"{"id":"op_instance_1","outcome":"rejected"}"#.to_owned(),
                    "id: \"op_instance_1\"\noutcome: \"rejected\"\nresult: applied\n".to_owned(),
                    r#"{"id":"op_instance_1","outcome":"rejected","result":"applied"}"#.to_owned(),
                ),
            };
            let read = operation();
            let good =
                |more: &[&str]| run(command, more, &read, response("200 OK", &answer), false);
            let (printed, seen) = good(flags);
            let expected = Run {
                code: 0,
                stdout,
                stderr: review(),
            };
            assert_eq!(printed, expected, "{command}");
            assert_eq!(seen.requests.len(), 2, "{command}");
            let mut more = flags.to_vec();
            more.push("--json");
            let (printed, _) = good(&more);
            let expected = Run {
                stdout: format!("{json}\n"),
                ..expected
            };
            assert_eq!(printed, expected, "{command}");
        }
    }

    // Mutants: a refusal after the write printed without its hint; an
    // unknown outcome without the read that reconciles it, or as exit 6;
    // a review mismatch sent, or not exit 1; another certificate on the
    // second connection written to, or not exit 6; an operation read with
    // a malformed `request_digest` reviewed, or not exit 6.
    #[test]
    fn each_failure_of_a_decision_has_its_exit_and_lines() {
        let approve = DECISIONS[0].1;
        let (run_1, seen) = run(
            "approve",
            approve,
            &operation(),
            response("409 Conflict", r#"{"error":"not_approvable"}"#),
            false,
        );
        assert_eq!(run_1.code, 1, "{run_1:?}");
        assert_eq!(seen.requests.len(), 2);
        assert!(
            run_1.stderr.ends_with(
                "skyoauth-operator: remote operations approve: refused by the server: \
                 not_approvable\nif an earlier approve of this operation may have committed, \
                 read the operation's outcome (remote operations get)\n"
            ),
            "{run_1:?}"
        );

        let (run_5, seen) = run(
            "cancel",
            DECISIONS[1].1,
            &operation(),
            response("500 Internal Server Error", r#"{"error":"server_error"}"#),
            false,
        );
        assert_eq!(run_5.code, 5, "{run_5:?}");
        assert_eq!(seen.requests.len(), 2);
        assert!(run_5.stdout.is_empty());
        assert!(run_5.stderr.starts_with(&review()), "{run_5:?}");
        assert!(
            run_5.stderr.ends_with(
                "\nReconcile first: read the operation with remote operations get (the same --operation and --tenant) before running this command again: an \
                 outcome of cancelled means the cancel committed; pending means it did not: \
                 pending and unexpired, it may be run again; an expired operation still reads \
                 pending: approve is refused, cancel and reject may still succeed.\n"
            ),
            "{run_5:?}"
        );

        let (run_stale, seen) = run(
            "approve",
            approve,
            &operation(),
            response("409 Conflict", r#"{"error":"stale_revision"}"#),
            false,
        );
        assert_eq!(run_stale.code, 1, "{run_stale:?}");
        assert_eq!(seen.requests.len(), 2);
        assert_eq!(
            run_stale.stderr,
            format!(
                "{}skyoauth-operator: remote operations approve: refused by the server: \
                 stale_revision\nif an earlier attempt of this write may have committed, read \
                 the object and compare its revision and values before writing again\n",
                review()
            ),
            "{run_stale:?}"
        );

        // The flag is not the digest read: the decision is not sent.
        let mut other = approve.to_vec();
        other[3] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let (run_mismatch, seen) = run(
            "approve",
            &other,
            &operation(),
            response("200 OK", "{}"),
            false,
        );
        assert_eq!(
            run_mismatch,
            Run {
                code: 1,
                stdout: String::new(),
                stderr: format!(
                    "{}skyoauth-operator: remote operations approve: the decision was not sent: \
                     the operation's digest is not --request-digest\n",
                    review()
                ),
            }
        );
        assert!(!seen.handshake);

        let (run_6, seen) = run(
            "reject",
            DECISIONS[2].1,
            &operation(),
            response("200 OK", "{}"),
            true,
        );
        assert_eq!(run_6.code, 6, "{run_6:?}");
        assert!(seen.handshake && seen.request.is_empty());
        assert!(run_6.stderr.ends_with(UNCHANGED_NEXT), "{run_6:?}");

        // An operation read whose `request_digest` is not one the service
        // writes (a character short, empty, a noncanonical last character)
        // is of another shape for every decision: exit 6, no review, no
        // second connection.
        let noncanonical = format!("{}1", &DIGEST[..42]);
        for off in [&DIGEST[..42], "", &noncanonical] {
            let read = operation().replace(DIGEST, off);
            for (command, flags) in DECISIONS {
                let (printed, seen) = run(command, flags, &read, response("200 OK", "{}"), false);
                assert_eq!(printed.code, 6, "{command} {off}: {printed:?}");
                assert!(printed.stdout.is_empty(), "{command} {off}: {printed:?}");
                assert!(!printed.stderr.contains("review:"), "{command} {off}");
                assert!(
                    printed
                        .stderr
                        .starts_with(&format!("skyoauth-operator: remote operations {command}: ")),
                    "{command} {off}: {printed:?}"
                );
                assert!(
                    printed.stderr.ends_with(UNCHANGED_NEXT),
                    "{command} {off}: {printed:?}"
                );
                assert!(!seen.handshake, "{command} {off}");
            }
        }
    }

    // Mutants: a tenant's decision of the instance's toggle sent (the scope
    // check dropped, or an approve's only), or not exit 1; the instance's
    // toggle refused without `--tenant`.
    #[test]
    fn a_decision_of_the_instances_toggle_with_tenant_is_never_sent() {
        // The shared toggle as a tenant's read would answer it, its digest
        // its envelope's: every other check of an approve passes.
        let placeholder = operation().replace(r#""tenant_id":null"#, r#""tenant_id":"ten_a""#);
        let tenant = PathValue::parse("ten_a").unwrap();
        let id = PathValue::parse("op_instance_1").unwrap();
        let read = Object::operation(placeholder.as_bytes(), Some(&tenant), &id).unwrap();
        let digest = recomputed_digest(&read).unwrap();
        let scoped = placeholder.replace(DIGEST, &digest);
        let answer = || response("200 OK", &approved("op_instance_1"));
        for (command, flags) in DECISIONS {
            let mut more: Vec<&str> = flags
                .iter()
                .map(|flag| {
                    if *flag == DIGEST {
                        digest.as_str()
                    } else {
                        flag
                    }
                })
                .collect();
            more.extend(["--tenant", "ten_a"]);
            let (printed, seen) = run(command, &more, &scoped, answer(), false);
            assert_eq!(printed.code, 1, "{command}: {printed:?}");
            assert!(printed.stdout.is_empty(), "{command}: {printed:?}");
            assert!(
                printed
                    .stderr
                    .contains("skyoauth-operator: review: tenant_id: \"ten_a\"\n"),
                "{command}: {printed:?}"
            );
            assert!(
                printed.stderr.ends_with(&format!(
                    "skyoauth-operator: remote operations {command}: the decision was not sent: \
                     the operation's kind is the instance's alone, and the decision has \
                     --tenant\n"
                )),
                "{command}: {printed:?}"
            );
            assert!(!seen.handshake, "{command}");
        }
        // The same toggle, the instance's, without `--tenant`: sent.
        let (printed, seen) = run("approve", DECISIONS[0].1, &operation(), answer(), false);
        assert_eq!(printed.code, 0, "{printed:?}");
        assert_eq!(seen.requests.len(), 2);
    }

    /// An operation like [`operation`], `op_dash_678`, whose recomputed
    /// digest (OQ-API-14's preimage, as for the shared bodies) begins with
    /// `--`: about one digest in 4096 does.
    const DASH_DIGEST: &str = "--RIPPAwz6Nhe--aT7k-buCc5Et3a6-AfTh09zH3pEg";

    // Mutants: a value after `--request-digest=` refused for beginning
    // with `--` (the approval of such an operation impossible); the
    // argument split at its last `=`; the digest re-encoded on its way to
    // the body.
    #[test]
    fn a_digest_that_begins_with_two_hyphens_is_given_after_an_equals_sign() {
        let read = operation()
            .replace("op_instance_1", "op_dash_678")
            .replace(DIGEST, DASH_DIGEST);
        let joined = format!("--request-digest={DASH_DIGEST}");
        let flags = [
            "--operation=op_dash_678",
            joined.as_str(),
            "--expected-revision",
            "7",
        ];
        let answer = approved("op_dash_678");
        let (printed, seen) = run("approve", &flags, &read, response("200 OK", &answer), false);
        assert_eq!(printed.code, 0, "{printed:?}");
        assert_eq!(
            printed.stdout,
            format!(
                "operation_id: \"op_dash_678\"\nobject: {}\nresult: applied\n",
                shared("policy")
            )
        );
        assert!(
            printed
                .stderr
                .contains(&format!("review: request_digest: \"{DASH_DIGEST}\"\n")),
            "{printed:?}"
        );
        let body = format!(r#"{{"request_digest":"{DASH_DIGEST}","expected_revision":7}}"#);
        assert!(seen.requests[1].starts_with(b"POST /admin/v1/operations/op_dash_678/approve "));
        assert!(seen.requests[1].ends_with(format!("\r\n\r\n{body}").as_bytes()));

        // As the next argument, it is read as a flag: a usage error.
        let separate = [
            "--operation",
            "op_dash_678",
            "--request-digest",
            DASH_DIGEST,
            "--expected-revision",
            "7",
        ];
        assert_eq!(
            remote(&super::unread("approve", &separate), &[]),
            super::usage("--request-digest needs a value")
        );
    }

    // Mutants: a decision that committed but whose output cannot be
    // written (standard output a pipe whose reading end is closed) not
    // exit 3, or without the line that says it committed and what to read.
    #[test]
    fn a_decision_whose_output_fails_is_exit_3() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let server = Server::start_each(vec![
            Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![
                    kept_identity(INSTANCE),
                    response("200 OK", &operation()),
                ]),
            ),
            Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![
                    kept_identity(INSTANCE),
                    response("200 OK", r#"{"id":"op_instance_1","outcome":"cancelled"}"#),
                ]),
            ),
        ]);
        let host = server.endpoint();
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let arguments = decision(
            "cancel",
            &host,
            [&paths[0], &paths[1], &paths[2]],
            DECISIONS[1].1,
        );
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_skyoauth-operator"))
            .args(&arguments)
            .stdin(std::process::Stdio::null())
            .stdout(writer)
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        let seen = server.seen_each();
        assert_eq!(seen[1].requests.len(), 2);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(3), "{stderr}");
        assert_eq!(
            stderr,
            format!(
                "{}skyoauth-operator: the output cannot be written ({})\nthe decision committed, \
                 but its output cannot be written: read the operation's outcome with remote \
                 operations get\n",
                review(),
                std::io::ErrorKind::BrokenPipe
            )
        );
    }

    // Mutant: the result written through standard output's lock, whose
    // `EBADF` `std` takes for success (exit 0, the result lost). (With
    // standard error read-only too, the review fails first: exit 3, the
    // decision not sent, `a_decision_whose_review_fails_is_exit_3_and_not_sent`.)
    #[test]
    fn a_decision_whose_output_is_read_only_is_exit_3() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let read_only = files.ca.with_file_name("read-only.txt");
        std::fs::write(&read_only, b"").unwrap();
        let server = Server::start_each(vec![
            Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![
                    kept_identity(INSTANCE),
                    response("200 OK", &operation()),
                ]),
            ),
            Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![
                    kept_identity(INSTANCE),
                    response("200 OK", r#"{"id":"op_instance_1","outcome":"cancelled"}"#),
                ]),
            ),
        ]);
        let host = server.endpoint();
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let arguments = decision(
            "cancel",
            &host,
            [&paths[0], &paths[1], &paths[2]],
            DECISIONS[1].1,
        );
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_skyoauth-operator"))
            .args(&arguments)
            .stdin(std::process::Stdio::null())
            .stdout(std::fs::File::open(&read_only).unwrap())
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        let seen = server.seen_each();
        assert_eq!(seen[1].requests.len(), 2);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(3), "{stderr}");
        let after = stderr.strip_prefix(&review()).unwrap();
        assert!(
            after.starts_with("skyoauth-operator: the output cannot be written ("),
            "{stderr}"
        );
        assert!(
            after.ends_with(
                ")\nthe decision committed, but its output cannot be written: read the \
                 operation's outcome with remote operations get\n"
            ),
            "{stderr}"
        );
        assert!(std::fs::read(&read_only).unwrap().is_empty());
    }

    // Mutants: the review's write or flush error ignored (the decision sent
    // without its review shown, exit 0), or taken as exit 5; the review
    // written through standard error's lock, which takes the `EBADF` of a
    // read-only descriptor 2 for success. A review failure taken as exit 6
    // or 1 is killed by
    // `a_decision_whose_review_alone_fails_is_exit_3_with_its_message`.
    #[test]
    fn a_decision_whose_review_fails_is_exit_3_and_not_sent() {
        for read_only in [false, true] {
            for (command, flags) in DECISIONS {
                review_fails(command, flags, read_only);
            }
        }
    }

    /// Runs `remote operations COMMAND` with standard output working and
    /// standard error a pipe whose reading end is closed, or, when
    /// `read_only`, a file opened only for reading: exit 3, nothing on
    /// standard output, no second connection.
    fn review_fails(command: &str, flags: &[&str], read_only: bool) {
        let case = format!("{command} read-only {read_only}");
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let server = Server::start_each(vec![
            Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![
                    kept_identity(INSTANCE),
                    response("200 OK", &operation()),
                ]),
            ),
            Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![
                    kept_identity(INSTANCE),
                    response("200 OK", r#"{"id":"op_instance_1","outcome":"cancelled"}"#),
                ]),
            ),
        ]);
        let host = server.endpoint();
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let arguments = decision(command, &host, [&paths[0], &paths[1], &paths[2]], flags);
        // An empty file beside the credential files, in their directory.
        let stderr_path = files.ca.with_file_name("stderr");
        let stderr = if read_only {
            std::fs::write(&stderr_path, b"").unwrap();
            std::process::Stdio::from(std::fs::File::open(&stderr_path).unwrap())
        } else {
            let (reader, writer) = std::io::pipe().unwrap();
            drop(reader);
            std::process::Stdio::from(writer)
        };
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_skyoauth-operator"))
            .args(&arguments)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(stderr)
            .output()
            .unwrap();
        let seen = server.seen_each();
        assert_eq!(output.status.code(), Some(3), "{case}");
        assert!(output.stdout.is_empty(), "{case}");
        assert!(!seen[1].handshake, "{case}");
        assert!(seen[1].requests.is_empty(), "{case}");
        if read_only {
            assert!(std::fs::read(&stderr_path).unwrap().is_empty(), "{case}");
        }
    }

    /// An `actor_id` whose review line is longer than a UDP datagram can be
    /// (65,507 bytes of payload).
    const LONG_ACTOR_BYTES: usize = 70_000;

    // Mutant: a failed review (`NotReviewed`) taken as exit 6 (or 5) in
    // `decided()`. Standard error must then fail for the review and work
    // for the message, or `main` raises any failure whose message cannot be
    // written to 3: a connected UDP socket refuses the review, one write
    // longer than a datagram (`EMSGSIZE`), and takes the short message.
    #[test]
    fn a_decision_whose_review_alone_fails_is_exit_3_with_its_message() {
        for (command, flags) in DECISIONS {
            review_too_long(command, flags);
        }
    }

    /// Runs `remote operations COMMAND` against an operation whose review
    /// is longer than a datagram, standard error a UDP socket connected to
    /// a socket of the test: exit 3, nothing on standard output, no second
    /// connection, and the failure's message as the one datagram received.
    fn review_too_long(command: &str, flags: &[&str]) {
        let long = "a".repeat(LONG_ACTOR_BYTES);
        let read = operation().replace(
            r#""actor_id":"adm_requester""#,
            &format!(r#""actor_id":"{long}""#),
        );
        assert_ne!(read, operation());
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let server = Server::start_each(vec![
            Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![kept_identity(INSTANCE), response("200 OK", &read)]),
            ),
            Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![
                    kept_identity(INSTANCE),
                    response("200 OK", r#"{"id":"op_instance_1","outcome":"cancelled"}"#),
                ]),
            ),
        ]);
        let host = server.endpoint();
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let arguments = decision(command, &host, [&paths[0], &paths[1], &paths[2]], flags);
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        // Only the child's datagrams (it inherits the sender's descriptor)
        // reach the receiver.
        receiver.connect(sender.local_addr().unwrap()).unwrap();
        // One write longer than a datagram fails, and sends nothing.
        let kind = sender
            .send(&vec![b'a'; LONG_ACTOR_BYTES])
            .unwrap_err()
            .kind();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_skyoauth-operator"))
            .args(&arguments)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::os::fd::OwnedFd::from(sender))
            .output()
            .unwrap();
        let seen = server.seen_each();
        let mut datagram = vec![0_u8; 1 << 16];
        let length = receiver.recv(&mut datagram).unwrap();
        let message = String::from_utf8(datagram[..length].to_vec()).unwrap();
        assert_eq!(output.status.code(), Some(3), "{command}: {message}");
        assert_eq!(
            message,
            format!(
                "skyoauth-operator: remote operations {command}: the decision was not sent: its \
                 review cannot be written ({kind})\n"
            ),
            "{command}"
        );
        assert!(output.stdout.is_empty(), "{command}");
        assert!(!seen[1].handshake, "{command}");
        assert!(seen[1].requests.is_empty(), "{command}");
        // The message was the one datagram: the review sent nothing.
        receiver.set_nonblocking(true).unwrap();
        assert_eq!(
            receiver.recv(&mut datagram).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "{command}"
        );
    }

    /// The shared pending egress create's digest (`operation_egress_create`,
    /// at 0) and enable's (`operation_egress_enable`, at 1).
    const EGRESS_CREATE_DIGEST: &str = "VyIVC2QFdZtXX1S9ibPh5J1ygXqBtRNkyjSjNOFlUD8";
    const EGRESS_ENABLE_DIGEST: &str = "WB6WIkE5A1xuuBH4zyQPs40l5hb97ymXtLgIBALVnU4";

    /// The entry of the shared egress create's plan (`egr_3`, `jwks`, its
    /// destination as the plan's), `status` at `revision`.
    fn created_entry(id: &str, status: &str, revision: i64) -> String {
        format!(
            r#"{{"id":"{id}","purpose":"jwks","exact_destination":"https://jwks.example/.well-known/jwks.json","status":"{status}","revision":{revision}}}"#
        )
    }

    /// The entry of the shared egress enable's plan (`egr_1`), `status` at
    /// `revision`.
    fn enabled_entry(status: &str, revision: i64) -> String {
        format!(
            r#"{{"id":"egr_1","purpose":"oidc_discovery","exact_destination":"https://issuer.example/.well-known/openid-configuration","status":"{status}","revision":{revision}}}"#
        )
    }

    fn approved_entry(id: &str, entry: &str) -> Vec<u8> {
        response(
            "200 OK",
            &format!(r#"{{"result":"applied","operation_id":"{id}","object":{entry}}}"#),
        )
    }

    // Mutants: an approve of an egress create or enable taking any object
    // (the plan not compared: another entry, purpose, destination or
    // status, another revision); a refusal of the plan (`not_approvable`,
    // 409) not exit 1; a decision of an egress operation with `--tenant`
    // sent.
    #[test]
    fn an_egress_approve_answers_the_entry_of_its_plan() {
        let create = shared("operation_egress_create");
        let enable = shared("operation_egress_enable");
        let create_flags = [
            "--operation",
            "op_egress_1",
            "--request-digest",
            EGRESS_CREATE_DIGEST,
            "--expected-revision",
            "0",
        ];
        let enable_flags = [
            "--operation",
            "op_egress_2",
            "--request-digest",
            EGRESS_ENABLE_DIGEST,
            "--expected-revision",
            "1",
        ];
        for (flags, read, good, bad) in [
            (
                &create_flags,
                &create,
                created_entry("egr_3", "enabled", 1),
                vec![
                    created_entry("egr_4", "enabled", 1),
                    created_entry("egr_3", "disabled", 1),
                    created_entry("egr_3", "enabled", 2),
                    created_entry("egr_3", "enabled", 1).replace("\"jwks\"", "\"token_review\""),
                    created_entry("egr_3", "enabled", 1).replace("jwks.json", "keys.json"),
                ],
            ),
            (
                &enable_flags,
                &enable,
                enabled_entry("enabled", 2),
                vec![
                    enabled_entry("disabled", 2),
                    enabled_entry("enabled", 3),
                    enabled_entry("enabled", 2).replace("egr_1", "egr_2"),
                    enabled_entry("enabled", 2).replace("issuer.example", "other.example"),
                ],
            ),
        ] {
            let id = flags[1];
            let (printed, seen) = run("approve", flags, read, approved_entry(id, &good), false);
            assert_eq!(printed.code, 0, "{id}: {printed:?}");
            assert!(
                printed.stdout.ends_with("\nresult: applied\n"),
                "{printed:?}"
            );
            assert_eq!(seen.requests.len(), 2);
            for entry in bad {
                let (printed, _) = run("approve", flags, read, approved_entry(id, &entry), false);
                assert_eq!(printed.code, 5, "{entry}: {printed:?}");
                assert!(printed.stdout.is_empty(), "{printed:?}");
            }
            // The plan refused at the approve (its destination, or the
            // pair another entry's since).
            let (printed, _) = run(
                "approve",
                flags,
                read,
                response("409 Conflict", r#"{"error":"not_approvable"}"#),
                false,
            );
            assert_eq!(printed.code, 1, "{id}: {printed:?}");
            assert!(
                printed
                    .stderr
                    .contains("refused by the server: not_approvable\n"),
                "{printed:?}"
            );
            // The same operation as a tenant's read would answer it, its
            // digest its envelope's: never sent.
            let placeholder = read.replace(r#""tenant_id":null"#, r#""tenant_id":"ten_a""#);
            let tenant = PathValue::parse("ten_a").unwrap();
            let operation = PathValue::parse(id).unwrap();
            let object =
                Object::operation(placeholder.as_bytes(), Some(&tenant), &operation).unwrap();
            let digest = recomputed_digest(&object).unwrap();
            let scoped = placeholder.replace(flags[3], &digest);
            let mut more = flags.to_vec();
            more[3] = &digest;
            more.extend(["--tenant", "ten_a"]);
            for command in ["approve", "cancel", "reject"] {
                let more: &[&str] = if command == "approve" {
                    &more
                } else {
                    &["--operation", id, "--tenant", "ten_a"]
                };
                let (printed, seen) = run(command, more, &scoped, approved_entry(id, &good), false);
                assert_eq!(printed.code, 1, "{command} {id}: {printed:?}");
                assert!(
                    printed
                        .stderr
                        .ends_with("the operation's kind is the instance's alone, and the decision has --tenant\n"),
                    "{printed:?}"
                );
                assert!(!seen.handshake, "{command} {id}");
            }
        }
    }

    /// The shared pending role binding create's digest
    /// (`operation_binding_create`, at 0) and enable's
    /// (`operation_binding_enable`, at 4).
    const BINDING_CREATE_DIGEST: &str = "xDnIh-Z8KVy0WhLIeYUygY7Bt75VRBeZb7NrFiUo1Lg";
    const BINDING_ENABLE_DIGEST: &str = "aAXMvsxnYUC94sQQuyOIcHWTger683gn3Y-Y0FRBLqg";

    /// A binding of `adm_1`, `tenant` a JSON value.
    fn binding(id: &str, role: &str, tenant: &str, status: &str, revision: i64) -> String {
        format!(
            r#"{{"id":"{id}","admin_id":"adm_1","role":"{role}","tenant_id":{tenant},"status":"{status}","revision":{revision}}}"#
        )
    }

    // Mutants: an approve of a role binding create or enable taking any
    // object (the plan not compared: another binding, operator, role or
    // scope, another status or revision; an egress entry taken for a
    // binding); a refusal of the plan (`not_approvable`, 409) not exit 1; a
    // decision of a role binding operation with `--tenant` sent.
    #[test]
    fn a_role_binding_approve_answers_the_binding_of_its_plan() {
        let create = shared("operation_binding_create");
        let enable = shared("operation_binding_enable");
        let create_flags = [
            "--operation",
            "op_binding_1",
            "--request-digest",
            BINDING_CREATE_DIGEST,
            "--expected-revision",
            "0",
        ];
        let enable_flags = [
            "--operation",
            "op_binding_2",
            "--request-digest",
            BINDING_ENABLE_DIGEST,
            "--expected-revision",
            "4",
        ];
        let tenant = r#""ten_a""#;
        for (flags, read, good, bad) in [
            (
                &create_flags,
                &create,
                shared("role_binding_instance"),
                vec![
                    binding("arb_2", "security_admin", "null", "enabled", 1),
                    binding("arb_1", "security_admin", "null", "disabled", 1),
                    binding("arb_1", "security_admin", "null", "enabled", 2),
                    binding("arb_1", "auditor", "null", "enabled", 1),
                    binding("arb_1", "security_admin", tenant, "enabled", 1),
                    binding("arb_1", "security_admin", "null", "enabled", 1)
                        .replace("adm_1", "adm_2"),
                    shared("egress_entry"),
                ],
            ),
            (
                &enable_flags,
                &enable,
                binding("arb_2", "trust_admin", tenant, "enabled", 5),
                vec![
                    binding("arb_2", "trust_admin", tenant, "disabled", 5),
                    binding("arb_2", "trust_admin", tenant, "enabled", 4),
                    binding("arb_2", "trust_admin", tenant, "enabled", 6),
                    binding("arb_1", "trust_admin", tenant, "enabled", 5),
                    binding("arb_2", "client_admin", tenant, "enabled", 5),
                    binding("arb_2", "trust_admin", "null", "enabled", 5),
                    binding("arb_2", "trust_admin", r#""ten_b""#, "enabled", 5),
                ],
            ),
        ] {
            let id = flags[1];
            let (printed, seen) = run("approve", flags, read, approved_entry(id, &good), false);
            assert_eq!(printed.code, 0, "{id}: {printed:?}");
            assert!(
                printed.stdout.ends_with("\nresult: applied\n"),
                "{printed:?}"
            );
            assert_eq!(seen.requests.len(), 2);
            for object in bad {
                let (printed, _) = run("approve", flags, read, approved_entry(id, &object), false);
                assert_eq!(printed.code, 5, "{object}: {printed:?}");
                assert!(printed.stdout.is_empty(), "{printed:?}");
            }
            // The plan refused at the approve (the operator, the binding or
            // its tenant changed since).
            let (printed, _) = run(
                "approve",
                flags,
                read,
                response("409 Conflict", r#"{"error":"not_approvable"}"#),
                false,
            );
            assert_eq!(printed.code, 1, "{id}: {printed:?}");
            assert!(
                printed
                    .stderr
                    .contains("refused by the server: not_approvable\n"),
                "{printed:?}"
            );
            // The same operation as a tenant's read would answer it, its
            // digest its envelope's: never sent.
            let placeholder = read.replace(
                r#""tenant_id":null,"actor"#,
                r#""tenant_id":"ten_a","actor"#,
            );
            let tenant = PathValue::parse("ten_a").unwrap();
            let operation = PathValue::parse(id).unwrap();
            let object =
                Object::operation(placeholder.as_bytes(), Some(&tenant), &operation).unwrap();
            let digest = recomputed_digest(&object).unwrap();
            let scoped = placeholder.replace(flags[3], &digest);
            let mut more = flags.to_vec();
            more[3] = &digest;
            more.extend(["--tenant", "ten_a"]);
            for command in ["approve", "cancel", "reject"] {
                let more: &[&str] = if command == "approve" {
                    &more
                } else {
                    &["--operation", id, "--tenant", "ten_a"]
                };
                let (printed, seen) = run(command, more, &scoped, approved_entry(id, &good), false);
                assert_eq!(printed.code, 1, "{command} {id}: {printed:?}");
                assert!(
                    printed.stderr.ends_with(
                        "the operation's kind is the instance's alone, and the decision has \
                         --tenant\n"
                    ),
                    "{printed:?}"
                );
                assert!(!seen.handshake, "{command} {id}");
            }
        }
    }

    /// The plan text of a keyset version operation of `kind` of the
    /// version `version` of the keyset `keyset`, as the service writes it
    /// (`service/src/operation/keyset_plan.rs`, its members in their
    /// canonical order).
    fn keyset_plan(kind: &str, version: &str, keyset: &str) -> String {
        let requester = r#""requester_credential_id":"crd_1""#;
        if kind == "trust_keyset_version_enable" {
            return format!(
                r#"{{"fingerprint":"fp_1","keyset_id":"{keyset}",{requester},"version_id":"{version}"}}"#
            );
        }
        let window = r#""effective_at_us":-5,"expires_at_us":null,"fingerprint":"fp_1""#;
        let texts = r#""provenance":"{}","public_jwks":"{\"keys\":[]}""#;
        format!(
            r#"{{"allowed_algorithms":["EdDSA"],{window},"keyset_id":"{keyset}",{texts},{requester},"status":"disabled","version_id":"{version}"}}"#
        )
    }

    /// The tenant's pending operation `op_keyset_1` of `kind` at
    /// `expected_revision` with `plan`, as the service writes it, its
    /// `request_digest` its envelope's: the operation and the digest.
    fn keyset_operation(kind: &str, expected_revision: &str, plan: &str) -> (String, String) {
        let placeholder = DIGEST;
        let operation = format!(
            "{{\"id\":\"op_keyset_1\",\"tenant_id\":\"ten_a\",\"actor_id\":\"adm_requester\",\
             \"kind\":\"{kind}\",\"request_digest\":\"{placeholder}\",\
             \"expected_revision\":{expected_revision},\"expires_at\":1790086400123456,\
             \"plan\":{},\"outcome\":\"pending\",\"revision\":1}}",
            serde_json::to_string(plan).unwrap()
        );
        let tenant = PathValue::parse("ten_a").unwrap();
        let id = PathValue::parse("op_keyset_1").unwrap();
        let read = Object::operation(operation.as_bytes(), Some(&tenant), &id).unwrap();
        let digest = recomputed_digest(&read).unwrap();
        (operation.replace(placeholder, &digest), digest)
    }

    // Mutants: an approve of a keyset version create or enable taking a
    // version that is not its plan's (another `id`, another `keyset_id`),
    // or an answer to a plan of another shape (a member added or missing),
    // or not exit 5 for either; the reviewed plan not carried into the
    // answer's check (the good answer refused).
    #[test]
    fn a_keyset_version_approve_answers_the_version_of_its_plan() {
        let open = shared("keyset_version_open");
        let expiring = shared("keyset_version");
        for (kind, expected, version, good) in [
            ("trust_keyset_version_create", "0", "tkv_2", &open),
            ("trust_keyset_version_enable", "1", "tkv_1", &expiring),
        ] {
            let approve = |plan: &str, object: &str| {
                let (read, digest) = keyset_operation(kind, expected, plan);
                let flags = [
                    "--operation",
                    "op_keyset_1",
                    "--request-digest",
                    &digest,
                    "--expected-revision",
                    expected,
                    "--tenant",
                    "ten_a",
                ];
                run(
                    "approve",
                    &flags,
                    &read,
                    approved_entry("op_keyset_1", object),
                    false,
                )
            };
            let plan = keyset_plan(kind, version, "tks_1");
            let (printed, seen) = approve(&plan, good);
            assert_eq!(printed.code, 0, "{kind}: {printed:?}");
            assert!(
                printed.stdout.ends_with("\nresult: applied\n"),
                "{printed:?}"
            );
            assert_eq!(seen.requests.len(), 2, "{kind}");
            let other = if version == "tkv_1" { "tkv_2" } else { "tkv_1" };
            for (plan, object) in [
                (plan.clone(), good.replace(version, other)),
                (plan.clone(), good.replace("\"tks_1\"", "\"tks_2\"")),
                (keyset_plan(kind, other, "tks_1"), good.clone()),
                (keyset_plan(kind, version, "tks_2"), good.clone()),
                (plan.replace("\"crd_1\"", "\"crd_1\",\"x\":1"), good.clone()),
                (plan.replace("\"fingerprint\":\"fp_1\",", ""), good.clone()),
            ] {
                let (printed, seen) = approve(&plan, &object);
                assert_eq!(printed.code, 5, "{kind} {plan} {object}: {printed:?}");
                assert!(printed.stdout.is_empty(), "{printed:?}");
                assert_eq!(seen.requests.len(), 2, "{kind} {plan}");
            }
        }
    }
}
