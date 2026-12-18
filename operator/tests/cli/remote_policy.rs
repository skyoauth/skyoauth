//! The instance security policy commands (docs/proposals/operator-cli-remote.md,
//! S9b PR 3: `remote instance-security-policy get` and `update`), run as a
//! process.
//!
//! Portable: the update's usage errors (exit 2, before any file is read):
//! its required flags, `--widening-second-approver` `true` or `false`
//! exactly, `--expected-revision` from 1, the switch
//! `--acknowledge-widening` once and without a value, the write class's
//! waits (51 s at least); the get's refusal of an ID; and the help. Unix:
//! against `exchange`'s in-process TLS server, the get's request and the
//! policy printed (`--json` too), another instance's policy exit 6; the
//! update's exact body, the applied policy and `result: applied`, the
//! pending operation; a 2xx to the toggle off without
//! `--acknowledge-widening`, a 202 included, exit 5 (a 2xx to the toggle
//! on, or to an acknowledged toggle off, never is); each refusal's hint;
//! each unknown outcome's reconcile; exit 3 or 5 when the output cannot be
//! written. Every run is checked as
//! `super::remote::remote` checks one.

use std::ffi::OsString;

use super::{
    HINT, Run,
    remote::{ENDPOINT, INSTANCE, remote, usage},
};

/// A file that does not exist: a usage error comes before it is read.
const NONE: &str = "no-such-file";

/// The update's name.
const UPDATE: &str = "remote instance-security-policy update";

/// The update's flags that make it parse.
const FLAGS: [&str; 4] = [
    "--widening-second-approver",
    "true",
    "--expected-revision",
    "7",
];

/// `remote instance-security-policy COMMAND` with CONN at `endpoint` and
/// the files `ca`, `cert` and `key`, then `more`.
fn policy(command: &str, endpoint: &str, files: [&OsString; 3], more: &[&str]) -> Vec<OsString> {
    let mut arguments: Vec<OsString> = [
        "remote",
        "instance-security-policy",
        command,
        "--endpoint",
        endpoint,
    ]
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

/// [`policy`] at [`ENDPOINT`] with files that do not exist.
fn unread(command: &str, more: &[&str]) -> Vec<OsString> {
    let none = OsString::from(NONE);
    policy(command, ENDPOINT, [&none, &none, &none], more)
}

/// The run of a command whose flags parse: off Unix exit 2 with its fixed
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
                "skyoauth-operator: remote instance-security-policy {command} needs a Unix \
                 system: the first release is Linux only\n{HINT}"
            ),
        }
    }
}

// Mutants: a required flag made optional; a value other than `true` or
// `false` taken (another case, `1`, empty); the `--flag=VALUE` form
// refused; the switch taking a value or given twice; a flag of another
// write taken; `--expected-revision 0` taken, or 1 refused; the waits of
// another class; an ID taken by the get.
#[test]
fn the_update_takes_its_own_flags() {
    assert_eq!(remote(&unread("update", &FLAGS), &[]), parsed("update"));
    assert_eq!(remote(&unread("get", &[]), &[]), parsed("get"));
    for pair in FLAGS.chunks(2) {
        let more: Vec<&str> = FLAGS
            .chunks(2)
            .filter(|other| other[0] != pair[0])
            .flatten()
            .copied()
            .collect();
        assert_eq!(
            remote(&unread("update", &more), &[]),
            usage(&format!("{} is required", pair[0])),
            "{}",
            pair[0]
        );
    }
    for value in ["false", "true"] {
        let flags = [
            &format!("--widening-second-approver={value}"),
            "--expected-revision=1",
            "--acknowledge-widening",
        ];
        assert_eq!(remote(&unread("update", &flags), &[]), parsed("update"));
    }
    let mut more = FLAGS.to_vec();
    more[1] = "";
    assert_eq!(
        remote(&unread("update", &more), &[]),
        usage("--widening-second-approver has an empty value")
    );
    for value in ["TRUE", "False", "1", "0", "yes", " true", "true "] {
        let mut more = FLAGS.to_vec();
        more[1] = value;
        assert_eq!(
            remote(&unread("update", &more), &[]),
            usage("--widening-second-approver must be true or false"),
            "{value:?}"
        );
    }
    let mut more = FLAGS.to_vec();
    more[3] = "0";
    assert_eq!(
        remote(&unread("update", &more), &[]),
        usage(
            "--expected-revision must be at least 1 for an update, enable or disable: a stored \
             object starts at revision 1"
        )
    );
    more[3] = "1";
    assert_eq!(remote(&unread("update", &more), &[]), parsed("update"));

    let mut more = FLAGS.to_vec();
    more.extend(["--acknowledge-widening", "--acknowledge-widening"]);
    assert_eq!(
        remote(&unread("update", &more), &[]),
        usage("--acknowledge-widening is given more than once")
    );
    for extra in [
        &["--acknowledge-widening", "true"][..],
        &["--acknowledge-widening=true"],
    ] {
        let mut valued = FLAGS.to_vec();
        valued.extend(extra);
        assert_eq!(
            remote(&unread("update", &valued), &[]),
            usage(&format!(
                "argument {} is not a flag of {UPDATE}",
                valued.len() + 13
            )),
            "{extra:?}"
        );
    }
    for (flag, value) in [
        ("--tenant", "ten_a"),
        ("--body", NONE),
        ("--operation", "op_1"),
    ] {
        let mut more = FLAGS.to_vec();
        more.extend([flag, value]);
        assert_eq!(
            remote(&unread("update", &more), &[]),
            usage(&format!("{UPDATE} has no flag {flag}")),
            "{flag}"
        );
    }
    let run = remote(&unread("get", &["--tenant", "ten_a"]), &[]);
    assert_eq!(run.code, 2, "{run:?}");
    assert!(run.stdout.is_empty(), "{run:?}");

    for flag in ["--total-wait", "--idle-wait"] {
        let mut more = FLAGS.to_vec();
        more.extend([flag, "50"]);
        assert_eq!(
            remote(&unread("update", &more), &[]),
            usage(&format!(
                "{flag} is out of range: 51 to 1000000000 seconds for this command"
            )),
            "{flag}"
        );
        let mut more = FLAGS.to_vec();
        more.extend([flag, "51"]);
        assert_eq!(
            remote(&unread("update", &more), &[]),
            parsed("update"),
            "{flag}"
        );
    }
}

// Mutant: the commands' lines dropped from the help.
#[test]
fn the_help_shows_the_policy_commands() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote instance-security-policy get CONN",
        "skyoauth-operator remote instance-security-policy update CONN\n      \
         --widening-second-approver true|false --expected-revision N\n      \
         [--acknowledge-widening]",
        "remote instance-security-policy get reads the instance security policy",
        "Setting it to\nfalse always widens access",
        "A 2xx (success) status, whole\nor failed after its status line, to false sent without\n\
         --acknowledge-widening contradicts the service: exit 5.",
        "the\ntoggle has no idempotency key, and one to the same value still raises the\n\
         revision",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "instance-security-policy", "update", "--help"],
        vec!["remote", "instance-security-policy", "get", "-h"],
        vec!["remote", "instance-security-policy", "help"],
    ] {
        assert_eq!(remote(&arguments, &[]), help, "{arguments:?}");
    }
}

#[cfg(unix)]
mod unix {
    use std::{ffi::OsString, fs};

    use serde_json::Value;

    use super::{INSTANCE, UPDATE, policy};
    use crate::{
        cli::{
            Run,
            remote::{
                UNCHANGED_NEXT, remote,
                unix::{Files, failed, tls_fixture},
            },
        },
        remote::exchange::{
            OTHER_INSTANCE, Reply, Script, Seen, Server, good_server, kept_identity, response,
        },
    };

    /// The policy route's request line.
    const ROUTE: &[u8] = b" /admin/v1/instance-security-policy HTTP/1.1\r\n";

    /// A body of the shared bodies (`tests/fixtures/admin_bodies.v1.json`),
    /// the serializer's bytes: `policy`, the instance's policy (the second
    /// approver on, revision 8); `operation_instance`, a pending toggle on
    /// at 7; `policy_open`, a pending toggle off at 7.
    fn shared(name: &str) -> String {
        let text = fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/admin_bodies.v1.json"
        ))
        .unwrap();
        let fixture: Value = serde_json::from_str(&text).unwrap();
        fixture["bodies"][name].as_str().unwrap().to_owned()
    }

    /// The shared policy with the second approver `on`, at `revision`.
    fn policy_at(on: bool, revision: i64) -> String {
        let shared = shared("policy");
        assert!(shared.contains(r#""widening_second_approver":true"#));
        assert!(shared.contains(r#""revision":8}"#));
        shared
            .replace(
                r#""widening_second_approver":true"#,
                &format!(r#""widening_second_approver":{on}"#),
            )
            .replace(r#""revision":8}"#, &format!(r#""revision":{revision}}}"#))
    }

    /// The policy's text lines, then `result: RESULT`.
    fn policy_text(on: bool, revision: i64, result: &str) -> String {
        format!(
            "instance_id: \"{INSTANCE}\"\nwidening_second_approver: {on}\n\
             single_actor_mode: true\naudit_sink_config_digest: \"0a1bff\"\n\
             audit_sink_validated_at: 1790086400123456\nrevision: {revision}\nresult: {result}\n"
        )
    }

    fn applied(object: &str) -> String {
        format!(r#"{{"result":"applied","object":{object}}}"#)
    }

    /// The shared pending toggle `on` (`operation_instance` or
    /// `policy_open`), as an answer, and its output.
    fn pending(on: bool) -> (String, String) {
        let operation = shared(if on {
            "operation_instance"
        } else {
            "policy_open"
        });
        let read: Value = serde_json::from_str(&operation).unwrap();
        assert_eq!(read["expected_revision"], 7);
        let lines = format!(
            "result: pending, not applied: needs a distinct security_admin's approval\n\
             operation_id: {}\nrequest_digest: {}\nexpected_revision: 7\nexpires_at: {}\n",
            read["id"], read["request_digest"], read["expires_at"]
        );
        (
            format!(r#"{{"result":"pending","operation":{operation}}}"#),
            lines,
        )
    }

    /// A catalogue error's answer.
    fn error(status: &str, code: &str) -> Vec<u8> {
        response(status, &format!("{{\"error\":\"{code}\"}}"))
    }

    /// Runs `remote instance-security-policy COMMAND` with `more` after
    /// CONN against a server answering the instance read of `instance`,
    /// then `answer`: the run and what the server saw.
    fn run_at(command: &str, more: &[&str], instance: &str, answer: Vec<u8>) -> (Run, Seen) {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(instance), answer]),
        ));
        let host = server.endpoint();
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let arguments = policy(command, &host, [&paths[0], &paths[1], &paths[2]], more);
        let mut hidden = files.hidden.clone();
        hidden.push(host);
        if instance == INSTANCE {
            hidden.push(OTHER_INSTANCE.to_owned());
        }
        let run = remote(&arguments, &hidden);
        (run, server.seen())
    }

    /// [`run_at`] of this instance; `more` after the update's flags of
    /// `value` at 7 (or the get's none).
    fn run(command: &str, value: &str, more: &[&str], answer: Vec<u8>) -> (Run, Seen) {
        let mut flags = Vec::new();
        if command == "update" {
            flags.extend([
                "--widening-second-approver",
                value,
                "--expected-revision",
                "7",
            ]);
        }
        flags.extend(more);
        run_at(command, &flags, INSTANCE, answer)
    }

    /// The write's body sent: `value` at 7, acknowledged for `acknowledged`.
    fn sent(value: &str, acknowledged: bool) -> String {
        let ack = if acknowledged {
            r#","acknowledge_widening":true"#
        } else {
            ""
        };
        format!("\r\n\r\n{{\"widening_second_approver\":{value},\"expected_revision\":7{ack}}}")
    }

    // Mutants: the route's path or method wrong; a member printed in
    // another form, or out of order; `--json` ignored; another instance's
    // policy, or one of another shape, printed (it is exit 6).
    #[test]
    fn the_policy_is_read_and_printed() {
        let policy = shared("policy");
        let (printed, seen) = run("get", "", &[], response("200 OK", &policy));
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: policy_text(true, 8, "ok"),
                stderr: String::new(),
            }
        );
        assert_eq!(seen.requests.len(), 2);
        assert!(seen.requests[1].starts_with(b"GET"));
        assert!(seen.requests[1][3..].starts_with(ROUTE));
        let (printed, _) = run("get", "", &["--json"], response("200 OK", &policy));
        assert_eq!(
            printed.stdout,
            format!("{},\"result\":\"ok\"}}\n", &policy[..policy.len() - 1])
        );
        let other = policy.replace(INSTANCE, OTHER_INSTANCE);
        // A sink configured and not validated, and none: read. (The shared
        // policy's is configured and validated.)
        for body in [
            policy.replace("1790086400123456", "null"),
            policy.replace(
                r#""0a1bff","audit_sink_validated_at":1790086400123456"#,
                r#"null,"audit_sink_validated_at":null"#,
            ),
        ] {
            assert_ne!(body, policy);
            let (printed, _) = run("get", "", &[], response("200 OK", &body));
            assert_eq!(printed.code, 0, "{body}: {printed:?}");
        }
        for body in [
            other,
            // Validated without a digest: only a configured sink can have
            // been validated.
            policy.replace(r#""0a1bff""#, "null"),
            policy.replace("1790086400123456", "9223372036854775807"),
            policy.replace(r#""0a1bff""#, r#""0A1BFF""#),
            policy.replace(r#""0a1bff""#, r#""0a1""#),
            policy.replace(r#""revision":8"#, r#""revision":0"#),
            policy.replace(r#""single_actor_mode":true"#, r#""single_actor_mode":1"#),
            policy.replace(r#","revision":8}"#, r#","revision":8,"x":1}"#),
        ] {
            let (printed, _) = run("get", "", &[], response("200 OK", &body));
            assert_eq!(
                printed,
                Run {
                    code: 6,
                    stdout: String::new(),
                    stderr: format!(
                        "skyoauth-operator: remote instance-security-policy get: the request \
                         was sent, but its response is not of the route's shape\n{UNCHANGED_NEXT}"
                    ),
                },
                "{body}"
            );
        }
    }

    // Mutants: the body's members, their order or the acknowledgement
    // wrong (sent without the flag, or dropped with it); the applied policy
    // printed in another form, or `--json` ignored; a pending answer
    // printed as applied; another method or path; `single_actor_mode`
    // required to be `true` in an applied answer.
    #[test]
    fn each_toggle_prints_its_answer() {
        for (value, on) in [("true", true), ("false", false)] {
            let answer = applied(&policy_at(on, 8));
            let (printed, seen) = run(
                "update",
                value,
                &["--acknowledge-widening"],
                response("200 OK", &answer),
            );
            assert_eq!(
                printed,
                Run {
                    code: 0,
                    stdout: policy_text(on, 8, "applied"),
                    stderr: String::new(),
                },
                "{value}"
            );
            assert!(seen.requests[1].starts_with(b"PATCH"));
            assert!(seen.requests[1][5..].starts_with(ROUTE));
            assert!(seen.requests[1].ends_with(sent(value, true).as_bytes()));
            let (printed, _) = run(
                "update",
                value,
                &["--json", "--acknowledge-widening"],
                response("200 OK", &answer),
            );
            let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
            let mut expected: Value = serde_json::from_str(&policy_at(on, 8)).unwrap();
            expected["result"] = "applied".into();
            assert_eq!(shown, expected, "{value}");

            let (answer, lines) = pending(on);
            let (printed, seen) = run(
                "update",
                value,
                &["--acknowledge-widening"],
                response("202 Accepted", &answer),
            );
            assert_eq!(
                printed,
                Run {
                    code: 0,
                    stdout: lines,
                    stderr: String::new(),
                },
                "{value}"
            );
            assert!(seen.requests[1].ends_with(sent(value, true).as_bytes()));
        }
        // The toggle on needs no acknowledgement.
        let (printed, seen) = run(
            "update",
            "true",
            &[],
            response("200 OK", &applied(&policy_at(true, 8))),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(seen.requests[1].ends_with(sent("true", false).as_bytes()));
        // An applied policy out of single actor mode is accepted: the
        // object is the read after the write, and the mode may have changed
        // since the decision (lead ruling).
        let off = policy_at(true, 8).replace(
            r#""single_actor_mode":true"#,
            r#""single_actor_mode":false"#,
        );
        assert_ne!(off, policy_at(true, 8));
        let (printed, _) = run("update", "true", &[], response("200 OK", &applied(&off)));
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(
            printed.stdout.contains("single_actor_mode: false\n"),
            "{printed:?}"
        );
    }

    /// The message and hint of a 2xx (success) status to the toggle off
    /// sent without `--acknowledge-widening`.
    const CONTRADICTED: &str = "skyoauth-operator: remote instance-security-policy update: the \
                                write was sent, but it was answered with a 2xx (success) status \
                                without --acknowledge-widening, which the service never does\n\
                                Reconcile first: the service answered this toggle to false, sent \
                                without --acknowledge-widening, with a 2xx (success) status, \
                                which it never does (it refuses every unacknowledged toggle to \
                                false), so its outcome is unknown. Do not run this command again \
                                now: read the policy with remote instance-security-policy get \
                                and the instance's open operations with remote operations list \
                                --json (every page), and get independent confirmation outside \
                                this command (from the instance's other operators and approvers) \
                                of what was applied or queued before any retry.\n";

    // Mutants: a 2xx (success) status to the toggle off sent without
    // `--acknowledge-widening`, whole or failed after its status line,
    // printed as applied or pending, or given another reconcile; the toggle
    // on, or a toggle off with the flag, taken as contradicted; the
    // service's 422 not exit 1.
    #[test]
    fn a_2xx_to_the_unacknowledged_toggle_off_is_exit_5() {
        let applied_off = response("200 OK", &applied(&policy_at(false, 8)));
        let mut cut = applied_off.clone();
        cut.truncate(cut.len() - 5);
        let empty =
            b"HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\nContent-Length: \
                      0\r\nConnection: close\r\n\r\n"
                .to_vec();
        for answer in [
            applied_off.clone(),
            response("202 Accepted", &pending(false).0),
            cut,
            empty,
        ] {
            let (printed, seen) = run("update", "false", &[], answer);
            assert_eq!(
                printed,
                Run {
                    code: 5,
                    stdout: String::new(),
                    stderr: CONTRADICTED.to_owned(),
                }
            );
            assert!(seen.requests[1].ends_with(sent("false", false).as_bytes()));
        }
        let (printed, _) = run("update", "false", &["--acknowledge-widening"], applied_off);
        assert_eq!(printed.code, 0, "{printed:?}");
        let (printed, _) = run(
            "update",
            "true",
            &[],
            response("202 Accepted", &pending(true).0),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        let (printed, seen) = run(
            "update",
            "false",
            &[],
            error("422 Unprocessable Entity", "widening_not_acknowledged"),
        );
        assert_eq!(printed.code, 1, "{printed:?}");
        assert_eq!(seen.requests.len(), 2);
    }

    const WIDENING: &str = "this write widens access: review it, then repeat with \
                            --acknowledge-widening";
    const STALE: &str = "if an earlier attempt of this write may have committed, read the \
                         policy and compare its revision and widening_second_approver before \
                         writing again (remote instance-security-policy get)";

    // Mutants: a refusal printed without its hint, or with another's (the
    // widening hint for the toggle on); a refusal taken as exit 5 or 6;
    // another instance written to.
    #[test]
    fn each_refusal_of_the_toggle_has_its_exit_and_hint() {
        let flag = &["--acknowledge-widening"][..];
        for (value, more, status, code, hint) in [
            (
                "false",
                &[][..],
                "422 Unprocessable Entity",
                "widening_not_acknowledged",
                Some(WIDENING),
            ),
            // With the flag given, the hint to give it is not repeated.
            (
                "false",
                flag,
                "422 Unprocessable Entity",
                "widening_not_acknowledged",
                None,
            ),
            (
                "true",
                &[],
                "422 Unprocessable Entity",
                "widening_not_acknowledged",
                None,
            ),
            ("true", &[], "409 Conflict", "stale_revision", Some(STALE)),
            ("false", flag, "409 Conflict", "stale_revision", Some(STALE)),
            ("true", &[], "404 Not Found", "not_found", None),
            ("true", &[], "403 Forbidden", "forbidden", None),
        ] {
            let (printed, seen) = run("update", value, more, error(status, code));
            let line = hint.map_or_else(String::new, |hint| format!("\n{hint}"));
            assert_eq!(
                printed,
                failed(1, &format!("{UPDATE}: refused by the server: {code}{line}")),
                "{value} {more:?} {code}"
            );
            assert_eq!(seen.requests.len(), 2);
        }
        let (printed, seen) = run_at(
            "update",
            &super::FLAGS,
            OTHER_INSTANCE,
            response("200 OK", &applied(&policy_at(true, 8))),
        );
        assert_eq!(
            printed,
            failed(
                1,
                &format!(
                    "{UPDATE}: the server's instance_id is not --instance-id: this endpoint is \
                     not the expected installation, or --instance-id is wrong"
                )
            )
        );
        assert_eq!(seen.requests.len(), 1);
    }

    // Mutants: an unknown outcome without the reads that reconcile it; the
    // toggle off without the flag sent to a wait or a read (it wrote
    // nothing); the list's `--json`, its `--tenant` (the instance's
    // operations have none), the idempotency or the round-5 clause
    // dropped; an answer of another instance, value or revision taken as
    // applied, or a pending toggle of another value, revision or kind.
    #[test]
    fn each_unknown_outcome_has_its_reconcile() {
        let server_error = || error("500 Internal Server Error", "server_error");
        let (printed, _) = run("update", "false", &[], server_error());
        assert_eq!(printed.code, 5, "{printed:?}");
        assert!(
            printed.stderr.ends_with(
                "\nWithout --acknowledge-widening the service refuses every toggle of \
                 widening_second_approver to false before it writes anything, so nothing was \
                 changed by this command and no operation is pending from it. If the toggle is \
                 intended, review it, then run it with --acknowledge-widening.\n"
            ),
            "{printed:?}"
        );
        assert!(!printed.stderr.contains("Reconcile first"), "{printed:?}");
        for (value, more) in [("true", &[][..]), ("false", &["--acknowledge-widening"])] {
            let (printed, seen) = run("update", value, more, server_error());
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(printed.stdout.is_empty());
            assert_eq!(seen.requests.len(), 2);
            for text in [
                &format!("skyoauth-operator: {UPDATE}: ")[..],
                "\nReconcile first: wait until the request has settled, at least the write's \
                 request deadline (50 s at",
                "read the policy with remote instance-security-policy get and compare its \
                 revision and widening_second_approver with --expected-revision and \
                 --widening-second-approver; and list the instance's open operations with \
                 remote operations list --json (without --tenant), every page",
                "a pending instance_security_policy_update whose expected_revision is \
                 --expected-revision and whose plan holds --widening-second-approver (as \
                 widening_second_approver) is an equivalent proposal",
                "decode plan (a JSON string) into an object and compare its \
                 widening_second_approver with --widening-second-approver",
                "The toggle has no idempotency key, and one to the value the policy already \
                 holds still raises its revision by one, so a revision past --expected-revision \
                 does not prove that this request applied.",
                "its commit (a pending toggle leaves the revision unchanged). If that cannot be \
                 established, do not run this command again.\n",
            ] {
                assert!(printed.stderr.contains(text), "{value} {text}: {printed:?}");
            }
            assert!(!printed.stderr.contains("--tenant,"), "{printed:?}");
        }
        let (other_kind, _) = pending(true);
        let other_kind = other_kind.replace("instance_security_policy_update", "operator_enroll");
        for answer in [
            response("200 OK", &applied(&policy_at(true, 7))),
            response("200 OK", &applied(&policy_at(true, 9))),
            response("200 OK", &applied(&policy_at(false, 8))),
            response(
                "200 OK",
                &applied(&policy_at(true, 8).replace(INSTANCE, OTHER_INSTANCE)),
            ),
            response("201 Created", &applied(&policy_at(true, 8))),
            // Validated without a digest: the store holds no such policy.
            response(
                "200 OK",
                &applied(&policy_at(true, 8).replace(r#""0a1bff""#, "null")),
            ),
            response("202 Accepted", &pending(false).0),
            response("202 Accepted", &other_kind),
            response(
                "202 Accepted",
                &pending(true)
                    .0
                    .replace(r#""expected_revision":7"#, r#""expected_revision":6"#),
            ),
        ] {
            let (printed, seen) = run("update", "true", &[], answer);
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: {UPDATE}: the write was sent, but its response is not of \
                     the route's shape\nReconcile first: "
                )),
                "{printed:?}"
            );
            assert_eq!(seen.requests.len(), 2);
        }
    }

    /// The line after an answered toggle's output that cannot be written.
    const ANSWERED: &str = "the server answered the instance security policy update, but its \
                            output cannot be written: list the instance's open operations \
                            (remote operations list) and read the policy (remote \
                            instance-security-policy get) before writing again\n";

    // Mutants: a toggle the server answered whose output cannot be written
    // not exit 3, or without the line that says what to read, or with a
    // keyset version write's; exit 3 where no channel could say the write
    // was answered (it must be 5).
    #[test]
    fn a_toggle_whose_output_is_read_only_is_exit_3_or_5() {
        for answer in [
            response("200 OK", &applied(&policy_at(true, 8))),
            response("202 Accepted", &pending(true).0),
        ] {
            for both in [false, true] {
                let fixture = tls_fixture();
                let files = Files::new(&fixture, "client_ed25519");
                let read_only = files.ca.with_file_name("read-only.txt");
                fs::write(&read_only, b"").unwrap();
                let server = Server::start(Script::Tls(
                    good_server(&fixture),
                    Reply::Exchanges(vec![kept_identity(INSTANCE), answer.clone()]),
                ));
                let host = server.endpoint();
                let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
                let arguments = policy(
                    "update",
                    &host,
                    [&paths[0], &paths[1], &paths[2]],
                    &super::FLAGS,
                );
                let stderr = if both {
                    std::process::Stdio::from(fs::File::open(&read_only).unwrap())
                } else {
                    std::process::Stdio::piped()
                };
                let output = std::process::Command::new(env!("CARGO_BIN_EXE_skyoauth-operator"))
                    .args(&arguments)
                    .stdin(std::process::Stdio::null())
                    .stdout(fs::File::open(&read_only).unwrap())
                    .stderr(stderr)
                    .output()
                    .unwrap();
                assert!(fs::read(&read_only).unwrap().is_empty());
                assert_eq!(server.seen().requests.len(), 2);
                let stderr = String::from_utf8(output.stderr).unwrap();
                if both {
                    assert_eq!(output.status.code(), Some(5), "{stderr}");
                    continue;
                }
                assert_eq!(output.status.code(), Some(3), "{stderr}");
                assert!(
                    stderr.starts_with("skyoauth-operator: the output cannot be written ("),
                    "{stderr}"
                );
                assert!(stderr.ends_with(&format!(")\n{ANSWERED}")), "{stderr}");
                assert!(!stderr.contains(&host), "{stderr}");
            }
        }
    }
}
