//! The egress allowlist writes (docs/proposals/operator-cli-remote.md, S9b
//! PR 4b: `remote egress-allowlist create`, `enable` and `disable`), run as
//! a process.
//!
//! Portable: their usage errors (exit 2, before any file is read): each
//! write's required flags, `--purpose` and `--status` of their names
//! exactly, `--expected-revision` from 1, the switch
//! `--acknowledge-widening` for a create and an enable only, a flag of
//! another command refused, the write class's waits; and the help. Unix:
//! against `exchange`'s in-process TLS server, each write's exact body, the
//! applied entry and `result: applied`, the pending operation; a 2xx to an
//! unacknowledged create or enable, or a 202 to a disable, exit 5; each
//! refusal's hint; each unknown outcome's reconcile; a destination that is
//! not UTF-8 (exit 2) or makes a body over 64 KiB (exit 3), before any
//! file is read; exit 3 when the output cannot be written. Every run is
//! checked as `super::remote::remote` checks one, and no run prints the
//! destination.

use super::remote::{parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "egress-allowlist";

/// A create's flags that make it parse.
const CREATE: [&str; 6] = [
    "--purpose",
    "jwks",
    "--exact-destination",
    "https://jwks.example/keys",
    "--status",
    "enabled",
];

/// An enable's or a disable's flags that make it parse.
const STATUS: [&str; 4] = ["--entry", "egr_1", "--expected-revision", "7"];

/// `flags` without the flag `flag` and its value.
fn without<'a>(flags: &[&'a str], flag: &str) -> Vec<&'a str> {
    flags
        .chunks(2)
        .filter(|pair| pair[0] != flag)
        .flatten()
        .copied()
        .collect()
}

// Mutants: a required flag made optional; a purpose or a status other
// than the stored names taken (another case, empty, a space); the
// `--flag=VALUE` form refused; `--acknowledge-widening` refused by a
// create or an enable, or taken by a disable; a flag of another command
// taken (`--tenant`, `--body`, `--entry` on a create, `--purpose` on an
// enable); `--expected-revision 0` taken, or 1 refused; the waits of
// another class.
#[test]
fn each_egress_write_takes_its_own_flags() {
    hidden_destination_parse();
    assert_eq!(
        remote(&unread(FAMILY, "create", &CREATE), &[]),
        parsed(FAMILY, "create")
    );
    for command in ["enable", "disable"] {
        assert_eq!(
            remote(&unread(FAMILY, command, &STATUS), &[]),
            parsed(FAMILY, command)
        );
    }
    let ack = "--acknowledge-widening";
    for command in ["create", "enable"] {
        let mut more = if command == "create" {
            CREATE.to_vec()
        } else {
            STATUS.to_vec()
        };
        more.push(ack);
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            parsed(FAMILY, command)
        );
        more.push(ack);
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage("--acknowledge-widening is given more than once")
        );
    }
    let mut more = STATUS.to_vec();
    more.push(ack);
    assert_eq!(
        remote(&unread(FAMILY, "disable", &more), &[]),
        usage("remote egress-allowlist disable has no flag --acknowledge-widening")
    );
    for flag in ["--purpose", "--exact-destination", "--status"] {
        assert_eq!(
            remote(&unread(FAMILY, "create", &without(&CREATE, flag)), &[]),
            usage(&format!("{flag} is required")),
            "{flag}"
        );
    }
    for command in ["enable", "disable"] {
        for flag in ["--entry", "--expected-revision"] {
            assert_eq!(
                remote(&unread(FAMILY, command, &without(&STATUS, flag)), &[]),
                usage(&format!("{flag} is required")),
                "{command} {flag}"
            );
        }
        let mut more = STATUS.to_vec();
        more[3] = "0";
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage(
                "--expected-revision must be at least 1 for an update, enable or disable: a \
                 stored object starts at revision 1"
            )
        );
        more[3] = "1";
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            parsed(FAMILY, command)
        );
        more[1] = "Egr_1";
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage("--entry is refused: not 1 to 128 bytes of 0-9, a-z, _ and -")
        );
    }
    for purpose in ["oidc_discovery", "jwks", "token_review"] {
        let mut more = CREATE.to_vec();
        more[1] = purpose;
        assert_eq!(
            remote(&unread(FAMILY, "create", &more), &[]),
            parsed(FAMILY, "create")
        );
    }
    for purpose in ["JWKS", "oidc-discovery", "jwks ", "x"] {
        let mut more = CREATE.to_vec();
        more[1] = purpose;
        assert_eq!(
            remote(&unread(FAMILY, "create", &more), &[]),
            usage("--purpose must be oidc_discovery, jwks or token_review"),
            "{purpose:?}"
        );
    }
    for status in ["disabled", "enabled"] {
        let flags = [
            "--purpose=token_review",
            "--exact-destination=https://k8s.example/a=b",
            &format!("--status={status}"),
        ];
        assert_eq!(
            remote(&unread(FAMILY, "create", &flags), &[]),
            parsed(FAMILY, "create")
        );
    }
    for status in ["Enabled", "on", "enable", " disabled"] {
        let mut more = CREATE.to_vec();
        more[5] = status;
        assert_eq!(
            remote(&unread(FAMILY, "create", &more), &[]),
            usage("--status must be enabled or disabled"),
            "{status:?}"
        );
    }
    for (command, own, flag) in [
        ("create", &CREATE[..], "--entry"),
        ("create", &CREATE, "--expected-revision"),
        ("create", &CREATE, "--tenant"),
        ("create", &CREATE, "--body"),
        ("enable", &STATUS, "--purpose"),
        ("enable", &STATUS, "--tenant"),
        ("disable", &STATUS, "--status"),
        ("disable", &STATUS, "--exact-destination"),
    ] {
        let mut more = own.to_vec();
        more.extend([flag, "x"]);
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage(&format!(
                "remote egress-allowlist {command} has no flag {flag}"
            )),
            "{command} {flag}"
        );
    }
    for flag in ["--total-wait", "--idle-wait"] {
        let mut more = STATUS.to_vec();
        more.extend([flag, "50"]);
        assert_eq!(
            remote(&unread(FAMILY, "enable", &more), &[]),
            usage(&format!(
                "{flag} is out of range: 51 to 1000000000 seconds for this command"
            )),
            "{flag}"
        );
        more[5] = "51";
        assert_eq!(
            remote(&unread(FAMILY, "enable", &more), &[]),
            parsed(FAMILY, "enable")
        );
    }
}

/// A destination is never repeated by a usage error of the create.
fn hidden_destination_parse() {
    let mut more = CREATE.to_vec();
    more[3] = "https://sentinel.example/";
    more[5] = "on";
    assert_eq!(
        remote(&unread(FAMILY, "create", &more), &[]),
        usage("--status must be enabled or disabled")
    );
}

// Mutant: the commands' lines or their paragraph dropped from the help.
#[test]
fn the_help_shows_the_egress_writes() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote egress-allowlist create CONN\n      \
         --purpose oidc_discovery|jwks|token_review\n      \
         --exact-destination URL --status enabled|disabled\n      \
         [--acknowledge-widening]                                     (Unix only)",
        "skyoauth-operator remote egress-allowlist enable CONN --entry ID\n      \
         --expected-revision N [--acknowledge-widening]               (Unix only)",
        "skyoauth-operator remote egress-allowlist disable CONN --entry ID\n      \
         --expected-revision N                                        (Unix only)",
        "remote egress-allowlist create, enable and disable write the instance's\negress \
         allowlist (no --tenant)",
        "No\nmessage repeats the destination.",
        "and a repeated create may be refused (conflict, when the gate applies it)\nor queue \
         another open operation (202, when it is pending), even when the\nentry exists.",
        "for an egress allowlist\ncreate or enable, the entry of the operation's plan",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "egress-allowlist", "create", "--help"],
        vec!["remote", "egress-allowlist", "enable", "-h"],
        vec![
            "remote",
            "egress-allowlist",
            "disable",
            "--entry",
            "egr_1",
            "--help",
        ],
    ] {
        assert_eq!(remote(&arguments, &[]), help, "{arguments:?}");
    }
}

#[cfg(unix)]
mod unix {
    use std::{ffi::OsString, fs, os::unix::ffi::OsStringExt as _};

    use serde_json::Value;

    use super::{CREATE, FAMILY, STATUS};
    use crate::{
        cli::{
            Run,
            remote::{
                ENDPOINT, INSTANCE, NONE, remote, remote_command,
                unix::{Files, failed, shared, tls_fixture},
                usage,
            },
        },
        remote::exchange::{
            OTHER_INSTANCE, Reply, Script, Seen, Server, good_server, kept_identity, response,
        },
    };

    // The shared bodies read here: `operation_egress_create`, a pending
    // create of a `jwks` entry enabled at `DESTINATION`, its digest the
    // service's; `operation_egress_enable`, a pending enable of `egr_1` at
    // 1.

    /// The destination of the shared pending create, one the service's rule
    /// takes, as every applied or queued create's.
    const DESTINATION: &str = "https://jwks.example/.well-known/jwks.json";

    /// [`DESTINATION`] as the body writes it.
    const ESCAPED: &str = "\"https://jwks.example/.well-known/jwks.json\"";

    /// A destination the service's rule refuses: a quote, a backslash and
    /// a non-ASCII character.
    const ODD: &str = "https://jwks.example/k\u{e9}ys?a=\"b\"&c=\\d";

    /// The create's flags of [`DESTINATION`], `status`.
    fn create_flags(status: &str) -> Vec<String> {
        [
            "--purpose",
            "jwks",
            "--exact-destination",
            DESTINATION,
            "--status",
            status,
        ]
        .map(str::to_owned)
        .to_vec()
    }

    /// An entry of [`DESTINATION`], as the service writes it.
    fn entry(id: &str, status: &str, revision: i64) -> String {
        format!(
            r#"{{"id":"{id}","purpose":"jwks","exact_destination":{ESCAPED},"status":"{status}","revision":{revision}}}"#
        )
    }

    /// [`entry`]'s text lines, then `result: applied`.
    fn entry_text(id: &str, status: &str, revision: i64) -> String {
        format!(
            "id: \"{id}\"\npurpose: \"jwks\"\nexact_destination: {ESCAPED}\nstatus: \
             \"{status}\"\nrevision: {revision}\nresult: applied\n"
        )
    }

    fn applied(object: &str) -> String {
        format!(r#"{{"result":"applied","object":{object}}}"#)
    }

    /// The shared pending operation `name` as an answer, and its output.
    fn pending(name: &str) -> (String, String) {
        let operation = shared(name);
        let read: Value = serde_json::from_str(&operation).unwrap();
        let lines = format!(
            "result: pending, not applied: needs a distinct security_admin's approval\n\
             operation_id: {}\nrequest_digest: {}\nexpected_revision: {}\nexpires_at: {}\n",
            read["id"], read["request_digest"], read["expected_revision"], read["expires_at"]
        );
        (
            format!(r#"{{"result":"pending","operation":{operation}}}"#),
            lines,
        )
    }

    fn error(status: &str, code: &str) -> Vec<u8> {
        response(status, &format!("{{\"error\":\"{code}\"}}"))
    }

    /// Runs `remote egress-allowlist COMMAND` with `more` after CONN
    /// against a server answering the instance read of `instance`, then
    /// `answer`: the run and what the server saw. The destination is never
    /// printed.
    fn run_at<S: AsRef<std::ffi::OsStr>>(
        command: &str,
        more: &[S],
        instance: &str,
        answer: Vec<u8>,
    ) -> (Run, Seen) {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(instance), answer]),
        ));
        let host = server.endpoint();
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let arguments = remote_command(
            FAMILY,
            command,
            &host,
            [&paths[0], &paths[1], &paths[2]],
            more,
        );
        let mut hidden = files.hidden.clone();
        hidden.push(host);
        if instance == INSTANCE {
            hidden.push(OTHER_INSTANCE.to_owned());
        }
        let run = remote(&arguments, &hidden);
        // An applied entry is printed as received; no message holds the
        // destination.
        assert!(!run.stderr.contains("jwks.example"), "{run:?}");
        (run, server.seen())
    }

    /// [`run_at`] of this instance; the create's flags of `status` (or the
    /// enable's or the disable's of `egr_1` at 7), then `more`.
    fn run(command: &str, status: &str, more: &[&str], answer: Vec<u8>) -> (Run, Seen) {
        let mut flags: Vec<String> = if command == "create" {
            create_flags(status)
        } else {
            STATUS.map(str::to_owned).to_vec()
        };
        flags.extend(more.iter().map(|flag| (*flag).to_owned()));
        run_at(command, &flags[..], INSTANCE, answer)
    }

    /// The request's start (method and path) and its body's end.
    fn sent(seen: &Seen, start: &str, body: &str) {
        assert_eq!(seen.requests.len(), 2);
        let request = String::from_utf8(seen.requests[1].clone()).unwrap();
        assert!(request.starts_with(start), "{request}");
        assert!(request.ends_with(&format!("\r\n\r\n{body}")), "{request}");
        assert!(request.contains("\r\nConnection: close\r\n"), "{request}");
    }

    // Mutants: a create's body not the flags' (the destination not escaped
    // as a JSON string, a member fixed, the acknowledgement dropped or
    // always added); an enable or a disable not a `PATCH` of `--entry`, its
    // status fixed; an applied entry printed in another form, `--json`
    // ignored; a pending answer printed as applied.
    #[test]
    fn each_egress_write_sends_its_body_and_prints_its_answer() {
        for status in ["enabled", "disabled"] {
            let answer = applied(&entry("egr_3", status, 1));
            let (printed, seen) = run(
                "create",
                status,
                &["--acknowledge-widening"],
                response("201 Created", &answer),
            );
            assert_eq!(
                printed,
                Run {
                    code: 0,
                    stdout: entry_text("egr_3", status, 1),
                    stderr: String::new(),
                },
                "{status}"
            );
            sent(
                &seen,
                "POST /admin/v1/egress-allowlist HTTP/1.1\r\n",
                &format!(
                    r#"{{"purpose":"jwks","exact_destination":{ESCAPED},"status":"{status}","acknowledge_widening":true}}"#
                ),
            );
        }
        let (printed, _) = run(
            "create",
            "enabled",
            &["--acknowledge-widening", "--json"],
            response("201 Created", &applied(&entry("egr_3", "enabled", 1))),
        );
        let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
        let mut expected: Value = serde_json::from_str(&entry("egr_3", "enabled", 1)).unwrap();
        expected["result"] = "applied".into();
        assert_eq!(shown, expected);

        // A destination the service's rule refuses is sent as the flag's
        // JSON string all the same: its quote and backslash escaped, its
        // non-ASCII character as is. Sent without the acknowledgement, it
        // is refused by the gate, which the service checks before the
        // destination rule (422, not the rule's 400).
        let mut flags = create_flags("enabled");
        flags[3] = ODD.to_owned();
        let (printed, seen) = run_at(
            "create",
            &flags[..],
            INSTANCE,
            error("422 Unprocessable Entity", "widening_not_acknowledged"),
        );
        assert_eq!(
            printed,
            failed(
                1,
                &format!(
                    "remote egress-allowlist create: refused by the server: \
                     widening_not_acknowledged\n{WIDENING}"
                )
            )
        );
        sent(
            &seen,
            "POST /admin/v1/egress-allowlist HTTP/1.1\r\n",
            "{\"purpose\":\"jwks\",\"exact_destination\":\
             \"https://jwks.example/k\u{e9}ys?a=\\\"b\\\"&c=\\\\d\",\"status\":\"enabled\"}",
        );

        let (answer, lines) = pending("operation_egress_create");
        let (printed, seen) = run(
            "create",
            "enabled",
            &["--acknowledge-widening"],
            response("202 Accepted", &answer),
        );
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: lines,
                stderr: String::new(),
            }
        );
        assert_eq!(seen.requests.len(), 2);

        // An entry of `DESTINATION` (`egr_1`, enabled at 3) as an enable's
        // answer at 2, and the shared pending enable at 1. Not the shared
        // `egress_entry`: the service's rule refuses its stored destination
        // at an enable (409 `conflict`), so no enable applies it.
        let at = |revision: &'static str| ["--entry", "egr_1", "--expected-revision", revision];
        let (printed, seen) = run_at(
            "enable",
            &[&at("2")[..], &["--acknowledge-widening"]].concat()[..],
            INSTANCE,
            response("200 OK", &applied(&entry("egr_1", "enabled", 3))),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(
            printed
                .stdout
                .ends_with("status: \"enabled\"\nrevision: 3\nresult: applied\n")
        );
        sent(
            &seen,
            "PATCH /admin/v1/egress-allowlist/egr_1 HTTP/1.1\r\n",
            r#"{"status":"enabled","expected_revision":2,"acknowledge_widening":true}"#,
        );
        let (answer, lines) = pending("operation_egress_enable");
        let (printed, _) = run_at(
            "enable",
            &[&at("1")[..], &["--acknowledge-widening"]].concat()[..],
            INSTANCE,
            response("202 Accepted", &answer),
        );
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: lines,
                stderr: String::new(),
            }
        );
        let (printed, seen) = run(
            "disable",
            "",
            &[],
            response("200 OK", &applied(&entry("egr_1", "disabled", 8))),
        );
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: entry_text("egr_1", "disabled", 8),
                stderr: String::new(),
            }
        );
        sent(
            &seen,
            "PATCH /admin/v1/egress-allowlist/egr_1 HTTP/1.1\r\n",
            r#"{"status":"disabled","expected_revision":7}"#,
        );
    }

    /// The reconcile of a 2xx to an unacknowledged create or enable.
    const CONTRADICTED: &str = "Reconcile first: the service answered this write, sent without \
                                --acknowledge-widening, with a 2xx (success) status, which it \
                                never does (it refuses every unacknowledged egress allowlist \
                                create and enable), so its outcome is unknown. Do not run this \
                                command again now: read the egress allowlist with remote \
                                egress-allowlist list (every page) and the instance's open \
                                operations with remote operations list --json (every page), and \
                                get independent confirmation outside this command (from the \
                                instance's other operators and approvers) of what was applied \
                                or queued before any retry.\n";

    /// The reconcile of a 202 to a disable.
    const DISABLE_PENDING: &str = "Reconcile first: the service answered this disable with a \
                                   pending (202) status, which it never does (it applies every \
                                   egress allowlist disable at once), so its outcome is unknown. \
                                   Do not run this command again now: read the entry with remote \
                                   egress-allowlist get (the same --entry) and the instance's \
                                   open operations with remote operations list --json (every \
                                   page), and get independent confirmation outside this command \
                                   (from the instance's other operators and approvers) of what \
                                   was applied or queued before any retry.\n";

    // Mutants: a 2xx to a create (a disabled one too) or an enable sent
    // without `--acknowledge-widening`, whole or failed after its status
    // line, printed as applied or pending, or given another reconcile; a
    // 202 to a disable taken as pending, or its failure named after
    // --acknowledge-widening, which a disable does not take; an
    // acknowledged write taken as contradicted.
    #[test]
    fn a_contradicting_status_is_exit_5() {
        let created = response("201 Created", &applied(&entry("egr_3", "enabled", 1)));
        let mut cut = created.clone();
        cut.truncate(cut.len() - 5);
        let queued = response("202 Accepted", &pending("operation_egress_create").0);
        for (command, status, answer) in [
            ("create", "enabled", created.clone()),
            ("create", "disabled", created.clone()),
            ("create", "enabled", cut),
            ("create", "enabled", queued),
            (
                "enable",
                "",
                response("200 OK", &applied(&entry("egr_1", "enabled", 8))),
            ),
        ] {
            let (printed, seen) = run(command, status, &[], answer);
            assert_eq!(printed.code, 5, "{command} {status}: {printed:?}");
            assert!(printed.stdout.is_empty());
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote egress-allowlist {command}: the write was sent, \
                     but it was answered with a 2xx (success) status without \
                     --acknowledge-widening, which the service never does\n"
                )),
                "{printed:?}"
            );
            assert!(printed.stderr.ends_with(CONTRADICTED), "{printed:?}");
            assert_eq!(seen.requests.len(), 2);
        }
        let (printed, _) = run(
            "disable",
            "",
            &[],
            response("202 Accepted", &pending("operation_egress_enable").0),
        );
        assert_eq!(printed.code, 5, "{printed:?}");
        assert!(printed.stdout.is_empty());
        // A disable takes no flag: its failure names none.
        assert_eq!(
            printed.stderr,
            format!(
                "skyoauth-operator: remote egress-allowlist disable: the write was sent, but it \
                 was answered with a pending (202) status, which the service never answers for \
                 this write\n{DISABLE_PENDING}"
            ),
        );
        let (printed, _) = run("create", "enabled", &["--acknowledge-widening"], created);
        assert_eq!(printed.code, 0, "{printed:?}");
    }

    // Mutants: a complete 2xx answer to a create of a destination the
    // column cannot hold (a space, a tab, a control character; an empty
    // value is a usage error), which the service refuses, given the
    // contradiction's message (without the flag) or taken as applied or
    // pending (with it), or given another exit or reconcile (without the
    // flag, the advice that nothing was created); one cut after
    // its 2xx status line taken for the route's shape, not its own failure
    // (with the flag) or the contradiction (without).
    #[test]
    fn a_2xx_to_a_create_of_a_destination_the_column_cannot_hold_is_of_no_shape() {
        let created = response("201 Created", &applied(&entry("egr_3", "enabled", 1)));
        let mut cut = created.clone();
        cut.truncate(cut.len() - 5);
        let queued = response("202 Accepted", &pending("operation_egress_create").0);
        let shape = "the write was sent, but its response is not of the route's shape\n";
        let ended = "the write was sent, but the connection ended before its response was \
                     complete\n";
        let contradicted = "the write was sent, but it was answered with a 2xx (success) status \
                            without --acknowledge-widening, which the service never does\n";
        let settle = "\nReconcile first: wait until the request has settled";
        for destination in [
            "https://jwks.example/a b",
            "https://jwks.example/a\tb",
            "https://jwks.example/a\u{7f}b",
        ] {
            // Without the flag, a complete 2xx leaves the outcome unknown
            // as a cut one does: the reads first, never "nothing was
            // created".
            for (more, answer, first, reconcile) in [
                (&[][..], created.clone(), shape, CONTRADICTED),
                (&[][..], queued.clone(), shape, CONTRADICTED),
                (&[][..], cut.clone(), contradicted, CONTRADICTED),
                (
                    &["--acknowledge-widening"][..],
                    created.clone(),
                    shape,
                    settle,
                ),
                (
                    &["--acknowledge-widening"][..],
                    queued.clone(),
                    shape,
                    settle,
                ),
                (&["--acknowledge-widening"][..], cut.clone(), ended, settle),
            ] {
                let mut flags = create_flags("enabled");
                flags[3] = destination.to_owned();
                flags.extend(more.iter().map(|flag| (*flag).to_owned()));
                let (printed, seen) = run_at("create", &flags[..], INSTANCE, answer);
                assert_eq!(printed.code, 5, "{destination:?} {more:?}: {printed:?}");
                assert!(printed.stdout.is_empty());
                assert!(
                    printed.stderr.starts_with(&format!(
                        "skyoauth-operator: remote egress-allowlist create: {first}"
                    )),
                    "{printed:?}"
                );
                assert!(printed.stderr.contains(reconcile), "{printed:?}");
                assert!(
                    !printed.stderr.contains("nothing was created"),
                    "{printed:?}"
                );
                assert_eq!(seen.requests.len(), 2);
            }
        }
    }

    const WIDENING: &str = "this write widens access: review it, then repeat with \
                            --acknowledge-widening";
    const STALE: &str = "if an earlier attempt of this write may have committed, read the entry \
                         and compare its revision and status before writing again (remote \
                         egress-allowlist get)";
    const CONFLICT: &str = "if an earlier create may have committed, find it by its purpose and \
                            exact_destination (remote egress-allowlist list)";

    // Mutants: a refusal printed without its hint, or with another's (the
    // conflict hint to an enable); a refusal taken as exit 5 or 6; another
    // instance written to. Each answer is one the service can give to the
    // write it answers (`service/src/admin/egress.rs`): no
    // `widening_not_acknowledged` to an acknowledged write or a disable
    // (its gate refuses only an unacknowledged create or enable), no
    // `stale_revision` to a create (it has no revision), and
    // `invalid_request` only to an acknowledged create of a destination
    // its rule refuses. So the widening hint's and the stale hint's guards
    // against those answers are not driven here.
    #[test]
    fn each_refusal_of_an_egress_write_has_its_exit_and_hint() {
        let flag = &["--acknowledge-widening"][..];
        let widening = ("422 Unprocessable Entity", "widening_not_acknowledged");
        let conflict = ("409 Conflict", "conflict");
        let stale = ("409 Conflict", "stale_revision");
        let missing = ("404 Not Found", "not_found");
        for (command, more, (status, code), hint) in [
            ("create", &[][..], widening, Some(WIDENING)),
            ("enable", &[], widening, Some(WIDENING)),
            ("create", flag, conflict, Some(CONFLICT)),
            // A stored destination the rule refuses (written another way).
            ("enable", flag, conflict, None),
            ("enable", flag, stale, Some(STALE)),
            ("disable", &[], stale, Some(STALE)),
            ("enable", flag, missing, None),
            ("disable", &[], missing, None),
        ] {
            let (printed, seen) = run(command, "enabled", more, error(status, code));
            let line = hint.map_or_else(String::new, |hint| format!("\n{hint}"));
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!(
                        "remote egress-allowlist {command}: refused by the server: {code}{line}"
                    )
                ),
                "{command} {more:?} {code}"
            );
            assert_eq!(seen.requests.len(), 2);
        }
        let mut odd = create_flags("enabled");
        odd[3] = ODD.to_owned();
        odd.push("--acknowledge-widening".to_owned());
        let (printed, seen) = run_at(
            "create",
            &odd[..],
            INSTANCE,
            error("400 Bad Request", "invalid_request"),
        );
        assert_eq!(
            printed,
            failed(
                1,
                "remote egress-allowlist create: refused by the server: invalid_request"
            )
        );
        // The refused destination as the flag's JSON string, and the
        // acknowledgement that took the write past the gate to the rule.
        sent(
            &seen,
            "POST /admin/v1/egress-allowlist HTTP/1.1\r\n",
            "{\"purpose\":\"jwks\",\"exact_destination\":\
             \"https://jwks.example/k\u{e9}ys?a=\\\"b\\\"&c=\\\\d\",\"status\":\"enabled\",\
             \"acknowledge_widening\":true}",
        );
        let (printed, seen) = run_at(
            "create",
            &[&CREATE[..], &["--acknowledge-widening"]].concat()[..],
            OTHER_INSTANCE,
            response("201 Created", &applied(&entry("egr_3", "enabled", 1))),
        );
        assert_eq!(
            printed,
            failed(
                1,
                "remote egress-allowlist create: the server's instance_id is not \
                 --instance-id: this endpoint is not the expected installation, or \
                 --instance-id is wrong"
            )
        );
        assert_eq!(seen.requests.len(), 1);
    }

    // Mutants: an unknown outcome without the reads that reconcile it; a
    // create or an enable without the flag sent to a wait or a read (it
    // did nothing); the list's `--json`, its `--tenant` (the instance's
    // operations have none), the conflict clause or the round-5 clause
    // dropped; an answer of another entry, status or revision taken.
    #[test]
    fn each_unknown_outcome_has_its_reconcile() {
        let server_error = || error("500 Internal Server Error", "server_error");
        for (command, what) in [("create", "created"), ("enable", "enabled")] {
            let (printed, _) = run(command, "enabled", &[], server_error());
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(
                printed.stderr.ends_with(&format!(
                    "\nWithout --acknowledge-widening the service refuses every egress \
                     allowlist {command} before it writes anything, so nothing was {what} by \
                     this command and no operation is pending from it. If the {command} is \
                     intended, review it, then run it with --acknowledge-widening.\n"
                )),
                "{printed:?}"
            );
            assert!(!printed.stderr.contains("Reconcile first"), "{printed:?}");
        }
        let common = [
            "\nReconcile first: wait until the request has settled, at least the write's \
             request deadline (50 s at",
            "list the instance's open operations with remote operations list --json (without \
             --tenant), every page (follow next)",
            "is an equivalent proposal",
            "decode plan (a JSON string) into an object",
            ". If that cannot be established, do not run this command again.\n",
        ];
        let flag = &["--acknowledge-widening"][..];
        let (printed, _) = run("create", "enabled", flag, server_error());
        for text in common.iter().chain(&[
            "a pending egress_allowlist_entry_create whose plan holds --purpose, \
             --exact-destination and --status ",
            "Then find the entry by its purpose and exact_destination in remote \
             egress-allowlist list --json, every page",
            "The service has no idempotency key: a repeated create may be refused (conflict) \
             or queue another open operation (202), even when the entry exists, so find the \
             entry and the open operations first and do not run it again until the first \
             create's outcome is established.",
            "(a pending create leaves no entry)",
        ]) {
            assert!(printed.stderr.contains(text), "{text}: {printed:?}");
        }
        let (printed, _) = run("enable", "", flag, server_error());
        for text in common.iter().chain(&[
            "a pending egress_allowlist_entry_enable whose expected_revision is \
             --expected-revision and whose plan holds --entry (as entry_id) ",
            "read the entry with remote egress-allowlist get (the same --entry): its revision \
             still --expected-revision with no equivalent proposal means the enable had not \
             applied when read; past it and enabled",
            "(a pending enable leaves the revision unchanged)",
        ]) {
            assert!(printed.stderr.contains(text), "{text}: {printed:?}");
        }
        let (printed, _) = run("disable", "", &[], server_error());
        assert_eq!(printed.code, 5, "{printed:?}");
        assert!(
            printed.stderr.ends_with(
                "read the entry with remote egress-allowlist get (the same --entry): its \
                 revision still --expected-revision means the write was not applied and may be \
                 run again; past it and disabled, the entry is disabled (by this write or by \
                 another): do not run it again; past it and not disabled, another write \
                 intervened: review before writing. A disable is never gated: no pending \
                 operation is from it.\n"
            ),
            "{printed:?}"
        );
        for (command, answer) in [
            (
                "create",
                response("201 Created", &applied(&entry("egr_3", "enabled", 2))),
            ),
            (
                "create",
                response("200 OK", &applied(&entry("egr_3", "enabled", 1))),
            ),
            (
                "enable",
                response("200 OK", &applied(&entry("egr_2", "enabled", 8))),
            ),
            (
                "enable",
                response("200 OK", &applied(&entry("egr_1", "disabled", 8))),
            ),
            (
                "enable",
                response("202 Accepted", &pending("operation_egress_create").0),
            ),
            (
                "disable",
                response("200 OK", &applied(&entry("egr_1", "disabled", 9))),
            ),
        ] {
            let more: &[&str] = if command == "disable" { &[] } else { flag };
            let (printed, _) = run(command, "enabled", more, answer);
            assert_eq!(printed.code, 5, "{command}: {printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote egress-allowlist {command}: the write was sent, \
                     but its response is not of the route's shape\nReconcile first: "
                )),
                "{printed:?}"
            );
        }
    }

    // Mutants: a destination that is not UTF-8 taken (or refused with its
    // bytes); a body over 64 KiB sent, or refused after a file was read or
    // with another exit, or naming the destination.
    #[test]
    fn a_destination_is_refused_before_any_file_is_read() {
        let mut more: Vec<OsString> = CREATE.iter().map(OsString::from).collect();
        more[3] = OsString::from_vec(b"https://jwks.example/\xff".to_vec());
        let none = OsString::from(NONE);
        let arguments = remote_command(FAMILY, "create", ENDPOINT, [&none, &none, &none], &more);
        assert_eq!(
            remote(&arguments, &[]),
            usage("--exact-destination is not UTF-8")
        );
        // The body's other members with the acknowledgement: 92 bytes
        // around the destination.
        let around = r#"{"purpose":"jwks","exact_destination":"","status":"enabled","acknowledge_widening":true}"#.len();
        let over = "a".repeat(65_536 - around + 1);
        let fits = "a".repeat(65_536 - around);
        for (destination, code) in [(&over, 3), (&fits, 3)] {
            let mut more: Vec<&str> = CREATE.to_vec();
            more[3] = destination;
            more.push("--acknowledge-widening");
            let arguments =
                remote_command(FAMILY, "create", ENDPOINT, [&none, &none, &none], &more);
            let printed = remote(&arguments, &["aaaaaaaaaa".to_owned()]);
            assert_eq!(printed.code, code);
            let expected = if destination.len() == over.len() {
                "skyoauth-operator: remote egress-allowlist create: --exact-destination: the \
                 body built from the flags is larger than 65536 bytes\n"
            } else {
                "skyoauth-operator: --ca: the file cannot be read (entity not found)\n"
            };
            assert_eq!(printed.stderr, expected);
        }
    }

    /// The line after an answered write's output that cannot be written.
    const ANSWERED: &str = "the server answered the egress allowlist write, but its output \
                            cannot be written: list the instance's open operations (remote \
                            operations list) and read the egress allowlist (remote \
                            egress-allowlist list or get) before writing again\n";

    // Mutants: a write the server answered whose output cannot be written
    // not exit 3, or without the line that says what to read.
    #[test]
    fn an_egress_write_whose_output_is_read_only_is_exit_3() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let read_only = files.ca.with_file_name("read-only.txt");
        fs::write(&read_only, b"").unwrap();
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![
                kept_identity(INSTANCE),
                response("200 OK", &applied(&entry("egr_1", "disabled", 8))),
            ]),
        ));
        let host = server.endpoint();
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let arguments = remote_command(
            FAMILY,
            "disable",
            &host,
            [&paths[0], &paths[1], &paths[2]],
            &STATUS[..],
        );
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_skyoauth-operator"))
            .args(&arguments)
            .stdin(std::process::Stdio::null())
            .stdout(fs::File::open(&read_only).unwrap())
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(server.seen().requests.len(), 2);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(3), "{stderr}");
        assert!(stderr.ends_with(&format!(")\n{ANSWERED}")), "{stderr}");
        assert!(!stderr.contains(&host), "{stderr}");
    }
}
