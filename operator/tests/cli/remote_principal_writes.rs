//! The principal writes (docs/proposals/workload-admin-routes.md, S10b-6:
//! `remote principals create`, `update` and `disable`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read: the
//! files named do not exist, and a run would be exit 3), each write's own
//! flags (`--tenant`, `--name` and `--status` for a create, with
//! `--principal` and `--expected-revision` for an update, `--tenant`,
//! `--principal` and `--expected-revision` for a disable, no `--body`),
//! `--name` one the column stores (1 to 2048 bytes, no control character;
//! never echoed), `--status` exactly `enabled` or `disabled`, no
//! `--acknowledge-widening`, a stored `--expected-revision`, the write
//! class's shortest waits, and the help. Unix: a `--name` that is not
//! UTF-8 (exit 2) before any file is read; against `exchange`'s in-process
//! TLS server, each write's exact request, the applied principal and
//! `result: applied` (`--json` too); a 202 exit 5; each refusal's hint;
//! each unknown outcome's reconcile; an answer of another principal or
//! state exit 5; exit 3 when the output cannot be written. Every run is
//! checked as `super::remote::remote` checks one: the endpoint and a path
//! never printed.

use super::remote::{parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "principals";

/// Each write, with the flags that make it parse.
const WRITES: [(&str, &[&str]); 3] = [
    (
        "create",
        &[
            "--tenant",
            "ten_a",
            "--name",
            "deployer A",
            "--status",
            "enabled",
        ],
    ),
    (
        "update",
        &[
            "--tenant",
            "ten_a",
            "--principal",
            "svc_1",
            "--name",
            "billing",
            "--status",
            "disabled",
            "--expected-revision",
            "7",
        ],
    ),
    (
        "disable",
        &[
            "--tenant",
            "ten_a",
            "--principal",
            "svc_1",
            "--expected-revision",
            "7",
        ],
    ),
];

/// The flags of `command` in [`WRITES`].
fn flags_of(command: &str) -> Vec<&'static str> {
    WRITES
        .iter()
        .find(|(name, _)| *name == command)
        .unwrap()
        .1
        .to_vec()
}

/// The refusal of a `--name` the column never stores.
const NAME_REFUSED: &str = "--name is refused: not 1 to 2048 bytes with no control character";

// Mutants: a required flag of a write made optional (`--tenant` of a
// create, `--principal` of an update or a disable, `--name` or `--status`
// of an update among them); a flag of another write taken (`--principal`
// or `--expected-revision` by a create, `--name` or `--status` by a
// disable); `--body`, `--acknowledge-widening`, `--after` or
// `--resource-server` taken by any; `ExpectedRevision::parse` not called,
// or 0 taken; `--tenant` or `--principal` not checked as a path value; a
// `--status` other than `enabled` or `disabled` taken; a `--name` the
// column never stores (over 2048 bytes, a control character, C1 ones
// among them) taken, or echoed in its refusal; one it stores refused.
#[test]
fn a_principal_write_takes_its_own_flags() {
    for (command, flags) in WRITES {
        assert_eq!(
            remote(&unread(FAMILY, command, flags), &[]),
            parsed(FAMILY, command),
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
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!("{} is required", pair[0])),
                "{command} {}",
                pair[0]
            );
        }
        for (other, value) in [
            ("--acknowledge-widening", None),
            ("--body", Some("no-such-file")),
            ("--after", Some("wld_0")),
            ("--resource-server", Some("rsrv_1")),
            ("--kind", Some("workload")),
        ] {
            let mut more = flags.to_vec();
            more.push(other);
            more.extend(value);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!("remote principals {command} has no flag {other}")),
                "{command} {other}"
            );
        }
        for at in [1, 3] {
            if command == "create" && at == 3 {
                continue;
            }
            for id in ["Ten_a", "ten/a", "ten.a"] {
                let mut more = flags_of(command);
                more[at] = id;
                assert_eq!(
                    remote(&unread(FAMILY, command, &more), &[]),
                    usage(&format!(
                        "{} is refused: not 1 to 128 bytes of 0-9, a-z, _ and -",
                        more[at - 1]
                    )),
                    "{command} {id:?}"
                );
            }
        }
    }
    for (command, flag, value) in [
        ("create", "--principal", "wld_1"),
        ("create", "--expected-revision", "7"),
        ("disable", "--name", "billing"),
        ("disable", "--status", "disabled"),
    ] {
        let mut more = flags_of(command);
        more.extend([flag, value]);
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage(&format!("remote principals {command} has no flag {flag}")),
            "{command} {flag}"
        );
    }
    let longest = "\u{e9}".repeat(1024);
    let over = format!("{longest}a");
    for command in ["create", "update"] {
        let mut more = flags_of(command);
        let at = more.iter().position(|flag| *flag == "--name").unwrap() + 1;
        more[at] = "";
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage("--name has an empty value"),
            "{command}"
        );
        // A name the column never stores is never sent, nor echoed.
        for name in [
            over.as_str(),
            "leak\u{7f}marker",
            "leak\u{85}marker",
            "leak\tmarker",
            "leak\u{1b}[0mmarker",
        ] {
            more[at] = name;
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &["leak".to_owned()]),
                usage(NAME_REFUSED),
                "{command} {name:?}"
            );
        }
        for name in [" ", "=", "a=b", "\u{e9}\u{a0}", "\"\\", longest.as_str()] {
            more[at] = name;
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                parsed(FAMILY, command),
                "{command} {name:?}"
            );
        }
        for status in ["Enabled", "on", "enabled ", "true"] {
            let mut more = flags_of(command);
            let at = more.iter().position(|flag| *flag == "--status").unwrap() + 1;
            more[at] = status;
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage("--status must be enabled or disabled"),
                "{command} {status:?}"
            );
        }
    }
    for command in ["update", "disable"] {
        for revision in ["-1", "07", "x"] {
            let mut more = flags_of(command);
            let at = more.len() - 1;
            more[at] = revision;
            let run = remote(&unread(FAMILY, command, &more), &[]);
            assert_eq!(run.code, 2, "{revision}: {run:?}");
            assert!(
                run.stderr
                    .starts_with("skyoauth-operator: --expected-revision is refused: "),
                "{revision}: {run:?}"
            );
        }
        let mut more = flags_of(command);
        let at = more.len() - 1;
        more[at] = "0";
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage(
                "--expected-revision must be at least 1 for an update, enable or disable: a \
                 stored object starts at revision 1"
            ),
            "{command}"
        );
    }
}

// Mutant: a write's waits of another class than the write class's (51 s at
// least).
#[test]
fn a_principal_write_has_the_write_class_waits() {
    for (command, flags) in WRITES {
        for flag in ["--total-wait", "--idle-wait"] {
            let mut more = flags.to_vec();
            more.extend([flag, "50"]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!(
                    "{flag} is out of range: 51 to 1000000000 seconds for this command"
                )),
                "{command} {flag}"
            );
            let mut more = flags.to_vec();
            more.extend([flag, "51"]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                parsed(FAMILY, command),
                "{command} {flag}"
            );
        }
    }
}

// Mutant: the writes' lines or their paragraph dropped from the help; a
// `--body` named for them, or an enable or a delete; the writes' help arms
// dropped.
#[test]
fn the_help_shows_the_principal_writes() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    let create = format!(
        "skyoauth-operator remote principals create CONN --tenant ID\n      {:<61}(Unix only)",
        "--name NAME --status enabled|disabled"
    );
    let update = format!(
        "skyoauth-operator remote principals update CONN --tenant ID\n      --principal ID \
         --name NAME --status enabled|disabled\n      {:<61}(Unix only)",
        "--expected-revision N"
    );
    let disable = format!(
        "skyoauth-operator remote principals disable CONN --tenant ID\n      {:<61}(Unix only)",
        "--principal ID --expected-revision N"
    );
    for text in [
        create.as_str(),
        update.as_str(),
        disable.as_str(),
        "remote principals create, update and disable write one of a tenant's\nprincipals over \
         one connection",
        "create sends {\"name\":NAME,\"status\":S} (POST to the\n--tenant's principals): a \
         workload principal, the one kind it makes",
        "the principal's id is the server's, never sent.",
        "{\"name\":NAME,\"status\":S,\"expected_revision\":N} to --principal of\n--tenant (PATCH, \
         a full replace of the name and the status, of a workload\nor a service principal)",
        "{\"status\":\"disabled\",\"expected_revision\":N} to it.",
        "--name is 1 to\n2048 bytes of UTF-8 with no control character, as the service stores a\n\
         principal's name (else exit 2, before any connection); it is unique among\nthe tenant's \
         principals of one kind, and an update may change it.",
        "None is ever gated, and none\ntakes --acknowledge-widening.",
        "conflict: another\nprincipal of the same kind in the tenant holds the name;",
        "tenant_disabled: a\ndisabled tenant takes no create, and of an update only one keeping \
         the\nname and leaving the principal disabled).",
        "a workload\nprincipal of that name means the name is held (by this write or another),\n\
         so do not run it again, but none is inconclusive",
        "get independent confirmation outside this command\n(from the tenant's other operators) \
         that no principal was created by this\nwrite before running it again.",
        "a resource server, tenant\nassignment, action, checker, tenant, principal or service \
         write:\napplied;",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for absent in [
        "remote principals enable",
        "remote principals delete",
        "remote principals create CONN --body",
    ] {
        assert!(!help.stdout.contains(absent), "{absent}: {help:?}");
    }
    for arguments in [
        vec!["remote", "principals", "create", "--help"],
        vec!["remote", "principals", "update", "-h"],
        vec![
            "remote",
            "principals",
            "disable",
            "--tenant",
            "ten_a",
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

    use super::{FAMILY, flags_of};
    use crate::{
        cli::{
            Run,
            remote::{
                INSTANCE, remote, remote_command,
                unix::{Files, failed, shared, tls_fixture},
                unread, usage,
            },
        },
        remote::exchange::{
            OTHER_INSTANCE, Reply, Script, Seen, Server, good_server, kept_identity, response,
        },
    };

    // The shared bodies read here: `principal` (`wld_1` of `ten_a`, a
    // workload principal named `deployer "A" é`, enabled, revision 1, as a
    // create answers it) and `principal_service` (`svc_1` of `ten_a`, a
    // service principal named `billing`, disabled, revision 3).

    /// The tenant `ten_a`'s principals.
    const PRINCIPALS: &str = "/admin/v1/tenants/ten_a/principals";

    /// The name of the shared `principal`.
    const NAME: &str = "deployer \"A\" \u{e9}";

    fn applied(object: &str) -> String {
        format!(r#"{{"result":"applied","object":{object}}}"#)
    }

    fn error(status: &str, code: &str) -> Vec<u8> {
        response(status, &format!("{{\"error\":\"{code}\"}}"))
    }

    /// The shared workload principal as a create answers it.
    fn created() -> Vec<u8> {
        response("201 Created", &applied(&shared("principal")))
    }

    /// The shared service principal at revision 3, as a write at 2 answers
    /// it.
    fn at_3() -> Vec<u8> {
        response("200 OK", &applied(&shared("principal_service")))
    }

    /// One run's command and the flags after CONN.
    struct Write<'a> {
        command: &'a str,
        flags: &'a [&'a str],
    }

    /// A create of [`NAME`] in `ten_a`, enabled.
    const CREATE: Write<'static> = Write {
        command: "create",
        flags: &["--tenant", "ten_a", "--name", NAME, "--status", "enabled"],
    };

    /// The update of `svc_1` of `ten_a` at 2 to `billing`, disabled.
    const UPDATE: Write<'static> = Write {
        command: "update",
        flags: &[
            "--tenant",
            "ten_a",
            "--principal",
            "svc_1",
            "--name",
            "billing",
            "--status",
            "disabled",
            "--expected-revision",
            "2",
        ],
    };

    /// The disable of `svc_1` of `ten_a` at 2.
    const DISABLE: Write<'static> = Write {
        command: "disable",
        flags: &[
            "--tenant",
            "ten_a",
            "--principal",
            "svc_1",
            "--expected-revision",
            "2",
        ],
    };

    /// Runs `write` against a server answering the instance read of
    /// `instance`, then `answer`: the run and what the server saw. The
    /// endpoint is never printed.
    fn run_at(write: &Write<'_>, instance: &str, answer: Vec<u8>) -> (Run, Seen) {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(instance), answer]),
        ));
        let host = server.endpoint();
        let mut hidden = files.hidden.clone();
        hidden.push(host.clone());
        if instance == INSTANCE {
            hidden.push(OTHER_INSTANCE.to_owned());
        }
        let run = remote(&arguments(write, &host, &files), &hidden);
        (run, server.seen())
    }

    /// The arguments of `write` at `endpoint` with `files`.
    fn arguments(write: &Write<'_>, endpoint: &str, files: &Files) -> Vec<OsString> {
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        remote_command(
            FAMILY,
            write.command,
            endpoint,
            [&paths[0], &paths[1], &paths[2]],
            write.flags,
        )
    }

    /// [`run_at`] of this instance.
    fn run(write: &Write<'_>, answer: Vec<u8>) -> (Run, Seen) {
        run_at(write, INSTANCE, answer)
    }

    /// The write's request, after the instance read: its start (method
    /// and path) and its body.
    fn sent(seen: &Seen, start: &str, body: &str) {
        assert_eq!(seen.requests.len(), 2);
        let request = String::from_utf8(seen.requests[1].clone()).unwrap();
        assert!(request.starts_with(start), "{request}");
        assert!(request.ends_with(&format!("\r\n\r\n{body}")), "{request}");
        assert!(request.contains("\r\nConnection: close\r\n"), "{request}");
    }

    /// The shared `principal`'s text lines, then `result: applied`.
    const CREATED_TEXT: &str = "id: \"wld_1\"\n\
        tenant_id: \"ten_a\"\n\
        kind: \"workload\"\n\
        name: \"deployer \\\"A\\\" \\u{e9}\"\n\
        status: \"enabled\"\n\
        created_at: 1790000000123456\n\
        revision: 1\n\
        result: applied\n";

    // Mutants: a create not a `POST` of the name and status to the
    // tenant's principals, its name not escaped as the service writes JSON;
    // an update not a `PATCH` of `--principal` of `--tenant`, its name,
    // status or revision dropped; a disable not a `PATCH` of the status and
    // the revision alone; the applied principal printed in another form,
    // `--json` ignored.
    #[test]
    fn each_principal_write_sends_its_body_and_prints_its_answer() {
        let (printed, seen) = run(&CREATE, created());
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: CREATED_TEXT.to_owned(),
                stderr: String::new(),
            }
        );
        sent(
            &seen,
            &format!("POST {PRINCIPALS} HTTP/1.1\r\n"),
            "{\"name\":\"deployer \\\"A\\\" \u{e9}\",\"status\":\"enabled\"}",
        );
        let one = format!("{PRINCIPALS}/svc_1");
        for (write, body) in [
            (
                &UPDATE,
                r#"{"name":"billing","status":"disabled","expected_revision":2}"#,
            ),
            (&DISABLE, r#"{"status":"disabled","expected_revision":2}"#),
        ] {
            let flags: Vec<&str> = write.flags.iter().copied().chain(["--json"]).collect();
            let json = Write {
                command: write.command,
                flags: &flags,
            };
            let (printed, seen) = run(&json, at_3());
            assert_eq!(printed.code, 0, "{printed:?}");
            let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
            let mut expected: Value = serde_json::from_str(&shared("principal_service")).unwrap();
            expected["result"] = "applied".into();
            assert_eq!(shown, expected, "{printed:?}");
            sent(&seen, &format!("PATCH {one} HTTP/1.1\r\n"), body);
        }
        // An update that enables a disabled principal, keeping its name.
        let enable = Write {
            flags: &[
                "--tenant",
                "ten_a",
                "--principal",
                "svc_1",
                "--name",
                "billing",
                "--status",
                "enabled",
                "--expected-revision",
                "2",
            ],
            ..UPDATE
        };
        let answer = shared("principal_service").replace(r#""disabled""#, r#""enabled""#);
        let (printed, seen) = run(&enable, response("200 OK", &applied(&answer)));
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(
            printed.stdout.contains("status: \"enabled\"\n"),
            "{printed:?}"
        );
        sent(
            &seen,
            &format!("PATCH {one} HTTP/1.1\r\n"),
            r#"{"name":"billing","status":"enabled","expected_revision":2}"#,
        );
        // The longest name the column stores, each byte escaped, is sent.
        let longest = "\"".repeat(2048);
        let widest = Write {
            flags: &[
                "--tenant",
                "ten_a",
                "--principal",
                "svc_1",
                "--name",
                longest.as_str(),
                "--status",
                "enabled",
                "--expected-revision",
                "9223372036854775806",
            ],
            ..UPDATE
        };
        let answer = answer
            .replace("billing", &"\\\"".repeat(2048))
            .replace(r#""revision":3"#, r#""revision":9223372036854775807"#);
        let (printed, seen) = run(&widest, response("200 OK", &applied(&answer)));
        assert_eq!(printed.code, 0, "{printed:?}");
        let body = format!(
            r#"{{"name":"{}","status":"enabled","expected_revision":9223372036854775806}}"#,
            "\\\"".repeat(2048)
        );
        sent(&seen, &format!("PATCH {one} HTTP/1.1\r\n"), &body);
    }

    // Mutant: a `--name` that is not UTF-8 taken, or refused after the
    // credential files are read.
    #[test]
    fn a_name_not_utf8_is_never_sent() {
        for command in ["create", "update"] {
            let flags = flags_of(command);
            let at = flags.iter().position(|flag| *flag == "--name").unwrap() + 1;
            let mut arguments = unread(FAMILY, command, &flags[..at]);
            arguments.push(OsString::from_vec(b"deployer \xff".to_vec()));
            arguments.extend(flags[at + 1..].iter().map(OsString::from));
            assert_eq!(
                remote(&arguments, &[]),
                usage("--name is not UTF-8"),
                "{command}"
            );
        }
    }

    /// The reconcile of a 202 to any principal write.
    const PENDING: &str = "Reconcile first: the service answered this write with a pending \
                           (202) status, which it never does (it applies every principal write \
                           at once), so its outcome is unknown. Do not run this command again \
                           now: read the tenant's principals with remote principals list --json \
                           (the same --tenant, every page, following next with --after) and the \
                           tenant's open operations with remote operations list --tenant --json \
                           (every page), and get independent confirmation outside this command \
                           (from the tenant's other operators and approvers) of what was applied \
                           or queued before any retry.";

    // Mutants: a 202 to any principal write, whole or failed after its
    // status line, printed as pending or applied, or given no reconcile, or
    // a tenant write's.
    #[test]
    fn a_202_is_exit_5() {
        let queued = format!(
            r#"{{"result":"pending","operation":{}}}"#,
            shared("operation_binding_enable")
        );
        let whole = response("202 Accepted", &queued);
        let mut cut = whole.clone();
        cut.truncate(cut.len() - 5);
        for write in [&CREATE, &UPDATE, &DISABLE] {
            for answer in [whole.clone(), cut.clone()] {
                let (printed, seen) = run(write, answer);
                assert_eq!(
                    printed,
                    failed(
                        5,
                        &format!(
                            "remote principals {}: the write was sent, but it was answered with \
                             a pending (202) status, which the service never answers for this \
                             write\n{PENDING}",
                            write.command
                        )
                    ),
                    "{}",
                    write.command
                );
                assert_eq!(seen.requests.len(), 2);
            }
        }
    }

    // Mutants: a refusal printed without its hint, or with another's (a
    // tenant write's among them); a hint on a refusal that has none (an
    // `invalid_request`, `not_found`, `forbidden`, a disable's
    // `tenant_disabled`); a `stale_revision` hint of an update not naming
    // the name and the status, or one of a disable naming them; a create's
    // `conflict` hint taking the principal holding the name for proof of
    // which write made it; a refusal taken as exit 5 or 6; another instance
    // written to.
    #[test]
    fn each_refusal_of_a_principal_write_has_its_exit_and_hint() {
        let create_conflict = "a workload principal of this name exists in the tenant already, \
                               enabled or not (a name is unique among a tenant's principals of \
                               one kind); if an earlier create may have committed, look for it \
                               in remote principals list --json (the same --tenant, every page), \
                               comparing each name with --name as a JSON string: the principal \
                               holding the name now does not show which write created it";
        let update_conflict = "another principal of the same kind in the tenant holds this \
                               name, enabled or not: find it in remote principals list --json \
                               (the same --tenant, every page), comparing each name with --name \
                               as a JSON string, before choosing another --name";
        let update_stale = "if an earlier attempt of this write may have committed, read the \
                            principal with remote principals get --json (the same --tenant and \
                            --principal) and compare its revision with --expected-revision, its \
                            name with --name and its status with --status, each as a JSON \
                            value, before writing again: equal values show what the principal \
                            holds now, not which write set them";
        let disable_stale = "if an earlier attempt of this write may have committed, read the \
                             principal with remote principals get (the same --tenant and \
                             --principal) and compare its revision with --expected-revision and \
                             its status with disabled before writing again: a disabled principal \
                             shows its state now, not which write disabled it";
        let create_disabled = "the tenant is disabled, and a disabled tenant takes no new \
                               principal: read it with remote tenants get (the same --tenant)";
        let update_disabled = "the tenant is disabled, and in a disabled tenant a principal \
                               takes only a write that keeps its name and leaves it disabled (a \
                               disable, or an update naming its stored name with --status \
                               disabled): read the principal with remote principals get --json \
                               (the same --tenant and --principal) and compare its name with \
                               --name as a JSON value";
        for (write, (status, code), hint) in [
            (&CREATE, ("409 Conflict", "conflict"), Some(create_conflict)),
            (&UPDATE, ("409 Conflict", "conflict"), Some(update_conflict)),
            (&DISABLE, ("409 Conflict", "conflict"), None),
            (
                &UPDATE,
                ("409 Conflict", "stale_revision"),
                Some(update_stale),
            ),
            (
                &DISABLE,
                ("409 Conflict", "stale_revision"),
                Some(disable_stale),
            ),
            (&CREATE, ("409 Conflict", "stale_revision"), None),
            (
                &CREATE,
                ("409 Conflict", "tenant_disabled"),
                Some(create_disabled),
            ),
            (
                &UPDATE,
                ("409 Conflict", "tenant_disabled"),
                Some(update_disabled),
            ),
            (&DISABLE, ("409 Conflict", "tenant_disabled"), None),
            (&CREATE, ("400 Bad Request", "invalid_request"), None),
            (&UPDATE, ("400 Bad Request", "invalid_request"), None),
            (&CREATE, ("404 Not Found", "not_found"), None),
            (&UPDATE, ("404 Not Found", "not_found"), None),
            (&DISABLE, ("404 Not Found", "not_found"), None),
            (&CREATE, ("403 Forbidden", "forbidden"), None),
            (&DISABLE, ("403 Forbidden", "forbidden"), None),
        ] {
            let (printed, seen) = run(write, error(status, code));
            let line = hint.map_or_else(String::new, |hint| format!("\n{hint}"));
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!(
                        "remote principals {}: refused by the server: {code}{line}",
                        write.command
                    )
                ),
                "{} {code}",
                write.command
            );
            assert_eq!(seen.requests.len(), 2);
        }
        let (printed, seen) = run_at(&CREATE, OTHER_INSTANCE, created());
        assert_eq!(
            printed,
            failed(
                1,
                "remote principals create: the server's instance_id is not --instance-id: this \
                 endpoint is not the expected installation, or --instance-id is wrong"
            )
        );
        assert_eq!(seen.requests.len(), 1);
    }

    /// The start of every reconcile after a revision-checked write's lost
    /// answer, up to what it compares.
    const BY_REVISION: &str = "Then read the principal with remote principals get";

    // Mutants: an unknown outcome without the read that reconciles it, or
    // with another write's (a tenant's among them); a create's reconcile
    // not over every page with --after, not saying a workload principal of
    // that name means the name is held, or taking none as proof; an
    // update's or a disable's without the case of a stored revision below
    // --expected-revision (written afresh, never simply run again); an
    // update's not comparing the name and the status as JSON values; the
    // settle wait dropped; a widening clause added; an answer of another
    // principal or state taken.
    #[test]
    fn each_unknown_outcome_has_its_reconcile() {
        let server_error = || error("500 Internal Server Error", "server_error");
        let settle = "\nReconcile first: wait until the request has settled, at least the \
                      write's request deadline (50 s at";
        let create_end = "Then read the tenant's principals with remote principals list --json \
                          (the same --tenant), every page (run it again with --after set to \
                          each page's next until next is null). A create has no idempotency \
                          key. A principal's name is unique among the tenant's principals of one \
                          kind, so a workload principal whose name equals --name as a JSON \
                          string means the name is held (by this create or another write; the \
                          list does not show which): do not run this create again. None is \
                          inconclusive: an update can have given another name to a principal \
                          this create made (the list shows no history), and a repeat would then \
                          make a second principal; so review each principal of that list not \
                          known before (its id, kind, name, status and created_at, against when \
                          this command ran), and get independent confirmation outside this \
                          command (from the tenant's other operators) that no principal was \
                          created by this write before running it again. A create is never \
                          gated: no pending operation is from it.\n";
        let below = "below it, --expected-revision was too high, so the {} was not applied \
                     (the service refuses it, stale_revision), but do not simply run it again: \
                     check that --tenant and --principal name the principal intended, review \
                     its current state and write afresh at its actual revision";
        for (write, parts) in [
            (&CREATE, vec![create_end.to_owned()]),
            (
                &UPDATE,
                vec![
                    format!(
                        "{BY_REVISION} --json (the same --tenant and --principal): its revision \
                         still"
                    ),
                    below.replace("{}", "update"),
                    "past it, compare its name with --name and its status with --status, each \
                     as a JSON value: both equal, it holds what was sent (this write or another \
                     committed it): do not run it again; either differing, another write \
                     intervened"
                        .to_owned(),
                    "a repeat of an applied update is refused (stale_revision), so this read is \
                     enough.\n"
                        .to_owned(),
                ],
            ),
            (
                &DISABLE,
                vec![
                    format!(
                        "{BY_REVISION} (the same --tenant and --principal): its revision still"
                    ),
                    below.replace("{}", "disable"),
                    "past it and disabled, the write committed (this one or another): do not \
                     run it again; past it otherwise, another write intervened"
                        .to_owned(),
                    "a repeat of an applied disable is refused (stale_revision), so this read \
                     is enough.\n"
                        .to_owned(),
                ],
            ),
        ] {
            let (printed, _) = run(write, server_error());
            let command = write.command;
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(
                printed
                    .stderr
                    .starts_with(&format!("skyoauth-operator: remote principals {command}: ")),
                "{printed:?}"
            );
            assert!(printed.stderr.contains(settle), "{printed:?}");
            for part in &parts {
                assert!(
                    printed.stderr.contains(part.as_str()),
                    "{part}: {printed:?}"
                );
            }
            assert!(printed.stderr.ends_with(".\n"), "{printed:?}");
            assert!(
                !printed.stderr.contains("remote operations list"),
                "{printed:?}"
            );
            assert!(!printed.stderr.contains("acknowledge"), "{printed:?}");
            for value in ["ten_a", "svc_1", "billing", "deployer"] {
                assert!(!printed.stderr.contains(value), "{value}: {printed:?}");
            }
        }
        let first = shared("principal");
        let last = shared("principal_service");
        let answered = |status: &str, object: &str| response(status, &applied(object));
        for (write, answer) in [
            (&CREATE, answered("200 OK", &first)),
            (
                &CREATE,
                answered(
                    "201 Created",
                    &first.replace(r#""enabled""#, r#""disabled""#),
                ),
            ),
            (
                &CREATE,
                answered(
                    "201 Created",
                    &first.replace("deployer \\\"A\\\"", "deployer A"),
                ),
            ),
            (
                &CREATE,
                answered(
                    "201 Created",
                    &first.replace(r#""revision":1"#, r#""revision":2"#),
                ),
            ),
            (
                &CREATE,
                answered(
                    "201 Created",
                    &first.replace(r#""kind":"workload""#, r#""kind":"service""#),
                ),
            ),
            (
                &CREATE,
                answered("201 Created", &first.replace("ten_a", "ten_b")),
            ),
            (&UPDATE, answered("201 Created", &last)),
            (
                &UPDATE,
                answered("200 OK", &last.replace("billing", "billing2")),
            ),
            (
                &UPDATE,
                answered(
                    "200 OK",
                    &last.replace(r#""revision":3"#, r#""revision":4"#),
                ),
            ),
            (
                &UPDATE,
                answered("200 OK", &last.replace(r#""disabled""#, r#""enabled""#)),
            ),
            (
                &DISABLE,
                answered("200 OK", &last.replace(r#""disabled""#, r#""enabled""#)),
            ),
            (
                &DISABLE,
                answered("200 OK", &last.replace("svc_1", "svc_2")),
            ),
            (
                &DISABLE,
                answered("200 OK", &last.replace("ten_a", "ten_b")),
            ),
        ] {
            let (printed, _) = run(write, answer);
            assert_eq!(printed.code, 5, "{}: {printed:?}", write.command);
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote principals {}: the write was sent, but its \
                     response is not of the route's shape\nReconcile first: ",
                    write.command
                )),
                "{printed:?}"
            );
        }
    }

    // Mutants: a cut-off answer given another reconcile than the settle
    // wait and the read (the one of a name the service never stores, which
    // the command line never sends, among them).
    #[test]
    fn a_cut_off_answer_keeps_its_reconcile() {
        for write in [&CREATE, &UPDATE, &DISABLE] {
            let (printed, seen) = run(write, Vec::new());
            assert_eq!(seen.requests.len(), 2, "{}", write.command);
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote principals {}: the write was sent, but the \
                     connection ended before its response was complete\nReconcile first: wait",
                    write.command
                )),
                "{printed:?}"
            );
            assert!(!printed.stderr.contains("correct --name"), "{printed:?}");
        }
    }

    /// The line after an answered principal write's output that cannot be
    /// written.
    const ANSWERED: &str = "the server answered the principal write, but its output cannot be \
                            written: read the tenant's principals (remote principals list or \
                            get, the same --tenant) before writing again\n";

    /// The line after an applied create's output that cannot be written.
    const CREATED: &str = "the principal create applied, but its output cannot be written: do \
                           not run it again (a principal's name can be changed by an update, \
                           after which a repeat makes a second principal); to find its id, read \
                           every page of remote principals list --json (the same --tenant): a \
                           workload principal whose name equals --name as a JSON string is only a \
                           candidate (an update can free a name for another principal), so get \
                           independent confirmation of the id before using it\n";

    // Mutants: a principal write the server answered whose output cannot be
    // written not exit 3, or without the line that says what to read (or
    // with a tenant write's); an applied create's line not saying it
    // applied and must not be run again, or an update's or a disable's
    // saying so.
    #[test]
    fn a_principal_write_whose_output_is_read_only_is_exit_3() {
        let fixture = tls_fixture();
        for (write, answer, line) in [
            (&CREATE, created(), CREATED),
            (&UPDATE, at_3(), ANSWERED),
            (&DISABLE, at_3(), ANSWERED),
        ] {
            let files = Files::new(&fixture, "client_ed25519");
            let read_only = files.ca.with_file_name("read-only.txt");
            fs::write(&read_only, b"").unwrap();
            let server = Server::start(Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![kept_identity(INSTANCE), answer]),
            ));
            let host = server.endpoint();
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_skyoauth-operator"))
                .args(arguments(write, &host, &files))
                .stdin(std::process::Stdio::null())
                .stdout(fs::File::open(&read_only).unwrap())
                .stderr(std::process::Stdio::piped())
                .output()
                .unwrap();
            assert_eq!(server.seen().requests.len(), 2);
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.code(), Some(3), "{stderr}");
            assert!(stderr.ends_with(&format!(")\n{line}")), "{stderr}");
            assert!(!stderr.contains(&host), "{stderr}");
        }
    }
}
