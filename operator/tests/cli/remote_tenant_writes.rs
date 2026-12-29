//! The tenant writes (docs/proposals/operator-cli-remote.md, S10b-5:
//! `remote tenants create`, `update` and `disable`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read: the
//! files named do not exist, and a run would be exit 3), each write's own
//! flags (`--name` and `--status` for a create, `--tenant`, `--name`,
//! `--status` and `--expected-revision` for an update, `--tenant` and
//! `--expected-revision` for a disable, no `--body`), `--status` exactly
//! `enabled` or `disabled`, no `--acknowledge-widening`, a stored
//! `--expected-revision`, the write class's shortest waits, and the help.
//! An empty `--name` is a usage error, as every empty value is: the
//! service never stores one, and the command line never sends one.
//! Unix: a `--name` that is not UTF-8 (exit 2) and a body over the route's
//! bound (exit 3), both before any file is read; against `exchange`'s
//! in-process TLS server, each write's exact request, the applied tenant
//! and `result: applied` (`--json` too); a 202 exit 5; each refusal's
//! hint; each unknown outcome's reconcile; an answer of another tenant or
//! state exit 5; exit 3 when the output cannot be written. Every run is
//! checked as `super::remote::remote` checks one: the endpoint and a path
//! never printed.

use super::remote::{parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "tenants";

/// Each write, with the flags that make it parse.
const WRITES: [(&str, &[&str]); 3] = [
    ("create", &["--name", "Tenant A", "--status", "enabled"]),
    (
        "update",
        &[
            "--tenant",
            "ten_1",
            "--name",
            "Tenant A",
            "--status",
            "disabled",
            "--expected-revision",
            "7",
        ],
    ),
    (
        "disable",
        &["--tenant", "ten_1", "--expected-revision", "7"],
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

// Mutants: a required flag of a write made optional (`--name` of a create
// or an update, `--status` of an update among them); a flag of another
// write taken (`--tenant` or `--expected-revision` by a create, `--name`
// or `--status` by a disable); `--body`, `--acknowledge-widening`,
// `--after` or `--resource-server` taken by any; `ExpectedRevision::parse`
// not called, or 0 taken; `--tenant` not checked as a path value; a
// `--status` other than `enabled` or `disabled` taken; an empty `--name`
// refused before it is sent.
#[test]
fn a_tenant_write_takes_its_own_flags() {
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
            ("--after", Some("ten_0")),
            ("--resource-server", Some("rsrv_1")),
        ] {
            let mut more = flags.to_vec();
            more.push(other);
            more.extend(value);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!("remote tenants {command} has no flag {other}")),
                "{command} {other}"
            );
        }
    }
    for (command, flag, value) in [
        ("create", "--tenant", "ten_1"),
        ("create", "--expected-revision", "7"),
        ("disable", "--name", "Tenant A"),
        ("disable", "--status", "disabled"),
    ] {
        let mut more = flags_of(command);
        more.extend([flag, value]);
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage(&format!("remote tenants {command} has no flag {flag}")),
            "{command} {flag}"
        );
    }
    // An empty name, which the service never stores, is never sent; any
    // other text is.
    for command in ["create", "update"] {
        let mut more = flags_of(command);
        let at = more.iter().position(|flag| *flag == "--name").unwrap() + 1;
        more[at] = "";
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage("--name has an empty value"),
            "{command}"
        );
        for name in [" ", "=", "a=b", "\u{e9}\u{7f}"] {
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
        for tenant in ["Ten_1", "ten/1", "ten.1"] {
            let mut more = flags_of(command);
            more[1] = tenant;
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage("--tenant is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"),
                "{command} {tenant:?}"
            );
        }
    }
}

// Mutant: a write's waits of another class than the write class's (51 s at
// least).
#[test]
fn a_tenant_write_has_the_write_class_waits() {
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
// `--body` named for them; the writes' help arms dropped.
#[test]
fn the_help_shows_the_tenant_writes() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    let create = format!(
        "skyoauth-operator remote tenants create CONN --name NAME\n      {:<61}(Unix only)",
        "--status enabled|disabled"
    );
    let update = format!(
        "skyoauth-operator remote tenants update CONN --tenant ID --name NAME\n      \
         {:<61}(Unix only)",
        "--status enabled|disabled --expected-revision N"
    );
    let disable = format!(
        "skyoauth-operator remote tenants disable CONN --tenant ID\n      {:<61}(Unix only)",
        "--expected-revision N"
    );
    for text in [
        create.as_str(),
        update.as_str(),
        disable.as_str(),
        "remote tenants create, update and disable write one of the instance's\ntenants over \
         one connection",
        "create sends {\"name\":NAME,\"status\":S} (POST to the\ninstance's tenants)",
        "the tenant's id and secret_namespace are the server's, never sent.",
        "sends {\"name\":NAME,\"status\":S,\"expected_revision\":N} to --tenant\n(PATCH, a full \
         replace of the name and the status)",
        "exactly {\"status\":\"disabled\",\"expected_revision\":N} to --tenant.",
        "--name is UTF-8 and not empty (else exit 2), any other text",
        "a body over 65536\nbytes is exit 3, nothing sent.",
        "So is a create, or an update with\n--status disabled, whose --name the widest update \
         could not carry within\n65536 bytes",
        "An update with --status enabled is held to its own body only, so\nthat the enable of \
         a stored name its body fits is never refused here.",
        "None\nis ever gated, and none takes --acknowledge-widening.",
        "tenant_disabled: an update that changes a\ndisabled tenant's name",
        "a create has no idempotency key, and a name is neither unique nor\nfixed, so neither \
         a tenant of that name nor none is proof; review each\ntenant of that list not known \
         before and get independent confirmation\noutside this command (from the instance's \
         other operators) that no\ntenant was created by this write before running it again.",
        "a resource\nserver, tenant assignment, action, checker, tenant, principal or service\nwrite: \
         applied;",
        "tenant assignment, action, checker, tenant, principal\nor service write)\nis unknown",
        "resource server, tenant assignment, action, checker, tenant, principal\nor service \
         write: the write was not sent",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    assert!(!help.stdout.contains("remote tenants enable"), "{help:?}");
    assert!(!help.stdout.contains("remote tenants delete"), "{help:?}");
    for arguments in [
        vec!["remote", "tenants", "create", "--help"],
        vec!["remote", "tenants", "update", "-h"],
        vec![
            "remote", "tenants", "disable", "--tenant", "ten_1", "--help",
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
                INSTANCE, parsed, remote, remote_command,
                unix::{Files, failed, shared, tls_fixture},
                unread, usage,
            },
        },
        remote::exchange::{
            OTHER_INSTANCE, Reply, Script, Seen, Server, good_server, kept_identity, response,
        },
    };

    // The shared bodies read here: `tenant` (`ten_1`, named `Tenant "A"
    // é`, enabled, revision 1, as a create answers it) and
    // `tenant_disabled` (`ten_1`, named `Tenant B`, disabled, revision 3).

    /// The instance's tenants.
    const TENANTS: &str = "/admin/v1/tenants";

    /// The name of the shared `tenant`.
    const NAME: &str = "Tenant \"A\" \u{e9}";

    fn applied(object: &str) -> String {
        format!(r#"{{"result":"applied","object":{object}}}"#)
    }

    fn error(status: &str, code: &str) -> Vec<u8> {
        response(status, &format!("{{\"error\":\"{code}\"}}"))
    }

    /// The shared tenant as a create answers it.
    fn created() -> Vec<u8> {
        response("201 Created", &applied(&shared("tenant")))
    }

    /// The shared tenant at revision 3, as a write at 2 answers it.
    fn at_3() -> Vec<u8> {
        response("200 OK", &applied(&shared("tenant_disabled")))
    }

    /// One run's command and the flags after CONN.
    struct Write<'a> {
        command: &'a str,
        flags: &'a [&'a str],
    }

    /// A create of [`NAME`], enabled.
    const CREATE: Write<'static> = Write {
        command: "create",
        flags: &["--name", NAME, "--status", "enabled"],
    };

    /// The update of `ten_1` at 2 to `Tenant B`, disabled.
    const UPDATE: Write<'static> = Write {
        command: "update",
        flags: &[
            "--tenant",
            "ten_1",
            "--name",
            "Tenant B",
            "--status",
            "disabled",
            "--expected-revision",
            "2",
        ],
    };

    /// The disable of `ten_1` at 2.
    const DISABLE: Write<'static> = Write {
        command: "disable",
        flags: &["--tenant", "ten_1", "--expected-revision", "2"],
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

    /// The shared `tenant`'s text lines, then `result: applied`.
    const CREATED_TEXT: &str = "id: \"ten_1\"\n\
        name: \"Tenant \\\"A\\\" \\u{e9}\"\n\
        secret_namespace: \"tns-0123456789abcdefghjkmnpqrs\"\n\
        status: \"enabled\"\n\
        created_at: 1790000000123456\n\
        revision: 1\n\
        single_actor_mode: false\n\
        widening_second_approver: true\n\
        result: applied\n";

    // Mutants: a create not a `POST` of the name and status to the
    // instance's tenants, its name not escaped as the service writes JSON;
    // an update not a `PATCH` of `--tenant`, its name, status or revision
    // dropped; a disable not a `PATCH` of the status and the revision
    // alone; the applied tenant printed in another form, `--json` ignored.
    #[test]
    fn each_tenant_write_sends_its_body_and_prints_its_answer() {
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
            &format!("POST {TENANTS} HTTP/1.1\r\n"),
            "{\"name\":\"Tenant \\\"A\\\" \u{e9}\",\"status\":\"enabled\"}",
        );
        let one = format!("{TENANTS}/ten_1");
        for (write, body) in [
            (
                &UPDATE,
                r#"{"name":"Tenant B","status":"disabled","expected_revision":2}"#,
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
            let mut expected: Value = serde_json::from_str(&shared("tenant_disabled")).unwrap();
            expected["result"] = "applied".into();
            assert_eq!(shown, expected, "{printed:?}");
            sent(&seen, &format!("PATCH {one} HTTP/1.1\r\n"), body);
        }
        // An update that enables a disabled tenant, keeping its name.
        let enable = Write {
            flags: &[
                "--tenant",
                "ten_1",
                "--name",
                "Tenant B",
                "--status",
                "enabled",
                "--expected-revision",
                "2",
            ],
            ..UPDATE
        };
        let answer = shared("tenant_disabled").replace(r#""disabled""#, r#""enabled""#);
        let (printed, seen) = run(&enable, response("200 OK", &applied(&answer)));
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(
            printed.stdout.contains("status: \"enabled\"\n"),
            "{printed:?}"
        );
        sent(
            &seen,
            &format!("PATCH {one} HTTP/1.1\r\n"),
            r#"{"name":"Tenant B","status":"enabled","expected_revision":2}"#,
        );
    }

    // Mutants: the body's bound not checked, or checked after the
    // credential files are read, or its failure not exit 3; the guard of a
    // create or a disabling update (the widest update carrying the name)
    // dropped, or applied to an enabling update; a `--name` that is not
    // UTF-8 taken.
    #[test]
    fn a_body_over_its_bound_or_a_name_not_utf8_is_never_sent() {
        fn update<'a>(name: &'a str, status: &'a str) -> Vec<&'a str> {
            vec![
                "--tenant",
                "ten_1",
                "--name",
                name,
                "--status",
                status,
                "--expected-revision",
                "2",
            ]
        }
        // The widest update around a name (`disabled`, at 2^63 - 1) is 71
        // bytes: 65,465 is the longest name a create takes.
        let longest = "a".repeat(65_465);
        let longest = longest.as_str();
        let over = "a".repeat(65_466);
        let over = over.as_str();
        // `{"name":"` and `","status":"enabled","expected_revision":2}` around
        // the name: 52 bytes.
        let huge = "a".repeat(65_536 - 52 + 1);
        let huge = huge.as_str();
        let body = "--name: the body built from the flags is larger than 65536 bytes";
        let enable = "--name: an update that carries this name (the one way to enable a disabled \
                      tenant) could be larger than 65536 bytes, so a tenant of this name could \
                      not be enabled again once disabled";
        for (command, more, refused) in [
            (
                "create",
                vec!["--name", over, "--status", "enabled"],
                enable,
            ),
            (
                "create",
                vec!["--name", over, "--status", "disabled"],
                enable,
            ),
            ("update", update(over, "disabled"), enable),
            ("update", update(huge, "enabled"), body),
        ] {
            // Unread files at an endpoint never reached: the name is
            // refused first.
            let printed = remote(&unread(FAMILY, command, &more), &[over.to_owned()]);
            assert_eq!(
                printed,
                failed(3, &format!("remote tenants {command}: {refused}")),
                "{command} {refused}"
            );
        }
        // Within both bounds the write is built, and so is an enabling
        // update past the guard (an enable of a stored name it fits): the
        // files are read.
        for (command, more) in [
            ("create", vec!["--name", longest, "--status", "enabled"]),
            ("create", vec!["--name", longest, "--status", "disabled"]),
            ("update", update(longest, "disabled")),
            ("update", update(over, "enabled")),
        ] {
            let printed = remote(&unread(FAMILY, command, &more), &[]);
            assert_eq!(printed, parsed(FAMILY, command), "{command}");
        }
        for command in ["create", "update"] {
            let flags = flags_of(command);
            let at = flags.iter().position(|flag| *flag == "--name").unwrap() + 1;
            let mut arguments = unread(FAMILY, command, &flags[..at]);
            arguments.push(OsString::from_vec(b"Tenant \xff".to_vec()));
            arguments.extend(flags[at + 1..].iter().map(OsString::from));
            assert_eq!(
                remote(&arguments, &[]),
                usage("--name is not UTF-8"),
                "{command}"
            );
        }
    }

    /// The reconcile of a 202 to any tenant write.
    const PENDING: &str = "Reconcile first: the service answered this write with a pending \
                           (202) status, which it never does (it applies every tenant write at \
                           once), so its outcome is unknown. Do not run this command again now: \
                           read the instance's tenants with remote tenants list --json (every \
                           page, following next with --after) and the instance's open \
                           operations with remote operations list --json (every page), and get \
                           independent confirmation outside this command (from the instance's \
                           other operators and approvers) of what was applied or queued before \
                           any retry.";

    // Mutants: a 202 to any tenant write, whole or failed after its status
    // line, printed as pending or applied, or given no reconcile, or a
    // checker write's.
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
                            "remote tenants {}: the write was sent, but it was answered with a \
                             pending (202) status, which the service never answers for this \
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
    // checker write's among them); a hint on a refusal that has none (a
    // create's `conflict` or `invalid_request`, `not_found`, `forbidden`, a
    // disable's `tenant_disabled`); a `stale_revision` hint of an update
    // not naming the name and the status, or one of a disable naming them;
    // a hint that takes equal values for proof of which write set them; a
    // refusal taken as exit 5 or 6; another instance written to.
    #[test]
    fn each_refusal_of_a_tenant_write_has_its_exit_and_hint() {
        let update_stale = "if an earlier attempt of this write may have committed, read the \
                            tenant with remote tenants get --json (the same --tenant) and \
                            compare its revision with --expected-revision, its name with --name \
                            and its status with --status, each as a JSON value, before writing \
                            again: equal values show what the tenant holds now, not which write \
                            set them";
        let disable_stale = "if an earlier attempt of this write may have committed, read the \
                             tenant with remote tenants get (the same --tenant) and compare its \
                             revision with --expected-revision and its status with disabled \
                             before writing again: a disabled tenant shows its state now, not \
                             which write disabled it";
        let disabled = "the tenant is disabled, and a disabled tenant takes only a write that \
                        keeps its name (a disable, or an update naming its stored name, which \
                        may enable it): read it with remote tenants get --json (the same \
                        --tenant) and compare its name with --name as a JSON value";
        for (write, (status, code), hint) in [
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
            (&UPDATE, ("409 Conflict", "tenant_disabled"), Some(disabled)),
            (&DISABLE, ("409 Conflict", "tenant_disabled"), None),
            (&CREATE, ("409 Conflict", "conflict"), None),
            (&CREATE, ("400 Bad Request", "invalid_request"), None),
            (&UPDATE, ("400 Bad Request", "invalid_request"), None),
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
                        "remote tenants {}: refused by the server: {code}{line}",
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
                "remote tenants create: the server's instance_id is not --instance-id: this \
                 endpoint is not the expected installation, or --instance-id is wrong"
            )
        );
        assert_eq!(seen.requests.len(), 1);
    }

    /// The start of every reconcile after a revision-checked write's lost
    /// answer, up to what it compares.
    const BY_REVISION: &str = "Then read the tenant with remote tenants get";

    // Mutants: an unknown outcome without the read that reconciles it, or
    // with another write's (a checker's among them); a create's reconcile
    // not over every page with --after, or taking a tenant of that name,
    // or none, as proof; an update's or a disable's without the case of a
    // stored revision below --expected-revision (written afresh, never
    // simply run again); an update's not comparing the name and the status
    // as JSON values; the settle wait dropped; a widening clause added; an
    // answer of another tenant or state taken.
    #[test]
    fn each_unknown_outcome_has_its_reconcile() {
        let server_error = || error("500 Internal Server Error", "server_error");
        let settle = "\nReconcile first: wait until the request has settled, at least the \
                      write's request deadline (50 s at";
        let create_end = "Then read the instance's tenants with remote tenants list --json, \
                          every page (run it again with --after set to each page's next until \
                          next is null). A create has no idempotency key, and a tenant's name \
                          is neither unique (another tenant may hold the same) nor fixed (an \
                          update can change it), so neither a tenant whose name equals --name \
                          as a JSON string nor none is proof of what this create did: review \
                          each tenant of that list not known before (its id, name, status and \
                          created_at, against when this command ran), and get independent \
                          confirmation outside this command (from the instance's other \
                          operators) that no tenant was created by this write before running \
                          it again. A create is never gated: no pending operation is from it.\n";
        let below = "below it, --expected-revision was too high, so the {} was not applied \
                     (the service refuses it, stale_revision), but do not simply run it again: \
                     check that --tenant is the tenant intended, review its current state and \
                     write afresh at its actual revision";
        for (write, parts) in [
            (&CREATE, vec![create_end.to_owned()]),
            (
                &UPDATE,
                vec![
                    format!("{BY_REVISION} --json (the same --tenant): its revision still"),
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
                    format!("{BY_REVISION} (the same --tenant): its revision still"),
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
                    .starts_with(&format!("skyoauth-operator: remote tenants {command}: ")),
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
            for value in ["ten_1", "Tenant"] {
                assert!(!printed.stderr.contains(value), "{value}: {printed:?}");
            }
        }
        let first = shared("tenant");
        let last = shared("tenant_disabled");
        for (write, answer) in [
            (&CREATE, response("200 OK", &applied(&first))),
            (
                &CREATE,
                response(
                    "201 Created",
                    &applied(&first.replace(r#""enabled""#, r#""disabled""#)),
                ),
            ),
            (
                &CREATE,
                response(
                    "201 Created",
                    &applied(&first.replace("Tenant \\\"A\\\"", "Tenant A")),
                ),
            ),
            (
                &CREATE,
                response(
                    "201 Created",
                    &applied(&first.replace(r#""revision":1"#, r#""revision":2"#)),
                ),
            ),
            (&UPDATE, response("201 Created", &applied(&last))),
            (
                &UPDATE,
                response("200 OK", &applied(&last.replace("Tenant B", "Tenant C"))),
            ),
            (
                &UPDATE,
                response(
                    "200 OK",
                    &applied(&last.replace(r#""revision":3"#, r#""revision":4"#)),
                ),
            ),
            (
                &UPDATE,
                response(
                    "200 OK",
                    &applied(&last.replace(r#""disabled""#, r#""enabled""#)),
                ),
            ),
            (
                &DISABLE,
                response(
                    "200 OK",
                    &applied(&last.replace(r#""disabled""#, r#""enabled""#)),
                ),
            ),
            (
                &DISABLE,
                response("200 OK", &applied(&last.replace("ten_1", "ten_2"))),
            ),
        ] {
            let (printed, _) = run(write, answer);
            assert_eq!(printed.code, 5, "{}: {printed:?}", write.command);
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote tenants {}: the write was sent, but its \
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
                    "skyoauth-operator: remote tenants {}: the write was sent, but the \
                     connection ended before its response was complete\nReconcile first: wait",
                    write.command
                )),
                "{printed:?}"
            );
            assert!(!printed.stderr.contains("correct --name"), "{printed:?}");
        }
    }

    /// The line after an answered tenant write's output that cannot be
    /// written.
    const ANSWERED: &str = "the server answered the tenant write, but its output cannot be \
                            written: read the tenants (remote tenants list or get) before \
                            writing again\n";

    /// The line after an applied create's output that cannot be written.
    const CREATED: &str = "the tenant create applied, but its output cannot be written: do not \
                           run it again (a tenant's name is not unique, so a repeat makes a \
                           second tenant); find the new tenant's id with remote tenants list \
                           --json\n";

    // Mutants: a tenant write the server answered whose output cannot be
    // written not exit 3, or without the line that says what to read (or
    // with a checker write's); an applied create's line not saying it
    // applied and must not be run again, or an update's or a disable's
    // saying so.
    #[test]
    fn a_tenant_write_whose_output_is_read_only_is_exit_3() {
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
