//! The trust keyset writes (IR-052: `remote keysets create` and `update`),
//! run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read: the
//! files named do not exist, and a run would be exit 3), each write's own
//! flags (`--tenant`, `--name` and `--status` for a create, with
//! `--keyset` and `--expected-revision` for an update, no `--body`, the
//! switch `--acknowledge-widening` on both), `--name` one the column stores
//! (1 to 2048 bytes, no space and no control character; never echoed),
//! `--status` exactly `enabled` or `disabled`, a stored
//! `--expected-revision`, the write class's shortest waits, and the help.
//! Unix: a `--name` that is not UTF-8 (exit 2) before any file is read;
//! against `exchange`'s in-process TLS server, each write's exact request,
//! the applied keyset and `result: applied` (`--json` too), the pending
//! operation with `result: pending, not applied` first (`--json` too); each
//! contradiction of the service exit 5 with its reconcile; each refusal's
//! hint; each unknown outcome's reconcile; an answer of another keyset or
//! state exit 5; exit 3 when the output cannot be written, its line never
//! saying the write may be run again. Every run is checked as
//! `super::remote::remote` checks one: the endpoint and a path never
//! printed.

use super::remote::{parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "keysets";

/// Each write, with the flags that make it parse.
const WRITES: [(&str, &[&str]); 2] = [
    (
        "create",
        &[
            "--tenant",
            "ten_a",
            "--name",
            "partner-keys",
            "--status",
            "enabled",
        ],
    ),
    (
        "update",
        &[
            "--tenant",
            "ten_a",
            "--keyset",
            "kset_2",
            "--name",
            "legacy",
            "--status",
            "disabled",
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
const NAME_REFUSED: &str =
    "--name is refused: not 1 to 2048 bytes with no space and no control character";

// Mutants: a required flag of a write made optional (`--tenant`, `--name`
// or `--status` of either, `--keyset` or `--expected-revision` of an
// update); a flag of another write taken (`--keyset` or
// `--expected-revision` by a create); `--body`, `--after`, `--version` or
// `--source` taken by either; the switch refused, taking a value or given
// twice; `ExpectedRevision::parse` not called, or 0 taken; `--tenant` or
// `--keyset` not checked as a path value; a `--status` other than
// `enabled` or `disabled` taken; a `--name` the column never stores (over
// 2048 bytes, a space, a control character, C1 ones among them) taken, or
// echoed in its refusal; one it stores refused.
#[test]
fn a_keyset_write_takes_its_own_flags() {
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
        let mut more = flags.to_vec();
        more.push("--acknowledge-widening");
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            parsed(FAMILY, command),
            "{command}"
        );
        more.push("--acknowledge-widening");
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage("--acknowledge-widening is given more than once"),
            "{command}"
        );
        let mut valued = flags.to_vec();
        valued.extend(["--acknowledge-widening", "true"]);
        assert_eq!(
            remote(&unread(FAMILY, command, &valued), &[]),
            usage(&format!(
                "argument {} is not a flag of remote keysets {command}",
                valued.len() + 13
            )),
            "{command}"
        );
        let mut joined = flags.to_vec();
        joined.push("--acknowledge-widening=true");
        assert_eq!(
            remote(&unread(FAMILY, command, &joined), &[]),
            usage(&format!(
                "argument {} is not a flag of remote keysets {command}",
                joined.len() + 13
            )),
            "{command}"
        );
        for (other, value) in [
            ("--body", "no-such-file"),
            ("--after", "kset_0"),
            ("--version", "tkv_1"),
            ("--source", "tsrc_1"),
        ] {
            let mut more = flags.to_vec();
            more.extend([other, value]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!("remote keysets {command} has no flag {other}")),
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
    for (flag, value) in [("--keyset", "kset_1"), ("--expected-revision", "7")] {
        let mut more = flags_of("create");
        more.extend([flag, value]);
        assert_eq!(
            remote(&unread(FAMILY, "create", &more), &[]),
            usage(&format!("remote keysets create has no flag {flag}")),
            "{flag}"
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
            "leak marker",
            " leakmarker",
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
        for name in [
            "=",
            "a=b",
            "\u{e9}",
            // Not a space under the "C" collation of the column's check.
            "\u{e9}\u{a0}",
            "\"\\",
            "partner-\"keys\"",
            longest.as_str(),
        ] {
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
    for revision in ["-1", "07", "+7", "9223372036854775808", "x"] {
        let mut more = flags_of("update");
        let at = more.len() - 1;
        more[at] = revision;
        let run = remote(&unread(FAMILY, "update", &more), &[]);
        assert_eq!(run.code, 2, "{revision}: {run:?}");
        assert!(
            run.stderr
                .starts_with("skyoauth-operator: --expected-revision is refused: "),
            "{revision}: {run:?}"
        );
    }
    let mut more = flags_of("update");
    let at = more.len() - 1;
    more[at] = "0";
    assert_eq!(
        remote(&unread(FAMILY, "update", &more), &[]),
        usage(
            "--expected-revision must be at least 1 for an update, enable or disable: a stored \
             object starts at revision 1"
        )
    );
    more[at] = "1";
    assert_eq!(
        remote(&unread(FAMILY, "update", &more), &[]),
        parsed(FAMILY, "update")
    );
}

// Mutant: a write's waits of another class than the write class's (51 s at
// least).
#[test]
fn a_keyset_write_has_the_write_class_waits() {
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
// `--body` named for them, or a disable or an enable; the exit codes'
// lines without the keyset writes; the writes' help arms dropped.
#[test]
fn the_help_shows_the_keyset_writes() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    let create = format!(
        "skyoauth-operator remote keysets create CONN --tenant ID\n      --name NAME --status \
         enabled|disabled\n      {:<61}(Unix only)",
        "[--acknowledge-widening]"
    );
    let update = format!(
        "skyoauth-operator remote keysets update CONN --tenant ID\n      --keyset ID --name NAME \
         --status enabled|disabled\n      {:<61}(Unix only)",
        "--expected-revision N [--acknowledge-widening]"
    );
    for text in [
        create.as_str(),
        update.as_str(),
        "remote keysets create and update write a trust keyset of --tenant, the\nparent of its \
         versions, over one connection",
        "create sends {\"name\":NAME,\"status\":S}\n(POST to the --tenant's keysets)",
        "the keyset's id is the server's, never sent.",
        "{\"name\":NAME,\"status\":S,\"expected_revision\":N} to --keyset of\n--tenant (PATCH, a \
         full replace of the name and the status: the service\nhas no short disable or enable \
         of a keyset).",
        "--name is 1 to 2048\nbytes of UTF-8 with no space and no control character, as the \
         service\nstores a keyset's name (else exit 2, before any connection)",
        "Every create, enabled or disabled, and\nevery update of a disabled keyset to status \
         enabled (a re-enable, its\nname changed or not) widens access",
        "(trust_keyset_create or trust_keyset_enable)",
        "conflict: another keyset of the\ntenant holds the name;",
        "so do not run\nit again, but none is inconclusive (an update can have given an \
         applied\ncreate's keyset another name since, and a repeat then makes a second\nkeyset), \
         so a create is run again only with independent confirmation\noutside this command \
         that it neither applied nor queued.",
        "grant write: the same; a trust keyset write: the same; a resource",
        "a remote decision, a remote trust source, trust keyset, keyset version,",
        "decision was not sent; a remote trust source, trust keyset, keyset\nversion,",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for absent in [
        "remote keysets disable",
        "remote keysets enable",
        "remote keysets delete",
        "remote keysets create CONN --body",
    ] {
        assert!(!help.stdout.contains(absent), "{absent}: {help:?}");
    }
    for arguments in [
        vec!["remote", "keysets", "create", "--help"],
        vec!["remote", "keysets", "update", "-h"],
        vec!["remote", "keysets", "update", "--tenant", "ten_a", "--help"],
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

    // The shared bodies read here: `keyset` (`kset_1` of `ten_a`, named
    // `partner-"keys"-é`, enabled, revision 1, as a create answers it),
    // `keyset_disabled` (`kset_2` of `ten_a`, `legacy`, disabled, revision
    // 3), `operation_keyset_create` (the pending create of `keyset`) and
    // `operation_keyset_enable` (the pending re-enable of `kset_2` at 3 as
    // `legacy-2`).

    /// The tenant `ten_a`'s keysets.
    const KEYSETS: &str = "/admin/v1/tenants/ten_a/keysets";

    /// The name of the shared `keyset`.
    const NAME: &str = "partner-\"keys\"-\u{e9}";

    fn applied(object: &str) -> String {
        format!(r#"{{"result":"applied","object":{object}}}"#)
    }

    fn pending(operation: &str) -> String {
        format!(r#"{{"result":"pending","operation":{operation}}}"#)
    }

    fn error(status: &str, code: &str) -> Vec<u8> {
        response(status, &format!("{{\"error\":\"{code}\"}}"))
    }

    /// The shared keyset as a create answers it.
    fn created() -> Vec<u8> {
        response("201 Created", &applied(&shared("keyset")))
    }

    /// The shared keyset `kset_2` at revision 3, as an update at 2 to
    /// `legacy`, disabled, answers it.
    fn at_3() -> Vec<u8> {
        response("200 OK", &applied(&shared("keyset_disabled")))
    }

    /// The shared pending create.
    fn queued_create() -> Vec<u8> {
        response("202 Accepted", &pending(&shared("operation_keyset_create")))
    }

    /// The shared pending re-enable.
    fn queued_enable() -> Vec<u8> {
        response("202 Accepted", &pending(&shared("operation_keyset_enable")))
    }

    /// One run's command and the flags after CONN.
    struct Write<'a> {
        command: &'a str,
        flags: &'a [&'a str],
    }

    /// An acknowledged create of [`NAME`] in `ten_a`, enabled.
    const CREATE: Write<'static> = Write {
        command: "create",
        flags: &[
            "--tenant",
            "ten_a",
            "--name",
            NAME,
            "--status",
            "enabled",
            "--acknowledge-widening",
        ],
    };

    /// [`CREATE`] without the flag.
    const CREATE_UNACKNOWLEDGED: Write<'static> = Write {
        command: "create",
        flags: &["--tenant", "ten_a", "--name", NAME, "--status", "enabled"],
    };

    /// The update of `kset_2` of `ten_a` at 2 to `legacy`, disabled.
    const DISABLE: Write<'static> = Write {
        command: "update",
        flags: &[
            "--tenant",
            "ten_a",
            "--keyset",
            "kset_2",
            "--name",
            "legacy",
            "--status",
            "disabled",
            "--expected-revision",
            "2",
        ],
    };

    /// [`DISABLE`] with `--acknowledge-widening`.
    const DISABLE_ACKNOWLEDGED: Write<'static> = Write {
        command: "update",
        flags: &[
            "--tenant",
            "ten_a",
            "--keyset",
            "kset_2",
            "--name",
            "legacy",
            "--status",
            "disabled",
            "--expected-revision",
            "2",
            "--acknowledge-widening",
        ],
    };

    /// The acknowledged update of `kset_2` of `ten_a` at 3 to `legacy-2`,
    /// enabled: the shared pending re-enable's.
    const ENABLE: Write<'static> = Write {
        command: "update",
        flags: &[
            "--tenant",
            "ten_a",
            "--keyset",
            "kset_2",
            "--name",
            "legacy-2",
            "--status",
            "enabled",
            "--expected-revision",
            "3",
            "--acknowledge-widening",
        ],
    };

    /// [`ENABLE`] without the flag.
    const ENABLE_UNACKNOWLEDGED: Write<'static> = Write {
        command: "update",
        flags: &[
            "--tenant",
            "ten_a",
            "--keyset",
            "kset_2",
            "--name",
            "legacy-2",
            "--status",
            "enabled",
            "--expected-revision",
            "3",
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

    /// The shared `keyset`'s text lines, then `result: applied`.
    const CREATED_TEXT: &str = "id: \"kset_1\"\n\
        tenant_id: \"ten_a\"\n\
        name: \"partner-\\\"keys\\\"-\\u{e9}\"\n\
        status: \"enabled\"\n\
        revision: 1\n\
        result: applied\n";

    /// The pending output of the shared operation `name`: its id, digest
    /// and expected revision.
    fn pending_lines(name: &str) -> String {
        let operation: Value = serde_json::from_str(&shared(name)).unwrap();
        format!(
            "result: pending, not applied: needs a distinct security_admin's approval\n\
             operation_id: {}\nrequest_digest: {}\nexpected_revision: {}\n\
             expires_at: 1790086400123456\n",
            operation["id"], operation["request_digest"], operation["expected_revision"]
        )
    }

    // Mutants: a create not a `POST` of the name and status to the
    // tenant's keysets, its name not escaped as the service writes JSON,
    // the flag's member not appended; an update not a `PATCH` of `--keyset`
    // of `--tenant`, its name, status or revision dropped; the applied
    // keyset printed in another form, `--json` ignored; a pending answer
    // printed as applied, its result line not first, a member of the four
    // missing or another printed.
    #[test]
    fn each_keyset_write_sends_its_body_and_prints_its_answer() {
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
            &format!("POST {KEYSETS} HTTP/1.1\r\n"),
            "{\"name\":\"partner-\\\"keys\\\"-\u{e9}\",\"status\":\"enabled\",\
             \"acknowledge_widening\":true}",
        );
        let one = format!("{KEYSETS}/kset_2");
        let flags: Vec<&str> = DISABLE.flags.iter().copied().chain(["--json"]).collect();
        let json = Write {
            command: "update",
            flags: &flags,
        };
        let (printed, seen) = run(&json, at_3());
        assert_eq!(printed.code, 0, "{printed:?}");
        let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
        let mut expected: Value = serde_json::from_str(&shared("keyset_disabled")).unwrap();
        expected["result"] = "applied".into();
        assert_eq!(shown, expected, "{printed:?}");
        sent(
            &seen,
            &format!("PATCH {one} HTTP/1.1\r\n"),
            r#"{"name":"legacy","status":"disabled","expected_revision":2}"#,
        );

        // The pending re-enable and the pending create.
        let (printed, seen) = run(&ENABLE, queued_enable());
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: pending_lines("operation_keyset_enable"),
                stderr: String::new(),
            }
        );
        assert!(printed.stdout.contains("expected_revision: 3\n"));
        sent(
            &seen,
            &format!("PATCH {one} HTTP/1.1\r\n"),
            r#"{"name":"legacy-2","status":"enabled","expected_revision":3,"acknowledge_widening":true}"#,
        );
        let flags: Vec<&str> = ENABLE.flags.iter().copied().chain(["--json"]).collect();
        let json = Write {
            command: "update",
            flags: &flags,
        };
        let (printed, _) = run(&json, queued_enable());
        let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
        assert_eq!(shown["operation_id"], "op_keyset_2");
        assert_eq!(shown["expected_revision"], 3);
        assert_eq!(shown["result"], "pending");
        let (printed, _) = run(&CREATE, queued_create());
        let lines = pending_lines("operation_keyset_create");
        assert_eq!(printed.stdout, lines, "{printed:?}");
        assert!(lines.contains("expected_revision: 0\n"));
        assert!(!lines.contains("result: applied") && !lines.contains("created"));

        // An update that enables an enabled keyset, sent without the flag,
        // applied at once.
        let enabled = shared("keyset_disabled")
            .replace(r#""name":"legacy""#, r#""name":"legacy-2""#)
            .replace(r#""disabled""#, r#""enabled""#)
            .replace(r#""revision":3"#, r#""revision":4"#);
        let (printed, seen) = run(
            &ENABLE_UNACKNOWLEDGED,
            response("200 OK", &applied(&enabled)),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(
            printed
                .stdout
                .ends_with("status: \"enabled\"\nrevision: 4\nresult: applied\n"),
            "{printed:?}"
        );
        sent(
            &seen,
            &format!("PATCH {one} HTTP/1.1\r\n"),
            r#"{"name":"legacy-2","status":"enabled","expected_revision":3}"#,
        );
    }

    // Mutant: a `--name` that is not UTF-8 taken, or refused after the
    // credential files are read.
    #[test]
    fn a_name_not_utf8_is_never_sent() {
        for command in ["create", "update"] {
            let flags = flags_of(command);
            let at = flags.iter().position(|flag| *flag == "--name").unwrap() + 1;
            let mut arguments = unread(FAMILY, command, &flags[..at]);
            arguments.push(OsString::from_vec(b"partner-\xff".to_vec()));
            arguments.extend(flags[at + 1..].iter().map(OsString::from));
            assert_eq!(
                remote(&arguments, &[]),
                usage("--name is not UTF-8"),
                "{command}"
            );
        }
    }

    /// The reads and the confirmation of a contradicted write's reconcile.
    fn reconciled(why: &str, read: &str) -> String {
        format!(
            "Reconcile first: the service answered {why}, so its outcome is unknown. Do not run \
             this command again now: read {read} and the tenant's open operations with remote \
             operations list --tenant --json (every page), and get independent confirmation \
             outside this command (from the tenant's other operators and approvers) of what was \
             applied or queued before any retry.\n"
        )
    }

    // Mutants: a 2xx (success) status to a create sent without
    // `--acknowledge-widening`, the 202 to an update to `disabled` or to an
    // update to `enabled` sent without the flag, whole or failed after its
    // status line, printed as applied or pending, or given another
    // failure's reconcile (the lost answer's, which says nothing was created
    // or that nothing is pending from it); a 200 to an unacknowledged
    // update taken for one.
    #[test]
    fn a_status_the_service_never_answers_is_exit_5() {
        let list = "the tenant's keysets with remote keysets list --json (the same --tenant, every \
                    page, following next with --after)";
        let get = "the keyset with remote keysets get --json (the same --tenant and --keyset)";
        let unacknowledged_create = format!(
            "skyoauth-operator: remote keysets create: the write was sent, but it was answered \
             with a 2xx (success) status without --acknowledge-widening, which the service \
             never does\n{}",
            reconciled(
                "this create, sent without --acknowledge-widening, with a 2xx (success) status, \
                 which it never does (it refuses every unacknowledged trust keyset create)",
                list
            )
        );
        let unacknowledged = format!(
            "skyoauth-operator: remote keysets update: the write was sent, but it was answered \
             with a pending (202) status without --acknowledge-widening, which the service \
             never does for this write\n{}",
            reconciled(
                "this update, sent without --acknowledge-widening, with a pending (202) status, \
                 which it never does (it refuses an unacknowledged re-enable and applies every \
                 other update at once)",
                get
            )
        );
        let disabled = format!(
            "skyoauth-operator: remote keysets update: the write was sent, but it was answered \
             with a pending (202) status, which the service never answers for this write\n{}",
            reconciled(
                "this update to the status disabled with a pending (202) status, which it never \
                 does (it applies at once every update that does not enable a disabled keyset)",
                get
            )
        );
        let cut = |answer: Vec<u8>, at: usize| answer[..at].to_vec();
        let flagged: Vec<&str> = DISABLE
            .flags
            .iter()
            .copied()
            .chain(["--acknowledge-widening"])
            .collect();
        let disable_flagged = Write {
            command: "update",
            flags: &flagged,
        };
        for (write, answer, stderr) in [
            (&CREATE_UNACKNOWLEDGED, created(), &unacknowledged_create),
            (
                &CREATE_UNACKNOWLEDGED,
                queued_create(),
                &unacknowledged_create,
            ),
            (
                &CREATE_UNACKNOWLEDGED,
                response("200 OK", &applied(&shared("keyset"))),
                &unacknowledged_create,
            ),
            (
                &CREATE_UNACKNOWLEDGED,
                cut(created(), 60),
                &unacknowledged_create,
            ),
            (&ENABLE_UNACKNOWLEDGED, queued_enable(), &unacknowledged),
            (
                &ENABLE_UNACKNOWLEDGED,
                cut(queued_enable(), 12),
                &unacknowledged,
            ),
            (&DISABLE, queued_enable(), &disabled),
            (&DISABLE, cut(queued_enable(), 12), &disabled),
            (&disable_flagged, queued_enable(), &disabled),
        ] {
            let (printed, seen) = run(write, answer);
            assert_eq!(
                printed,
                Run {
                    code: 5,
                    stdout: String::new(),
                    stderr: stderr.clone(),
                },
                "{:?}",
                write.flags
            );
            assert_eq!(seen.requests.len(), 2);
        }
        // A status cut at `20` may be the service's 200: the lost answer's
        // reconcile.
        let (printed, _) = run(&ENABLE_UNACKNOWLEDGED, cut(queued_enable(), 11));
        assert_eq!(printed.code, 5, "{printed:?}");
        assert!(
            printed
                .stderr
                .contains("so no pending operation is from this command"),
            "{printed:?}"
        );
        assert!(!printed.stderr.contains("pending (202)"), "{printed:?}");
    }

    // Mutants: a refusal printed without its hint, or with another's; a
    // hint on a refusal that has none (an `invalid_request`, `not_found`,
    // `forbidden`, a create's `stale_revision`); the widening hint given to
    // a write sent with the flag; a `stale_revision` hint of an update not
    // naming the name and the status; a create's `conflict` hint taking the
    // keyset holding the name for proof of which write made it; a refusal
    // taken as exit 5 or 6; another instance written to.
    #[test]
    fn each_refusal_of_a_keyset_write_has_its_exit_and_hint() {
        let widening = "this write widens access (a create, or an update that enables a disabled \
                        keyset): review it, then repeat with --acknowledge-widening";
        let create_conflict = "a keyset of this name exists in the tenant already, enabled or not \
                               (a name is unique among a tenant's keysets); if an earlier create \
                               may have committed, look for it in remote keysets list --json \
                               (the same --tenant, every page), comparing each name with --name \
                               as a JSON string: the keyset holding the name now does not show \
                               which write created it";
        let update_conflict = "another keyset of the tenant holds this name, enabled or not: \
                               find it in remote keysets list --json (the same --tenant, every \
                               page), comparing each name with --name as a JSON string, before \
                               choosing another --name";
        let update_stale = "if an earlier attempt of this write may have committed, read the \
                            keyset with remote keysets get --json (the same --tenant and \
                            --keyset) and compare its revision with --expected-revision, its \
                            name with --name and its status with --status, each as a JSON \
                            value, before writing again: equal values show what the keyset holds \
                            now, not which write set them";
        let create_disabled = "the tenant is disabled, and a disabled tenant takes no new \
                               keyset: read it with remote tenants get (the same --tenant)";
        let update_disabled = "the tenant is disabled, and in a disabled tenant a keyset takes \
                               only an update that keeps its name with --status disabled: read \
                               the keyset with remote keysets get --json (the same --tenant and \
                               --keyset) and compare its name with --name as a JSON value";
        let widening_refused = ("422 Unprocessable Entity", "widening_not_acknowledged");
        for (write, (status, code), hint) in [
            (&CREATE_UNACKNOWLEDGED, widening_refused, Some(widening)),
            (&ENABLE_UNACKNOWLEDGED, widening_refused, Some(widening)),
            (&CREATE, widening_refused, None),
            (&ENABLE, widening_refused, None),
            (&CREATE, ("409 Conflict", "conflict"), Some(create_conflict)),
            (&ENABLE, ("409 Conflict", "conflict"), Some(update_conflict)),
            (
                &DISABLE,
                ("409 Conflict", "conflict"),
                Some(update_conflict),
            ),
            (
                &DISABLE,
                ("409 Conflict", "stale_revision"),
                Some(update_stale),
            ),
            (&CREATE, ("409 Conflict", "stale_revision"), None),
            (
                &CREATE,
                ("409 Conflict", "tenant_disabled"),
                Some(create_disabled),
            ),
            (
                &ENABLE,
                ("409 Conflict", "tenant_disabled"),
                Some(update_disabled),
            ),
            (&CREATE, ("400 Bad Request", "invalid_request"), None),
            (&DISABLE, ("400 Bad Request", "invalid_request"), None),
            (&CREATE, ("404 Not Found", "not_found"), None),
            (&DISABLE, ("404 Not Found", "not_found"), None),
            (&ENABLE, ("403 Forbidden", "forbidden"), None),
        ] {
            let (printed, seen) = run(write, error(status, code));
            let line = hint.map_or_else(String::new, |hint| format!("\n{hint}"));
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!(
                        "remote keysets {}: refused by the server: {code}{line}",
                        write.command
                    )
                ),
                "{:?} {code}",
                write.flags
            );
            assert_eq!(seen.requests.len(), 2);
        }
        let (printed, seen) = run_at(&CREATE, OTHER_INSTANCE, created());
        assert_eq!(
            printed,
            failed(
                1,
                "remote keysets create: the server's instance_id is not --instance-id: this \
                 endpoint is not the expected installation, or --instance-id is wrong"
            )
        );
        assert_eq!(seen.requests.len(), 1);
    }

    /// The start of every reconcile after a lost answer.
    const SETTLE: &str = "\nReconcile first: wait until the request has settled, at least the \
                          write's request deadline (50 s at the listener's default bounds, \
                          longer where they are raised) plus --idle-wait after this command \
                          ended. That wait is a minimum, not proof: a COMMIT the database \
                          already received can still complete after the deadline, so repeat \
                          the reads below after a further wait, and run this command again only \
                          if both rounds agree. Then ";

    // Mutants: an unknown outcome without the reads that reconcile it, or
    // with another write's; a create without the flag told to search for
    // what the service never wrote; an acknowledged create's reconcile not
    // over the open operations and every page of the keysets, taking a
    // keyset of that name for proof of this create or none for proof of
    // nothing, or without the independent confirmation; an update's without
    // the case of a stored revision below --expected-revision (written
    // afresh, never simply run again), or not comparing the name and the
    // status as JSON values; an acknowledged write's last clause (neither
    // applied nor queued, else do not run it again) dropped, or given to a
    // write without the flag; the settle wait dropped; an answer of another
    // keyset or state taken; a cut-off given another reconcile than the
    // settle wait and the read.
    #[test]
    fn each_unknown_outcome_has_its_reconcile() {
        let server_error = || error("500 Internal Server Error", "server_error");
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
        let below = "below it, --expected-revision was too high, so the update was not applied \
                     (the service refuses it at that revision), but do not simply run it again: \
                     check that --tenant and --keyset name the keyset intended, review its \
                     current state and write afresh at its actual revision";
        let past = "past it, compare its name with --name and its status with --status, each as \
                    a JSON value: both equal, it holds what was sent (this write or another \
                    committed it): do not run it again; either differing, another write \
                    intervened: review before writing";
        for (write, parts) in [
            (
                &CREATE_UNACKNOWLEDGED,
                vec![
                    "\nWithout --acknowledge-widening the service refuses every trust keyset \
                     create before it writes anything, so nothing was created by this command \
                     and no operation is pending from it. If the create is intended, review it, \
                     then run it with --acknowledge-widening.\n"
                        .to_owned(),
                ],
            ),
            (
                &CREATE,
                vec![
                    format!(
                        "{SETTLE}{listed}a pending trust_keyset_create whose plan holds --name \
                         and --status is an equivalent proposal"
                    ),
                    "(the plan adds keyset_id and requester_credential_id). Then read the \
                     tenant's keysets with remote keysets list --json (the same --tenant), every \
                     page (run it again with --after set to each page's next until next is \
                     null): a keyset whose name equals --name as a JSON string means the name is \
                     held"
                        .to_owned(),
                    "None is inconclusive".to_owned(),
                    "get independent confirmation outside this command (from the tenant's other \
                     operators and approvers) that no keyset was created and no operation queued \
                     by this write."
                        .to_owned(),
                    unqueued("a pending create leaves no keyset"),
                ],
            ),
            (
                &DISABLE,
                vec![format!(
                    "{SETTLE}read the keyset with remote keysets get --json (the same \
                         --tenant and --keyset). Without --acknowledge-widening the service \
                         refuses a re-enable and applies every other update at once, leaving \
                         none pending, so no pending operation is from this command. Its \
                         revision still --expected-revision means the update was not applied \
                         and may be run again; {below}; {past}. A repeat of an applied update is \
                         refused (stale_revision), so this read is enough.\n"
                )],
            ),
            (
                &DISABLE_ACKNOWLEDGED,
                vec![format!(
                    "{SETTLE}read the keyset with remote keysets get --json (the same \
                         --tenant and --keyset). The service applies an update with --status \
                         disabled at once and never queues it, so no pending operation is from \
                         this command. Its revision still --expected-revision means the update \
                         was not applied and may be run again; {below}; {past}. A repeat of an \
                         applied update is refused (stale_revision), so this read is enough.\n"
                )],
            ),
            (
                &ENABLE,
                vec![
                    format!(
                        "{SETTLE}{listed}a pending trust_keyset_enable whose expected_revision \
                         is --expected-revision and whose plan holds --keyset (as keyset_id) and \
                         --name is an equivalent proposal"
                    ),
                    "(the plan adds prior_name and requester_credential_id; only an update to \
                     enabled of a disabled keyset is ever pending)"
                        .to_owned(),
                    format!(
                        "its revision still --expected-revision with no equivalent proposal \
                         means the update had not applied when read; {below}; {past} (perhaps \
                         another operator's equivalent proposal approved)."
                    ),
                    unqueued("a pending enable leaves the revision unchanged"),
                ],
            ),
        ] {
            let (printed, seen) = run(write, server_error());
            assert_eq!(seen.requests.len(), 2);
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote keysets {}: ",
                    write.command
                )),
                "{printed:?}"
            );
            assert!(printed.stderr.ends_with(".\n"), "{printed:?}");
            for part in &parts {
                assert!(
                    printed.stderr.contains(part.as_str()),
                    "{part}: {printed:?}"
                );
            }
            // Only an acknowledged create or enable can have been queued.
            let can_queue = write.flags.contains(&"--acknowledge-widening")
                && (write.command == "create" || write.flags.contains(&"enabled"));
            assert_eq!(
                printed
                    .stderr
                    .contains("that it neither applied nor queued the write"),
                can_queue,
                "{printed:?}"
            );
            if !can_queue {
                for advice in ["cancel", "rely on", "trust_keyset_enable"] {
                    assert!(!printed.stderr.contains(advice), "{advice}: {printed:?}");
                }
            }
            for value in ["ten_a", "kset_2", "legacy", "partner"] {
                assert!(!printed.stderr.contains(value), "{value}: {printed:?}");
            }
        }
        // A cut-off keeps the settle wait and the read.
        for write in [&CREATE, &DISABLE, &DISABLE_ACKNOWLEDGED, &ENABLE] {
            let (printed, seen) = run(write, Vec::new());
            assert_eq!(seen.requests.len(), 2);
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote keysets {}: the write was sent, but the \
                     connection ended before its response was complete\nReconcile first: wait",
                    write.command
                )),
                "{printed:?}"
            );
            assert!(!printed.stderr.contains("correct --name"), "{printed:?}");
            if write.flags.contains(&"disabled") {
                assert!(!printed.stderr.contains("pending trust_"), "{printed:?}");
            }
        }
        // An answer of another keyset or state.
        let first = shared("keyset");
        let last = shared("keyset_disabled");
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
                    &first.replace("partner-\\\"keys\\\"", "partner"),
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
                answered("201 Created", &first.replace("ten_a", "ten_b")),
            ),
            (&DISABLE, answered("201 Created", &last)),
            (
                &DISABLE,
                answered("200 OK", &last.replace("legacy", "legacy-3")),
            ),
            (
                &DISABLE,
                answered(
                    "200 OK",
                    &last.replace(r#""revision":3"#, r#""revision":4"#),
                ),
            ),
            (
                &DISABLE,
                answered("200 OK", &last.replace(r#""disabled""#, r#""enabled""#)),
            ),
            (
                &DISABLE,
                answered("200 OK", &last.replace("kset_2", "kset_3")),
            ),
            (
                &ENABLE,
                response(
                    "202 Accepted",
                    &pending(
                        &shared("operation_keyset_enable")
                            .replace(r#""expected_revision":3"#, r#""expected_revision":2"#),
                    ),
                ),
            ),
            (&ENABLE, queued_create()),
            (&CREATE, queued_enable()),
        ] {
            let (printed, _) = run(write, answer);
            assert_eq!(printed.code, 5, "{}: {printed:?}", write.command);
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote keysets {}: the write was sent, but its \
                     response is not of the route's shape\nReconcile first: ",
                    write.command
                )),
                "{printed:?}"
            );
        }
    }

    /// The line after an applied update's output that cannot be written.
    const UPDATED: &str = "the keyset update applied, but its output cannot be written: do not \
                           run it again; read the keyset (remote keysets get --json, the same \
                           --tenant and --keyset) before writing again\n";

    /// The line after an applied create's output that cannot be written.
    const CREATED: &str = "the keyset create applied, but its output cannot be written: do not \
                           run it again (a repeat left pending queues another operation \
                           whatever the name, and once an update has changed this keyset's \
                           name a repeat can make a second keyset); to find its id, read every \
                           page of remote keysets list --json (the same --tenant): a keyset \
                           whose name equals --name as a JSON string is only a candidate (an \
                           update can free a name for another keyset), so get independent \
                           confirmation of the id before using it\n";

    /// The line after a pending create's output that cannot be written.
    const CREATE_QUEUED: &str = "the keyset create was queued, pending and not applied, but its \
                                 output cannot be written: do not run it again (a repeat queues \
                                 another pending operation); to find the operation, read every \
                                 page of remote operations list --tenant --json (the same \
                                 --tenant): an open trust_keyset_create whose plan holds --name \
                                 and --status is only a candidate (an earlier create can have \
                                 queued the same), so get independent confirmation of its id \
                                 before deciding it\n";

    /// The line after a pending re-enable's output that cannot be written.
    const ENABLE_QUEUED: &str = "the keyset update was queued, pending and not applied, but its \
                                 output cannot be written: do not run it again (a repeat queues \
                                 another pending operation, as the keyset's revision does not \
                                 move until one is approved); to find the operation, read every \
                                 page of remote operations list --tenant --json (the same \
                                 --tenant): an open trust_keyset_enable whose plan's keyset_id \
                                 is --keyset and name is --name and whose expected_revision is \
                                 --expected-revision is only a candidate (an earlier write can have queued the \
                                 same), so get independent confirmation of its id before \
                                 deciding it\n";

    // Mutants: a keyset write the server answered whose output cannot be
    // written not exit 3, or without the line that says what to read (or
    // with another write's); an applied or a queued write's line not saying
    // it must not be run again; a queued write's line saying applied.
    #[test]
    fn a_keyset_write_whose_output_is_read_only_is_exit_3() {
        let fixture = tls_fixture();
        for (write, answer, line) in [
            (&CREATE, created(), CREATED),
            (&CREATE, queued_create(), CREATE_QUEUED),
            (&DISABLE, at_3(), UPDATED),
            (&ENABLE, queued_enable(), ENABLE_QUEUED),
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
            assert!(fs::read(&read_only).unwrap().is_empty());
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.code(), Some(3), "{stderr}");
            assert!(
                stderr.starts_with("skyoauth-operator: the output cannot be written ("),
                "{stderr}"
            );
            assert!(stderr.ends_with(&format!(")\n{line}")), "{stderr}");
            assert!(!stderr.contains(&host), "{stderr}");
            assert!(!stderr.contains("may be run again"), "{stderr}");
        }
    }
}
