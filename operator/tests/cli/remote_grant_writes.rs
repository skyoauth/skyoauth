//! The service grant writes (docs/proposals/workload-admin-routes.md,
//! S10b-10: `remote grants create`, `update`, `disable` and `delete`, and
//! `remote grants bindings add` and `remove` and `remote grants audiences
//! add` and `remove`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read: the
//! files named do not exist, and a run would be exit 3), each write's own
//! flags (`--tenant` always, `--body` for a create and an update,
//! `--grant` but for a create, `--binding` or `--resource-server` for a
//! list write, `--expected-revision` but for a create),
//! `--acknowledge-widening` but for a disable and a removal, a stored
//! `--expected-revision`, the list groups' commands, the write class's
//! shortest waits, and the help. Unix: the `--body` file's refusals before
//! any connection; against `exchange`'s in-process TLS server, each
//! write's exact request, the applied grant and `result: applied`, a
//! pending answer and `result: pending`; each contradiction of the service
//! exit 5; each refusal's hint; each unknown outcome's reconcile (a
//! revision at, below and past `--expected-revision`, a create's candidate
//! by its name and every reference sent); a body the service never takes
//! sent, its 2xx exit 5 and its lost answer a request to check the file;
//! exit 3 when the output cannot be written, with the line of what was
//! applied or queued. Every run is checked as `super::remote::remote`
//! checks one: the endpoint and a path never printed.

use std::ffi::OsString;

use super::remote::{NONE, parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "grants";

/// Each write (its words after the family), with the flags that make it
/// parse, `--expected-revision`'s value last but for a create.
const WRITES: [(&str, &[&str]); 8] = [
    ("create", &["--tenant", "ten_a", "--body", NONE]),
    (
        "update",
        &[
            "--tenant",
            "ten_a",
            "--grant",
            "grnt_1",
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
            "--grant",
            "grnt_1",
            "--expected-revision",
            "7",
        ],
    ),
    (
        "delete",
        &[
            "--tenant",
            "ten_a",
            "--grant",
            "grnt_1",
            "--expected-revision",
            "7",
        ],
    ),
    (
        "bindings add",
        &[
            "--tenant",
            "ten_a",
            "--grant",
            "grnt_1",
            "--binding",
            "bnd_5",
            "--expected-revision",
            "7",
        ],
    ),
    (
        "bindings remove",
        &[
            "--tenant",
            "ten_a",
            "--grant",
            "grnt_1",
            "--binding",
            "bnd_5",
            "--expected-revision",
            "7",
        ],
    ),
    (
        "audiences add",
        &[
            "--tenant",
            "ten_a",
            "--grant",
            "grnt_1",
            "--resource-server",
            "rsrv_3",
            "--expected-revision",
            "7",
        ],
    ),
    (
        "audiences remove",
        &[
            "--tenant",
            "ten_a",
            "--grant",
            "grnt_1",
            "--resource-server",
            "rsrv_3",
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

/// `remote grants COMMAND` (one or two words) at an endpoint never reached
/// with files that do not exist, then `flags`.
fn unread_write(command: &str, flags: &[&str]) -> Vec<OsString> {
    let (first, second) = command
        .split_once(' ')
        .map_or((command, None), |(first, second)| (first, Some(second)));
    let mut arguments = unread(FAMILY, first, flags);
    if let Some(second) = second {
        arguments.insert(3, second.into());
    }
    arguments
}

// Mutants: a required flag of a write made optional; a flag of another
// write taken (`--grant` or `--expected-revision` by a create, `--body` by
// a disable, a delete or a list write, `--binding` by an audience write,
// `--resource-server` by a binding write); `--acknowledge-widening`
// refused by a create, an update, a delete or an addition, or taken by a
// disable or a removal; `--after`, `--name` or `--service` taken by any;
// `ExpectedRevision::parse` not called, or 0 taken; a path value not
// checked; an `enable` taken; a list group without its command, or with
// another, taken.
#[test]
fn a_grant_write_takes_its_own_flags() {
    for (command, flags) in WRITES {
        assert_eq!(
            remote(&unread_write(command, flags), &[]),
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
                remote(&unread_write(command, &more), &[]),
                usage(&format!("{} is required", pair[0])),
                "{command} {}",
                pair[0]
            );
        }
        let mut acknowledged = flags.to_vec();
        acknowledged.push("--acknowledge-widening");
        let run = remote(&unread_write(command, &acknowledged), &[]);
        if command == "disable" || command.ends_with("remove") {
            assert_eq!(
                run,
                usage(&format!(
                    "remote grants {command} has no flag --acknowledge-widening"
                )),
                "{command}"
            );
        } else {
            assert_eq!(run, parsed(FAMILY, command), "{command}");
        }
        for (other, value) in [
            ("--after", "grnt_0"),
            ("--name", "billing"),
            ("--service", "svc_1"),
        ] {
            let mut more = flags.to_vec();
            more.extend([other, value]);
            assert_eq!(
                remote(&unread_write(command, &more), &[]),
                usage(&format!("remote grants {command} has no flag {other}")),
                "{command} {other}"
            );
        }
        let mut more = flags.to_vec();
        more[1] = "Ten_a";
        assert_eq!(
            remote(&unread_write(command, &more), &[]),
            usage("--tenant is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"),
            "{command}"
        );
    }
    for (command, flag, value) in [
        ("create", "--grant", "grnt_1"),
        ("create", "--expected-revision", "7"),
        ("disable", "--body", NONE),
        ("delete", "--body", NONE),
        ("bindings add", "--body", NONE),
        ("bindings add", "--resource-server", "rsrv_3"),
        ("audiences remove", "--binding", "bnd_5"),
    ] {
        let mut more = flags_of(command);
        more.extend([flag, value]);
        assert_eq!(
            remote(&unread_write(command, &more), &[]),
            usage(&format!("remote grants {command} has no flag {flag}")),
            "{command} {flag}"
        );
    }
    for (command, _) in &WRITES[1..] {
        for revision in ["-1", "07", "+7", "9223372036854775808", "x"] {
            let mut more = flags_of(command);
            let at = more.len() - 1;
            more[at] = revision;
            let run = remote(&unread_write(command, &more), &[]);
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
            remote(&unread_write(command, &more), &[]),
            usage(
                "--expected-revision must be at least 1 for an update, enable or disable: a \
                 stored object starts at revision 1"
            ),
            "{command}"
        );
        let mut more = flags_of(command);
        more[3] = "grnt.1";
        assert_eq!(
            remote(&unread_write(command, &more), &[]),
            usage("--grant is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"),
            "{command}"
        );
    }
    for (command, flag) in [
        ("bindings add", "--binding"),
        ("audiences remove", "--resource-server"),
    ] {
        let mut more = flags_of(command);
        more[5] = "Id_1";
        assert_eq!(
            remote(&unread_write(command, &more), &[]),
            usage(&format!(
                "{flag} is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"
            )),
            "{command}"
        );
    }
    assert_eq!(
        remote(&unread_write("enable", &flags_of("disable")), &[]),
        usage("unknown remote grants command (argument 3)")
    );
    for list in ["bindings", "audiences"] {
        assert_eq!(
            remote(&["remote", "grants", list], &[]),
            usage(&format!(
                "remote grants {list} needs a command (argument 4)"
            )),
            "{list}"
        );
        for command in ["list", "delete", "Add"] {
            assert_eq!(
                remote(&unread_write(&format!("{list} {command}"), &[]), &[]),
                usage(&format!(
                    "unknown remote grants {list} command (argument 4)"
                )),
                "{list} {command}"
            );
        }
    }
}

// Mutant: a write's waits of another class than the write class's (91 s at
// least).
#[test]
fn a_grant_write_has_the_write_class_waits() {
    for (command, flags) in WRITES {
        for flag in ["--total-wait", "--idle-wait"] {
            let mut more = flags.to_vec();
            more.extend([flag, "90"]);
            assert_eq!(
                remote(&unread_write(command, &more), &[]),
                usage(&format!(
                    "{flag} is out of range: 91 to 1000000000 seconds for this command"
                )),
                "{command} {flag}"
            );
            let mut more = flags.to_vec();
            more.extend([flag, "91"]);
            assert_eq!(
                remote(&unread_write(command, &more), &[]),
                parsed(FAMILY, command),
                "{command} {flag}"
            );
        }
    }
}

// Mutant: the writes' lines or their paragraph dropped from the help; an
// enable named in it; a disable or a removal said to take the flag; a
// repeat of a create said to be safe.
#[test]
fn the_help_shows_the_grant_writes() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote grants create CONN --tenant ID\n      --body FILE \
         [--acknowledge-widening]",
        "skyoauth-operator remote grants update CONN --tenant ID\n      --grant ID --body FILE \
         --expected-revision N\n      [--acknowledge-widening]",
        "skyoauth-operator remote grants disable CONN --tenant ID\n      --grant ID \
         --expected-revision N ",
        "skyoauth-operator remote grants delete CONN --tenant ID\n      --grant ID \
         --expected-revision N\n      [--acknowledge-widening]",
        "skyoauth-operator remote grants bindings add CONN --tenant ID\n      --grant ID \
         --binding ID --expected-revision N\n      [--acknowledge-widening]",
        "skyoauth-operator remote grants bindings remove CONN --tenant ID\n      --grant ID \
         --binding ID --expected-revision N ",
        "skyoauth-operator remote grants audiences add CONN --tenant ID\n      --grant ID \
         --resource-server ID --expected-revision N\n      [--acknowledge-widening]",
        "skyoauth-operator remote grants audiences remove CONN --tenant ID\n      --grant ID \
         --resource-server ID --expected-revision N ",
        "remote grants create, update, disable and delete, and remote grants\nbindings add and \
         remove and remote grants audiences add and remove,\nwrite a service grant of --tenant \
         (required) over one connection",
        "disable sends exactly\n{\"status\":\"disabled\",\"expected_revision\":N} to --grant;",
        "disable and the removals take\nnone.",
        "The service has\nno short enable: a disabled grant is enabled by an update with status\n\
         enabled.",
        "so a create is run again only with\nindependent confirmation outside this command that \
         it neither applied\nnor queued.",
        "an enrollment or a credential add: the same; a service\ngrant write: the same;",
        "role binding, principal binding or service grant write, an\noperator disable",
        "or service write: the write was not sent; a service grant write: the\nsame)",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    assert!(!help.stdout.contains("remote grants enable"), "{help:?}");
    for arguments in [
        vec!["remote", "grants", "create", "--help"],
        vec!["remote", "grants", "delete", "-h"],
        vec!["remote", "grants", "bindings", "--help"],
        vec!["remote", "grants", "audiences", "help"],
        vec!["remote", "grants", "bindings", "add", "-h"],
        vec!["remote", "grants", "disable", "--tenant", "ten_a", "--help"],
    ] {
        assert_eq!(remote(&arguments, &[]), help, "{arguments:?}");
    }
}

#[cfg(unix)]
mod unix {
    use std::{ffi::OsString, fs, path::PathBuf};

    use serde_json::Value;

    use super::FAMILY;
    use crate::{
        cli::{
            Run,
            remote::{
                ENDPOINT, INSTANCE, remote, remote_command,
                unix::{Files, failed, shared, tls_fixture},
            },
        },
        remote::exchange::{
            OTHER_INSTANCE, Reply, Script, Seen, Server, good_server, kept_identity, response,
        },
    };

    /// The tenant `ten_a`'s grants.
    const GRANTS: &str = "/admin/v1/tenants/ten_a/grants";

    /// A create's file: a delegation grant, its lists and its constraints'
    /// members unsorted, its name escaped otherwise than the service writes
    /// it (the values of the shared pending create).
    const CREATE_FILE: &str = r#"{"name":"billing-deleg\u0061te","actor_principal_id":"wld_1","target_service_id":"svc_1","mode":"delegation","scopes":["orders:read","orders:write"],"default_scopes":["orders:read"],"resource_constraints":{"region":["eu"],"n":["100"],"limit":["1.5"]},"max_ttl":300,"valid_until":1798761600123456,"status":"enabled","activation_state":"not_required","allowed_binding_ids":["bnd_9","bnd_1"],"resource_server_ids":["rsrv_2","rsrv_1"]}"#;

    /// The grant [`CREATE_FILE`] creates, as the service answers it.
    const CREATED: &str = r#"{"id":"grnt_1","tenant_id":"ten_a","name":"billing-delegate","actor_principal_id":"wld_1","target_service_id":"svc_1","mode":"delegation","scopes":["orders:read","orders:write"],"default_scopes":["orders:read"],"resource_constraints":{"limit":["1.5"],"n":["100"],"region":["eu"]},"max_ttl":300,"valid_until":1798761600123456,"status":"enabled","activation_state":"not_required","allowed_binding_ids":["bnd_1","bnd_9"],"resource_server_ids":["rsrv_1","rsrv_2"],"revision":1}"#;

    /// The create of a dormant impersonation grant.
    const DORMANT_FILE: &str = r#"{"name":"billing-as-wld","actor_principal_id":"wld_1","target_service_id":"svc_1","mode":"impersonation","scopes":["orders:read","orders:write"],"default_scopes":["orders:read"],"resource_constraints":{},"max_ttl":300,"valid_until":null,"status":"disabled","activation_state":"requires_reapproval","allowed_binding_ids":["bnd_1","bnd_9"],"resource_server_ids":["rsrv_1"]}"#;

    /// The grant [`DORMANT_FILE`] creates.
    const DORMANT: &str = r#"{"id":"grnt_3","tenant_id":"ten_a","name":"billing-as-wld","actor_principal_id":"wld_1","target_service_id":"svc_1","mode":"impersonation","scopes":["orders:read","orders:write"],"default_scopes":["orders:read"],"resource_constraints":{},"max_ttl":300,"valid_until":null,"status":"disabled","activation_state":"requires_reapproval","allowed_binding_ids":["bnd_1","bnd_9"],"resource_server_ids":["rsrv_1"],"revision":1}"#;

    /// An update's file: the full replace, enabling.
    const UPDATE_FILE: &str = r#"{"name":"billing-2","scopes":["orders:read"],"default_scopes":null,"resource_constraints":{"n":["100"]},"max_ttl":60,"valid_until":null,"status":"enabled","activation_state":"not_required"}"#;

    /// The short disable, as an update's file.
    const SHORT_FILE: &str = r#"{"status":"disabled"}"#;

    /// [`CREATED`] at `revision`, each of `edits` (from, to) applied.
    fn grant(revision: u32, edits: &[(&str, &str)]) -> String {
        let mut text = CREATED.replace(r#""revision":1"#, &format!(r#""revision":{revision}"#));
        for (from, to) in edits {
            text = text.replace(from, to);
        }
        text
    }

    const DISABLED: (&str, &str) = (r#""status":"enabled""#, r#""status":"disabled""#);

    fn applied(object: &str) -> String {
        format!(r#"{{"result":"applied","object":{object}}}"#)
    }

    fn error(status: &str, code: &str) -> Vec<u8> {
        response(status, &format!("{{\"error\":\"{code}\"}}"))
    }

    /// The service's own pending operation `name` (the shared fixture's),
    /// as an answer.
    fn queued_shared(name: &str) -> Vec<u8> {
        let operation = shared(name);
        response(
            "202 Accepted",
            &format!(r#"{{"result":"pending","operation":{operation}}}"#),
        )
    }

    /// A pending answer of `ten_a` of `kind` at `expected_revision`, its
    /// plan `plan` (no control character, no backslash).
    fn queued(kind: &str, expected_revision: u32, plan: &str) -> Vec<u8> {
        let plan = plan.replace('"', "\\\"");
        response(
            "202 Accepted",
            &format!(
                "{{\"result\":\"pending\",\"operation\":{{\"id\":\"op_1\",\"tenant_id\":\"ten_a\",\
                 \"actor_id\":\"adm_1\",\"kind\":\"{kind}\",\
                 \"request_digest\":\"KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI\",\
                 \"expected_revision\":{expected_revision},\"expires_at\":1790086400123456,\
                 \"plan\":\"{plan}\",\"outcome\":\"pending\",\"revision\":1}}}}"
            ),
        )
    }

    /// The plan of the pending delete of `grnt_1` at revision 4: a direct
    /// grant, disabled, its constraints empty (no backslash in the plan).
    const DELETE_PLAN: &str = r#"{"grant":{"activation_state":"not_required","actor_principal_id":"wld_1","allowed_binding_ids":["bnd_1"],"default_scopes":null,"id":"grnt_1","max_ttl":300,"mode":"direct","name":"billing-delegate","resource_constraints":"{}","resource_server_ids":[],"revision":4,"scopes":["orders:read"],"status":"disabled","target_service_id":null,"tenant_id":"ten_a","valid_until":null},"grant_id":"grnt_1","requester_credential_id":"crd_1"}"#;

    /// One run's command: its words after the family, its `--body` file
    /// (`None`: no `--body`) and the flags after CONN.
    struct Write<'a> {
        command: &'a str,
        body: Option<&'a str>,
        flags: &'a [&'a str],
    }

    /// `--tenant ten_a --grant grnt_1 --expected-revision 4`.
    const AT_4: &[&str] = &[
        "--tenant",
        "ten_a",
        "--grant",
        "grnt_1",
        "--expected-revision",
        "4",
    ];

    /// [`AT_4`] with `--acknowledge-widening`.
    const AT_4_ACKNOWLEDGED: &[&str] = &[
        "--tenant",
        "ten_a",
        "--grant",
        "grnt_1",
        "--expected-revision",
        "4",
        "--acknowledge-widening",
    ];

    /// The acknowledged create of [`CREATE_FILE`] in `ten_a`.
    const CREATE: Write<'static> = Write {
        command: "create",
        body: Some(CREATE_FILE),
        flags: &["--tenant", "ten_a", "--acknowledge-widening"],
    };

    /// The create of [`CREATE_FILE`] without the flag.
    const CREATE_PLAIN: Write<'static> = Write {
        command: "create",
        body: Some(CREATE_FILE),
        flags: &["--tenant", "ten_a"],
    };

    /// The create of [`DORMANT_FILE`] without the flag.
    const DORMANT_PLAIN: Write<'static> = Write {
        command: "create",
        body: Some(DORMANT_FILE),
        flags: CREATE_PLAIN.flags,
    };

    /// The acknowledged update of `grnt_1` at 4 to [`UPDATE_FILE`].
    const UPDATE: Write<'static> = Write {
        command: "update",
        body: Some(UPDATE_FILE),
        flags: AT_4_ACKNOWLEDGED,
    };

    /// The update of `grnt_1` at 4 to [`UPDATE_FILE`] without the flag.
    const UPDATE_PLAIN: Write<'static> = Write {
        command: "update",
        body: Some(UPDATE_FILE),
        flags: AT_4,
    };

    /// The update of `grnt_1` at 4 that sends the short disable.
    const SHORT: Write<'static> = Write {
        command: "update",
        body: Some(SHORT_FILE),
        flags: AT_4,
    };

    /// The disable of `grnt_1` at 4.
    const DISABLE: Write<'static> = Write {
        command: "disable",
        body: None,
        flags: AT_4,
    };

    /// The acknowledged delete of `grnt_1` at 4.
    const DELETE: Write<'static> = Write {
        command: "delete",
        body: None,
        flags: AT_4_ACKNOWLEDGED,
    };

    /// The delete of `grnt_1` at 4 without the flag.
    const DELETE_PLAIN: Write<'static> = Write {
        command: "delete",
        body: None,
        flags: AT_4,
    };

    /// The acknowledged addition of `bnd_5` to `grnt_1` at 4.
    const BINDING_ADD: Write<'static> = Write {
        command: "bindings add",
        body: None,
        flags: &[
            "--tenant",
            "ten_a",
            "--grant",
            "grnt_1",
            "--binding",
            "bnd_5",
            "--expected-revision",
            "4",
            "--acknowledge-widening",
        ],
    };

    /// The addition of `bnd_5` without the flag.
    const BINDING_ADD_PLAIN: Write<'static> = Write {
        command: "bindings add",
        body: None,
        flags: &[
            "--tenant",
            "ten_a",
            "--grant",
            "grnt_1",
            "--binding",
            "bnd_5",
            "--expected-revision",
            "4",
        ],
    };

    /// The removal of `bnd_9` from `grnt_1` at 4.
    const BINDING_REMOVE: Write<'static> = Write {
        command: "bindings remove",
        body: None,
        flags: &[
            "--tenant",
            "ten_a",
            "--grant",
            "grnt_1",
            "--binding",
            "bnd_9",
            "--expected-revision",
            "4",
        ],
    };

    /// The acknowledged addition of `rsrv_3` to `grnt_1`'s audiences at 4.
    const AUDIENCE_ADD: Write<'static> = Write {
        command: "audiences add",
        body: None,
        flags: &[
            "--tenant",
            "ten_a",
            "--grant",
            "grnt_1",
            "--resource-server",
            "rsrv_3",
            "--expected-revision",
            "4",
            "--acknowledge-widening",
        ],
    };

    /// The removal of `rsrv_2` from `grnt_1`'s audiences at 4.
    const AUDIENCE_REMOVE: Write<'static> = Write {
        command: "audiences remove",
        body: None,
        flags: &[
            "--tenant",
            "ten_a",
            "--grant",
            "grnt_1",
            "--resource-server",
            "rsrv_2",
            "--expected-revision",
            "4",
        ],
    };

    /// The arguments of `write` at `endpoint` with `files`, its `--body`
    /// file written beside them as `body.json`.
    fn arguments(write: &Write<'_>, endpoint: &str, files: &Files) -> Vec<OsString> {
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let (first, second) = write
            .command
            .split_once(' ')
            .map_or((write.command, None), |(first, second)| {
                (first, Some(second))
            });
        let mut arguments = remote_command(
            FAMILY,
            first,
            endpoint,
            [&paths[0], &paths[1], &paths[2]],
            write.flags,
        );
        if let Some(second) = second {
            arguments.insert(3, second.into());
        }
        if let Some(body) = write.body {
            let path = body_path(files);
            fs::write(&path, body).unwrap();
            arguments.extend([OsString::from("--body"), path.into()]);
        }
        arguments
    }

    /// Where a run's `--body` file is written.
    fn body_path(files: &Files) -> PathBuf {
        files.ca.with_file_name("body.json")
    }

    /// Runs `write` against a server answering the instance read of
    /// `instance`, then `answer`: the run and what the server saw.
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

    fn run(write: &Write<'_>, answer: Vec<u8>) -> (Run, Seen) {
        run_at(write, INSTANCE, answer)
    }

    /// Runs `write` at an endpoint never reached.
    fn refused(write: &Write<'_>) -> Run {
        let files = Files::new(&tls_fixture(), "client_ed25519");
        remote(&arguments(write, ENDPOINT, &files), &files.hidden)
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

    /// `file` (an object) with `more` (members) appended.
    fn with(file: &str, more: &str) -> String {
        format!("{},{more}}}", &file[..file.len() - 1])
    }

    /// Every write the service applies, with its applied answer, the start
    /// of its request and its body.
    fn writes() -> Vec<(&'static Write<'static>, Vec<u8>, String, String)> {
        let one = format!("{GRANTS}/grnt_1");
        let acknowledged = "\"acknowledge_widening\":true";
        let disabled = grant(5, &[DISABLED]);
        let short = r#"{"status":"disabled","expected_revision":4}"#.to_owned();
        let removal = r#"{"expected_revision":4}"#.to_owned();
        vec![
            (
                &CREATE,
                response("201 Created", &applied(CREATED)),
                format!("POST {GRANTS} HTTP/1.1\r\n"),
                with(CREATE_FILE, acknowledged),
            ),
            (
                &DORMANT_PLAIN,
                response("201 Created", &applied(DORMANT)),
                format!("POST {GRANTS} HTTP/1.1\r\n"),
                DORMANT_FILE.to_owned(),
            ),
            (
                &UPDATE,
                response(
                    "200 OK",
                    &applied(&grant(
                        5,
                        &[
                            ("billing-delegate", "billing-2"),
                            (
                                r#""scopes":["orders:read","orders:write"]"#,
                                r#""scopes":["orders:read"]"#,
                            ),
                            (
                                r#""default_scopes":["orders:read"]"#,
                                r#""default_scopes":null"#,
                            ),
                            (
                                r#"{"limit":["1.5"],"n":["100"],"region":["eu"]}"#,
                                r#"{"n":["100"]}"#,
                            ),
                            (r#""max_ttl":300"#, r#""max_ttl":60"#),
                            (r#""valid_until":1798761600123456"#, r#""valid_until":null"#),
                        ],
                    )),
                ),
                format!("PATCH {one} HTTP/1.1\r\n"),
                with(
                    UPDATE_FILE,
                    &format!("\"expected_revision\":4,{acknowledged}"),
                ),
            ),
            (
                &SHORT,
                response("200 OK", &applied(&disabled)),
                format!("PATCH {one} HTTP/1.1\r\n"),
                short.clone(),
            ),
            (
                &DISABLE,
                response("200 OK", &applied(&disabled)),
                format!("PATCH {one} HTTP/1.1\r\n"),
                short,
            ),
            (
                &DELETE,
                response("200 OK", &applied(&grant(4, &[DISABLED]))),
                format!("DELETE {one} HTTP/1.1\r\n"),
                format!("{{\"expected_revision\":4,{acknowledged}}}"),
            ),
            (
                &BINDING_ADD,
                response(
                    "200 OK",
                    &applied(&grant(
                        5,
                        &[(r#"["bnd_1","bnd_9"]"#, r#"["bnd_1","bnd_5","bnd_9"]"#)],
                    )),
                ),
                format!("POST {one}/bindings HTTP/1.1\r\n"),
                format!("{{\"binding_id\":\"bnd_5\",\"expected_revision\":4,{acknowledged}}}"),
            ),
            (
                &BINDING_REMOVE,
                response(
                    "200 OK",
                    &applied(&grant(5, &[(r#"["bnd_1","bnd_9"]"#, r#"["bnd_1"]"#)])),
                ),
                format!("DELETE {one}/bindings/bnd_9 HTTP/1.1\r\n"),
                removal.clone(),
            ),
            (
                &AUDIENCE_ADD,
                response(
                    "200 OK",
                    &applied(&grant(
                        5,
                        &[(r#"["rsrv_1","rsrv_2"]"#, r#"["rsrv_1","rsrv_2","rsrv_3"]"#)],
                    )),
                ),
                format!("POST {one}/audiences HTTP/1.1\r\n"),
                format!(
                    "{{\"resource_server_id\":\"rsrv_3\",\"expected_revision\":4,{acknowledged}}}"
                ),
            ),
            (
                &AUDIENCE_REMOVE,
                response(
                    "200 OK",
                    &applied(&grant(5, &[(r#"["rsrv_1","rsrv_2"]"#, r#"["rsrv_1"]"#)])),
                ),
                format!("DELETE {one}/audiences/rsrv_2 HTTP/1.1\r\n"),
                removal,
            ),
        ]
    }

    /// The created grant's text lines, then `result: applied`.
    const CREATED_TEXT: &str = "id: \"grnt_1\"\n\
        tenant_id: \"ten_a\"\n\
        name: \"billing-delegate\"\n\
        actor_principal_id: \"wld_1\"\n\
        target_service_id: \"svc_1\"\n\
        mode: \"delegation\"\n\
        scopes: [\"orders:read\",\"orders:write\"]\n\
        default_scopes: [\"orders:read\"]\n\
        resource_constraints: {\"limit\":[\"1.5\"],\"n\":[\"100\"],\"region\":[\"eu\"]}\n\
        max_ttl: 300\n\
        valid_until: 1798761600123456\n\
        status: \"enabled\"\n\
        activation_state: \"not_required\"\n\
        allowed_binding_ids: [\"bnd_1\",\"bnd_9\"]\n\
        resource_server_ids: [\"rsrv_1\",\"rsrv_2\"]\n\
        revision: 1\n\
        result: applied\n";

    // Mutants: a create not a `POST` of the file as given and the flag's
    // member to the tenant's grants; an update not a `PATCH` of `--grant`
    // of `--tenant`, its revision or flag not appended; a disable not
    // exactly the short body; a delete not a `DELETE` of the revision and
    // the flag's member; an addition not a `POST` of its ID, the revision
    // and the flag's member to its list; a removal not a `DELETE` of its ID
    // under its list; the applied grant printed in another form, `--json`
    // ignored; a pending answer not printed as pending, or its `--json` not
    // ending with its result.
    #[test]
    fn each_grant_write_sends_its_body_and_prints_its_answer() {
        let mut all = writes().into_iter();
        let (write, answer, start, body) = all.next().unwrap();
        let (printed, seen) = run(write, answer);
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: CREATED_TEXT.to_owned(),
                stderr: String::new(),
            }
        );
        sent(&seen, &start, &body);
        for (write, answer, start, body) in all {
            let flags: Vec<&str> = write.flags.iter().copied().chain(["--json"]).collect();
            let json = Write {
                flags: &flags,
                ..*write
            };
            let (printed, seen) = run(&json, answer);
            assert_eq!(printed.code, 0, "{}: {printed:?}", write.command);
            let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
            assert_eq!(shown["result"], "applied", "{printed:?}");
            assert_eq!(shown["tenant_id"], "ten_a", "{printed:?}");
            sent(&seen, &start, &body);
        }
        // A pending create, delete and audience addition.
        let (printed, _) = run(&CREATE, queued_shared("operation_service_grant_create"));
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(
            printed.stdout.starts_with(
                "result: pending, not applied: needs a distinct security_admin's approval\n\
                 operation_id: \"op_grant_1\"\n"
            ),
            "{printed:?}"
        );
        let (printed, _) = run(
            &AUDIENCE_ADD,
            queued_shared("operation_service_grant_audience_add"),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(
            printed.stdout.contains("operation_id: \"op_grant_2\"\n"),
            "{printed:?}"
        );
        let flags: Vec<&str> = DELETE.flags.iter().copied().chain(["--json"]).collect();
        let json = Write {
            flags: &flags,
            ..DELETE
        };
        let (printed, _) = run(&json, queued("service_grant_delete", 4, DELETE_PLAN));
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(
            printed.stdout.ends_with(",\"result\":\"pending\"}\n"),
            "{printed:?}"
        );
    }

    // Mutants: a `--body` file's syntax fault sent, or not exit 1; a member
    // a flag gives sent, or not exit 2; a file over 64 KiB read.
    #[test]
    fn a_body_the_client_refuses_is_never_sent() {
        let body = |write: &Write<'static>, body: &'static str| Write {
            body: Some(body),
            ..*write
        };
        assert_eq!(
            refused(&body(&CREATE, "{\"a\":1,\"a\":2}")),
            failed(
                1,
                "remote grants create: --body: the file names a member twice in one object"
            )
        );
        let run = refused(&body(&UPDATE, r#"{"expected_revision":1}"#));
        assert_eq!(run.code, 2, "{run:?}");
        let run = refused(&body(&CREATE, r#"{"acknowledge_widening":true}"#));
        assert_eq!(run.code, 2, "{run:?}");
        let over = format!("{{\"a\":\"{}\"}}", "x".repeat(65_536));
        let over_write = Write {
            body: Some(&over),
            ..CREATE
        };
        assert_eq!(
            refused(&over_write),
            failed(3, "--body: the file is larger than 65536 bytes")
        );
    }

    // Mutants: a 2xx to a create, a delete or an addition sent without the
    // flag, a 202 to an update sent without it, or a 202 to a disable, the
    // short disable, a removal or a dormant impersonation grant's create,
    // printed as applied or pending, or given no reconcile.
    #[test]
    fn a_status_the_service_never_answers_is_exit_5() {
        let object = grant(4, &[DISABLED]);
        let pending = queued("service_grant_delete", 4, DELETE_PLAN);
        let unacknowledged = "it refuses every unacknowledged service grant create but a dormant \
                              impersonation grant's, every unacknowledged delete and every \
                              unacknowledged addition";
        let never = "it applies every service grant disable and every removal from a grant's \
                     lists at once";
        for (write, answer, why) in [
            (
                &CREATE_PLAIN,
                response("201 Created", &applied(CREATED)),
                unacknowledged,
            ),
            (
                &DELETE_PLAIN,
                response("200 OK", &applied(&object)),
                unacknowledged,
            ),
            (&BINDING_ADD_PLAIN, pending.clone(), unacknowledged),
            (
                &UPDATE_PLAIN,
                pending.clone(),
                "it refuses every unacknowledged service grant update to enabled",
            ),
            (&DISABLE, pending.clone(), never),
            (&SHORT, pending.clone(), never),
            (&BINDING_REMOVE, pending.clone(), never),
            (
                &DORMANT_PLAIN,
                pending.clone(),
                "it applies such a create at once, with --acknowledge-widening or without it",
            ),
        ] {
            let (printed, seen) = run(write, answer);
            assert_eq!(printed.code, 5, "{}: {printed:?}", write.command);
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(printed.stderr.contains(why), "{why}: {printed:?}");
            assert!(
                printed
                    .stderr
                    .contains("\nReconcile first: the service answered "),
                "{printed:?}"
            );
            assert_eq!(seen.requests.len(), 2);
        }
    }

    // Mutants: a refusal printed without its hint, or with another's; the
    // widening hint given with the flag, for a disable, a removal or a
    // dormant impersonation grant's create; a refusal taken as exit 5 or 6;
    // another instance written to.
    #[test]
    fn each_refusal_of_a_grant_write_has_its_exit_and_hint() {
        let widening = "this write widens access: review it, then repeat with \
                        --acknowledge-widening";
        let delete_conflict = "the grant is enabled (the service deletes only a disabled grant: \
                               disable it first) or is an impersonation grant, which the service \
                               never deletes: read it with remote grants get (the same --tenant \
                               and --grant)";
        let last_binding = "the binding is the grant's last (a grant keeps at least one: add \
                            another first), or the grant is an impersonation grant, whose lists \
                            never change: read the grant with remote grants get --json (the same \
                            --tenant and --grant)";
        let disable_conflict = "the grant is an impersonation grant, which the service never \
                                changes (it is stored disabled already): read it with remote \
                                grants get (the same --tenant and --grant)";
        let create_disabled = "the tenant is disabled, and a disabled tenant takes no new grant: \
                               read it with remote tenants get (the same --tenant)";
        let unlisted = "no such tenant or grant of it, or the resource server is not among the \
                        grant's audiences: read the grant with remote grants get --json (the \
                        same --tenant and --grant) and look for --resource-server in its \
                        resource_server_ids, comparing each with it as a JSON string";
        let unprocessable = ("422 Unprocessable Entity", "widening_not_acknowledged");
        let conflict = ("409 Conflict", "conflict");
        for (write, (status, code), hint) in [
            (&CREATE_PLAIN, unprocessable, Some(widening)),
            (&UPDATE_PLAIN, unprocessable, Some(widening)),
            (&DELETE_PLAIN, unprocessable, Some(widening)),
            (&BINDING_ADD_PLAIN, unprocessable, Some(widening)),
            (&CREATE, unprocessable, None),
            (&SHORT, unprocessable, None),
            (&DISABLE, unprocessable, None),
            (&BINDING_REMOVE, unprocessable, None),
            (&DORMANT_PLAIN, unprocessable, None),
            (&DELETE_PLAIN, conflict, Some(delete_conflict)),
            (&BINDING_REMOVE, conflict, Some(last_binding)),
            (&DISABLE, conflict, Some(disable_conflict)),
            (
                &CREATE,
                ("409 Conflict", "tenant_disabled"),
                Some(create_disabled),
            ),
            (&DISABLE, ("409 Conflict", "tenant_disabled"), None),
            (&AUDIENCE_REMOVE, ("409 Conflict", "tenant_disabled"), None),
            (&CREATE, ("409 Conflict", "stale_revision"), None),
            (
                &AUDIENCE_REMOVE,
                ("404 Not Found", "not_found"),
                Some(unlisted),
            ),
            (&AUDIENCE_ADD, ("404 Not Found", "not_found"), None),
            (&CREATE, ("400 Bad Request", "invalid_request"), None),
            (&DISABLE, ("403 Forbidden", "forbidden"), None),
        ] {
            let (printed, seen) = run(write, error(status, code));
            let line = hint.map_or_else(String::new, |hint| format!("\n{hint}"));
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!(
                        "remote grants {}: refused by the server: {code}{line}",
                        write.command
                    )
                ),
                "{} {code}",
                write.command
            );
            assert_eq!(seen.requests.len(), 2);
        }
        for (write, hint) in [
            (&CREATE, "another grant of the tenant holds the body's name"),
            (
                &UPDATE,
                "the grant is an impersonation grant, which the service never changes, or another grant of the tenant holds the body's name",
            ),
            (
                &BINDING_ADD,
                "the binding is among the grant's allowed bindings already",
            ),
            (
                &AUDIENCE_ADD,
                "the resource server is among the grant's audiences already",
            ),
            (
                &AUDIENCE_REMOVE,
                "the grant is an impersonation grant, whose lists never change",
            ),
        ] {
            let (printed, _) = run(write, error("409 Conflict", "conflict"));
            assert_eq!(printed.code, 1, "{printed:?}");
            assert!(printed.stderr.contains(hint), "{hint}: {printed:?}");
        }
        // A short disable's stale_revision gets the disable's hint (its
        // status alone compared), not the full replace's; a list write's
        // looks for its own ID.
        let disabled_hint = "compare its revision with --expected-revision and its status with \
                             disabled before writing again: a disabled grant shows its state \
                             now, not which write disabled it";
        let full_hint = "its name, scopes, default_scopes, resource_constraints, max_ttl, \
                         valid_until, status and activation_state with the body's";
        for (write, hint, other) in [
            (&SHORT, disabled_hint, full_hint),
            (&DISABLE, disabled_hint, full_hint),
            (&UPDATE, full_hint, disabled_hint),
            (
                &BINDING_REMOVE,
                "look for --binding in its allowed_binding_ids",
                "--resource-server",
            ),
            (
                &AUDIENCE_ADD,
                "look for --resource-server in its resource_server_ids",
                "--binding",
            ),
            (
                &DELETE,
                "review its current state before deleting it",
                disabled_hint,
            ),
        ] {
            let (printed, _) = run(write, error("409 Conflict", "stale_revision"));
            assert_eq!(printed.code, 1, "{printed:?}");
            assert!(printed.stderr.contains(hint), "{printed:?}");
            assert!(!printed.stderr.contains(other), "{printed:?}");
        }
        let (printed, seen) = run_at(
            &CREATE,
            OTHER_INSTANCE,
            response("201 Created", &applied(CREATED)),
        );
        assert_eq!(printed.code, 1, "{printed:?}");
        assert_eq!(seen.requests.len(), 1);
    }

    // Mutants: an unknown outcome without the read that reconciles it, or
    // with another write's; a revision-checked reconcile without the case
    // of a stored revision below --expected-revision or past it, or of a
    // grant no longer found; an acknowledged write's not over the open
    // operations; an unacknowledged create's, delete's or addition's
    // claiming more than the service's refusal; a dormant create's sent to
    // the open operations or claiming nothing was created; a create's taking
    // a name match for proof, or comparing less than every reference sent;
    // an answer of another grant or state taken.
    #[test]
    fn each_unknown_outcome_has_its_reconcile() {
        let server_error = || error("500 Internal Server Error", "server_error");
        let below = "below it, --expected-revision was too high";
        let gone = "no such grant, another write deleted it";
        let candidate = [
            "remote grants list --json (the same --tenant), every page",
            "a grant whose name equals the body's name as a JSON string may be this create's or \
             another write's",
            "Compare its actor_principal_id, target_service_id and mode with the body's as JSON \
             values: no write changes them, so any differing rules it out",
            "compare its allowed_binding_ids and resource_server_ids with the body's as sets of \
             JSON strings",
            "all equal, it holds what was sent (this write or another committed it)",
            "None is inconclusive",
            "So in every case, before running this create again, get independent confirmation",
        ];
        let mut create = vec![
            "a pending service_grant_create whose plan holds the values of this body",
            "a repeat queues another operation whatever the name",
        ];
        create.extend(candidate);
        let mut dormant = vec![
            "is applied at once, with --acknowledge-widening or without it, and never gated: no \
             pending operation is from it",
        ];
        dormant.extend(candidate);
        for (write, parts, operations) in [
            (&CREATE, create, true),
            (&DORMANT_PLAIN, dormant, false),
            (
                &CREATE_PLAIN,
                vec!["nothing was created by this command and no operation is pending from it"],
                false,
            ),
            (
                &UPDATE,
                vec![
                    "a pending service_grant_update whose expected_revision is \
                     --expected-revision",
                    below,
                    "all equal, it holds what was sent (this write or another committed it, \
                     perhaps another operator's equivalent proposal approved)",
                    gone,
                    "Run it again only with independent confirmation",
                ],
                true,
            ),
            (
                &UPDATE_PLAIN,
                vec![
                    "no pending operation is from this command",
                    below,
                    "past it, compare its name, scopes, default_scopes",
                    gone,
                ],
                false,
            ),
            (
                &SHORT,
                vec!["its revision still --expected-revision", below, gone],
                false,
            ),
            (
                &DISABLE,
                vec!["past it and disabled, the write committed", below, gone],
                false,
            ),
            (
                &DELETE,
                vec![
                    "a pending service_grant_delete whose expected_revision is \
                     --expected-revision",
                    "no such grant means it is deleted",
                    below,
                    "past it, another write intervened",
                ],
                true,
            ),
            (
                &DELETE_PLAIN,
                vec!["nothing was deleted by this command and no operation is pending from it"],
                false,
            ),
            (
                &BINDING_ADD,
                vec![
                    "a pending service_grant_binding_add whose expected_revision is \
                     --expected-revision and whose plan's grant_id is --grant and binding_id \
                     --binding",
                    below,
                    "look for --binding in its allowed_binding_ids",
                    "there, the binding is listed (this write or another added it)",
                    gone,
                ],
                true,
            ),
            (
                &BINDING_ADD_PLAIN,
                vec!["nothing was added by this command and no operation is pending from it"],
                false,
            ),
            (
                &BINDING_REMOVE,
                vec![
                    "means the removal was not applied and may be run again",
                    below,
                    "absent, the binding is out of the list",
                    gone,
                    "A removal is never gated",
                ],
                false,
            ),
            (
                &AUDIENCE_ADD,
                vec![
                    "a pending service_grant_audience_add whose expected_revision is \
                     --expected-revision",
                    "look for --resource-server in its resource_server_ids",
                    gone,
                ],
                true,
            ),
            (
                &AUDIENCE_REMOVE,
                vec!["absent, the audience is out of the list", below, gone],
                false,
            ),
        ] {
            let (printed, _) = run(write, server_error());
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(printed.stdout.is_empty(), "{printed:?}");
            for part in parts {
                assert!(printed.stderr.contains(part), "{part}: {printed:?}");
            }
            assert_eq!(
                printed.stderr.contains("remote operations list --tenant"),
                operations,
                "{printed:?}"
            );
            for value in [
                "ten_a", "grnt_", "bnd_", "rsrv_", "wld_", "billing", "orders",
            ] {
                assert!(!printed.stderr.contains(value), "{value}: {printed:?}");
            }
        }
        // An answer of another grant or state.
        for (write, answer) in [
            (
                &CREATE,
                response("201 Created", &applied(&grant(1, &[DISABLED]))),
            ),
            (&UPDATE, response("200 OK", &applied(&grant(4, &[])))),
            (
                &DISABLE,
                response(
                    "200 OK",
                    &applied(&grant(5, &[DISABLED, ("grnt_1", "grnt_2")])),
                ),
            ),
            (&DELETE, response("200 OK", &applied(&grant(4, &[])))),
            (&BINDING_ADD, response("200 OK", &applied(&grant(5, &[])))),
        ] {
            let (printed, _) = run(write, answer);
            assert_eq!(printed.code, 5, "{}: {printed:?}", write.command);
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote grants {}: the write was sent, but its response is \
                     not of the route's shape\nReconcile first: ",
                    write.command
                )),
                "{printed:?}"
            );
        }
    }

    /// The reconcile of another unknown outcome of a body the service
    /// refuses.
    const REFUSED_BODY: &str = "Reconcile first: this write's body lacks a member the service \
                                requires, holds one it does not take, or holds one in a form or \
                                of a value the service or its database refuses (a name, a scope, \
                                a mode, a status, an activation state or an ID it never stores, \
                                default_scopes empty or naming a scope the grant does not, a \
                                max_ttl outside 1 to 300, a target for a direct grant or none for \
                                another mode, an enabled impersonation grant, an ID listed twice, \
                                no binding, more than 1,024 of either list, or, with \
                                --acknowledge-widening, an update of the status alone); the \
                                service cannot apply or queue such a body as sent, so check and \
                                correct the body before writing again.\n";

    // Mutants: a body the service refuses not sent as given, or its 400 not
    // exit 1; a 2xx (success) to it printed as applied or pending; its
    // answer lost given the reconcile of a write the service may have
    // applied or queued; a body the service takes given that text.
    #[test]
    fn a_body_the_service_refuses_is_sent_and_no_success_is_taken() {
        let bodies = [
            (
                &CREATE,
                CREATE_FILE.replace("billing-deleg\\u0061te", "billing delegate"),
            ),
            (&CREATE, CREATE_FILE.replace("delegation", "delegate")),
            (
                &CREATE,
                CREATE_FILE.replace(
                    r#""target_service_id":"svc_1""#,
                    r#""target_service_id":null"#,
                ),
            ),
            (
                &CREATE,
                DORMANT_FILE.replace(r#""status":"disabled""#, r#""status":"enabled""#),
            ),
            (&CREATE, CREATE_FILE.replace(r#"["bnd_9","bnd_1"]"#, "[]")),
            (&UPDATE, SHORT_FILE.to_owned()),
            (
                &UPDATE_PLAIN,
                UPDATE_FILE.replace(r#""max_ttl":60"#, r#""max_ttl":301"#),
            ),
        ];
        let created = response("201 Created", &applied(CREATED));
        for (write, body) in bodies {
            let write = Write {
                body: Some(&body),
                ..*write
            };
            let command = write.command;
            let (printed, seen) = run(&write, created.clone());
            assert_eq!(printed.code, 5, "{body}: {printed:?}");
            assert!(
                printed
                    .stderr
                    .contains("its body lacks a member the service requires"),
                "{printed:?}"
            );
            let start = if command == "create" {
                format!("POST {GRANTS} HTTP/1.1\r\n")
            } else {
                format!("PATCH {GRANTS}/grnt_1 HTTP/1.1\r\n")
            };
            assert_eq!(seen.requests.len(), 2);
            assert!(seen.requests[1].starts_with(start.as_bytes()), "{body}");
            let (printed, _) = run(&write, error("400 Bad Request", "invalid_request"));
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!("remote grants {command}: refused by the server: invalid_request")
                ),
                "{body}"
            );
            let (printed, _) = run(&write, Vec::new());
            assert_eq!(printed.code, 5, "{body}: {printed:?}");
            assert!(printed.stderr.ends_with(REFUSED_BODY), "{printed:?}");
        }
        for (write, ..) in writes() {
            let (printed, _) = run(write, Vec::new());
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(!printed.stderr.contains(REFUSED_BODY), "{printed:?}");
        }
    }

    /// The line after an applied create's output that cannot be written.
    const CREATED_LINE: &str = "the grant create applied, but its output cannot be written: do \
                                not run it again (a repeat left pending queues another operation \
                                whatever the name, and once an update has changed this grant's \
                                name a repeat can make a second grant); to find its id, read \
                                every page of remote grants list --json (the same --tenant): a \
                                grant whose name, actor_principal_id, target_service_id and mode \
                                equal the body's, and whose allowed_binding_ids and \
                                resource_server_ids hold the IDs sent, is only a candidate (an \
                                update or a delete can free a name for another grant, and the \
                                list shows no history), so get independent confirmation of the \
                                id before using it\n";

    /// The line after another applied write's output that cannot be
    /// written.
    const ANSWERED: &str = "the grant write applied, but its output cannot be written: do not \
                            run it again; read the tenant's grants (remote grants list or get, \
                            the same --tenant) before writing again\n";

    /// The line after a queued create's output that cannot be written.
    const QUEUED_CREATE: &str = "the grant create was queued, pending and not applied, but its \
                                 output cannot be written: do not run it again (a repeat queues \
                                 another pending operation); to find the operation, read every \
                                 page of remote operations list --tenant --json (the same \
                                 --tenant): an open service_grant_create whose plan holds the \
                                 body's values is only a candidate (an earlier create can have \
                                 queued the same), so get independent confirmation of its id \
                                 before deciding it\n";

    /// The line after another queued write's output that cannot be
    /// written.
    const QUEUED: &str = "the grant write was queued, pending and not applied, but its output \
                          cannot be written: do not run it again (a repeat queues another \
                          pending operation, as the grant's revision does not move until one is \
                          approved); to find the operation, read every page of remote operations \
                          list --tenant --json (the same --tenant): an open operation of the \
                          write's kind whose plan's grant_id is --grant and whose \
                          expected_revision is --expected-revision is only a candidate (an \
                          earlier write can have queued the same), so get independent \
                          confirmation of its id before deciding it\n";

    // Mutants: a grant write the server answered whose output cannot be
    // written not exit 3, or without the line that says what happened; an
    // applied create's line not saying it applied and must not be run
    // again; a queued write's line saying it applied, or not saying a
    // repeat queues another; `--json`'s pending output taken for applied.
    #[test]
    fn a_grant_write_whose_output_is_read_only_is_exit_3() {
        let fixture = tls_fixture();
        let json_delete: Vec<&str> = DELETE.flags.iter().copied().chain(["--json"]).collect();
        let json_delete = Write {
            flags: &json_delete,
            ..DELETE
        };
        let mut cases: Vec<(&Write<'_>, Vec<u8>, &str)> = writes()
            .into_iter()
            .map(|(write, answer, ..)| {
                let line = if write.command == "create" {
                    CREATED_LINE
                } else {
                    ANSWERED
                };
                (write, answer, line)
            })
            .collect();
        cases.push((
            &CREATE,
            queued_shared("operation_service_grant_create"),
            QUEUED_CREATE,
        ));
        cases.push((
            &AUDIENCE_ADD,
            queued_shared("operation_service_grant_audience_add"),
            QUEUED,
        ));
        cases.push((
            &json_delete,
            queued("service_grant_delete", 4, DELETE_PLAN),
            QUEUED,
        ));
        for (write, answer, line) in cases {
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
