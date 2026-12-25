//! The service identity writes (docs/proposals/workload-admin-routes.md,
//! S10b-7: `remote services create`, `update` and `disable`, and `remote
//! services audiences add` and `audiences remove`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read: the
//! files named do not exist, and a run would be exit 3), each write's own
//! flags (`--tenant` always, `--body` for a create and an update,
//! `--service` but for a create, `--resource-server` for an audience
//! write, `--expected-revision` but for a create), no
//! `--acknowledge-widening`, a stored `--expected-revision`, the write
//! class's shortest waits, and the help. Unix: the `--body` file's
//! refusals before any connection (3 for the file, or for a body that
//! leaves no room for the update that enables it, 1 for its syntax, 2 for
//! a member a flag gives); against `exchange`'s in-process TLS server,
//! each write's exact request, the applied service and `result: applied`
//! (`--json` too); a 202 exit 5; each refusal's hint; each unknown
//! outcome's reconcile; an answer of another service or state exit 5; a
//! body the service never takes sent, its 2xx exit 5 and its lost answer a
//! request to check the file; exit 3 when the output cannot be written.
//! Every run is checked as `super::remote::remote` checks one: the
//! endpoint and a path never printed.

use std::ffi::OsString;

use super::remote::{NONE, parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "services";

/// Each write, with the flags that make it parse: its command words after
/// the family, and its flags.
const WRITES: [(&str, &[&str]); 5] = [
    ("create", &["--tenant", "ten_a", "--body", NONE]),
    (
        "update",
        &[
            "--tenant",
            "ten_a",
            "--service",
            "svc_1",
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
            "--service",
            "svc_1",
            "--expected-revision",
            "7",
        ],
    ),
    (
        "audiences add",
        &[
            "--tenant",
            "ten_a",
            "--service",
            "svc_1",
            "--resource-server",
            "rsrv_1",
            "--expected-revision",
            "7",
        ],
    ),
    (
        "audiences remove",
        &[
            "--tenant",
            "ten_a",
            "--service",
            "svc_1",
            "--resource-server",
            "rsrv_1",
            "--expected-revision",
            "7",
        ],
    ),
];

/// `remote services COMMAND` (one word or `audiences` and its command)
/// with unread files at an endpoint never reached, then `more`.
fn unread_write(command: &str, more: &[&str]) -> Vec<OsString> {
    match command.split_once(' ') {
        Some((group, write)) => {
            let mut arguments = unread(FAMILY, group, more);
            arguments.insert(3, write.into());
            arguments
        }
        None => unread(FAMILY, command, more),
    }
}

/// [`parsed`] of `remote services COMMAND`.
fn parsed_write(command: &str) -> super::Run {
    match command.split_once(' ') {
        Some((group, write)) => parsed(&format!("{FAMILY} {group}"), write),
        None => parsed(FAMILY, command),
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
// write taken (`--service` or `--expected-revision` by a create, `--body`
// by a disable or an audience write, `--resource-server` by a create, an
// update or a disable); `--acknowledge-widening`, `--after`, `--name`,
// `--status` or `--principal` taken by any; `ExpectedRevision::parse` not
// called, or 0 taken; a path value not checked; an `enable`, a `delete` or
// another audiences command taken.
#[test]
fn a_service_write_takes_its_own_flags() {
    for (command, flags) in WRITES {
        assert_eq!(
            remote(&unread_write(command, flags), &[]),
            parsed_write(command),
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
        for (other, value) in [
            ("--acknowledge-widening", None),
            ("--after", Some("svc_0")),
            ("--name", Some("billing")),
            ("--status", Some("disabled")),
            ("--principal", Some("svc_1")),
        ] {
            let mut more = flags.to_vec();
            more.push(other);
            more.extend(value);
            assert_eq!(
                remote(&unread_write(command, &more), &[]),
                usage(&format!("remote services {command} has no flag {other}")),
                "{command} {other}"
            );
        }
        for id in ["Ten_a", "ten/a", "ten.a"] {
            let mut more = flags.to_vec();
            more[1] = id;
            assert_eq!(
                remote(&unread_write(command, &more), &[]),
                usage("--tenant is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"),
                "{command} {id:?}"
            );
        }
    }
    for (command, flag, value) in [
        ("create", "--service", "svc_1"),
        ("create", "--expected-revision", "7"),
        ("create", "--resource-server", "rsrv_1"),
        ("update", "--resource-server", "rsrv_1"),
        ("disable", "--body", NONE),
        ("disable", "--resource-server", "rsrv_1"),
        ("audiences add", "--body", NONE),
        ("audiences remove", "--body", NONE),
    ] {
        let mut more = flags_of(command);
        more.extend([flag, value]);
        assert_eq!(
            remote(&unread_write(command, &more), &[]),
            usage(&format!("remote services {command} has no flag {flag}")),
            "{command} {flag}"
        );
    }
    for command in ["update", "disable", "audiences add", "audiences remove"] {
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
        more[at] = "1";
        assert_eq!(
            remote(&unread_write(command, &more), &[]),
            parsed_write(command),
            "{command}"
        );
        let mut more = flags_of(command);
        more[3] = "svc.1";
        assert_eq!(
            remote(&unread_write(command, &more), &[]),
            usage("--service is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"),
            "{command}"
        );
    }
    for command in ["audiences add", "audiences remove"] {
        let mut more = flags_of(command);
        more[5] = "rsrv/1";
        assert_eq!(
            remote(&unread_write(command, &more), &[]),
            usage("--resource-server is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"),
            "{command}"
        );
    }
    for command in ["delete", "list", "Add", "set", "get"] {
        assert_eq!(
            remote(&["remote", "services", "audiences", command], &[]),
            usage("unknown remote services audiences command (argument 4)"),
            "{command}"
        );
    }
    assert_eq!(
        remote(&["remote", "services", "audiences"], &[]),
        usage("remote services audiences needs a command (argument 4)")
    );
    for command in ["enable", "delete", "audience"] {
        assert_eq!(
            remote(&unread_write(command, &flags_of("disable")), &[]),
            usage("unknown remote services command (argument 3)"),
            "{command}"
        );
    }
}

// Mutant: a write's waits of another class than the write class's (51 s at
// least).
#[test]
fn a_service_write_has_the_write_class_waits() {
    for (command, flags) in WRITES {
        for flag in ["--total-wait", "--idle-wait"] {
            let mut more = flags.to_vec();
            more.extend([flag, "50"]);
            assert_eq!(
                remote(&unread_write(command, &more), &[]),
                usage(&format!(
                    "{flag} is out of range: 51 to 1000000000 seconds for this command"
                )),
                "{command} {flag}"
            );
            let mut more = flags.to_vec();
            more.extend([flag, "51"]);
            assert_eq!(
                remote(&unread_write(command, &more), &[]),
                parsed_write(command),
                "{command} {flag}"
            );
        }
    }
}

// Mutant: the writes' lines or their paragraph dropped from the help; an
// enable, a delete or an audiences list named in it; the audiences group's
// help arms dropped.
#[test]
fn the_help_shows_the_service_writes() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    let create = format!(
        "skyoauth-operator remote services create CONN --tenant ID\n      {:<61}(Unix only)",
        "--body FILE"
    );
    let update = format!(
        "skyoauth-operator remote services update CONN --tenant ID\n      {:<61}(Unix only)",
        "--service ID --body FILE --expected-revision N"
    );
    let disable = format!(
        "skyoauth-operator remote services disable CONN --tenant ID\n      {:<61}(Unix only)",
        "--service ID --expected-revision N"
    );
    let audiences = format!(
        "skyoauth-operator remote services audiences add|remove CONN\n      --tenant ID \
         --service ID --resource-server ID\n      {:<61}(Unix only)",
        "--expected-revision N"
    );
    for text in [
        create.as_str(),
        update.as_str(),
        disable.as_str(),
        audiences.as_str(),
        "remote services create, update, disable, audiences add and audiences\nremove write a \
         service identity of --tenant (required) over one\nconnection, as principal writes do.",
        "disable sends exactly\n{\"status\":\"disabled\",\"expected_revision\":N} to --service.",
        "The service has no short enable, so a disabled service is enabled\nby an update that \
         carries its name, max_scopes and\nmax_resource_constraints back",
        "(written with no whitespace, the fewest escapes and each number in its\nshortest form, \
         at --expected-revision 2^63 - 1) is exit 3, nothing sent;",
        "None is\never gated, and none takes --acknowledge-widening.",
        "is sent all the same, and a 2xx to it is exit 5, as is any\nother unknown outcome of it \
         (check the file before writing again).",
        "a create has no idempotency key; a\nservice or a service principal of that name means \
         the name is held (by\nthis write or another), so do not run it again, but none is \
         inconclusive",
        "get independent confirmation outside this\ncommand (from the tenant's other operators) \
         that no service was created\nby this write before running it again.",
        "a resource server, tenant\nassignment, action, checker, tenant, principal or service \
         write:\napplied;",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for absent in [
        "remote services enable",
        "remote services delete",
        "remote services audiences list",
    ] {
        assert!(!help.stdout.contains(absent), "{absent}: {help:?}");
    }
    for arguments in [
        vec!["remote", "services", "create", "--help"],
        vec!["remote", "services", "update", "-h"],
        vec!["remote", "services", "audiences", "--help"],
        vec!["remote", "services", "audiences", "help"],
        vec!["remote", "services", "audiences", "add", "-h"],
        vec![
            "remote",
            "services",
            "audiences",
            "remove",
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
    use std::{ffi::OsString, fs, path::PathBuf};

    use serde_json::Value;

    use super::FAMILY;
    use crate::{
        cli::{
            HINT, Run,
            remote::{
                ENDPOINT, INSTANCE, remote, remote_command,
                unix::{Files, failed, shared, tls_fixture},
            },
        },
        remote::exchange::{
            OTHER_INSTANCE, Reply, Script, Seen, Server, good_server, kept_identity, response,
        },
    };

    // The shared bodies read here: `service` (`svc_1` of `ten_a`, enabled
    // at revision 1, scopes `orders:read` and `orders:write`, constraints
    // `{"limit":1.5,"n":100,"region":["eu","us"]}`, audiences `rsrv_1` and
    // `rsrv_2`, as a create answers it) and `service_unrendered` (`svc_1`
    // disabled at revision 4, its constraints `null` and no audience, as
    // the short disable and an audience removal can answer it).

    /// The tenant `ten_a`'s services.
    const SERVICES: &str = "/admin/v1/tenants/ten_a/services";

    /// A create's file of the shared service: its name escaped otherwise
    /// than the service writes it, the constraints' members in another
    /// order and a number in another form, the audiences unsorted.
    const CREATE_FILE: &str = r#"{"name":"bill\u0069ng","max_scopes":["orders:read","orders:write"],"max_resource_constraints":{"region":["eu","us"],"n":100,"limit":15e-1},"resource_server_ids":["rsrv_2","rsrv_1"],"status":"enabled"}"#;

    /// An update's file: the shared service's name, scopes, constraints
    /// and status.
    const UPDATE_FILE: &str = r#"{"name":"billing","max_scopes":["orders:read","orders:write"],"max_resource_constraints":{"limit":1.5,"n":100,"region":["eu","us"]},"status":"enabled"}"#;

    /// The short disable, as an update's file.
    const SHORT_FILE: &str = r#"{"status":"disabled"}"#;

    fn applied(object: &str) -> String {
        format!(r#"{{"result":"applied","object":{object}}}"#)
    }

    fn error(status: &str, code: &str) -> Vec<u8> {
        response(status, &format!("{{\"error\":\"{code}\"}}"))
    }

    /// The shared service at `revision`.
    fn service_at(revision: u32) -> String {
        shared("service").replace(r#""revision":1"#, &format!(r#""revision":{revision}"#))
    }

    /// The shared service as a create answers it.
    fn created() -> Vec<u8> {
        response("201 Created", &applied(&shared("service")))
    }

    /// The shared service at revision 2, as an update at 1 answers it.
    fn updated() -> Vec<u8> {
        response("200 OK", &applied(&service_at(2)))
    }

    /// The shared disabled service at revision 4, as the short disable at
    /// 3 answers it.
    fn disabled() -> Vec<u8> {
        response("200 OK", &applied(&shared("service_unrendered")))
    }

    /// The shared service at revision 4, as an audience add at 3 answers
    /// it.
    fn added() -> Vec<u8> {
        response("200 OK", &applied(&service_at(4)))
    }

    /// One run's command: its words after the family, its `--body` file
    /// (`None`: no `--body`) and the flags after CONN.
    struct Write<'a> {
        command: &'a str,
        body: Option<&'a str>,
        flags: &'a [&'a str],
    }

    /// A create of [`CREATE_FILE`] in `ten_a`.
    const CREATE: Write<'static> = Write {
        command: "create",
        body: Some(CREATE_FILE),
        flags: &["--tenant", "ten_a"],
    };

    /// The update of `svc_1` at 1 to [`UPDATE_FILE`].
    const UPDATE: Write<'static> = Write {
        command: "update",
        body: Some(UPDATE_FILE),
        flags: &[
            "--tenant",
            "ten_a",
            "--service",
            "svc_1",
            "--expected-revision",
            "1",
        ],
    };

    /// The update of `svc_1` at 3 that sends the short disable.
    const SHORT: Write<'static> = Write {
        command: "update",
        body: Some(SHORT_FILE),
        flags: &[
            "--tenant",
            "ten_a",
            "--service",
            "svc_1",
            "--expected-revision",
            "3",
        ],
    };

    /// The disable of `svc_1` at 3.
    const DISABLE: Write<'static> = Write {
        command: "disable",
        body: None,
        flags: &[
            "--tenant",
            "ten_a",
            "--service",
            "svc_1",
            "--expected-revision",
            "3",
        ],
    };

    /// The add of `rsrv_2` to `svc_1` at 3.
    const ADD: Write<'static> = Write {
        command: "audiences add",
        body: None,
        flags: &[
            "--tenant",
            "ten_a",
            "--service",
            "svc_1",
            "--resource-server",
            "rsrv_2",
            "--expected-revision",
            "3",
        ],
    };

    /// The removal of `rsrv_3` from `svc_1` at 3.
    const REMOVE: Write<'static> = Write {
        command: "audiences remove",
        body: None,
        flags: &[
            "--tenant",
            "ten_a",
            "--service",
            "svc_1",
            "--resource-server",
            "rsrv_3",
            "--expected-revision",
            "3",
        ],
    };

    /// Every write, each with its own answer when applied.
    fn writes() -> [(&'static Write<'static>, Vec<u8>); 6] {
        [
            (&CREATE, created()),
            (&UPDATE, updated()),
            (&SHORT, disabled()),
            (&DISABLE, disabled()),
            (&ADD, added()),
            (&REMOVE, disabled()),
        ]
    }

    /// The arguments of `write` at `endpoint` with `files`, its `--body`
    /// file written beside them as `body.json`.
    fn arguments(write: &Write<'_>, endpoint: &str, files: &Files) -> Vec<OsString> {
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let (family_command, command) = write
            .command
            .split_once(' ')
            .map_or((write.command, None), |(group, command)| {
                (group, Some(command))
            });
        let mut arguments = remote_command(
            FAMILY,
            family_command,
            endpoint,
            [&paths[0], &paths[1], &paths[2]],
            write.flags,
        );
        if let Some(command) = command {
            arguments.insert(3, command.into());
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

    /// [`run_at`] of this instance.
    fn run(write: &Write<'_>, answer: Vec<u8>) -> (Run, Seen) {
        run_at(write, INSTANCE, answer)
    }

    /// Runs `write` at an endpoint never reached: the refusals before any
    /// connection.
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

    /// `file` (an object) with `"expected_revision":N` appended.
    fn with_revision(file: &str, revision: &str) -> String {
        format!(
            "{},\"expected_revision\":{revision}}}",
            &file[..file.len() - 1]
        )
    }

    /// The shared `service`'s text lines, then `result: applied`.
    const CREATED_TEXT: &str = "id: \"svc_1\"\n\
        tenant_id: \"ten_a\"\n\
        name: \"billing\"\n\
        max_scopes: [\"orders:read\",\"orders:write\"]\n\
        max_resource_constraints: {\"limit\":1.5,\"n\":100,\"region\":[\"eu\",\"us\"]}\n\
        resource_server_ids: [\"rsrv_1\",\"rsrv_2\"]\n\
        status: \"enabled\"\n\
        revision: 1\n\
        result: applied\n";

    // Mutants: a create not a `POST` of the file as given to the tenant's
    // services; an update not a `PATCH` of `--service` of `--tenant`, its
    // revision not appended; a disable not exactly the short body; an add
    // not a `POST` of the resource server to the service's audiences; a
    // removal not a `DELETE` of the resource server's path with the
    // revision alone; the applied service printed in another form, `--json`
    // ignored; a create's constraints compared as text (members in another
    // order, a number in another form) or its audiences unsorted; the short
    // disable's or a removal's `null` constraints refused.
    #[test]
    fn each_service_write_sends_its_body_and_prints_its_answer() {
        let (printed, seen) = run(&CREATE, created());
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: CREATED_TEXT.to_owned(),
                stderr: String::new(),
            }
        );
        sent(&seen, &format!("POST {SERVICES} HTTP/1.1\r\n"), CREATE_FILE);
        let one = format!("{SERVICES}/svc_1");
        for (write, answer, expected, start, body) in [
            (
                &UPDATE,
                updated(),
                service_at(2),
                format!("PATCH {one} HTTP/1.1\r\n"),
                with_revision(UPDATE_FILE, "1"),
            ),
            (
                &SHORT,
                disabled(),
                shared("service_unrendered"),
                format!("PATCH {one} HTTP/1.1\r\n"),
                r#"{"status":"disabled","expected_revision":3}"#.to_owned(),
            ),
            (
                &DISABLE,
                disabled(),
                shared("service_unrendered"),
                format!("PATCH {one} HTTP/1.1\r\n"),
                r#"{"status":"disabled","expected_revision":3}"#.to_owned(),
            ),
            (
                &ADD,
                added(),
                service_at(4),
                format!("POST {one}/audiences HTTP/1.1\r\n"),
                r#"{"resource_server_id":"rsrv_2","expected_revision":3}"#.to_owned(),
            ),
            (
                &REMOVE,
                disabled(),
                shared("service_unrendered"),
                format!("DELETE {one}/audiences/rsrv_3 HTTP/1.1\r\n"),
                r#"{"expected_revision":3}"#.to_owned(),
            ),
        ] {
            let flags: Vec<&str> = write.flags.iter().copied().chain(["--json"]).collect();
            let json = Write {
                flags: &flags,
                ..*write
            };
            let (printed, seen) = run(&json, answer);
            assert_eq!(printed.code, 0, "{}: {printed:?}", write.command);
            let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
            let mut expected: Value = serde_json::from_str(&expected).unwrap();
            expected["result"] = "applied".into();
            assert_eq!(shown, expected, "{printed:?}");
            sent(&seen, &start, &body);
        }
        // A create with no audience, answered with none.
        let none = CREATE_FILE.replace(r#"["rsrv_2","rsrv_1"]"#, "[]");
        let answer = shared("service").replace(r#"["rsrv_1","rsrv_2"]"#, "[]");
        let write = Write {
            body: Some(&none),
            ..CREATE
        };
        let (printed, seen) = run(&write, response("201 Created", &applied(&answer)));
        assert_eq!(printed.code, 0, "{printed:?}");
        sent(&seen, &format!("POST {SERVICES} HTTP/1.1\r\n"), &none);
    }

    /// `template`, an object whose one `PAD` is the content of a string,
    /// with `PAD` replaced by `x`s to make it `total` bytes long.
    fn padded(template: &str, total: usize) -> String {
        template.replace("PAD", &"x".repeat(total - (template.len() - 3)))
    }

    /// A create's file whose constraints hold a string to pad.
    const CREATE_PADDED: &str = r#"{"name":"billing","max_scopes":[],"max_resource_constraints":{"p":"PAD"},"resource_server_ids":[],"status":"enabled"}"#;

    /// An update's file whose constraints hold a string to pad, disabling.
    const UPDATE_PADDED: &str = r#"{"name":"billing","max_scopes":[],"max_resource_constraints":{"p":"PAD"},"status":"disabled"}"#;

    /// The refusal of a body that leaves no room for the update that
    /// enables it.
    fn no_room(command: &str) -> Run {
        failed(
            3,
            &format!(
                "remote services {command}: --body: an update that sends back the file's name, \
                 max_scopes and max_resource_constraints (the one way to enable a disabled \
                 service) could be larger than 65536 bytes even with no whitespace, so a service \
                 written so could not be enabled again with these values once disabled"
            ),
        )
    }

    // Mutants: a `--body` file's syntax fault sent, or not exit 1; a member
    // a flag gives (`expected_revision` on an update,
    // `acknowledge_widening` on any) sent, or not exit 2; a file over 64
    // KiB read, or with the appended revision over it sent; a create, or
    // an update that disables, whose values the update enabling it could
    // not carry within 64 KiB sent, or not exit 3; that rule applied to an
    // update that enables, or to a body that leaves room.
    #[test]
    fn a_body_the_client_refuses_is_never_sent() {
        let with = |write: &Write<'static>, body: &'static str| Write {
            body: Some(body),
            ..*write
        };
        assert_eq!(
            refused(&with(&CREATE, "{\"a\":1,\"a\":2}")),
            failed(
                1,
                "remote services create: --body: the file names a member twice in one object"
            )
        );
        assert_eq!(
            refused(&with(&UPDATE, "[]")),
            failed(
                1,
                "remote services update: --body: the file is not one JSON object"
            )
        );
        for (write, file, member) in [
            (
                &CREATE,
                r#"{"acknowledge_widening":true}"#,
                "acknowledge_widening, which only --acknowledge-widening gives",
            ),
            (
                &UPDATE,
                r#"{"acknowledge_widening":false}"#,
                "acknowledge_widening, which only --acknowledge-widening gives",
            ),
            (
                &UPDATE,
                r#"{"expected_revision":1}"#,
                "expected_revision, which --expected-revision gives",
            ),
        ] {
            assert_eq!(
                refused(&with(write, file)),
                Run {
                    code: 2,
                    stdout: String::new(),
                    stderr: format!(
                        "skyoauth-operator: remote services {}: --body: the file names {member}: \
                         take it out of the file\n{HINT}",
                        write.command
                    ),
                },
                "{} {file}",
                write.command
            );
        }
        let cap = 65_536;
        let exact = padded(r#"{"a":"PAD"}"#, cap);
        let over = format!(" {exact}");
        let over_write = Write {
            body: Some(&over),
            ..CREATE
        };
        assert_eq!(
            refused(&over_write),
            failed(3, "--body: the file is larger than 65536 bytes")
        );
        let exact_write = Write {
            body: Some(&exact),
            ..UPDATE
        };
        assert_eq!(
            refused(&exact_write),
            failed(
                3,
                "remote services update: --body: with the members its flags add, the body is \
                 larger than 65536 bytes"
            )
        );
        // A create grows by 15 bytes into its widest update (its audiences
        // out, `"expected_revision":9223372036854775807` in), a disabling
        // update by 39.
        let crowded = padded(CREATE_PADDED, cap - 14);
        let crowded_update = padded(UPDATE_PADDED, cap - 38);
        for (write, body, command) in [
            (&CREATE, &crowded, "create"),
            (&UPDATE, &crowded_update, "update"),
        ] {
            let run = refused(&Write {
                body: Some(body),
                ..*write
            });
            assert_eq!(run, no_room(command), "{command}");
        }
        // One byte less, each leaves room; an update that enables is held
        // to its own body only: each is sent.
        let roomy = padded(CREATE_PADDED, cap - 15);
        let roomy_update = padded(UPDATE_PADDED, cap - 39);
        let enabling = crowded_update.replace(r#""disabled""#, r#""enabled""#);
        for (write, body) in [
            (&CREATE, &roomy),
            (&UPDATE, &roomy_update),
            (&UPDATE, &enabling),
        ] {
            let write = Write {
                body: Some(body),
                ..*write
            };
            let (printed, seen) = run(&write, error("400 Bad Request", "invalid_request"));
            assert_eq!(printed.code, 1, "{printed:?}");
            assert_eq!(seen.requests.len(), 2);
        }
    }

    /// The reconcile of a 202 to any service write.
    const PENDING: &str = "Reconcile first: the service answered this write with a pending \
                           (202) status, which it never does (it applies every service identity \
                           write at once), so its outcome is unknown. Do not run this command \
                           again now: read the tenant's service identities with remote services \
                           list --json (the same --tenant, every page, following next with \
                           --after) and the tenant's open operations with remote operations list \
                           --tenant --json (every page), and get independent confirmation \
                           outside this command (from the tenant's other operators and \
                           approvers) of what was applied or queued before any retry.";

    // Mutants: a 202 to any service write, whole or failed after its
    // status line, printed as pending or applied, or given no reconcile, or
    // a principal write's.
    #[test]
    fn a_202_is_exit_5() {
        let queued = format!(
            r#"{{"result":"pending","operation":{}}}"#,
            shared("operation_binding_enable")
        );
        let whole = response("202 Accepted", &queued);
        let mut cut = whole.clone();
        cut.truncate(cut.len() - 5);
        for (write, _) in writes() {
            for answer in [whole.clone(), cut.clone()] {
                let (printed, seen) = run(write, answer);
                assert_eq!(
                    printed,
                    failed(
                        5,
                        &format!(
                            "remote services {}: the write was sent, but it was answered with a \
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
    // principal write's among them); a hint on a refusal that has none
    // (`invalid_request`, `forbidden`, a disable's or a removal's
    // `conflict` or `tenant_disabled`, an add's `not_found`); a create's
    // `conflict` hint naming audiences when it sends none, or not when it
    // does; a full update's `stale_revision` hint not naming what it
    // replaces, or the short disable's naming it; a refusal taken as exit
    // 5 or 6; another instance written to.
    #[test]
    fn each_refusal_of_a_service_write_has_its_exit_and_hint() {
        let create_conflict = "a service identity or a service principal of the tenant holds the \
                               body's name already, enabled or not (a name is unique among \
                               each), or an audience the body lists is not assigned to the \
                               tenant, is assigned by a disabled assignment, or is listed twice: \
                               look for the name in remote services list --json and remote \
                               principals list --json (the same --tenant, every page), comparing \
                               each name with the body's as a JSON string, and for each \
                               audience's assignment in remote tenant-assignments list --json \
                               (--resource-server set to the audience, every page), comparing \
                               each tenant_id with --tenant as a JSON string and reading its \
                               status: the service holding the name now does not show which \
                               write created it";
        let named_conflict = "a service identity or a service principal of the tenant holds the \
                              body's name already, enabled or not (a name is unique among each); \
                              if an earlier create may have committed, look for it in remote \
                              services list --json and remote principals list --json (the same \
                              --tenant, every page), comparing each name with the body's as a \
                              JSON string: the service holding the name now does not show which \
                              write created it";
        let update_conflict = "another service identity of the tenant holds the body's name, \
                               enabled or not: find it in remote services list --json (the same \
                               --tenant, every page), comparing each name with the body's as a \
                               JSON string, before choosing another name";
        let update_stale = "if an earlier attempt of this write may have committed, read the \
                            service with remote services get --json (the same --tenant and \
                            --service) and compare its revision with --expected-revision, and \
                            its name, status, max_scopes and max_resource_constraints with the \
                            body's, each as a JSON value, before writing again: equal values \
                            show what the service holds now, not which write set them";
        let disable_stale = "if an earlier attempt of this write may have committed, read the \
                             service with remote services get (the same --tenant and --service) \
                             and compare its revision with --expected-revision and its status \
                             with disabled before writing again: a disabled service shows its \
                             state now, not which write disabled it";
        let audience_stale = "if an earlier attempt of this write may have committed, read the \
                              service with remote services get --json (the same --tenant and \
                              --service) and compare its revision with --expected-revision and \
                              look for --resource-server in its resource_server_ids, comparing \
                              each with it as a JSON string, before writing again";
        let create_disabled = "the tenant is disabled, and a disabled tenant takes no new \
                               service: read it with remote tenants get (the same --tenant)";
        let update_disabled = "the tenant is disabled, and in a disabled tenant a service takes \
                               only a write that changes nothing but its status to disabled (a \
                               disable, or an update whose name, max_scopes and \
                               max_resource_constraints equal the stored ones, with status \
                               disabled): read the service with remote services get --json (the \
                               same --tenant and --service) and compare those members with the \
                               body's as JSON values";
        let add_conflict = "the resource server is among the service's audiences already, is not \
                            assigned to the tenant or only by a disabled assignment, or the \
                            service holds 1,024 audiences: read the service with remote services \
                            get --json (the same --tenant and --service) and look for \
                            --resource-server in its resource_server_ids, and the tenant's \
                            assignment with remote tenant-assignments list --json (the same \
                            --resource-server), every page (run it again with --after set to \
                            each page's next until next is null), comparing each tenant_id with \
                            --tenant as a JSON string and reading its status";
        let add_disabled = "the tenant is disabled, and a disabled tenant's services take no new \
                            audience: read it with remote tenants get (the same --tenant)";
        let remove_missing = "no such tenant or service of it, or the resource server is not \
                              among the service's audiences: read the service with remote \
                              services get --json (the same --tenant and --service) and look for \
                              --resource-server in its resource_server_ids, comparing each with \
                              it as a JSON string";
        let no_audience = CREATE_FILE.replace(r#"["rsrv_2","rsrv_1"]"#, "[]");
        let named = Write {
            body: Some(&no_audience),
            ..CREATE
        };
        for (write, (status, code), hint) in [
            (&CREATE, ("409 Conflict", "conflict"), Some(create_conflict)),
            (&named, ("409 Conflict", "conflict"), Some(named_conflict)),
            (&UPDATE, ("409 Conflict", "conflict"), Some(update_conflict)),
            (&SHORT, ("409 Conflict", "conflict"), None),
            (&DISABLE, ("409 Conflict", "conflict"), None),
            (&REMOVE, ("409 Conflict", "conflict"), None),
            (&ADD, ("409 Conflict", "conflict"), Some(add_conflict)),
            (
                &UPDATE,
                ("409 Conflict", "stale_revision"),
                Some(update_stale),
            ),
            (
                &SHORT,
                ("409 Conflict", "stale_revision"),
                Some(disable_stale),
            ),
            (
                &DISABLE,
                ("409 Conflict", "stale_revision"),
                Some(disable_stale),
            ),
            (
                &ADD,
                ("409 Conflict", "stale_revision"),
                Some(audience_stale),
            ),
            (
                &REMOVE,
                ("409 Conflict", "stale_revision"),
                Some(audience_stale),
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
            (
                &ADD,
                ("409 Conflict", "tenant_disabled"),
                Some(add_disabled),
            ),
            (&SHORT, ("409 Conflict", "tenant_disabled"), None),
            (&DISABLE, ("409 Conflict", "tenant_disabled"), None),
            (&REMOVE, ("409 Conflict", "tenant_disabled"), None),
            (
                &REMOVE,
                ("404 Not Found", "not_found"),
                Some(remove_missing),
            ),
            (&ADD, ("404 Not Found", "not_found"), None),
            (&UPDATE, ("404 Not Found", "not_found"), None),
            (&CREATE, ("400 Bad Request", "invalid_request"), None),
            (&UPDATE, ("400 Bad Request", "invalid_request"), None),
            (&DISABLE, ("403 Forbidden", "forbidden"), None),
        ] {
            let (printed, seen) = run(write, error(status, code));
            let line = hint.map_or_else(String::new, |hint| format!("\n{hint}"));
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!(
                        "remote services {}: refused by the server: {code}{line}",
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
                "remote services create: the server's instance_id is not --instance-id: this \
                 endpoint is not the expected installation, or --instance-id is wrong"
            )
        );
        assert_eq!(seen.requests.len(), 1);
    }

    /// The part of every revision-checked reconcile that reads the stored
    /// revision below `--expected-revision`, for the write named `verb`.
    fn below(verb: &str) -> String {
        format!(
            "below it, --expected-revision was too high, so the {verb} was not applied (the \
             service refuses it, stale_revision), but do not simply run it again: check that \
             --tenant and --service name the service intended, review its current state and \
             write afresh at its actual revision"
        )
    }

    // Mutants: an unknown outcome without the read that reconciles it, or
    // with another write's (a principal's among them); a create's
    // reconcile not over both lists with every page, not saying a service
    // or a service principal of that name means the name is held, or
    // taking none as proof; a revision-checked reconcile without the case
    // of a stored revision below --expected-revision; a full update's not
    // comparing all four members it replaces as JSON values; the short
    // disable's not a disable's; an audience write's not looking for
    // --resource-server, or the add's and the removal's swapped; the
    // settle wait dropped; a widening clause added; an answer of another
    // service or state taken.
    #[test]
    fn each_unknown_outcome_has_its_reconcile() {
        let server_error = || error("500 Internal Server Error", "server_error");
        let settle = "\nReconcile first: wait until the request has settled, at least the \
                      write's request deadline (50 s at";
        let create_end = "Then read the tenant's service identities with remote services list \
                          --json (the same --tenant), every page (run it again with --after set \
                          to each page's next until next is null), and its service principals \
                          with remote principals list --json (the same --tenant, every page). A \
                          create has no idempotency key. A name is unique among a tenant's \
                          service identities and among its service principals, so a service \
                          identity, or a service principal, whose name equals the body's name as \
                          a JSON string means the name is held (by this create or another write; \
                          the lists do not show which): do not run this create again. None is \
                          inconclusive: an update can have given another name to a service this \
                          create made (the lists show no history), and a repeat would then make \
                          a second service; so review each service identity of that list not \
                          known before (its id, name, status and revision, against when this \
                          command ran), and get independent confirmation outside this command \
                          (from the tenant's other operators) that no service was created by \
                          this write before running it again. A create is never gated: no \
                          pending operation is from it.\n";
        let get_json = "Then read the service with remote services get --json (the same --tenant \
                        and --service): its revision still --expected-revision means the";
        let get = "Then read the service with remote services get (the same --tenant and \
                   --service): its revision still --expected-revision means the disable";
        let disable_end = "past it and disabled, the write committed (this one or another): do \
                           not run it again; past it otherwise, another write intervened: review \
                           before writing. A disable is never gated: no pending operation is \
                           from it, and a repeat of an applied disable is refused (its revision \
                           has moved), so this read is enough.\n";
        let update_parts = vec![
            get_json.to_owned(),
            below("update"),
            "past it, compare its name, status, max_scopes (element for element, in order) and \
             max_resource_constraints with the body's, each as a JSON value (an object's members \
             in any order, a number by its value): all equal, it holds what was sent (this write \
             or another committed it): do not run it again; any differing, another write \
             intervened: review before writing."
                .to_owned(),
            "a repeat of an applied update is refused (its revision has moved), so this read is \
             enough.\n"
                .to_owned(),
        ];
        let disable_parts = vec![get.to_owned(), below("disable"), disable_end.to_owned()];
        for (write, parts) in [
            (&CREATE, vec![create_end.to_owned()]),
            (&UPDATE, update_parts),
            (&SHORT, disable_parts.clone()),
            (&DISABLE, disable_parts),
            (
                &ADD,
                vec![
                    get_json.to_owned(),
                    below("add"),
                    "past it, look for --resource-server in its resource_server_ids, comparing \
                     each with it as a JSON string: there, the audience is listed (this write or \
                     another added it): do not run it again; absent, another write intervened"
                        .to_owned(),
                ],
            ),
            (
                &REMOVE,
                vec![
                    get_json.to_owned(),
                    below("removal"),
                    "past it, look for --resource-server in its resource_server_ids, comparing \
                     each with it as a JSON string: absent, the audience is out of the set (this \
                     write or another removed it): do not run it again; there, another write \
                     intervened"
                        .to_owned(),
                    "refused (its revision has moved, or the audience is not listed), so this \
                     read is enough.\n"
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
                    .starts_with(&format!("skyoauth-operator: remote services {command}: ")),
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
            for value in ["ten_a", "svc_1", "billing", "rsrv_2", "rsrv_3", "orders"] {
                assert!(!printed.stderr.contains(value), "{value}: {printed:?}");
            }
        }
        // A create's reconcile ends with its own text, not a revision's.
        let (printed, _) = run(&CREATE, server_error());
        assert!(printed.stderr.ends_with(create_end), "{printed:?}");
        let first = shared("service");
        let at_2 = service_at(2);
        let at_4 = service_at(4);
        let unrendered = shared("service_unrendered");
        let answered = |status: &str, object: &str| response(status, &applied(object));
        let ok = |object: &str| answered("200 OK", object);
        let made = |object: &str| answered("201 Created", object);
        for (write, answer) in [
            (&CREATE, ok(&first)),
            (
                &CREATE,
                made(&first.replace(r#""enabled""#, r#""disabled""#)),
            ),
            (&CREATE, made(&first.replace("billing", "billing2"))),
            (
                &CREATE,
                made(&first.replace(
                    r#"["orders:read","orders:write"]"#,
                    r#"["orders:write","orders:read"]"#,
                )),
            ),
            (&CREATE, made(&first.replace(r#""n":100"#, r#""n":101"#))),
            (&CREATE, made(&first.replace(r#""n":100"#, r#""n":100.5"#))),
            (
                &CREATE,
                made(&first.replace(r#""limit":1.5,"#, r#""limit":1.5,"m":1,"#)),
            ),
            (
                &CREATE,
                made(&first.replace(r#"{"limit":1.5,"n":100,"region":["eu","us"]}"#, "null")),
            ),
            (
                &CREATE,
                made(&first.replace(r#"["rsrv_1","rsrv_2"]"#, r#"["rsrv_1"]"#)),
            ),
            (&CREATE, made(&at_2)),
            (&CREATE, made(&first.replace("ten_a", "ten_b"))),
            (&UPDATE, made(&at_2)),
            (&UPDATE, ok(&first)),
            (&UPDATE, ok(&service_at(3))),
            (&UPDATE, ok(&at_2.replace(r#""enabled""#, r#""disabled""#))),
            (
                &UPDATE,
                ok(&at_2.replace(r#""limit":1.5"#, r#""limit":2.5"#)),
            ),
            (&UPDATE, ok(&at_2.replace("svc_1", "svc_2"))),
            (&SHORT, ok(&at_4)),
            (&DISABLE, ok(&at_4)),
            (
                &DISABLE,
                ok(&unrendered.replace(r#""revision":4"#, r#""revision":5"#)),
            ),
            (&DISABLE, ok(&unrendered.replace("svc_1", "svc_2"))),
            (&DISABLE, ok(&unrendered.replace("ten_a", "ten_b"))),
            (&ADD, ok(&unrendered)),
            (
                &ADD,
                ok(&unrendered.replace(
                    r#""resource_server_ids":[]"#,
                    r#""resource_server_ids":["rsrv_2"]"#,
                )),
            ),
            (&ADD, ok(&at_2)),
            (
                &REMOVE,
                ok(&unrendered.replace(
                    r#""resource_server_ids":[]"#,
                    r#""resource_server_ids":["rsrv_3"]"#,
                )),
            ),
            (&REMOVE, made(&unrendered)),
        ] {
            let (printed, _) = run(write, answer);
            assert_eq!(printed.code, 5, "{}: {printed:?}", write.command);
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote services {}: the write was sent, but its response \
                     is not of the route's shape\nReconcile first: ",
                    write.command
                )),
                "{printed:?}"
            );
        }
    }

    /// The reconcile of a 2xx to a body the service refuses.
    const UNACCEPTED: &str = "Reconcile first: the service answered this write with a 2xx \
                              (success) status, but its body lacks a member the service \
                              requires, holds one it does not take, or holds one in a form or of \
                              a value the service or its database refuses (it cannot apply such \
                              a body as sent), so its outcome is unknown. Do not run this \
                              command again now: read the tenant's service identities with \
                              remote services list --json (the same --tenant, every page, \
                              following next with --after) and the tenant's open operations with \
                              remote operations list --tenant --json (every page), and get \
                              independent confirmation outside this command (from the tenant's \
                              other operators and approvers) of what was applied or queued \
                              before any retry.";

    /// The reconcile of another unknown outcome of a body the service
    /// refuses.
    const REFUSED_BODY: &str = "Reconcile first: this write's body lacks a member the service \
                                requires, holds one it does not take, or holds one in a form or \
                                of a value the service or its database refuses (a name, a scope \
                                or an audience it never stores, an audience twice, more than \
                                1,024 audiences, or constraints nested deeper or holding a \
                                number larger than it reads); the service cannot apply such a \
                                body as sent, so check and correct the body before writing \
                                again.\n";

    /// Bodies the service refuses, each with the write that sends it: a
    /// create whose name holds a space, whose audience is listed twice,
    /// whose constraints are an array or hold a number out of range, or
    /// that lacks its status; an update that sends audiences, or whose
    /// scope holds a space; an update of `{"status":"enabled"}` alone.
    fn refused_bodies() -> Vec<(&'static Write<'static>, String)> {
        vec![
            (&CREATE, CREATE_FILE.replace("bill\\u0069ng", "bill ing")),
            (
                &CREATE,
                CREATE_FILE.replace(r#"["rsrv_2","rsrv_1"]"#, r#"["rsrv_1","rsrv_1"]"#),
            ),
            (
                &CREATE,
                CREATE_FILE.replace(
                    r#"{"region":["eu","us"],"n":100,"limit":15e-1}"#,
                    r#"["eu"]"#,
                ),
            ),
            (&CREATE, CREATE_FILE.replace("15e-1", "1e400")),
            (&CREATE, CREATE_FILE.replace(r#","status":"enabled""#, "")),
            (
                &UPDATE,
                UPDATE_FILE.replace(
                    r#""status":"enabled""#,
                    r#""resource_server_ids":[],"status":"enabled""#,
                ),
            ),
            (&UPDATE, UPDATE_FILE.replace("orders:read", "orders read")),
            (&UPDATE, r#"{"status":"enabled"}"#.to_owned()),
        ]
    }

    // Mutants: a create or full update whose body the service refuses not
    // sent as given, or its 400 not exit 1; a 2xx (success) to it printed
    // as applied, or given another write's reconcile; its answer lost given
    // the reconcile of a write the service may have applied, or the 2xx
    // contradiction's text, or another exit than 5; a body the service
    // takes given that text.
    #[test]
    fn a_body_the_service_refuses_is_sent_and_no_success_is_taken() {
        for (write, body) in refused_bodies() {
            let write = Write {
                body: Some(&body),
                ..*write
            };
            let command = write.command;
            let answer = if command == "create" {
                created()
            } else {
                updated()
            };
            let (printed, seen) = run(&write, answer);
            assert_eq!(
                printed,
                failed(
                    5,
                    &format!(
                        "remote services {command}: the write was sent, but it was answered \
                         with a 2xx (success) status although its body lacks a member the \
                         service requires, or holds one in a form it refuses or one it does not \
                         take, which the service never accepts\n{UNACCEPTED}"
                    )
                ),
                "{body}"
            );
            let (start, sent_body) = if command == "create" {
                (format!("POST {SERVICES} HTTP/1.1\r\n"), body.clone())
            } else {
                (
                    format!("PATCH {SERVICES}/svc_1 HTTP/1.1\r\n"),
                    with_revision(&body, "1"),
                )
            };
            sent(&seen, &start, &sent_body);
            let (printed, _) = run(&write, error("400 Bad Request", "invalid_request"));
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!("remote services {command}: refused by the server: invalid_request")
                ),
                "{body}"
            );
            let (printed, seen) = run(&write, Vec::new());
            assert_eq!(seen.requests.len(), 2, "{body}");
            assert_eq!(printed.code, 5, "{body}: {printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote services {command}: the write was sent, but the \
                     connection ended before its response was complete\n"
                )),
                "{printed:?}"
            );
            assert!(printed.stderr.ends_with(REFUSED_BODY), "{printed:?}");
            for absent in ["2xx", "remote services list"] {
                assert!(!printed.stderr.contains(absent), "{absent}: {printed:?}");
            }
        }
        // The bodies the service takes keep their reconcile.
        for (write, _) in writes() {
            let (printed, _) = run(write, Vec::new());
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(!printed.stderr.contains(REFUSED_BODY), "{printed:?}");
            assert!(
                printed.stderr.contains("\nReconcile first: wait"),
                "{printed:?}"
            );
        }
    }

    /// The line after an answered service write's output that cannot be
    /// written.
    const ANSWERED: &str = "the server answered the service write, but its output cannot be \
                            written: read the tenant's services (remote services list or get, \
                            the same --tenant) before writing again\n";

    /// The line after an applied create's output that cannot be written.
    const CREATED: &str = "the service create applied, but its output cannot be written: do \
                           not run it again (a service's name can be changed by an update, after \
                           which a repeat makes a second service); to find its id, read every \
                           page of remote services list --json (the same --tenant): a service \
                           whose name equals the body's name as a JSON string is only a \
                           candidate (an update can free a name for another service), so get \
                           independent confirmation of the id before using it\n";

    // Mutants: a service write the server answered whose output cannot be
    // written not exit 3, or without the line that says what to read (or
    // with a principal write's); an applied create's line not saying it
    // applied and must not be run again, or another write's saying so.
    #[test]
    fn a_service_write_whose_output_is_read_only_is_exit_3() {
        let fixture = tls_fixture();
        for (write, answer) in writes() {
            let line = if write.command == "create" {
                CREATED
            } else {
                ANSWERED
            };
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
