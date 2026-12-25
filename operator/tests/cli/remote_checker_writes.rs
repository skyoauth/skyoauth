//! The checker identity writes (docs/proposals/operator-cli-remote.md,
//! S10b-4: `remote checkers create`, `update`, `tenants add` and `tenants
//! remove`; the service serves no short disable, so there is no
//! `disable`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read: the
//! files named do not exist, and a run would be exit 3), each write's own
//! flags (`--resource-server` always, `--public-key` and `--status` for a
//! create, `--checker`, `--status` and `--expected-revision` for an update
//! and an optional `--public-key`, `--checker`, `--tenant` and
//! `--expected-revision` for a tenant write, no `--body`), `--status`
//! exactly `enabled` or `disabled`, no `--acknowledge-widening`, a stored
//! `--expected-revision`, the write class's shortest waits, and the help.
//! Unix: the `--public-key` file's refusal before any connection (exit 3);
//! against `exchange`'s in-process TLS server, each write's exact request,
//! the applied checker and `result: applied` (`--json` too); a 202 exit 5;
//! each refusal's hint; each unknown outcome's reconcile; an answer of
//! another checker or state exit 5; a key the service never takes sent,
//! its 2xx exit 5 and its lost answer a request to check the file; exit 3
//! when the output cannot be written. Every run is checked as
//! `super::remote::remote` checks one: the endpoint, a path and the key
//! file never printed.

use std::ffi::OsString;

use super::remote::{NONE, parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "checkers";

/// Each write, with the flags that make it parse: its command words after
/// the family, and its flags.
const WRITES: [(&str, &[&str]); 4] = [
    (
        "create",
        &[
            "--resource-server",
            "rsrv_1",
            "--public-key",
            NONE,
            "--status",
            "enabled",
        ],
    ),
    (
        "update",
        &[
            "--resource-server",
            "rsrv_1",
            "--checker",
            "chk_1",
            "--status",
            "disabled",
            "--expected-revision",
            "7",
        ],
    ),
    (
        "tenants add",
        &[
            "--resource-server",
            "rsrv_1",
            "--checker",
            "chk_1",
            "--tenant",
            "ten_a",
            "--expected-revision",
            "7",
        ],
    ),
    (
        "tenants remove",
        &[
            "--resource-server",
            "rsrv_1",
            "--checker",
            "chk_1",
            "--tenant",
            "ten_a",
            "--expected-revision",
            "7",
        ],
    ),
];

/// `remote checkers COMMAND` (one word or `tenants` and its command) with
/// unread files at an endpoint never reached, then `more`.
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

/// [`parsed`] of `remote checkers COMMAND`.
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

// Mutants: a required flag of a write made optional (`--public-key` of a
// create, `--status` of an update among them); a flag of another write
// taken (`--expected-revision` or `--checker` by a create, `--tenant` by
// an update, `--public-key` or `--status` by a tenant write); `--body`,
// `--acknowledge-widening` or `--after` taken by any;
// `ExpectedRevision::parse` not called, or 0 taken; a path value not
// checked; a `--status` other than `enabled` or `disabled` taken; a
// `disable` or another tenants command taken.
#[test]
fn a_checker_write_takes_its_own_flags() {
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
            ("--body", Some(NONE)),
            ("--after", Some("chk_0")),
            ("--action", Some("act_1")),
        ] {
            let mut more = flags.to_vec();
            more.push(other);
            more.extend(value);
            assert_eq!(
                remote(&unread_write(command, &more), &[]),
                usage(&format!("remote checkers {command} has no flag {other}")),
                "{command} {other}"
            );
        }
        let mut more = flags.to_vec();
        more[1] = "rsrv/1";
        assert_eq!(
            remote(&unread_write(command, &more), &[]),
            usage("--resource-server is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"),
            "{command}"
        );
    }
    // An update's key is optional: with it, a rotation.
    let mut more = flags_of("update");
    more.extend(["--public-key", NONE]);
    assert_eq!(
        remote(&unread_write("update", &more), &[]),
        parsed_write("update")
    );
    for (command, flag, value) in [
        ("create", "--expected-revision", "7"),
        ("create", "--checker", "chk_1"),
        ("create", "--tenant", "ten_a"),
        ("update", "--tenant", "ten_a"),
        ("tenants add", "--public-key", NONE),
        ("tenants add", "--status", "enabled"),
        ("tenants remove", "--status", "disabled"),
    ] {
        let mut more = flags_of(command);
        more.extend([flag, value]);
        assert_eq!(
            remote(&unread_write(command, &more), &[]),
            usage(&format!("remote checkers {command} has no flag {flag}")),
            "{command} {flag}"
        );
    }
    for command in ["create", "update"] {
        for status in ["Enabled", "on", "enabled ", "true"] {
            let mut more = flags_of(command);
            let at = more.iter().position(|flag| *flag == "--status").unwrap() + 1;
            more[at] = status;
            assert_eq!(
                remote(&unread_write(command, &more), &[]),
                usage("--status must be enabled or disabled"),
                "{command} {status:?}"
            );
        }
    }
    for command in ["update", "tenants add", "tenants remove"] {
        for revision in ["-1", "07", "x"] {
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
        more[3] = "chk.1";
        assert_eq!(
            remote(&unread_write(command, &more), &[]),
            usage("--checker is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"),
            "{command}"
        );
    }
    for command in ["tenants add", "tenants remove"] {
        let mut more = flags_of(command);
        more[5] = "Ten_a";
        assert_eq!(
            remote(&unread_write(command, &more), &[]),
            usage("--tenant is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"),
            "{command}"
        );
    }
    // No disable: the service serves none, so it is an update.
    assert_eq!(
        remote(
            &unread(
                FAMILY,
                "disable",
                &[
                    "--resource-server",
                    "rsrv_1",
                    "--checker",
                    "chk_1",
                    "--expected-revision",
                    "7"
                ]
            ),
            &[]
        ),
        usage("unknown remote checkers command (argument 3)")
    );
    for command in ["delete", "list", "Add", "set"] {
        assert_eq!(
            remote(&["remote", "checkers", "tenants", command], &[]),
            usage("unknown remote checkers tenants command (argument 4)"),
            "{command}"
        );
    }
    assert_eq!(
        remote(&["remote", "checkers", "tenants"], &[]),
        usage("remote checkers tenants needs a command (argument 4)")
    );
}

// Mutant: a write's waits of another class than the write class's (51 s at
// least).
#[test]
fn a_checker_write_has_the_write_class_waits() {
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

// Mutant: the writes' lines or their paragraph dropped from the help; a
// disable named in it; the tenants group's help arms dropped.
#[test]
fn the_help_shows_the_checker_writes() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    let create = format!(
        "skyoauth-operator remote checkers create CONN --resource-server ID\n      \
         {:<61}(Unix only)",
        "--public-key FILE --status enabled|disabled"
    );
    let update = format!(
        "skyoauth-operator remote checkers update CONN --resource-server ID\n      --checker \
         ID [--public-key FILE] --status enabled|disabled\n      {:<61}(Unix only)",
        "--expected-revision N"
    );
    let tenants = format!(
        "skyoauth-operator remote checkers tenants add|remove CONN\n      --resource-server ID \
         --checker ID --tenant ID\n      {:<61}(Unix only)",
        "--expected-revision N"
    );
    for text in [
        create.as_str(),
        update.as_str(),
        tenants.as_str(),
        "remote checkers create, update, tenants add and tenants remove write a\nchecker \
         identity of --resource-server (required)",
        "there is no disable: the service has no short disable of a\nchecker, so a checker is \
         disabled by an update with --status disabled and\nno --public-key.",
        "None is ever gated, and none takes --acknowledge-widening.",
        "a key of another form is sent all the\nsame, and a 2xx to it is exit 5",
        "a key that cannot be\nchecked (the cryptographic provider fails) is exit 6, before any\n\
         connection, nothing sent.",
        "tenant_disabled: tenants add of a disabled tenant",
        "a resource server, tenant\nassignment, action, checker, tenant, principal or service \
         write:\napplied;",
        "the --tenant in its allowed_tenant_ids, at most 1,024 of them (add), or\nnot (remove)",
        "a create has no idempotency key; a checker holding the key means\n\
         the key is registered (by this write or another, a create or a rotation),\n\
         so do not run it again, but none is inconclusive (an\nupdate can have replaced an \
         applied create's key since, and a repeat then\nmakes a second checker), so also review \
         each checker of that list not\nknown before and get independent confirmation outside \
         this command (from\nthe instance's other operators) that no checker was created by \
         this write\nbefore running it again.",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    // A create's advice never rests on the key alone: the key can change.
    assert!(
        !help.stdout.contains("only once no checker holds the key"),
        "{help:?}"
    );
    assert!(!help.stdout.contains("remote checkers disable"), "{help:?}");
    for arguments in [
        vec!["remote", "checkers", "create", "--help"],
        vec!["remote", "checkers", "update", "-h"],
        vec!["remote", "checkers", "tenants", "--help"],
        vec!["remote", "checkers", "tenants", "help"],
        vec!["remote", "checkers", "tenants", "add", "-h"],
        vec![
            "remote",
            "checkers",
            "tenants",
            "remove",
            "--resource-server",
            "rsrv_1",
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

    // The shared bodies read here: `checker` (`chk_1` of `rsrv_1`, RFC
    // 8032's first Ed25519 key, enabled, no tenant, revision 1, as a
    // create answers it) and `checker_tenants` (`chk_1` at revision 4,
    // RFC 6979's P-256 key, disabled, tenants `ten_a` and `ten_b`).

    /// RFC 8032's first Ed25519 test key as a DER `SubjectPublicKeyInfo`.
    const ED25519: [u8; 44] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0xd7, 0x5a, 0x98,
        0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1,
        0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
    ];

    /// [`ED25519`] as the body sends it.
    const ED25519_TEXT: &str = "MCowBQYDK2VwAyEA11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

    /// RFC 6979's P-256 key as the 91-byte `SubjectPublicKeyInfo`.
    const P256: [u8; 91] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x60, 0xfe, 0xd4,
        0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d, 0x68, 0xc0, 0x49,
        0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2, 0x9f, 0xb6, 0x79,
        0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28, 0xbc, 0x64,
        0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22,
        0x99,
    ];

    /// [`P256`] as the body sends it.
    const P256_TEXT: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEYP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Z5A_4QCLi8maQa6elWKLxk8vGyDC1-n1F3o8KU1EYimQ";

    /// The checkers of the shared resource server.
    const CHECKERS: &str = "/admin/v1/resource-servers/rsrv_1/checker-identities";

    fn applied(object: &str) -> String {
        format!(r#"{{"result":"applied","object":{object}}}"#)
    }

    fn error(status: &str, code: &str) -> Vec<u8> {
        response(status, &format!("{{\"error\":\"{code}\"}}"))
    }

    /// The shared checker as a create answers it.
    fn created() -> Vec<u8> {
        response("201 Created", &applied(&shared("checker")))
    }

    /// The shared checker at revision 4, as a write at 3 answers it.
    fn at_4() -> Vec<u8> {
        response("200 OK", &applied(&shared("checker_tenants")))
    }

    /// One run's command: its words after the family, the key file's
    /// bytes (`None`: no `--public-key`) and the flags after CONN.
    struct Write<'a> {
        command: &'a str,
        key: Option<&'a [u8]>,
        flags: &'a [&'a str],
    }

    /// A create of [`ED25519`], enabled.
    const CREATE: Write<'static> = Write {
        command: "create",
        key: Some(&ED25519),
        flags: &["--resource-server", "rsrv_1", "--status", "enabled"],
    };

    /// The rotation of `chk_1` at 3 to [`P256`], disabled.
    const ROTATE: Write<'static> = Write {
        command: "update",
        key: Some(&P256),
        flags: &[
            "--resource-server",
            "rsrv_1",
            "--checker",
            "chk_1",
            "--status",
            "disabled",
            "--expected-revision",
            "3",
        ],
    };

    /// The disable of `chk_1` at 3: an update without a key.
    const DISABLE: Write<'static> = Write {
        command: "update",
        key: None,
        flags: &[
            "--resource-server",
            "rsrv_1",
            "--checker",
            "chk_1",
            "--status",
            "disabled",
            "--expected-revision",
            "3",
        ],
    };

    /// The add of `ten_b` to `chk_1` at 3.
    const ADD: Write<'static> = Write {
        command: "tenants add",
        key: None,
        flags: &[
            "--resource-server",
            "rsrv_1",
            "--checker",
            "chk_1",
            "--tenant",
            "ten_b",
            "--expected-revision",
            "3",
        ],
    };

    /// The removal of `ten_c` from `chk_1` at 3.
    const REMOVE: Write<'static> = Write {
        command: "tenants remove",
        key: None,
        flags: &[
            "--resource-server",
            "rsrv_1",
            "--checker",
            "chk_1",
            "--tenant",
            "ten_c",
            "--expected-revision",
            "3",
        ],
    };

    /// The arguments of `write` at `endpoint` with `files`, its key file
    /// written beside them as `key.der`.
    fn arguments(write: &Write<'_>, endpoint: &str, files: &Files) -> Vec<OsString> {
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let (group, command) = write
            .command
            .split_once(' ')
            .map_or(("", write.command), |(group, command)| (group, command));
        let family_command = if group.is_empty() { command } else { group };
        let mut arguments = remote_command(
            FAMILY,
            family_command,
            endpoint,
            [&paths[0], &paths[1], &paths[2]],
            write.flags,
        );
        if !group.is_empty() {
            arguments.insert(3, command.into());
        }
        if let Some(key) = write.key {
            let path = key_path(files);
            fs::write(&path, key).unwrap();
            arguments.extend([OsString::from("--public-key"), path.into()]);
        }
        arguments
    }

    /// Where a run's `--public-key` file is written.
    fn key_path(files: &Files) -> PathBuf {
        files.ca.with_file_name("key.der")
    }

    /// Runs `write` against a server answering the instance read of
    /// `instance`, then `answer`: the run and what the server saw. Neither
    /// the endpoint nor the key's base64url is printed.
    fn run_at(write: &Write<'_>, instance: &str, answer: Vec<u8>) -> (Run, Seen) {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(instance), answer]),
        ));
        let host = server.endpoint();
        let mut hidden = files.hidden.clone();
        hidden.extend([host.clone(), ED25519_TEXT.to_owned(), P256_TEXT.to_owned()]);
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

    /// The write's request, after the instance read: its start (method
    /// and path) and its body.
    fn sent(seen: &Seen, start: &str, body: &str) {
        assert_eq!(seen.requests.len(), 2);
        let request = String::from_utf8(seen.requests[1].clone()).unwrap();
        assert!(request.starts_with(start), "{request}");
        assert!(request.ends_with(&format!("\r\n\r\n{body}")), "{request}");
        assert!(request.contains("\r\nConnection: close\r\n"), "{request}");
    }

    /// The shared `checker`'s text lines, then `result: applied`.
    const CREATED_TEXT: &str = "id: \"chk_1\"\n\
        resource_server_id: \"rsrv_1\"\n\
        public_mtls_identity: \
        \"spki-sha256:06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9\"\n\
        key_algorithm: \"ed25519\"\n\
        allowed_tenant_ids: []\n\
        status: \"enabled\"\n\
        revision: 1\n\
        result: applied\n";

    // Mutants: a create not a `POST` of the key and status to the resource
    // server's checkers; an update not a `PATCH` of `--checker`, its key
    // not the file's (or not `null` without one), its revision dropped; a
    // tenant add not a `POST` of the tenant to the checker's tenants; a
    // removal not a `DELETE` of the tenant's path with the revision alone;
    // the applied checker printed in another form, `--json` ignored.
    #[test]
    fn each_checker_write_sends_its_body_and_prints_its_answer() {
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
            &format!("POST {CHECKERS} HTTP/1.1\r\n"),
            &format!(r#"{{"public_key_der":"{ED25519_TEXT}","status":"enabled"}}"#),
        );
        let one = format!("{CHECKERS}/chk_1");
        for (write, start, body) in [
            (
                &ROTATE,
                format!("PATCH {one} HTTP/1.1\r\n"),
                format!(
                    r#"{{"public_key_der":"{P256_TEXT}","status":"disabled","expected_revision":3}}"#
                ),
            ),
            (
                &DISABLE,
                format!("PATCH {one} HTTP/1.1\r\n"),
                r#"{"public_key_der":null,"status":"disabled","expected_revision":3}"#.to_owned(),
            ),
            (
                &ADD,
                format!("POST {one}/tenants HTTP/1.1\r\n"),
                r#"{"tenant_id":"ten_b","expected_revision":3}"#.to_owned(),
            ),
            (
                &REMOVE,
                format!("DELETE {one}/tenants/ten_c HTTP/1.1\r\n"),
                r#"{"expected_revision":3}"#.to_owned(),
            ),
        ] {
            let mut json = Write { ..*write };
            let flags: Vec<&str> = write.flags.iter().copied().chain(["--json"]).collect();
            json.flags = &flags;
            let (printed, seen) = run(&json, at_4());
            assert_eq!(printed.code, 0, "{printed:?}");
            let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
            let mut expected: Value = serde_json::from_str(&shared("checker_tenants")).unwrap();
            expected["result"] = "applied".into();
            assert_eq!(shown, expected, "{printed:?}");
            sent(&seen, &start, &body);
        }
    }

    // Mutants: the `--public-key` file not read before any connection, or
    // its refusal not exit 3; an update without `--public-key` reading a
    // file.
    #[test]
    fn a_key_file_the_client_refuses_is_never_sent() {
        let files = Files::new(&tls_fixture(), "client_ed25519");
        for (bytes, text) in [
            (&b""[..], "the file is empty"),
            (
                b"-----BEGIN PRIVATE KEY-----\nzq\n-----END PRIVATE KEY-----\n",
                "a private key's PEM section: only a public key is ever sent",
            ),
        ] {
            for write in [&CREATE, &ROTATE] {
                // An endpoint no connection reaches: the file is refused
                // first.
                let arguments = arguments(write, ENDPOINT, &files);
                fs::write(key_path(&files), bytes).unwrap();
                let mut hidden = files.hidden.clone();
                hidden.push("zq".to_owned());
                let printed = remote(&arguments, &hidden);
                assert_eq!(
                    printed,
                    failed(3, &format!("--public-key: {text}")),
                    "{}",
                    write.command
                );
            }
        }
    }

    /// The reconcile of a 202 to any checker write.
    const PENDING: &str = "Reconcile first: the service answered this write with a pending \
                           (202) status, which it never does (it applies every checker write at \
                           once), so its outcome is unknown. Do not run this command again now: \
                           read the resource server's checkers with remote checkers list --json \
                           (the same --resource-server, every page, following next with --after) \
                           and the instance's open operations with remote operations list --json \
                           (every page), and get independent confirmation outside this command \
                           (from the instance's other operators and approvers) of what was \
                           applied or queued before any retry.";

    // Mutants: a 202 to any checker write, whole or failed after its status
    // line, printed as pending or applied, or given no reconcile, or an
    // action write's.
    #[test]
    fn a_202_is_exit_5() {
        let queued = format!(
            r#"{{"result":"pending","operation":{}}}"#,
            shared("operation_binding_enable")
        );
        let whole = response("202 Accepted", &queued);
        let mut cut = whole.clone();
        cut.truncate(cut.len() - 5);
        for write in [&CREATE, &ROTATE, &DISABLE, &ADD, &REMOVE] {
            for answer in [whole.clone(), cut.clone()] {
                let (printed, seen) = run(write, answer);
                assert_eq!(
                    printed,
                    failed(
                        5,
                        &format!(
                            "remote checkers {}: the write was sent, but it was answered with a \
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

    /// How the key's checker is found in a hint.
    const KEY_LISTED: &str = "remote checkers list --json (the same --resource-server), every \
                              page (run it again with --after set to each page's next until \
                              next is null), comparing each public_mtls_identity as a JSON value \
                              with the key's (spki-sha256: and the SHA-256 of the --public-key \
                              file's DER in lowercase hexadecimal)";

    // Mutants: a refusal printed without its hint, or with another's (an
    // action write's among them); a hint on a refusal that has none
    // (`invalid_request`, `forbidden`, `tenant_disabled`, an update's or an
    // add's `not_found`, an update's `conflict` without a key); an update's
    // `stale_revision` hint naming a key when none was sent, or not naming
    // the key sent; a refusal taken as exit 5 or 6; another instance
    // written to.
    #[test]
    fn each_refusal_of_a_checker_write_has_its_exit_and_hint() {
        let create_conflict = format!(
            "a checker of this key exists already, of this or another resource server, enabled \
             or not (a key is held by at most one checker across the instance); if an earlier \
             create may have committed, find it by its key: {KEY_LISTED}"
        );
        let rotate_conflict = format!(
            "another checker holds this key already, of this or another resource server, \
             enabled or not (a key is held by at most one checker across the instance), so the \
             rotation cannot apply while it does; to look for it among this resource server's \
             checkers: {KEY_LISTED}"
        );
        let rotate_stale = "if an earlier attempt of this write may have committed, read the \
                            checker with remote checkers get --json (the same --resource-server \
                            and --checker) and compare its revision with --expected-revision, \
                            its status with --status, and its public_mtls_identity and \
                            key_algorithm with the key's, each as a JSON value, before writing \
                            again";
        let kept_stale = "if an earlier attempt of this write may have committed, read the \
                          checker with remote checkers get --json (the same --resource-server and \
                          --checker) and compare its revision with --expected-revision and its \
                          status with --status as a JSON value (an update without --public-key \
                          keeps the key) before writing again";
        let tenant_stale = "if an earlier attempt of this write may have committed, read the \
                            checker with remote checkers get --json (the same --resource-server \
                            and --checker) and compare its revision with --expected-revision and \
                            look for --tenant in its allowed_tenant_ids, comparing each with it \
                            as a JSON string, before writing again";
        let add_conflict = "the tenant is in the checker's set already, has no assignment of the \
                            resource server, or the set holds 1,024 tenants: read the checker \
                            with remote checkers get --json (the same --resource-server and \
                            --checker) and look for --tenant in its allowed_tenant_ids, and the \
                            tenant's assignment with remote tenant-assignments list --json (the \
                            same --resource-server), every page (run it again with --after set \
                            to each page's next until next is null), comparing each tenant_id \
                            with --tenant as a JSON string";
        let remove_missing = "no such resource server, checker of it or tenant, or the tenant is \
                              not in the checker's set: read the checker with remote checkers \
                              get --json (the same --resource-server and --checker) and look for \
                              --tenant in its allowed_tenant_ids, comparing each with it as a \
                              JSON string";
        for (write, (status, code), hint) in [
            (
                &CREATE,
                ("409 Conflict", "conflict"),
                Some(create_conflict.as_str()),
            ),
            (
                &ROTATE,
                ("409 Conflict", "conflict"),
                Some(rotate_conflict.as_str()),
            ),
            (&DISABLE, ("409 Conflict", "conflict"), None),
            (
                &ROTATE,
                ("409 Conflict", "stale_revision"),
                Some(rotate_stale),
            ),
            (
                &DISABLE,
                ("409 Conflict", "stale_revision"),
                Some(kept_stale),
            ),
            (&ADD, ("409 Conflict", "stale_revision"), Some(tenant_stale)),
            (
                &REMOVE,
                ("409 Conflict", "stale_revision"),
                Some(tenant_stale),
            ),
            (&ADD, ("409 Conflict", "conflict"), Some(add_conflict)),
            (
                &REMOVE,
                ("404 Not Found", "not_found"),
                Some(remove_missing),
            ),
            (&ADD, ("404 Not Found", "not_found"), None),
            (&ADD, ("409 Conflict", "tenant_disabled"), None),
            (&CREATE, ("404 Not Found", "not_found"), None),
            (&CREATE, ("400 Bad Request", "invalid_request"), None),
            (&ROTATE, ("400 Bad Request", "invalid_request"), None),
            (&DISABLE, ("403 Forbidden", "forbidden"), None),
        ] {
            let (printed, seen) = run(write, error(status, code));
            let line = hint.map_or_else(String::new, |hint| format!("\n{hint}"));
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!(
                        "remote checkers {}: refused by the server: {code}{line}",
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
                "remote checkers create: the server's instance_id is not --instance-id: this \
                 endpoint is not the expected installation, or --instance-id is wrong"
            )
        );
        assert_eq!(seen.requests.len(), 1);
    }

    /// The start of every reconcile after a revision-checked write's lost
    /// answer, up to what it compares.
    const BY_REVISION: &str = "Then read the checker with remote checkers get --json (the same \
                               --resource-server and --checker): its revision still \
                               --expected-revision means the ";

    // Mutants: an unknown outcome without the read that reconciles it, or
    // with another write's (an action's among them); a create's reconcile
    // not by the key's identity, not every page with --after, or taking an
    // empty search as proof; an update's reconcile without the case of a
    // stored revision below --expected-revision (written afresh, never
    // simply run again), or comparing the key without --public-key, or not
    // with it; a tenant write's reconcile not looking for --tenant, or the
    // add's and the removal's swapped; the settle wait dropped; a widening
    // clause added; an answer of another checker or state taken.
    #[test]
    fn each_unknown_outcome_has_its_reconcile() {
        let server_error = || error("500 Internal Server Error", "server_error");
        let settle = "\nReconcile first: wait until the request has settled, at least the \
                      write's request deadline (50 s at";
        let create_end = format!(
            "Then find the checker by its key in {KEY_LISTED}: a key is held by at most one \
             checker across the instance, so a checker of the resource server holding it means \
             the key is registered (by this write or another, a create or a rotation): do not \
             run it again. None is inconclusive: an applied create's key can \
             since have been replaced by an update (the list shows no history), so also review \
             each checker of that list not known before, and get independent confirmation \
             outside this command (from the instance's other operators) that no checker was \
             created by this write before running it again. A create is never gated: no pending \
             operation is from it.\n"
        );
        for (write, parts) in [
            (&CREATE, vec![create_end.as_str()]),
            (
                &ROTATE,
                vec![
                    BY_REVISION,
                    "below it, --expected-revision was too high, so the update was not applied \
                     (the service refuses it, stale_revision), but do not simply run it again",
                    "past it, compare its status with --status, its public_mtls_identity with \
                     the key's (spki-sha256: and the SHA-256 of the --public-key file's DER in \
                     lowercase hexadecimal) and its key_algorithm with the key's (ed25519 or \
                     p256), each as a JSON value: all three equal",
                ],
            ),
            (
                &DISABLE,
                vec![
                    BY_REVISION,
                    "write afresh at its actual revision; past it, compare its status with \
                     --status as a JSON value: equal, it holds what was sent (this write or \
                     another committed it; an update without --public-key keeps the key)",
                ],
            ),
            (
                &ADD,
                vec![
                    BY_REVISION,
                    "past it, look for --tenant in its allowed_tenant_ids, comparing each with \
                     it as a JSON string: there, the tenant is in the set (this write or \
                     another added it): do not run it again; absent, another write \
                     intervened",
                ],
            ),
            (
                &REMOVE,
                vec![
                    BY_REVISION,
                    "past it, look for --tenant in its allowed_tenant_ids, comparing each with \
                     it as a JSON string: absent, the tenant is out of the set (this write or \
                     another removed it): do not run it again; there, another write \
                     intervened",
                    "refused (stale_revision: the service checks the revision before the set), \
                     so this read is enough.\n",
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
                    .starts_with(&format!("skyoauth-operator: remote checkers {command}: ")),
                "{printed:?}"
            );
            assert!(printed.stderr.contains(settle), "{printed:?}");
            for part in parts {
                assert!(printed.stderr.contains(part), "{part}: {printed:?}");
            }
            assert!(printed.stderr.ends_with(".\n"), "{printed:?}");
            assert!(
                !printed.stderr.contains("remote operations list"),
                "{printed:?}"
            );
            assert!(!printed.stderr.contains("acknowledge"), "{printed:?}");
            for value in ["rsrv_1", "chk_1", "ten_b", "ten_c"] {
                assert!(!printed.stderr.contains(value), "{value}: {printed:?}");
            }
        }
        // A create's reconcile ends with its own text, not a revision's.
        let (printed, _) = run(&CREATE, server_error());
        assert!(printed.stderr.ends_with(&create_end), "{printed:?}");
        let first = shared("checker");
        let last = shared("checker_tenants");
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
                    &applied(&first.replace("06e3fd8f", "06e3fd8e")),
                ),
            ),
            (&ROTATE, response("200 OK", &applied(&first))),
            (
                &ROTATE,
                response(
                    "200 OK",
                    &applied(&last.replace(r#""p256""#, r#""ed25519""#)),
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
                &REMOVE,
                response("200 OK", &applied(&last.replace("ten_b", "ten_c"))),
            ),
            (
                &ADD,
                response("200 OK", &applied(&last.replace("ten_b", "ten_bb"))),
            ),
        ] {
            let (printed, _) = run(write, answer);
            assert_eq!(printed.code, 5, "{}: {printed:?}", write.command);
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote checkers {}: the write was sent, but its \
                     response is not of the route's shape\nReconcile first: ",
                    write.command
                )),
                "{printed:?}"
            );
        }
    }

    /// The reconcile of a 2xx to a key the service never takes.
    const UNACCEPTED: &str = "Reconcile first: the service answered this write with a 2xx \
                              (success) status, but the --public-key file holds a key the \
                              service never takes (it cannot apply such a key as sent), so its \
                              outcome is unknown. Do not run this command again now: read the \
                              resource server's checkers with remote checkers list --json (the \
                              same --resource-server, every page, following next with --after) \
                              and the instance's open operations with remote operations list \
                              --json (every page), and get independent confirmation outside \
                              this command (from the instance's other operators and approvers) \
                              of what was applied or queued before any retry.";

    /// The reconcile of another unknown outcome of a key the service never
    /// takes.
    const REFUSED_KEY: &str = "Reconcile first: the --public-key file holds a key the service \
                               never takes (only the 44 bytes of an Ed25519 \
                               SubjectPublicKeyInfo or the 91 of a P-256 one with an \
                               uncompressed point, a valid point either way); the service cannot \
                               apply such a key \
                               as sent, so check and correct the --public-key file before \
                               writing again.\n";

    /// Keys the service never takes: an Ed25519 point of small order (the
    /// identity), [`P256`] compressed, [`ED25519`] with a byte more, and
    /// [`P256`] off its curve (its y's last bit flipped, as the service's
    /// `p256_points_are_validated` probes it).
    fn refused_keys() -> [Vec<u8>; 4] {
        let mut small_order = ED25519.to_vec();
        small_order[12..].copy_from_slice(&[0; 32]);
        small_order[12] = 1;
        let mut compressed = vec![
            0x30, 0x39, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x22, 0x00, 0x02,
        ];
        compressed.extend_from_slice(&P256[27..59]);
        let mut longer = vec![0x30, 0x2b];
        longer.extend_from_slice(&ED25519[2..10]);
        longer.extend_from_slice(&[0x22, 0x00]);
        longer.extend_from_slice(&ED25519[12..]);
        longer.push(0);
        let mut off_curve = P256.to_vec();
        off_curve[90] ^= 1;
        [small_order, compressed, longer, off_curve]
    }

    // Mutants: a create or a rotation whose key the service never takes
    // not sent, or its refusal not exit 1; a 2xx (success) to it printed as
    // applied, or given another write's reconcile; its answer lost given a
    // reconcile of a write the service may have applied, or another exit
    // than 5; a key the service takes given that text.
    #[test]
    fn a_key_the_service_refuses_is_sent_and_no_success_is_taken() {
        for key in refused_keys() {
            for (write, answer) in [
                (
                    Write {
                        key: Some(&key),
                        ..CREATE
                    },
                    created(),
                ),
                (
                    Write {
                        key: Some(&key),
                        ..ROTATE
                    },
                    at_4(),
                ),
            ] {
                let command = write.command;
                let (printed, seen) = run(&write, answer);
                assert_eq!(
                    printed,
                    failed(
                        5,
                        &format!(
                            "remote checkers {command}: the write was sent, but it was answered \
                             with a 2xx (success) status although its body lacks a member the \
                             service requires, or holds one in a form it refuses or one it does \
                             not take, which the service never accepts\n{UNACCEPTED}"
                        )
                    ),
                    "{command}"
                );
                assert_eq!(seen.requests.len(), 2);
                let invalid = error("400 Bad Request", "invalid_request");
                let (printed, _) = run(&write, invalid);
                assert_eq!(
                    printed,
                    failed(
                        1,
                        &format!(
                            "remote checkers {command}: refused by the server: invalid_request"
                        )
                    ),
                    "{command}"
                );
                let (printed, seen) = run(&write, Vec::new());
                assert_eq!(seen.requests.len(), 2, "{command}");
                assert_eq!(printed.code, 5, "{command}: {printed:?}");
                assert!(
                    printed.stderr.starts_with(&format!(
                        "skyoauth-operator: remote checkers {command}: the write was sent, but \
                         the connection ended before its response was complete\n"
                    )),
                    "{printed:?}"
                );
                assert!(printed.stderr.ends_with(REFUSED_KEY), "{printed:?}");
            }
        }
        // The keys the service takes keep their reconcile.
        for write in [&CREATE, &ROTATE] {
            let (printed, _) = run(write, Vec::new());
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(!printed.stderr.contains(REFUSED_KEY), "{printed:?}");
            assert!(
                printed.stderr.contains("\nReconcile first: wait"),
                "{printed:?}"
            );
        }
    }

    /// The line after an answered checker write's output that cannot be
    /// written.
    const ANSWERED: &str = "the server answered the checker write, but its output cannot be \
                            written: read the resource server's checkers (remote checkers list \
                            or get) before writing again\n";

    // Mutants: a checker write the server answered whose output cannot be
    // written not exit 3, or without the line that says what to read (or
    // with an action write's).
    #[test]
    fn a_checker_write_whose_output_is_read_only_is_exit_3() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let read_only = files.ca.with_file_name("read-only.txt");
        fs::write(&read_only, b"").unwrap();
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(INSTANCE), created()]),
        ));
        let host = server.endpoint();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_skyoauth-operator"))
            .args(arguments(&CREATE, &host, &files))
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
