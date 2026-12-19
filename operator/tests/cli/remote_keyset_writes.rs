//! The keyset version writes (docs/proposals/operator-cli-remote.md, S9b
//! PR 2b: `remote keyset-versions create`, `enable` and `disable`), run as
//! a process.
//!
//! Portable: their usage errors (exit 2, before any file is read), each
//! write's own flags (`--acknowledge-widening` refused by a disable), each
//! write's class's shortest waits (a create's 91 s, an enable's and a
//! disable's 51 s), and the help. Unix: the create's `--body` file's
//! refusals before any connection (3 for the file over 131,072 bytes or
//! over them with the acknowledgement, 1 for its syntax, 2 for
//! `acknowledge_widening` in it), and a file of exactly 131,072 bytes sent
//! as it is; against `exchange`'s in-process TLS server, the applied
//! version and `result: applied`, the pending operation with `result:
//! pending, not applied` first, each failure's exit code and lines (1 with
//! its hint, 5 with the reads that reconcile it), and exit 3 or 5 when the
//! output cannot be written. Every run is checked as `super::remote::remote`
//! checks one, and also never to print a byte of the body file: a value in
//! its keys and one in its provenance, in every path.

use std::ffi::OsString;

use super::{
    HINT, Run,
    remote::{ENDPOINT, INSTANCE, remote, usage},
};

/// A file that does not exist: a usage error comes before it is read.
const NONE: &str = "no-such-file";

/// Each write, with the flags that make it parse.
const WRITES: [(&str, &[&str]); 3] = [
    (
        "create",
        &["--tenant", "ten_a", "--keyset", "tks_1", "--body", NONE],
    ),
    (
        "enable",
        &[
            "--tenant",
            "ten_a",
            "--keyset",
            "tks_1",
            "--version",
            "tkv_1",
            "--expected-revision",
            "7",
        ],
    ),
    (
        "disable",
        &[
            "--tenant",
            "ten_a",
            "--keyset",
            "tks_1",
            "--version",
            "tkv_1",
            "--expected-revision",
            "7",
        ],
    ),
];

/// `remote keyset-versions WRITE` with CONN at `endpoint` and the files
/// `ca`, `cert` and `key`, then `more`.
fn write(command: &str, endpoint: &str, files: [&OsString; 3], more: &[&str]) -> Vec<OsString> {
    let mut arguments: Vec<OsString> =
        ["remote", "keyset-versions", command, "--endpoint", endpoint]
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
                "skyoauth-operator: remote keyset-versions {command} needs a Unix system: the \
                 first release is Linux only\n{HINT}"
            ),
        }
    }
}

// Mutants: a required flag of a write made optional; a flag of another
// write taken (`--body` by an enable or a disable, `--version` or
// `--expected-revision` by a create, `--acknowledge-widening` by a
// disable); the switch taking a value or given twice; a path value or the
// revision not checked.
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
            usage("remote keyset-versions disable has no flag --acknowledge-widening")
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
            for extra in [
                &["--acknowledge-widening", "true"][..],
                &["--acknowledge-widening=true"],
            ] {
                let mut valued = flags.to_vec();
                valued.extend(extra);
                assert_eq!(
                    remote(&unread(command, &valued), &[]),
                    usage(&format!(
                        "argument {} is not a flag of remote keyset-versions {command}",
                        valued.len() + 13
                    )),
                    "{command} {extra:?}"
                );
            }
        }
    }
    for (command, flag, value) in [
        ("disable", "--body", NONE),
        ("enable", "--body", NONE),
        ("create", "--expected-revision", "7"),
        ("create", "--version", "tkv_1"),
        ("enable", "--source", "tsrc_1"),
    ] {
        let mut more = WRITES
            .iter()
            .find(|(name, _)| *name == command)
            .unwrap()
            .1
            .to_vec();
        more.extend([flag, value]);
        assert_eq!(
            remote(&unread(command, &more), &[]),
            usage(&format!(
                "remote keyset-versions {command} has no flag {flag}"
            )),
            "{command} {flag}"
        );
    }
    for (flag, value) in [
        ("--keyset", "Kset_1"),
        ("--version", "kver/1"),
        ("--expected-revision", "-1"),
    ] {
        let mut more = WRITES[2].1.to_vec();
        let at = more.iter().position(|name| *name == flag).unwrap();
        more[at + 1] = value;
        let run = remote(&unread("disable", &more), &[]);
        assert_eq!(run.code, 2, "{flag}: {run:?}");
        assert!(
            run.stderr
                .starts_with(&format!("skyoauth-operator: {flag} is refused: ")),
            "{flag}: {run:?}"
        );
    }
}

// Mutants: the enable's or the disable's check of a stored revision
// dropped (`--expected-revision 0` taken, so a run would read the files);
// the check refusing 1.
#[test]
fn an_enable_or_a_disable_needs_a_stored_revision() {
    for (command, flags) in &WRITES[1..] {
        let mut flags = flags.to_vec();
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

// Mutant: a write's waits of another class than its own (a create's the
// keyset version create class's, 91 s at least; an enable's and a
// disable's the write class's, 51 s at least).
#[test]
fn each_write_has_its_class_waits() {
    for (command, flags) in WRITES {
        let least = if command == "create" { 91 } else { 51 };
        for flag in ["--total-wait", "--idle-wait"] {
            let mut more = flags.to_vec();
            let under = (least - 1).to_string();
            more.extend([flag, under.as_str()]);
            assert_eq!(
                remote(&unread(command, &more), &[]),
                usage(&format!(
                    "{flag} is out of range: {least} to 1000000000 seconds for this command"
                )),
                "{command} {flag}"
            );
            let mut more = flags.to_vec();
            let at = least.to_string();
            more.extend([flag, at.as_str()]);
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
fn the_help_shows_the_keyset_version_writes() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote keyset-versions create CONN --tenant ID\n      --keyset ID \
         --body FILE [--acknowledge-widening]",
        "skyoauth-operator remote keyset-versions enable CONN --tenant ID\n      --keyset ID \
         --version ID --expected-revision N\n      [--acknowledge-widening]",
        "skyoauth-operator remote keyset-versions disable CONN --tenant ID\n      --keyset ID \
         --version ID --expected-revision N",
        "a regular file of at most 131072\nbytes",
        "their --expected-revision is from 1, as a stored version starts at\nrevision 1 (0: \
         exit 2, before any connection).",
        "a remote\nkeyset version, policy, egress allowlist or role binding write, an\nenrollment \
         or a credential add: the same",
        "A created version, or a pending create's\nplan, must have the body's status, \
         effective_at and expires_at, else\nexit 5.",
        "A 2xx (success) status, whole or failed after its status line,\nto a create or an \
         enable sent without --acknowledge-widening, or to a\ncreate whose body lacks its \
         status, effective_at or expires_at (or holds\none in a form the service refuses, or \
         a window it refuses: a time out of\nits range, an expires_at not after effective_at; \
         it is sent, and the\nservice's 400 is exit 1), or a 202 to a disable (applied at once, \
         never\nqueued), contradicts the service: exit 5, and the\ncommand is not run again \
         before the keyset's versions and the tenant's\nopen operations are read and what was \
         written is confirmed outside it.",
        "A create or an enable without\n--acknowledge-widening whose answer was lost before \
         any 2xx status did\nnothing (the service refuses it before writing).",
        "the tenant's open operations with --json",
        "by its\neffective_at and expires_at under either status (as neither search is\n\
         conclusive, a create is run again only with independent confirmation\noutside this \
         command; the service has no idempotency key, so a repeated\ncreate makes another \
         version).",
        "As for a trust source, a write with\n--acknowledge-widening is run again only once \
         the request is confirmed\nto have neither applied nor queued it.",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "keyset-versions", "create", "--help"],
        vec![
            "remote",
            "keyset-versions",
            "enable",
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

    /// The distinctive values of the body file: one in its keys, one in its
    /// provenance. No run prints either.
    const NEEDLES: [&str; 2] = ["jwksneedle", "provneedle"];

    /// The create's `--body` file, the service's five members, whitespace
    /// after it, which an appended member replaces.
    const FILE: &str = concat!(
        r#"{"public_jwks":{"keys":[{"kty":"OKP","crv":"Ed25519","use":"sig","#,
        r#""x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"jwksneedle"}]},"#,
        r#""effective_at":1767225600000000,"expires_at":null,"status":"enabled","#,
        r#""provenance":{"ticket":"provneedle"}}"#,
        "\n"
    );

    /// The credential files and a `--body` file of `body` beside them.
    fn files(body: &[u8]) -> (Files, PathBuf) {
        let files = Files::new(&tls_fixture(), "client_ed25519");
        let path = files.ca.with_file_name("body.json");
        fs::write(&path, body).unwrap();
        (files, path)
    }

    /// The arguments of `remote keyset-versions COMMAND` at `endpoint` with
    /// `files`: `--tenant ten_a --keyset tks_1`, and for an enable or a
    /// disable `--version tkv_1` and, unless `more` gives it,
    /// `--expected-revision 3` (the answers' version is at 4); `more`; then
    /// a create's `--body` file at `body`.
    fn arguments(
        command: &str,
        endpoint: &str,
        files: &Files,
        body: &Path,
        more: &[&str],
    ) -> Vec<OsString> {
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let mut flags = vec!["--tenant", "ten_a", "--keyset", "tks_1"];
        if command != "create" {
            flags.extend(["--version", "tkv_1"]);
            if !more.contains(&"--expected-revision") {
                flags.extend(["--expected-revision", "3"]);
            }
        }
        flags.extend(more);
        let mut arguments = write(command, endpoint, [&paths[0], &paths[1], &paths[2]], &flags);
        if command == "create" {
            arguments.extend([OsString::from("--body"), body.into()]);
        }
        arguments
    }

    /// The hidden values of a run: the files', the endpoint's and the body
    /// file's.
    fn hidden(files: &Files, host: &str) -> Vec<String> {
        let mut hidden = files.hidden.clone();
        hidden.extend([host.to_owned(), OTHER_INSTANCE.to_owned()]);
        hidden.extend(NEEDLES.map(str::to_owned));
        hidden
    }

    /// Runs `remote keyset-versions COMMAND` (`more` after its flags) with
    /// the `--body` file `body` against a server answering the instance
    /// read, then `answer`: the run and what the server saw.
    fn run(command: &str, more: &[&str], body: &[u8], answer: Vec<u8>) -> (Run, Seen) {
        let fixture = tls_fixture();
        let (files, path) = files(body);
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(INSTANCE), answer]),
        ));
        let host = server.endpoint();
        let arguments = arguments(command, &host, &files, &path, more);
        let run = remote(&arguments, &hidden(&files, &host));
        (run, server.seen())
    }

    /// Runs `remote keyset-versions COMMAND` with the `--body` file `body`
    /// at an endpoint never reached: the refusals before any connection.
    fn refused(command: &str, more: &[&str], body: &[u8]) -> Run {
        let (files, path) = files(body);
        remote(
            &arguments(command, ENDPOINT, &files, &path, more),
            &hidden(&files, ENDPOINT),
        )
    }

    /// A body of the shared bodies (`tests/fixtures/admin_bodies.v1.json`):
    /// `keyset_version_open`, `tks_1`'s `tkv_2` at revision 1 (a create's
    /// answer), and `keyset_version`, its `tkv_1` enabled at 2 (an enable's
    /// at 1), the serializer's bytes.
    fn shared(name: &str) -> String {
        let text = fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/admin_bodies.v1.json"
        ))
        .unwrap();
        let fixture: Value = serde_json::from_str(&text).unwrap();
        fixture["bodies"][name].as_str().unwrap().to_owned()
    }

    /// A version of `ten_a`'s `tks_1` as the service writes it, where a
    /// case needs another revision or status than the shared ones: no key,
    /// its provenance not the body's (a run that printed the body's would
    /// show its needle).
    fn version(id: &str, status: &str, revision: i64) -> String {
        format!(
            concat!(
                r#"{{"id":"{}","tenant_id":"ten_a","keyset_id":"tks_1","#,
                r#""fingerprint":"sha256:6a1cf5b2d7c84a3f","effective_at":1767225600000000,"#,
                r#""expires_at":null,"status":"{}","provenance":{{"ticket":"t-1"}},"#,
                r#""revision":{}}}"#
            ),
            id, status, revision
        )
    }

    fn applied(object: &str) -> String {
        format!(r#"{{"result":"applied","object":{object}}}"#)
    }

    /// The plan of [`FILE`]'s create (its keys and provenance as the
    /// server keeps them: the needles are in it, and are not printed), or
    /// of an enable of `tkv_1`.
    fn plan(kind: &str) -> String {
        if kind == "trust_keyset_version_enable" {
            return serde_json::json!({
                "fingerprint": "sha256:6a1cf5b2d7c84a3f",
                "keyset_id": "tks_1",
                "requester_credential_id": "cred_requester",
                "version_id": "tkv_1",
            })
            .to_string();
        }
        serde_json::json!({
            "allowed_algorithms": ["EdDSA"],
            "effective_at_us": 1_767_225_600_000_000_i64,
            "expires_at_us": null,
            "fingerprint": "sha256:6a1cf5b2d7c84a3f",
            "keyset_id": "tks_1",
            "provenance": r#"{"ticket":"provneedle"}"#,
            "public_jwks": r#"{"keys":[{"crv":"Ed25519","kid":"jwksneedle","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#,
            "requester_credential_id": "cred_requester",
            "status": "enabled",
            "version_id": "tkv_9",
        })
        .to_string()
    }

    /// The service's pending operation of `kind` at `expected_revision`,
    /// its digest recomputed: the operation and its digest.
    fn operation(kind: &str, expected_revision: i64) -> (String, String) {
        let at = |digest: &str| {
            format!(
                concat!(
                    r#"{{"id":"oper_1","tenant_id":"ten_a","actor_id":"adm_requester","#,
                    r#""kind":"{}","request_digest":"{}","expected_revision":{},"#,
                    r#""expires_at":1790086400123456,"plan":{},"outcome":"pending","#,
                    r#""revision":1}}"#
                ),
                kind,
                digest,
                expected_revision,
                Value::String(plan(kind))
            )
        };
        let placeholder = at("KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI");
        let tenant = PathValue::parse("ten_a").unwrap();
        let id = PathValue::parse("oper_1").unwrap();
        let read = Object::operation(placeholder.as_bytes(), Some(&tenant), &id).unwrap();
        let digest = recomputed_digest(&read).unwrap();
        (at(&digest), digest)
    }

    /// [`operation`] as a pending answer.
    fn pending(kind: &str, expected_revision: i64) -> String {
        format!(
            r#"{{"result":"pending","operation":{}}}"#,
            operation(kind, expected_revision).0
        )
    }

    /// The pending output of an operation of `digest` at
    /// `expected_revision`.
    fn pending_lines(digest: &str, expected_revision: i64) -> String {
        format!(
            "result: pending, not applied: needs a distinct security_admin's approval\n\
             operation_id: \"oper_1\"\nrequest_digest: \"{digest}\"\n\
             expected_revision: {expected_revision}\nexpires_at: 1790086400123456\n"
        )
    }

    const CREATE: &str = "trust_keyset_version_create";
    const ENABLE: &str = "trust_keyset_version_enable";
    const VERSIONS: &[u8] = b"POST /admin/v1/tenants/ten_a/keysets/tks_1/versions HTTP/1.1\r\n";
    const ONE: &[u8] = b"PATCH /admin/v1/tenants/ten_a/keysets/tks_1/versions/tkv_1 HTTP/1.1\r\n";

    /// [`FILE`] with `--acknowledge-widening`'s member appended.
    fn acknowledged(file: &str) -> String {
        let file = file.trim_end();
        format!(
            "{},\"acknowledge_widening\":true}}",
            &file[..file.len() - 1]
        )
    }

    // Mutants: an applied answer printed in another form, `--json`
    // ignored; a pending answer printed as applied, or with its plan (the
    // body's values in it); the write's method, path or body wrong: the
    // acknowledgement without its flag or dropped with it, a disable's
    // body with it, another status member; a created version of the
    // body's status, window and provenance refused.
    #[test]
    fn each_write_prints_its_answer() {
        let body = FILE.as_bytes();
        // The round trip: the service copies the body's status, window and
        // provenance into the version it creates, here the shared fixture's
        // `tkv_1` at revision 1, its provenance of a character outside
        // ASCII. The output is the server's object, its provenance
        // included; the body's keys are never printed (a version has
        // none).
        let provenance = r#"{"by":"operator é","n":[1.5,null,{}]}"#;
        let round_trip = FILE
            .replace(r#""expires_at":null"#, r#""expires_at":1798761600123456"#)
            .replace(r#"{"ticket":"provneedle"}"#, provenance);
        let created = shared("keyset_version").replace(r#""revision":2"#, r#""revision":1"#);
        assert!(created.contains(&format!(
            "\"effective_at\":1767225600000000,\"expires_at\":1798761600123456,\
             \"status\":\"enabled\",\"provenance\":{provenance},\"revision\":1}}"
        )));
        let (printed, seen) = run(
            "create",
            &["--acknowledge-widening"],
            round_trip.as_bytes(),
            response("201 Created", &applied(&created)),
        );
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: "id: \"tkv_1\"\ntenant_id: \"ten_a\"\nkeyset_id: \"tks_1\"\n\
                         fingerprint: \"KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI\"\n\
                         effective_at: 1767225600000000\nexpires_at: 1798761600123456\n\
                         status: \"enabled\"\n\
                         provenance: {\"by\":\"operator \\u{e9}\",\"n\":[1.5,null,{}]}\n\
                         revision: 1\nresult: applied\n"
                    .to_owned(),
                stderr: String::new(),
            }
        );
        assert!(seen.requests[1].starts_with(VERSIONS));
        assert!(
            seen.requests[1].ends_with(format!("\r\n\r\n{}", acknowledged(&round_trip)).as_bytes())
        );
        let (printed, _) = run(
            "create",
            &["--acknowledge-widening", "--json"],
            round_trip.as_bytes(),
            response("201 Created", &applied(&created)),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
        let mut expected: Value = serde_json::from_str(&created).unwrap();
        expected["result"] = "applied".into();
        assert_eq!(shown, expected);
        assert_eq!(shown["provenance"]["by"], "operator \u{e9}");

        let (printed, seen) = run(
            "create",
            &["--acknowledge-widening", "--json"],
            body,
            response("201 Created", &applied(&version("tkv_9", "enabled", 1))),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
        let mut expected: Value = serde_json::from_str(&version("tkv_9", "enabled", 1)).unwrap();
        expected["result"] = "applied".into();
        assert_eq!(shown, expected);
        assert!(seen.requests[1].ends_with(format!("\r\n\r\n{}", acknowledged(FILE)).as_bytes()));

        let (_, digest) = operation(CREATE, 0);
        let (printed, _) = run(
            "create",
            &["--acknowledge-widening"],
            body,
            response("202 Accepted", &pending(CREATE, 0)),
        );
        assert_eq!(
            printed,
            Run {
                code: 0,
                stdout: pending_lines(&digest, 0),
                stderr: String::new(),
            }
        );

        let (_, digest) = operation(ENABLE, 3);
        let (printed, seen) = run(
            "enable",
            &["--acknowledge-widening"],
            body,
            response("202 Accepted", &pending(ENABLE, 3)),
        );
        assert_eq!(printed.stdout, pending_lines(&digest, 3), "{printed:?}");
        assert!(seen.requests[1].starts_with(ONE));
        assert!(seen.requests[1].ends_with(
            b"\r\n\r\n{\"status\":\"enabled\",\"expected_revision\":3,\"acknowledge_widening\":true}"
        ));
        let (printed, _) = run(
            "enable",
            &["--json", "--acknowledge-widening"],
            body,
            response("202 Accepted", &pending(ENABLE, 3)),
        );
        assert_eq!(
            printed.stdout,
            format!(
                "{{\"operation_id\":\"oper_1\",\"request_digest\":\"{digest}\",\
                 \"expected_revision\":3,\"expires_at\":1790086400123456,\
                 \"result\":\"pending\"}}\n"
            )
        );
        // The service's own `tkv_1`, enabled at 2, its provenance of a
        // character outside ASCII: an enable at 1, printed with `--json`.
        let enabled = shared("keyset_version");
        let (printed, seen) = run(
            "enable",
            &[
                "--expected-revision",
                "1",
                "--json",
                "--acknowledge-widening",
            ],
            body,
            response("200 OK", &applied(&enabled)),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
        let mut expected: Value = serde_json::from_str(&enabled).unwrap();
        expected["result"] = "applied".into();
        assert_eq!(shown, expected);
        assert!(seen.requests[1].starts_with(ONE));
        assert!(seen.requests[1].ends_with(
            b"\r\n\r\n{\"status\":\"enabled\",\"expected_revision\":1,\"acknowledge_widening\":true}"
        ));
        let (printed, seen) = run(
            "disable",
            &[],
            body,
            response("200 OK", &applied(&version("tkv_1", "disabled", 4))),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(
            printed.stdout.ends_with(
                "status: \"disabled\"\nprovenance: {\"ticket\":\"t-1\"}\nrevision: 4\n\
                 result: applied\n"
            ),
            "{printed:?}"
        );
        assert!(seen.requests[1].starts_with(ONE));
        assert!(
            seen.requests[1]
                .ends_with(b"\r\n\r\n{\"status\":\"disabled\",\"expected_revision\":3}")
        );
    }

    /// The reads and the confirmation of a contradicted write's hint.
    const RECONCILED: &str = ", so its outcome is unknown. Do not run this command again now: \
                              read the keyset's versions with remote keyset-versions list (the \
                              same --tenant and --keyset, every page) and the tenant's open \
                              operations with remote operations list --tenant --json (every \
                              page), and get independent confirmation outside this command \
                              (from the tenant's other operators and approvers) of what was \
                              applied or queued before any retry.";

    /// The message and hint of a 2xx (success) status to a create or an
    /// enable sent without `--acknowledge-widening`, after `command`'s
    /// name.
    fn contradicted(command: &str) -> String {
        format!(
            "skyoauth-operator: remote keyset-versions {command}: the write was sent, but it was \
             answered with a 2xx (success) status without --acknowledge-widening, which the \
             service never does\nReconcile first: the service answered this write, sent without \
             --acknowledge-widening, with a 2xx (success) status, which it never does (it \
             refuses every unacknowledged keyset version create and enable){RECONCILED}\n"
        )
    }

    /// The message and hint of a 2xx (success) status to a create whose
    /// body lacks a member the service requires, or holds one in a form
    /// it refuses, or a window it refuses.
    const UNACCEPTED: &str = "skyoauth-operator: remote keyset-versions create: the write was \
                              sent, but it was answered with a 2xx (success) status although \
                              its body lacks a status, effective_at or expires_at in the form \
                              the service takes, or a window it refuses, which the service \
                              never accepts\nReconcile first: the service answered this create \
                              with a 2xx (success) status, but its body lacks a status, \
                              effective_at or expires_at in the form the service takes, or a \
                              window it refuses (it answers such a body 400 invalid_request)";

    /// Responses of `status` (a 2xx) that fail after their status line: a
    /// cut-off of `object`'s applied answer, one whose body is over the
    /// write's 1 MiB cap, and a 204.
    fn failed_after(status: &str, object: &str) -> [Vec<u8>; 3] {
        let mut cut = response(status, &applied(object));
        cut.truncate(cut.len() - 5);
        let over = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: \
             1048577\r\nConnection: close\r\n\r\n{{"
        )
        .into_bytes();
        let empty =
            b"HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\nContent-Length: \
              0\r\nConnection: close\r\n\r\n"
                .to_vec();
        [cut, over, empty]
    }

    // Mutants: a 2xx (success) status to a create or an enable sent
    // without `--acknowledge-widening` (which the service refuses before
    // it writes anything), whole or failed after its status line (a
    // cut-off, a body over the cap, a 204), printed as applied or pending,
    // or given another reconcile (the one of a lost answer, which says
    // nothing was written, or one that allows a retry); a response that
    // failed before any 2xx status given this hint; the write not sent
    // without the flag (the service's 422 reaches the caller: exit 1).
    #[test]
    fn a_2xx_to_an_unacknowledged_create_or_enable_is_exit_5() {
        let body = FILE.as_bytes();
        let created = shared("keyset_version").replace(r#""revision":2"#, r#""revision":1"#);
        let enabled = version("tkv_1", "enabled", 4);
        let enable_sent = r#"{"status":"enabled","expected_revision":3}"#;
        let mut failed: Vec<(&str, Vec<u8>, &str)> = Vec::new();
        for answer in failed_after("201 Created", &created) {
            failed.push(("create", answer, FILE));
        }
        for answer in failed_after("200 OK", &enabled) {
            failed.push(("enable", answer, enable_sent));
        }
        for (command, answer, sent) in failed {
            let (printed, seen) = run(command, &[], body, answer);
            assert_eq!(
                printed,
                Run {
                    code: 5,
                    stdout: String::new(),
                    stderr: contradicted(command),
                },
                "{command} {sent}"
            );
            assert!(seen.requests[1].ends_with(format!("\r\n\r\n{sent}").as_bytes()));
        }
        // Failed before any 2xx status: the lost answer's text.
        let mut refused = error("422 Unprocessable Entity", "widening_not_acknowledged");
        refused.truncate(refused.len() - 5);
        for command in ["create", "enable"] {
            let (printed, _) = run(command, &[], body, refused.clone());
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(
                printed.stderr.ends_with(&format!(
                    "the write was sent, but the connection ended before its response was \
                     complete\nWithout \
                     --acknowledge-widening the service refuses every keyset version {command} \
                     before it writes anything, so nothing was {command}d by this command and no \
                     operation is pending from it. If the {command} is intended, review it, then \
                     run it with --acknowledge-widening.\n"
                )),
                "{printed:?}"
            );
        }
        for (command, answer, sent) in [
            (
                "create",
                response("201 Created", &applied(&version("tkv_9", "enabled", 1))),
                FILE,
            ),
            ("create", response("201 Created", &applied(&created)), FILE),
            (
                "create",
                response("202 Accepted", &pending(CREATE, 0)),
                FILE,
            ),
            (
                "enable",
                response("200 OK", &applied(&version("tkv_1", "enabled", 4))),
                r#"{"status":"enabled","expected_revision":3}"#,
            ),
            (
                "enable",
                response("202 Accepted", &pending(ENABLE, 3)),
                r#"{"status":"enabled","expected_revision":3}"#,
            ),
        ] {
            let (printed, seen) = run(command, &[], body, answer);
            assert_eq!(
                printed,
                Run {
                    code: 5,
                    stdout: String::new(),
                    stderr: contradicted(command),
                },
                "{command} {sent}"
            );
            assert_eq!(seen.requests.len(), 2);
            assert!(seen.requests[1].ends_with(format!("\r\n\r\n{sent}").as_bytes()));
        }
        // The service's own answer to such a write: its refusal, exit 1.
        for command in ["create", "enable"] {
            let (printed, seen) = run(
                command,
                &[],
                body,
                error("422 Unprocessable Entity", "widening_not_acknowledged"),
            );
            assert_eq!(printed.code, 1, "{printed:?}");
            assert_eq!(seen.requests.len(), 2);
        }
    }

    // Mutants: a 202 (pending) status to a disable (which the service
    // applies at once and never queues), whole or failed after its status,
    // printed as pending or given another hint (the disable's reconcile,
    // which says nothing is pending from it and allows a retry), or its
    // failure named after --acknowledge-widening, which a disable does not
    // take; a status cut before its digits tell it is 202 given this hint.
    #[test]
    fn a_202_to_a_disable_is_exit_5() {
        let pending_hint = format!(
            "skyoauth-operator: remote keyset-versions disable: the write was sent, but it was \
             answered with a pending (202) status, which the service never answers for this \
             write\nReconcile first: the service answered this \
             disable with a pending (202) status, which it never does (it applies every keyset \
             version disable at once){RECONCILED}\n"
        );
        let whole = response("202 Accepted", &pending(ENABLE, 3));
        let mut cut = whole.clone();
        cut.truncate(cut.len() - 5);
        for answer in [whole, cut, whole_prefix(12)] {
            let (printed, seen) = run("disable", &[], FILE.as_bytes(), answer);
            assert_eq!(
                printed,
                Run {
                    code: 5,
                    stdout: String::new(),
                    stderr: pending_hint.clone(),
                }
            );
            assert_eq!(seen.requests.len(), 2);
        }
        // `HTTP/1.1 20`: a 200 may follow, the disable's own answer.
        let (printed, _) = run("disable", &[], FILE.as_bytes(), whole_prefix(11));
        assert_eq!(printed.code, 5, "{printed:?}");
        assert!(
            printed
                .stderr
                .ends_with("A disable is never gated: no pending operation is from it.\n"),
            "{printed:?}"
        );
    }

    /// The first `at` bytes of a 202's response.
    fn whole_prefix(at: usize) -> Vec<u8> {
        response("202 Accepted", "{}")[..at].to_vec()
    }

    // Mutants: a created version's status, `effective_at` or `expires_at`
    // not compared with the body's (the service copies them), or a
    // pending create's plan's; such an answer printed as applied or
    // pending.
    #[test]
    fn a_created_version_not_of_the_body_is_exit_5() {
        let body = FILE.as_bytes();
        let new = version("tkv_9", "enabled", 1);
        let (plan, _) = operation(CREATE, 0);
        let other_plan = |from: &str, to: &str| {
            assert!(plan.contains(from), "{from}");
            // The digest is not recomputed: the plan check refuses first.
            format!(
                r#"{{"result":"pending","operation":{}}}"#,
                plan.replace(from, to)
            )
        };
        for answer in [
            response("201 Created", &applied(&version("tkv_9", "disabled", 1))),
            response(
                "201 Created",
                &applied(&new.replace("1767225600000000", "1767225600000001")),
            ),
            response(
                "201 Created",
                &applied(&new.replace(r#""expires_at":null"#, r#""expires_at":1798761600123456"#)),
            ),
            response(
                "202 Accepted",
                &other_plan(r#"\"status\":\"enabled\""#, r#"\"status\":\"disabled\""#),
            ),
            response(
                "202 Accepted",
                &other_plan("1767225600000000", "1767225600000001"),
            ),
            response(
                "202 Accepted",
                &other_plan(
                    r#"\"expires_at_us\":null"#,
                    r#"\"expires_at_us\":1798761600123456"#,
                ),
            ),
        ] {
            let (printed, seen) = run("create", &["--acknowledge-widening"], body, answer);
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(
                printed.stderr.starts_with(
                    "skyoauth-operator: remote keyset-versions create: the write was sent, but \
                     its response is not of the route's shape\nReconcile first: "
                ),
                "{printed:?}"
            );
            assert_eq!(seen.requests.len(), 2);
        }
        // An expiring body: its version expires at the same time.
        let expiring = FILE.replace(r#""expires_at":null"#, r#""expires_at":1798761600123456"#);
        let (printed, _) = run(
            "create",
            &["--acknowledge-widening"],
            expiring.as_bytes(),
            response(
                "201 Created",
                &applied(&new.replace(r#""expires_at":null"#, r#""expires_at":1798761600123456"#)),
            ),
        );
        assert_eq!(printed.code, 0, "{printed:?}");
        let (printed, _) = run(
            "create",
            &["--acknowledge-widening"],
            expiring.as_bytes(),
            response("201 Created", &applied(&new)),
        );
        assert_eq!(printed.code, 5, "{printed:?}");
    }

    // Mutants: a create whose body lacks its status, `effective_at` or
    // `expires_at`, or holds one in a form the service refuses, or a
    // window it refuses (an `expires_at` not after `effective_at`, a time
    // out of its range), taken as applied or pending when answered 201 or
    // 202 (an empty or partial comparison passing), or given another
    // reconcile; such a body not sent (the service's 400 is the caller's:
    // exit 1).
    #[test]
    fn a_2xx_to_a_create_of_an_incomplete_body_is_exit_5() {
        let new = version("tkv_9", "enabled", 1);
        let window = r#""effective_at":1767225600000000,"expires_at":null"#;
        let windowed = |effective: &str, expires: &str| {
            assert!(FILE.contains(window));
            FILE.replace(
                window,
                &format!(r#""effective_at":{effective},"expires_at":{expires}"#),
            )
        };
        let bodies = [
            FILE.replace(r#""status":"enabled","#, ""),
            FILE.replace(r#""effective_at":1767225600000000,"#, ""),
            FILE.replace(r#""expires_at":null,"#, ""),
            FILE.replace(r#""status":"enabled""#, r#""status":1"#),
            FILE.replace("1767225600000000", r#""1767225600000000""#),
            windowed("1", "1"),
            windowed("2", "1"),
            windowed(&i64::MIN.to_string(), "null"),
            windowed("1", &i64::MAX.to_string()),
        ];
        for file in &bodies {
            assert_ne!(file, FILE);
            let sent = acknowledged(file);
            for answer in [
                response("201 Created", &applied(&new)),
                response("202 Accepted", &pending(CREATE, 0)),
            ] {
                let (printed, seen) = run(
                    "create",
                    &["--acknowledge-widening"],
                    file.as_bytes(),
                    answer,
                );
                assert_eq!(
                    printed,
                    Run {
                        code: 5,
                        stdout: String::new(),
                        stderr: format!("{UNACCEPTED}{RECONCILED}\n"),
                    },
                    "{file}"
                );
                assert!(seen.requests[1].ends_with(sent.as_bytes()), "{file}");
            }
            let (printed, seen) = run(
                "create",
                &["--acknowledge-widening"],
                file.as_bytes(),
                error("400 Bad Request", "invalid_request"),
            );
            assert_eq!(printed.code, 1, "{file} {printed:?}");
            assert!(seen.requests[1].ends_with(sent.as_bytes()), "{file}");
        }
    }

    // Mutants: the create's `--body` cap off by one, or the trust source's
    // 65,536 taken for it; the file read without its checks (a symbolic
    // link followed); its syntax fault not exit 1, `acknowledge_widening`
    // in it not exit 2, a body over the cap with the member not exit 3;
    // anything sent before these checks; a message naming the file's
    // contents.
    #[test]
    fn a_body_the_client_refuses_is_never_sent() {
        let cap = 131_072;
        // Exactly 128 KiB, the needles in it: read, and sent as it is.
        let mut exact = b"{\"jwksneedle\":\"provneedle".to_vec();
        exact.resize(cap - 2, b'x');
        exact.extend_from_slice(b"\"}");
        // Sent without the flag, answered as the service answers it: its
        // refusal (exit 1).
        let answer = || error("422 Unprocessable Entity", "widening_not_acknowledged");
        let (printed, seen) = run("create", &[], &exact, answer());
        assert_eq!(printed.code, 1, "{printed:?}");
        assert!(seen.requests[1].ends_with(&exact));
        // Over the trust source's 64 KiB, under the create's own cap.
        let mut between = exact[..cap / 2 - 1].to_vec();
        between.extend_from_slice(b"\"}");
        assert_eq!(between.len(), 65_537);
        let (printed, seen) = run("create", &[], &between, answer());
        assert_eq!(printed.code, 1, "{printed:?}");
        assert!(seen.requests[1].ends_with(&between));
        let mut over = exact.clone();
        over.insert(1, b' ');
        assert_eq!(
            refused("create", &[], &over),
            failed(3, "--body: the file is larger than 131072 bytes")
        );
        assert_eq!(
            refused("create", &["--acknowledge-widening"], &exact),
            failed(
                3,
                "remote keyset-versions create: --body: with the members its flags add, the \
                 body is larger than 131072 bytes"
            )
        );
        for (file, fault) in [
            (
                r#"{"public_jwks":{"jwksneedle":1,"jwksneedle":2}}"#,
                "names a member twice in one object",
            ),
            (r#"["provneedle"]"#, "is not one JSON object"),
            (
                r#"{"provneedle":"\u0000"}"#,
                "holds a NUL in a string or a member name",
            ),
        ] {
            assert_eq!(
                refused("create", &[], file.as_bytes()),
                failed(
                    1,
                    &format!("remote keyset-versions create: --body: the file {fault}")
                ),
                "{file}"
            );
        }
        for more in [&[][..], &["--acknowledge-widening"]] {
            assert_eq!(
                refused(
                    "create",
                    more,
                    br#"{"provenance":{"jwksneedle":1},"acknowledge_widening":true}"#
                ),
                Run {
                    code: 2,
                    stdout: String::new(),
                    stderr: format!(
                        "skyoauth-operator: remote keyset-versions create: --body: the file \
                         names acknowledge_widening, which only --acknowledge-widening gives: \
                         take it out of the file\n{HINT}"
                    ),
                },
                "{more:?}"
            );
        }
        // A create's body names `status`, `expected_revision` or any member
        // the server refuses: forwarded, the server's to check.
        let named = br#"{"status":"enabled","expected_revision":1,"provenance":{"jwksneedle":1}}"#;
        let (printed, seen) = run("create", &[], named, answer());
        assert_eq!(printed.code, 1, "{printed:?}");
        assert!(seen.requests[1].ends_with(named));
        let (files, path) = files(FILE.as_bytes());
        let link = path.with_file_name("link.json");
        symlink(&path, &link).unwrap();
        assert_eq!(
            remote(
                &arguments("create", ENDPOINT, &files, &link, &[]),
                &hidden(&files, ENDPOINT)
            ),
            failed(3, "--body: a symbolic link, not the file itself")
        );
    }

    /// A catalogue error's answer.
    fn error(status: &str, code: &str) -> Vec<u8> {
        response(status, &format!("{{\"error\":\"{code}\"}}"))
    }

    const WIDENING: &str = "this write widens access: review it, then repeat with \
                            --acknowledge-widening";
    const STALE: &str = "if an earlier attempt of this write may have committed, read the \
                         object and compare its revision and values before writing again \
                         (remote keyset-versions get)";
    const CONFLICT: &str = "if an earlier create may have committed, find it by its window (its \
                            effective_at and expires_at, in remote keyset-versions list \
                            --tenant --keyset)";

    // Mutants: a refusal after the write printed without its hint, or with
    // another's (the widening hint for a create and an enable, never a
    // disable; the stale hint for an enable and a disable; the conflict
    // hint for a create); a refusal taken as exit 5 or 6; another instance
    // written to; a message naming a byte of the body.
    #[test]
    fn each_refusal_of_a_write_has_its_exit_and_hint() {
        let body = FILE.as_bytes();
        let unavailable_once = format!(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n\
             Content-Length: 28\r\nRetry-After: 1\r\nConnection: close\r\n\r\n{}",
            r#"{"error":"auth_unavailable"}"#
        )
        .into_bytes();
        let cases = [
            (
                "create",
                "422 Unprocessable Entity",
                "widening_not_acknowledged",
                Some(WIDENING),
            ),
            (
                "enable",
                "422 Unprocessable Entity",
                "widening_not_acknowledged",
                Some(WIDENING),
            ),
            (
                "disable",
                "422 Unprocessable Entity",
                "widening_not_acknowledged",
                None,
            ),
            ("enable", "409 Conflict", "stale_revision", Some(STALE)),
            ("disable", "409 Conflict", "stale_revision", Some(STALE)),
            ("create", "409 Conflict", "stale_revision", None),
            ("create", "409 Conflict", "conflict", Some(CONFLICT)),
            ("enable", "409 Conflict", "conflict", None),
            ("disable", "409 Conflict", "tenant_disabled", None),
            ("create", "409 Conflict", "tenant_disabled", None),
            ("enable", "404 Not Found", "not_found", None),
            ("create", "400 Bad Request", "invalid_request", None),
            ("disable", "403 Forbidden", "forbidden", None),
        ];
        for (command, status, code, hint) in cases {
            let (printed, seen) = run(command, &[], body, error(status, code));
            let line = hint.map_or_else(String::new, |hint| format!("\n{hint}"));
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!(
                        "remote keyset-versions {command}: refused by the server: {code}{line}"
                    )
                ),
                "{command} {code}"
            );
            assert_eq!(seen.requests.len(), 2);
        }
        // With the flag given, the hint to give it is not repeated.
        for command in ["create", "enable"] {
            let code = "widening_not_acknowledged";
            let (printed, _) = run(
                command,
                &["--acknowledge-widening"],
                body,
                error("422 Unprocessable Entity", code),
            );
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!("remote keyset-versions {command}: refused by the server: {code}")
                ),
                "{command}"
            );
        }
        let (printed, _) = run("create", &[], body, unavailable_once);
        assert_eq!(
            printed,
            failed(
                1,
                "remote keyset-versions create: refused by the server: auth_unavailable, not \
                 applied, retry later"
            )
        );

        let fixture = tls_fixture();
        let (files, path) = files(body);
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![
                kept_identity(OTHER_INSTANCE),
                response("201 Created", &applied(&version("tkv_9", "enabled", 1))),
            ]),
        ));
        let host = server.endpoint();
        let printed = remote(
            &arguments("create", &host, &files, &path, &[]),
            &hidden(&files, &host),
        );
        assert_eq!(
            printed,
            failed(
                1,
                "remote keyset-versions create: the server's instance_id is not \
                 --instance-id: this endpoint is not the expected installation, or \
                 --instance-id is wrong"
            )
        );
        assert_eq!(server.seen().requests.len(), 1);
    }

    /// The settle clause of a write whose class's deadline is `deadline`.
    fn settle(deadline: &str) -> String {
        format!(
            "\nReconcile first: wait until the request has settled, at least the write's \
             request deadline ({deadline} at the listener's default bounds, longer where they \
             are raised) plus --idle-wait after this command ended. That wait is a minimum, \
             not proof: a COMMIT the database already received can still complete after the \
             deadline, so repeat the reads below after a further wait, and run this command \
             again only if both rounds agree. Then "
        )
    }

    const LISTED: &str = "list the tenant's open operations with remote operations list \
                          --tenant, every page (follow next), which prints each operation's \
                          actor_id, expected_revision, expires_at and plan: ";
    const EQUIVALENT: &str = "is an equivalent proposal, perhaps of an earlier command: check \
                              its actor_id and expires_at before you rely on it or cancel it, \
                              and do not run this command again while it is pending. ";
    const SEARCHED: &str = "find the version in remote keyset-versions list (the same --tenant \
                            and --keyset), every page: a version has no natural key and the \
                            client cannot compute its fingerprint, so a lost answer is matched \
                            on this body's window (effective_at and expires_at) only, not on its \
                            status, which a later enable or disable may have changed since. \
                            Neither search is conclusive: a version of this window may be \
                            another write's (two creates can share a window), and an empty \
                            search does not show that no create commits later, so get \
                            independent confirmation outside this command (from the tenant's \
                            other operators and approvers) that no such version was created. \
                            The service has no idempotency key: running this create again makes \
                            another version even if this one was created.";
    /// How a plan is read: listed with `--json`, then decoded.
    const DECODED: &str = "To match a plan, list with --json (the text output escapes other \
                           characters than printable ASCII in a form that is not JSON), decode \
                           plan (a JSON string) into an object";

    /// What `remote keyset-versions get` settles for a write of `status`
    /// that leaves nothing pending.
    fn read(status: &str) -> String {
        read_still(
            status,
            "means the write was not applied and may be run again",
        )
    }

    /// What `remote keyset-versions get` settles for a write of `status`,
    /// `still` what its revision unchanged means.
    fn read_still(status: &str, still: &str) -> String {
        format!(
            "read the version with remote keyset-versions get (the same --tenant, --keyset and \
             --version): its revision still --expected-revision {still}; past it and {status}, \
             the version is {status} (by this write or by another): do not run it again; past \
             it and not {status}, another write intervened: review before writing."
        )
    }

    /// The last words of an acknowledged write's reconcile (round 5),
    /// `left` what a pending proposal leaves.
    fn unqueued(left: &str) -> String {
        format!(
            " Before running this command again, confirm that the original request has settled \
             and that it neither applied nor queued the write: these reads can each precede a \
             delayed commit, and a pending proposal appears in the operations list only after \
             its commit ({left}). If that cannot be established, do not run this command again."
        )
    }

    // Mutants: an unknown outcome without the reads that reconcile it, or
    // as exit 6; a create's settle of the write class's 50 s, not its own
    // 90 s; the minimum-not-proof clause, the list's `--json`, the plan's
    // decode (and a create's decode of public_jwks and provenance), the
    // search's match on the window only (not the status, which may have
    // changed since), its "neither search is conclusive", the independent
    // confirmation or the missing idempotency (a repeated create makes
    // another version) dropped; an acknowledged create's or enable's last
    // clause (round 5: neither applied nor queued, else do not run it
    // again) dropped, or given to a write without the flag; an
    // acknowledged enable's unchanged revision said to allow a retry; a
    // create or an enable without the flag sent to a wait, a search or a
    // read (the service refuses it before it writes anything: nothing was
    // written); an answer at another revision than the service writes
    // taken as applied or pending.
    #[test]
    fn each_unknown_outcome_has_its_reconcile() {
        let body = FILE.as_bytes();
        let server_error = || error("500 Internal Server Error", "server_error");
        let create_match = format!(
            "{DECODED}, then its public_jwks and provenance (JSON text again, where the body \
             has objects), and compare as JSON values, not as text: this body's effective_at \
             and expires_at with the plan's effective_at_us and expires_at_us, its status and \
             provenance with the plan's members of the same name, its public_jwks with the \
             plan's, which is the server's projection of it (its keys sorted by kid, each with \
             only its alg, crv, e, n, x, y, kid and kty) (the plan adds version_id, keyset_id, \
             fingerprint, allowed_algorithms and requester_credential_id). Then "
        );
        let enable_match = format!(
            "{DECODED} and compare its version_id and keyset_id with --version and --keyset \
             (the plan adds fingerprint and requester_credential_id). Then "
        );
        let cases = [
            (
                "create",
                &[][..],
                server_error(),
                "\nWithout --acknowledge-widening the service refuses every keyset version create \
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
                    "{}{LISTED}a pending trust_keyset_version_create whose plan holds --keyset \
                     (as keyset_id) and the values of this body {EQUIVALENT}{create_match}\
                     {SEARCHED}{}\n",
                    settle("90 s"),
                    unqueued("a pending create leaves no version")
                ),
            ),
            (
                "enable",
                &[][..],
                server_error(),
                "\nWithout --acknowledge-widening the service refuses every keyset version enable \
                 before it writes anything, so nothing was enabled by this command and no \
                 operation is pending from it. If the enable is intended, review it, then run it \
                 with --acknowledge-widening.\n"
                    .to_owned(),
            ),
            (
                "enable",
                &["--acknowledge-widening"][..],
                server_error(),
                format!(
                    "{}{LISTED}a pending trust_keyset_version_enable whose expected_revision is \
                     --expected-revision and whose plan holds --version (as version_id) and \
                     --keyset (as keyset_id) {EQUIVALENT}{enable_match}{}{}\n",
                    settle("50 s"),
                    read_still(
                        "enabled",
                        "with no equivalent proposal means the enable had not applied when read"
                    ),
                    unqueued("a pending enable leaves the revision unchanged")
                ),
            ),
            // A disable's lost answer (a 202 to it contradicts the
            // service: `a_202_to_a_disable_is_exit_5`).
            (
                "disable",
                &[][..],
                server_error(),
                format!(
                    "{}{} A disable is never gated: no pending operation is from it.\n",
                    settle("50 s"),
                    read("disabled")
                ),
            ),
        ];
        for (command, more, answer, reconcile) in cases {
            let (printed, seen) = run(command, more, body, answer);
            assert_eq!(printed.code, 5, "{command} {more:?}: {printed:?}");
            assert_eq!(seen.requests.len(), 2);
            assert!(printed.stdout.is_empty());
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote keyset-versions {command}: "
                )),
                "{printed:?}"
            );
            assert!(
                printed.stderr.ends_with(&reconcile),
                "{command} {more:?}: {printed:?}"
            );
            // A create or an enable without the flag wrote nothing: no
            // wait, no read.
            let wrote_nothing = command != "disable" && more.is_empty();
            assert_eq!(
                printed
                    .stderr
                    .contains("That wait is a minimum, not proof: a COMMIT"),
                !wrote_nothing,
                "{printed:?}"
            );
            assert_eq!(
                printed.stderr.contains("before it writes anything"),
                wrote_nothing,
                "{printed:?}"
            );
            assert_eq!(
                printed.stderr.contains(DECODED),
                !more.is_empty(),
                "{printed:?}"
            );
            // Round 5: every acknowledged write, and only those, ends on
            // the confirmation that nothing was applied or queued.
            assert_eq!(
                printed
                    .stderr
                    .contains("that it neither applied nor queued the write"),
                !more.is_empty(),
                "{printed:?}"
            );
            assert_eq!(
                printed.stderr.contains("keyset-versions list"),
                command == "create" && !more.is_empty(),
                "{printed:?}"
            );
        }
        // The service's answers at another revision, or of another
        // keyset or version: exit 5, nothing on standard output.
        let other_keyset =
            pending(CREATE, 0).replace(r#"\"keyset_id\":\"tks_1\""#, r#"\"keyset_id\":\"tks_2\""#);
        for (command, more, answer) in [
            (
                "create",
                &["--acknowledge-widening"][..],
                response("201 Created", &applied(&version("tkv_9", "enabled", 2))),
            ),
            (
                "create",
                &["--acknowledge-widening"][..],
                response("202 Accepted", &pending(CREATE, 1)),
            ),
            (
                "create",
                &["--acknowledge-widening"][..],
                response("202 Accepted", &other_keyset),
            ),
            (
                "enable",
                &["--acknowledge-widening"][..],
                response("200 OK", &applied(&version("tkv_1", "enabled", 3))),
            ),
            (
                "enable",
                &["--acknowledge-widening"][..],
                response("202 Accepted", &pending(ENABLE, 4)),
            ),
            (
                "enable",
                &["--expected-revision", "4", "--acknowledge-widening"][..],
                response("200 OK", &applied(&version("tkv_1", "enabled", 4))),
            ),
            (
                "disable",
                &[][..],
                response("200 OK", &applied(&version("tkv_1", "enabled", 4))),
            ),
            (
                "disable",
                &[][..],
                response("201 Created", &applied(&version("tkv_1", "disabled", 4))),
            ),
        ] {
            let (printed, seen) = run(command, more, body, answer);
            assert_eq!(printed.code, 5, "{command} {more:?}: {printed:?}");
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote keyset-versions {command}: the write was sent, \
                     but its response is not of the route's shape\nReconcile first: "
                )),
                "{printed:?}"
            );
            assert_eq!(seen.requests.len(), 2);
        }
    }

    /// The line after an answered write's output that cannot be written.
    const ANSWERED: &str = "the server answered the keyset version write, but its output \
                            cannot be written: list the tenant's open operations (remote \
                            operations list) and read the keyset version (remote \
                            keyset-versions list or get) before writing again\n";

    // Mutants: a write the server answered (applied or pending) whose
    // output cannot be written not exit 3, or without the line that says
    // what to read, or with the trust source's; that line saying applied
    // or created; exit 3 where no channel could say the write was
    // answered (it must be 5).
    #[test]
    fn a_write_whose_output_is_read_only_is_exit_3_or_5() {
        for (command, more, answer) in [
            (
                "create",
                &["--acknowledge-widening"][..],
                response("201 Created", &applied(&version("tkv_9", "enabled", 1))),
            ),
            (
                "create",
                &["--acknowledge-widening"][..],
                response("202 Accepted", &pending(CREATE, 0)),
            ),
            (
                "enable",
                &["--acknowledge-widening"][..],
                response("202 Accepted", &pending(ENABLE, 3)),
            ),
            (
                "disable",
                &[][..],
                response("200 OK", &applied(&version("tkv_1", "disabled", 4))),
            ),
        ] {
            for both in [false, true] {
                let fixture = tls_fixture();
                let (files, path) = files(FILE.as_bytes());
                let read_only = path.with_file_name("read-only.txt");
                fs::write(&read_only, b"").unwrap();
                let server = Server::start(Script::Tls(
                    good_server(&fixture),
                    Reply::Exchanges(vec![kept_identity(INSTANCE), answer.clone()]),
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
                assert!(fs::read(&read_only).unwrap().is_empty());
                assert_eq!(server.seen().requests.len(), 2);
                let stderr = String::from_utf8(output.stderr).unwrap();
                let case = format!("{command} {more:?} {both}");
                if both {
                    assert_eq!(output.status.code(), Some(5), "{case}: {stderr}");
                    continue;
                }
                assert_eq!(output.status.code(), Some(3), "{case}: {stderr}");
                assert!(
                    stderr.starts_with("skyoauth-operator: the output cannot be written ("),
                    "{case}: {stderr}"
                );
                assert!(
                    stderr.ends_with(&format!(")\n{ANSWERED}")),
                    "{case}: {stderr}"
                );
                for needle in NEEDLES.iter().chain([&host.as_str()]) {
                    assert!(!stderr.contains(needle), "{case}: {stderr}");
                }
            }
        }
    }
}
