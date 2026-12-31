//! The issuer key writes (the M2 decision record, "Operator CLI commands
//! for issuer keys": `remote issuer-keys enroll`, `promote`, `retire` and
//! `disable`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read): each
//! write's own flags (`--algorithm`, `--public-key`,
//! `--signing-key-reference` and an optional `--valid-until` for an
//! enrollment, `--kid` and `--expected-revision` for every other), no
//! `--tenant`, `--body` or `--acknowledge-widening`, `--algorithm` exactly
//! `ES256` or `ES384`, the file name's rule (its value never shown),
//! `--valid-until` an integer in its shortest form, a stored
//! `--expected-revision`, the write class's shortest waits, and the help.
//! Unix: the `--public-key` file's refusal before any connection (exit 3);
//! against `exchange`'s in-process TLS server, each write's exact request,
//! the applied key and `result: applied` (`--json` too); a 202 exit 5;
//! each refusal's hint, an enrollment's `conflict` naming its three causes;
//! each unknown outcome's reconcile; an answer of another key or state exit
//! 5; an enrollment the service never takes sent, its 2xx exit 5 and its
//! lost answer a request to check the flags; a promotion's dry run with
//! the retirement of the active key first; exit 3 when the output cannot be
//! written. Every run is checked as `super::remote::remote` checks one: the
//! endpoint, a path and the key never printed.

use super::remote::{NONE, parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "issuer-keys";

/// Each write, with the flags that make it parse.
const WRITES: [(&str, &[&str]); 4] = [
    (
        "enroll",
        &[
            "--algorithm",
            "ES256",
            "--public-key",
            NONE,
            "--signing-key-reference",
            "issuer-2.pem",
        ],
    ),
    ("promote", &["--kid", "isk_1", "--expected-revision", "7"]),
    ("retire", &["--kid", "isk_1", "--expected-revision", "7"]),
    ("disable", &["--kid", "isk_1", "--expected-revision", "7"]),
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

/// The enrollment's flags with `flag`'s value `value`.
fn enroll_with(flag: &'static str, value: &'static str) -> Vec<&'static str> {
    let mut flags = flags_of("enroll");
    match flags.iter().position(|given| *given == flag) {
        Some(at) => flags[at + 1] = value,
        None => flags.extend([flag, value]),
    }
    flags
}

// Mutants: a required flag of a write made optional (`--valid-until`
// required); a flag of another write taken (`--kid` or
// `--expected-revision` by an enrollment, `--algorithm`, `--public-key` or
// `--signing-key-reference` by a change); `--tenant`, `--body`,
// `--status`, `--acknowledge-widening` or `--after` taken by any;
// `ExpectedRevision::parse` not called, or 0 taken; `--kid` not checked;
// another command taken.
#[test]
fn an_issuer_key_write_takes_its_own_flags() {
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
            ("--tenant", Some("ten_a")),
            ("--body", Some(NONE)),
            ("--after", Some("isk_0")),
            ("--status", Some("disabled")),
        ] {
            let mut more = flags.to_vec();
            more.push(other);
            more.extend(value);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!("remote issuer-keys {command} has no flag {other}")),
                "{command} {other}"
            );
        }
    }
    for (command, flag, value) in [
        ("enroll", "--kid", "isk_1"),
        ("enroll", "--expected-revision", "1"),
        ("promote", "--algorithm", "ES256"),
        ("retire", "--public-key", NONE),
        ("disable", "--signing-key-reference", "issuer-2.pem"),
        ("promote", "--valid-until", "1"),
    ] {
        let mut more = flags_of(command);
        more.extend([flag, value]);
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage(&format!("remote issuer-keys {command} has no flag {flag}")),
            "{command} {flag}"
        );
    }
    for command in ["promote", "retire", "disable"] {
        for revision in ["-1", "07", "x"] {
            let mut more = flags_of(command);
            more[3] = revision;
            let run = remote(&unread(FAMILY, command, &more), &[]);
            assert_eq!(run.code, 2, "{revision}: {run:?}");
            assert!(
                run.stderr
                    .starts_with("skyoauth-operator: --expected-revision is refused: "),
                "{revision}: {run:?}"
            );
        }
        let mut more = flags_of(command);
        more[3] = "0";
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage(
                "--expected-revision must be at least 1 for an update, enable or disable: a \
                 stored object starts at revision 1"
            ),
            "{command}"
        );
        let mut more = flags_of(command);
        more[1] = "isk.1";
        assert_eq!(
            remote(&unread(FAMILY, command, &more), &[]),
            usage("--kid is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"),
            "{command}"
        );
    }
    for command in ["create", "update", "enable", "activate", "Promote"] {
        assert_eq!(
            remote(&["remote", FAMILY, command], &[]),
            usage("unknown remote issuer-keys command (argument 3)"),
            "{command}"
        );
    }
}

// Mutants: `--algorithm` other than `ES256` or `ES384` exactly taken; the
// file name's rule not checked (`.`, `..`, a separator, a NUL, 256 bytes),
// or its value echoed; the longest name refused; `--valid-until` not in
// its shortest decimal form taken, or one in it (a negative one, the
// greatest `i64`) refused.
#[test]
fn an_enrollment_checks_its_values_before_any_file_is_read() {
    for algorithm in ["es256", "ES512", "EdDSA", "RS256", "ES256 ", "P-256"] {
        let flags = enroll_with("--algorithm", algorithm);
        assert_eq!(
            remote(&unread(FAMILY, "enroll", &flags), &[]),
            usage("--algorithm must be ES256 or ES384"),
            "{algorithm:?}"
        );
    }
    assert_eq!(
        remote(
            &unread(FAMILY, "enroll", &enroll_with("--algorithm", "ES384")),
            &[]
        ),
        parsed(FAMILY, "enroll")
    );
    let refused = "--signing-key-reference is refused: not a plain file name: 1 to 255 bytes, \
                   neither . nor .., and no /, \\ or NUL";
    let too_long: &'static str = "leak".repeat(64).leak();
    for (name, hidden) in [
        (".", None),
        ("..", None),
        ("leak/marker.pem", Some("leak")),
        ("leak\\marker.pem", Some("leak")),
        ("../leak-marker.pem", Some("leak")),
        (too_long, Some("leak")),
    ] {
        let flags = enroll_with("--signing-key-reference", name);
        let hidden: Vec<String> = hidden.iter().map(|text| (*text).to_owned()).collect();
        assert_eq!(
            remote(&unread(FAMILY, "enroll", &flags), &hidden),
            usage(refused),
            "{name:?}"
        );
    }
    let longest: &'static str = "a".repeat(255).leak();
    for name in [longest, "...", ".pem", "issuer key \u{e9}.pem"] {
        let flags = enroll_with("--signing-key-reference", name);
        assert_eq!(
            remote(&unread(FAMILY, "enroll", &flags), &[]),
            parsed(FAMILY, "enroll"),
            "{name:?}"
        );
    }
    for end in ["07", "1.5", "x", "+1", "-0", "9223372036854775808", "1e6"] {
        let flags = enroll_with("--valid-until", end);
        assert_eq!(
            remote(&unread(FAMILY, "enroll", &flags), &[]),
            usage("--valid-until is not an integer in its shortest decimal form"),
            "{end}"
        );
    }
    for end in ["0", "-1", "1797776000123456", "9223372036854775807"] {
        let flags = enroll_with("--valid-until", end);
        assert_eq!(
            remote(&unread(FAMILY, "enroll", &flags), &[]),
            parsed(FAMILY, "enroll"),
            "{end}"
        );
    }
}

// Mutant: a write's waits of another class than the write class's (91 s at
// least).
#[test]
fn an_issuer_key_write_has_the_write_class_waits() {
    for (command, flags) in WRITES {
        for flag in ["--total-wait", "--idle-wait"] {
            let mut more = flags.to_vec();
            more.extend([flag, "90"]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!(
                    "{flag} is out of range: 91 to 1000000000 seconds for this command"
                )),
                "{command} {flag}"
            );
            let mut more = flags.to_vec();
            more.extend([flag, "91"]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                parsed(FAMILY, command),
                "{command} {flag}"
            );
        }
    }
}

// Mutant: the writes' lines or their paragraph dropped from the help; an
// enrollment's conflict not naming its three causes; the help arms of a
// write dropped.
#[test]
fn the_help_shows_the_issuer_key_writes() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    let enroll = format!(
        "skyoauth-operator remote issuer-keys enroll CONN\n      --algorithm ES256|ES384 \
         --public-key FILE\n      {:<61}(Unix only)",
        "--signing-key-reference NAME [--valid-until MICROS]"
    );
    let change = format!(
        "skyoauth-operator remote issuer-keys promote|retire|disable CONN\n      {:<61}(Unix \
         only)",
        "--kid ID --expected-revision N"
    );
    for text in [
        enroll.as_str(),
        change.as_str(),
        "remote issuer-keys enroll, promote, retire and disable write one of the\ninstance's \
         issuer keys",
        "None is ever gated, and none takes --acknowledge-widening.",
        "conflict: for enroll, one of three causes the server does not tell\napart, so the \
         message names each: the instance has no audit sink set and\nvalidated, the service's \
         audit forwarder failed to start, or an issuer\nkey holds this public key already, in \
         any state;",
        "for promote, the key is\nnot an enabled standby inside its window",
        "for retire, the key is not a standby",
        "a key or a time it does not take is sent all\nthe same, and a 2xx to it is exit 5",
        "a promote's lists the retirement of the key that was active, if\nany, before the \
         --kid's change",
        "a remote decision or an issuer\nkey write: applied;",
        "a credential add, an issuer key write, a\nresource server",
        "an enrollment or a credential add,\nan issuer key write, a\nresource server",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", FAMILY, "enroll", "--help"],
        vec!["remote", FAMILY, "promote", "-h"],
        vec!["remote", FAMILY, "retire", "--kid", "isk_1", "--help"],
        vec![
            "remote",
            FAMILY,
            "disable",
            "--expected-revision",
            "1",
            "-h",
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
                ENDPOINT, INSTANCE, UNCHANGED_NEXT, remote, remote_command,
                unix::{Files, failed, shared, tls_fixture},
            },
        },
        remote::exchange::{
            OTHER_INSTANCE, Reply, Script, Seen, Server, good_server, kept_identity, response,
        },
    };

    // The shared bodies read here: `issuer_key` (`isk_1`, RFC 6979's P-256
    // key, `issuer-2.pem`, an enabled standby with an end, at revision 1,
    // as an enrollment answers it) and `issuer_key_active` (the same key
    // active, with no end, at revision 2).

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

    const KEYS: &str = "/admin/v1/issuer-keys";

    fn applied(object: &str) -> String {
        format!(r#"{{"result":"applied","object":{object}}}"#)
    }

    fn error(status: &str, code: &str) -> Vec<u8> {
        response(status, &format!("{{\"error\":\"{code}\"}}"))
    }

    /// The shared key as an enrollment answers it.
    fn enrolled() -> Vec<u8> {
        response("201 Created", &applied(&shared("issuer_key")))
    }

    /// The shared key at revision 2 in `state` (which replaces its
    /// `"signing_state":"standby","status":"enabled"`).
    fn at_2(state: &str) -> Vec<u8> {
        let body = shared("issuer_key")
            .replace(r#""signing_state":"standby","status":"enabled""#, state)
            .replace(r#""revision":1"#, r#""revision":2"#);
        response("200 OK", &applied(&body))
    }

    /// One run's command: its word after the family, the key file's bytes
    /// (`None`: no `--public-key`) and the flags after CONN.
    struct Write<'a> {
        command: &'a str,
        key: Option<&'a [u8]>,
        flags: &'a [&'a str],
    }

    /// The enrollment of [`P256`] as `ES256`, its file `issuer-2.pem`, with
    /// the shared key's end.
    const ENROLL: Write<'static> = Write {
        command: "enroll",
        key: Some(&P256),
        flags: &[
            "--algorithm",
            "ES256",
            "--signing-key-reference",
            "issuer-2.pem",
            "--valid-until",
            "1797776000123456",
        ],
    };

    /// The promotion of `isk_1` at 1.
    const PROMOTE: Write<'static> = Write {
        command: "promote",
        key: None,
        flags: &["--kid", "isk_1", "--expected-revision", "1"],
    };

    /// The retirement of `isk_1` at 1.
    const RETIRE: Write<'static> = Write {
        command: "retire",
        key: None,
        flags: &["--kid", "isk_1", "--expected-revision", "1"],
    };

    /// The disable of `isk_1` at 1.
    const DISABLE: Write<'static> = Write {
        command: "disable",
        key: None,
        flags: &["--kid", "isk_1", "--expected-revision", "1"],
    };

    /// The arguments of `write` at `endpoint` with `files`, its key file
    /// written beside them as `key.der`.
    fn arguments(write: &Write<'_>, endpoint: &str, files: &Files) -> Vec<OsString> {
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let mut arguments = remote_command(
            FAMILY,
            write.command,
            endpoint,
            [&paths[0], &paths[1], &paths[2]],
            write.flags,
        );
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
    /// `instance`, then `answer`: the run and what the server saw. The
    /// endpoint is never printed (the key is public: an applied key shows
    /// it).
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

    /// The write's request, after the instance read: its start (method
    /// and path) and its body.
    fn sent(seen: &Seen, start: &str, body: &str) {
        assert_eq!(seen.requests.len(), 2);
        let request = String::from_utf8(seen.requests[1].clone()).unwrap();
        assert!(request.starts_with(start), "{request}");
        assert!(request.ends_with(&format!("\r\n\r\n{body}")), "{request}");
        assert!(request.contains("\r\nConnection: close\r\n"), "{request}");
    }

    // Mutants: an enrollment not a `POST` of the algorithm, the key, the
    // file name and the end to the issuer keys; a promotion, a retirement
    // or a disable not a `PATCH` of `--kid` with its state and revision;
    // the applied key printed in another form, `--json` ignored.
    #[test]
    fn each_issuer_key_write_sends_its_body_and_prints_its_answer() {
        let (printed, seen) = run(&ENROLL, enrolled());
        assert_eq!(printed.code, 0, "{printed:?}");
        assert!(printed.stderr.is_empty(), "{printed:?}");
        assert!(
            printed
                .stdout
                .starts_with("id: \"isk_1\"\nalgorithm: \"ES256\"\n"),
            "{printed:?}"
        );
        assert!(
            printed.stdout.ends_with(
                "signing_state: \"standby\"\nstatus: \"enabled\"\nrevision: 1\nresult: applied\n"
            ),
            "{printed:?}"
        );
        sent(
            &seen,
            &format!("POST {KEYS} HTTP/1.1\r\n"),
            &format!(
                r#"{{"algorithm":"ES256","public_key_der":"{P256_TEXT}","signing_key_reference":"issuer-2.pem","valid_until":1797776000123456}}"#
            ),
        );
        let one = format!("PATCH {KEYS}/isk_1 HTTP/1.1\r\n");
        for (write, body, answer, expected) in [
            (
                &PROMOTE,
                r#"{"signing_state":"active","expected_revision":1}"#,
                response("200 OK", &applied(&shared("issuer_key_active"))),
                shared("issuer_key_active"),
            ),
            (
                &RETIRE,
                r#"{"signing_state":"retired","expected_revision":1}"#,
                at_2(r#""signing_state":"retired","status":"enabled""#),
                shared("issuer_key")
                    .replace(r#""standby""#, r#""retired""#)
                    .replace(r#""revision":1"#, r#""revision":2"#),
            ),
            (
                &DISABLE,
                r#"{"status":"disabled","expected_revision":1}"#,
                at_2(r#""signing_state":"standby","status":"disabled""#),
                shared("issuer_key")
                    .replace(r#""enabled""#, r#""disabled""#)
                    .replace(r#""revision":1"#, r#""revision":2"#),
            ),
        ] {
            let flags: Vec<&str> = write.flags.iter().copied().chain(["--json"]).collect();
            let json = Write {
                flags: &flags,
                ..*write
            };
            let (printed, seen) = run(&json, answer);
            assert_eq!(printed.code, 0, "{printed:?}");
            let shown: Value = serde_json::from_str(&printed.stdout).unwrap();
            let mut expected: Value = serde_json::from_str(&expected).unwrap();
            expected["result"] = "applied".into();
            assert_eq!(shown, expected, "{printed:?}");
            sent(&seen, &one, body);
        }
        // Without --valid-until, no end is sent, and none is taken.
        let open = Write {
            flags: &[
                "--algorithm",
                "ES256",
                "--signing-key-reference",
                "issuer-2.pem",
            ],
            ..ENROLL
        };
        let answer = response(
            "201 Created",
            &applied(
                &shared("issuer_key")
                    .replace(r#""valid_until":1797776000123456"#, r#""valid_until":null"#),
            ),
        );
        let (printed, seen) = run(&open, answer);
        assert_eq!(printed.code, 0, "{printed:?}");
        sent(
            &seen,
            &format!("POST {KEYS} HTTP/1.1\r\n"),
            &format!(
                r#"{{"algorithm":"ES256","public_key_der":"{P256_TEXT}","signing_key_reference":"issuer-2.pem"}}"#
            ),
        );
    }

    // Mutant: the `--public-key` file not read before any connection, or
    // its refusal not exit 3.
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
            // An endpoint no connection reaches: the file is refused first.
            let arguments = arguments(&ENROLL, ENDPOINT, &files);
            fs::write(key_path(&files), bytes).unwrap();
            let mut hidden = files.hidden.clone();
            hidden.push("zq".to_owned());
            assert_eq!(
                remote(&arguments, &hidden),
                failed(3, &format!("--public-key: {text}"))
            );
        }
    }

    /// The reconcile of a 202 to any issuer key write.
    const PENDING: &str = "Reconcile first: the service answered this write with a pending \
                           (202) status, which it never does (it applies every issuer key write \
                           at once), so its outcome is unknown. Do not run this command again \
                           now: read the instance's issuer keys with remote issuer-keys list \
                           --json (every page, following next with --after) and the instance's \
                           open operations with remote operations list --json (every page), and \
                           get independent confirmation outside this command (from the \
                           instance's other operators and approvers) of what was applied or \
                           queued before any retry.";

    // Mutants: a 202 to any issuer key write, whole or failed after its
    // status line, printed as pending or applied, or given no reconcile,
    // or a checker write's.
    #[test]
    fn a_202_is_exit_5() {
        let queued = format!(
            r#"{{"result":"pending","operation":{}}}"#,
            shared("operation_binding_enable")
        );
        let whole = response("202 Accepted", &queued);
        let mut cut = whole.clone();
        cut.truncate(cut.len() - 5);
        for write in [&ENROLL, &PROMOTE, &RETIRE, &DISABLE] {
            for answer in [whole.clone(), cut.clone()] {
                let (printed, seen) = run(write, answer);
                assert_eq!(
                    printed,
                    failed(
                        5,
                        &format!(
                            "remote issuer-keys {}: the write was sent, but it was answered with \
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

    /// How the key is found in the instance's list.
    const KEY_LISTED: &str = "remote issuer-keys list --json, every page (run it again with \
                              --after set to each page's next until next is null), comparing \
                              each public_key_der as a JSON string with the --public-key file's \
                              DER as unpadded base64url";

    // Mutants: an enrollment's `conflict` printed without its three causes
    // (the audit sink, the forwarder, the public key held), with one of
    // them only, or with a checker's hint; a promotion's or a retirement's
    // `conflict` without its hint or with the other's; a `stale_revision`
    // or a `not_found` without its hint; a hint on a refusal that has none
    // (`invalid_request`, `forbidden`, a disable's `conflict`, an
    // enrollment's `not_found`); a refusal taken as exit 5 or 6; another
    // instance written to.
    #[test]
    fn each_refusal_of_an_issuer_key_write_has_its_exit_and_hint() {
        let enroll_conflict = format!(
            "the service answers this conflict for three causes it does not tell apart, so check \
             each: (1) the instance has no audit sink set and validated, which an enrollment \
             requires: read remote instance-security-policy get --json, whose \
             audit_sink_config_digest and audit_sink_validated_at are both non-null only when it \
             has; (2) the service's audit forwarder failed to start, though the sink is set: see \
             the service's logs, and restart it once the sink is reachable; (3) an issuer key \
             holds this public key already, enabled or not, in any signing state (a public key \
             is held by at most one key across the instance; if an earlier enrollment may have \
             committed, it is that key): find it in {KEY_LISTED}"
        );
        let promote_conflict = "only an enabled standby key is promoted, and only inside its \
                                window (from its activate_after, until before its valid_until, \
                                if any): read the key with remote issuer-keys get --json (the \
                                same --kid) and compare its signing_state, status, \
                                activate_after and valid_until";
        let retire_conflict = "only a standby key is retired (an active one is retired only by \
                               the promotion of another): read the key with remote issuer-keys \
                               get --json (the same --kid) and compare its signing_state";
        let stale = "if an earlier attempt of this write may have committed, read the key with \
                     remote issuer-keys get --json (the same --kid) and compare its revision \
                     with --expected-revision and its signing_state and status with what this \
                     write sets, each as a JSON value, before writing again";
        let missing = "no issuer key has this --kid: find the key in remote issuer-keys list \
                       --json, every page (run it again with --after set to each page's next \
                       until next is null)";
        for (write, (status, code), hint) in [
            (
                &ENROLL,
                ("409 Conflict", "conflict"),
                Some(enroll_conflict.as_str()),
            ),
            (
                &PROMOTE,
                ("409 Conflict", "conflict"),
                Some(promote_conflict),
            ),
            (&RETIRE, ("409 Conflict", "conflict"), Some(retire_conflict)),
            (&DISABLE, ("409 Conflict", "conflict"), None),
            (&PROMOTE, ("409 Conflict", "stale_revision"), Some(stale)),
            (&RETIRE, ("409 Conflict", "stale_revision"), Some(stale)),
            (&DISABLE, ("409 Conflict", "stale_revision"), Some(stale)),
            (&PROMOTE, ("404 Not Found", "not_found"), Some(missing)),
            (&DISABLE, ("404 Not Found", "not_found"), Some(missing)),
            (&ENROLL, ("404 Not Found", "not_found"), None),
            (&ENROLL, ("400 Bad Request", "invalid_request"), None),
            (&RETIRE, ("403 Forbidden", "forbidden"), None),
        ] {
            let (printed, seen) = run(write, error(status, code));
            let line = hint.map_or_else(String::new, |hint| format!("\n{hint}"));
            assert_eq!(
                printed,
                failed(
                    1,
                    &format!(
                        "remote issuer-keys {}: refused by the server: {code}{line}",
                        write.command
                    )
                ),
                "{} {code}",
                write.command
            );
            assert_eq!(seen.requests.len(), 2);
        }
        // Each of the three causes is named on its own line's clause.
        for cause in [
            "no audit sink set and validated",
            "audit forwarder failed to start",
            "holds this public key already",
        ] {
            assert!(enroll_conflict.contains(cause), "{cause}");
        }
        let (printed, seen) = run_at(&ENROLL, OTHER_INSTANCE, enrolled());
        assert_eq!(
            printed,
            failed(
                1,
                "remote issuer-keys enroll: the server's instance_id is not --instance-id: this \
                 endpoint is not the expected installation, or --instance-id is wrong"
            )
        );
        assert_eq!(seen.requests.len(), 1);
    }

    /// The start of every reconcile after a change's lost answer, up to
    /// what it compares.
    const BY_REVISION: &str = "Then read the key with remote issuer-keys get --json (the same \
                               --kid): its revision still --expected-revision means the ";

    // Mutants: an unknown outcome without the read that reconciles it, or
    // with another write's (a checker's among them); an enrollment's
    // reconcile not by the key's public_key_der, not every page with
    // --after; a change's reconcile without the case of a stored revision
    // below --expected-revision, or comparing another state; the settle
    // wait dropped; a widening clause added; an answer of another key or
    // state taken.
    #[test]
    fn each_unknown_outcome_has_its_reconcile() {
        let server_error = || error("500 Internal Server Error", "server_error");
        let settle = "\nReconcile first: wait until the request has settled, at least the \
                      write's request deadline (90 s at";
        let enroll_end = format!(
            "Then find the key in {KEY_LISTED}: a public key is held by at most one issuer key \
             across the instance, whatever its state, and the service never changes a key's \
             public_key_der nor deletes a key, so a key holding it means an enrollment of it \
             committed (this one or another write's): do not run it again; none means no \
             enrollment of it committed, and it may be run again. An enrollment is never gated: \
             no pending operation is from it.\n"
        );
        for (write, parts) in [
            (&ENROLL, vec![enroll_end.as_str()]),
            (
                &PROMOTE,
                vec![
                    BY_REVISION,
                    "promotion was not applied, but before running it again see with remote \
                     issuer-keys list --json which key is active now and confirm that retiring it \
                     is still intended: a promotion retires whichever key is active when it runs",
                    "below it, --expected-revision was too high",
                    "past it, compare its signing_state with \"active\" and its status with \
                     \"enabled\", each as a JSON value",
                    "the key that was active is retired",
                ],
            ),
            (
                &RETIRE,
                vec![
                    BY_REVISION,
                    "past it, compare its signing_state with \"retired\" as a JSON value",
                    "a repeat of an applied retirement is refused (stale_revision)",
                ],
            ),
            (
                &DISABLE,
                vec![
                    BY_REVISION,
                    "past it, compare its status with \"disabled\" as a JSON value",
                    "the service never enables a key again",
                ],
            ),
        ] {
            let (printed, _) = run(write, server_error());
            let command = write.command;
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(printed.stdout.is_empty(), "{printed:?}");
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote issuer-keys {command}: "
                )),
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
            assert!(!printed.stderr.contains("isk_1"), "{printed:?}");
        }
        let (printed, _) = run(&ENROLL, server_error());
        assert!(printed.stderr.ends_with(&enroll_end), "{printed:?}");
        let first = shared("issuer_key");
        for (write, answer) in [
            (&ENROLL, response("200 OK", &applied(&first))),
            (
                &ENROLL,
                response(
                    "201 Created",
                    &applied(&first.replace(r#""issuer-2.pem""#, r#""issuer-3.pem""#)),
                ),
            ),
            (
                &ENROLL,
                response(
                    "201 Created",
                    &applied(&first.replace(r#""ES256""#, r#""ES384""#)),
                ),
            ),
            (
                &PROMOTE,
                at_2(r#""signing_state":"standby","status":"enabled""#),
            ),
            (
                &RETIRE,
                at_2(r#""signing_state":"active","status":"enabled""#),
            ),
            (
                &DISABLE,
                at_2(r#""signing_state":"standby","status":"enabled""#),
            ),
            (&DISABLE, response("200 OK", &applied(&first))),
        ] {
            let (printed, _) = run(write, answer);
            assert_eq!(printed.code, 5, "{}: {printed:?}", write.command);
            assert!(
                printed.stderr.starts_with(&format!(
                    "skyoauth-operator: remote issuer-keys {}: the write was sent, but its \
                     response is not of the route's shape\nReconcile first: ",
                    write.command
                )),
                "{printed:?}"
            );
        }
    }

    /// The reconcile of a 2xx to an enrollment the service never takes.
    const UNACCEPTED: &str = "Reconcile first: the service answered this enrollment with a 2xx \
                              (success) status, but the --public-key file holds a key the \
                              service never takes for --algorithm, or --valid-until is outside \
                              the range it stores (it cannot apply such an enrollment as sent), \
                              so its outcome is unknown. Do not run this command again now: read \
                              the instance's issuer keys with remote issuer-keys list --json \
                              (every page, following next with --after) and the instance's open \
                              operations with remote operations list --json (every page), and \
                              get independent confirmation outside this command (from the \
                              instance's other operators and approvers) of what was applied or \
                              queued before any retry.";

    /// The reconcile of another unknown outcome of such an enrollment.
    const REFUSED_KEY: &str = "Reconcile first: the --public-key file holds a key the service \
                               never takes for --algorithm (only the 91 bytes of a P-256 \
                               SubjectPublicKeyInfo for ES256 or the 120 of a P-384 one for \
                               ES384, the named curve, its point uncompressed and on the curve), \
                               or --valid-until is outside the range the service stores; the \
                               service cannot apply such an enrollment as sent, so check and \
                               correct --algorithm, the --public-key file and --valid-until \
                               before writing again.\n";

    // Mutants: an enrollment the service never takes (a P-256 key as
    // ES384, its point off the curve, an end out of the registry's range)
    // not sent, or its refusal not exit 1; a 2xx (success) to it printed as
    // applied, or given another write's reconcile; its answer lost given a
    // reconcile of a write the service may have applied, or another exit
    // than 5; an enrollment the service takes given that text.
    #[test]
    fn an_enrollment_the_service_refuses_is_sent_and_no_success_is_taken() {
        let mut off_curve = P256;
        off_curve[90] ^= 1;
        let as_384: &[&str] = &[
            "--algorithm",
            "ES384",
            "--signing-key-reference",
            "issuer-2.pem",
        ];
        let out_of_range: &[&str] = &[
            "--algorithm",
            "ES256",
            "--signing-key-reference",
            "issuer-2.pem",
            "--valid-until",
            "9223372036854775807",
        ];
        let off_curve_flags: &[&str] = &[
            "--algorithm",
            "ES256",
            "--signing-key-reference",
            "issuer-2.pem",
        ];
        for (key, flags) in [
            (&P256[..], as_384),
            (&P256[..], out_of_range),
            (&off_curve[..], off_curve_flags),
        ] {
            let write = Write {
                command: "enroll",
                key: Some(key),
                flags,
            };
            let (printed, seen) = run(&write, enrolled());
            assert_eq!(
                printed,
                failed(
                    5,
                    &format!(
                        "remote issuer-keys enroll: the write was sent, but it was answered with \
                         a 2xx (success) status although its body lacks a member the service \
                         requires, or holds one in a form it refuses or one it does not take, \
                         which the service never accepts\n{UNACCEPTED}"
                    )
                ),
                "{flags:?}"
            );
            assert_eq!(seen.requests.len(), 2);
            let (printed, _) = run(&write, error("400 Bad Request", "invalid_request"));
            assert_eq!(
                printed,
                failed(
                    1,
                    "remote issuer-keys enroll: refused by the server: invalid_request"
                ),
                "{flags:?}"
            );
            let (printed, seen) = run(&write, Vec::new());
            assert_eq!(seen.requests.len(), 2, "{flags:?}");
            assert_eq!(printed.code, 5, "{printed:?}");
            assert!(
                printed.stderr.starts_with(
                    "skyoauth-operator: remote issuer-keys enroll: the write was sent, but the \
                     connection ended before its response was complete\n"
                ),
                "{printed:?}"
            );
            assert!(printed.stderr.ends_with(REFUSED_KEY), "{printed:?}");
        }
        // An enrollment the service takes keeps its reconcile.
        let (printed, _) = run(&ENROLL, Vec::new());
        assert_eq!(printed.code, 5, "{printed:?}");
        assert!(!printed.stderr.contains(REFUSED_KEY), "{printed:?}");
        assert!(
            printed.stderr.contains("\nReconcile first: wait"),
            "{printed:?}"
        );
    }

    /// The first line of an applied preview.
    const APPLIES: &str =
        "result: dry run, not applied: nothing was changed; the write would apply now\n";

    /// The exit 6 of a dry run of `command` whose answer is not the one
    /// the write would make.
    fn unshaped(command: &str) -> Run {
        Run {
            code: 6,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: remote issuer-keys {command} --dry-run: the request was sent, \
                 but its response is not of the route's shape\n{UNCHANGED_NEXT}"
            ),
        }
    }

    /// A dry run's applied answer of `changes` (each a kid and the
    /// revision before), each a change of an issuer key.
    fn preview(changes: &[(&str, u32)]) -> Vec<u8> {
        let events: Vec<&str> = changes
            .iter()
            .map(|_| r#""issuer_key_version.update""#)
            .collect();
        let changes: Vec<String> = changes
            .iter()
            .map(|(kid, revision)| {
                format!(
                    r#"{{"after":{{"revision":{}}},"before":{{"revision":{revision}}},"id":"{kid}","kind":"issuer_key_version"}}"#,
                    revision + 1
                )
            })
            .collect();
        response(
            "200 OK",
            &format!(
                r#"{{"dry_run":true,"mode":"success","acknowledgement_required":false,"events":[{}],"changes":[{}],"not_shown":[],"generated":[]}}"#,
                events.join(","),
                changes.join(",")
            ),
        )
    }

    // Mutants: a promotion's dry run that retires the active key refused
    // (its leading change of another key), or one with no active key
    // refused; the retirement taken after the --kid's change, as the
    // --kid's, or twice; a retirement's or a disable's dry run taking a
    // change of another key; such an answer taken as other than exit 6
    // (nothing was changed).
    #[test]
    fn a_promotions_dry_run_may_show_the_active_keys_retirement_first() {
        let dry = |write: &Write<'static>| {
            let flags: Vec<&'static str> =
                write.flags.iter().copied().chain(["--dry-run"]).collect();
            Write {
                flags: flags.leak(),
                ..*write
            }
        };
        let promote = dry(&PROMOTE);
        for changes in [&[("isk_0", 4), ("isk_1", 1)][..], &[("isk_1", 1)]] {
            let (printed, seen) = run(&promote, preview(changes));
            assert_eq!(printed.code, 0, "{changes:?}: {printed:?}");
            assert!(printed.stdout.starts_with(APPLIES), "{printed:?}");
            sent(
                &seen,
                "PATCH /admin/v1/dry-run/issuer-keys/isk_1 HTTP/1.1\r\n",
                r#"{"signing_state":"active","expected_revision":1}"#,
            );
        }
        let (printed, _) = run(&promote, preview(&[("isk_0", 4), ("isk_1", 1)]));
        assert!(
            printed.stdout.contains(
                "changes: 2\nchanges[0].kind: \"issuer_key_version\"\nchanges[0].id: \"isk_0\"\n"
            ),
            "{printed:?}"
        );
        for changes in [
            &[("isk_1", 1), ("isk_0", 4)][..],
            &[("isk_1", 1), ("isk_1", 1)],
            &[("isk_0", 4), ("isk_0", 4), ("isk_1", 1)],
            &[("isk_0", 4)],
            &[],
        ] {
            let (printed, _) = run(&promote, preview(changes));
            assert_eq!(printed, unshaped("promote"), "{changes:?}");
        }
        for write in [dry(&RETIRE), dry(&DISABLE)] {
            let (printed, _) = run(&write, preview(&[("isk_1", 1)]));
            assert_eq!(printed.code, 0, "{}: {printed:?}", write.command);
            let (printed, _) = run(&write, preview(&[("isk_0", 4), ("isk_1", 1)]));
            assert_eq!(printed, unshaped(write.command), "{}", write.command);
        }
    }

    /// The line after an answered enrollment's output that cannot be
    /// written.
    const ENROLLED: &str = "the issuer key enrollment applied, but its output cannot be \
                            written: do not run it again (a repeat is refused, conflict: the \
                            public key is enrolled); find its kid with remote issuer-keys list \
                            --json: the key whose public_key_der is the --public-key file's key \
                            as unpadded base64url\n";

    /// The line after another answered issuer key write's output that
    /// cannot be written.
    const ANSWERED: &str = "the server answered the issuer key write, but its output cannot be \
                            written: read the key (remote issuer-keys get --json, the same \
                            --kid) before writing again\n";

    // Mutants: an issuer key write the server answered whose output cannot
    // be written not exit 3, or without the line that says what to do (or
    // with another write's).
    #[test]
    fn an_issuer_key_write_whose_output_is_read_only_is_exit_3() {
        for (write, answer, line) in [
            (&ENROLL, enrolled(), ENROLLED),
            (
                &DISABLE,
                at_2(r#""signing_state":"standby","status":"disabled""#),
                ANSWERED,
            ),
        ] {
            let fixture = tls_fixture();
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
            assert!(!stderr.contains(P256_TEXT), "{stderr}");
        }
    }
}
