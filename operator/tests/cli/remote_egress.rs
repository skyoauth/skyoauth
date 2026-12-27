//! The egress allowlist reads (docs/proposals/operator-cli-remote.md, S9b
//! PR 4a: `remote egress-allowlist list` and `get`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read): `--entry`
//! required by the get, `--after`, the list's `--tenant` (T11.2, the
//! tenant view) and `--entry` checked as path values (either form), each
//! flag of another read refused (`--limit` among them, and `--tenant` on
//! the get), each ID once, no other command; and the help.
//! Unix: against `exchange`'s in-process TLS server, the request's exact
//! path (`after` alone as its query, never a `limit`), the shared
//! fixture's entry and page printed (`--json` too, the destination as
//! received and escaped as every string is), the page's `next` and advance
//! rules, the get's `--entry`, the catalogue's refusals (exit 1), a body
//! of another shape (exit 6), and an output that cannot be written (exit
//! 3). Every run is checked as `super::remote::remote` checks one, and a
//! failure prints no byte of the answer.

use super::remote::{parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "egress-allowlist";

// Mutants: `--entry` made optional; `PathValue::parse` not called for
// `--entry` or `--after` (a bad ID taken), or its bound of 128 bytes off by
// one; the `--flag=VALUE` form refused; a flag of another read taken (a
// `--limit` among them, `--tenant` or `--after` on the get, `--entry` on
// the list); the list's `--tenant` refused or not checked as a path value;
// the "more than once" check dropped; a write command taken.
#[test]
fn an_egress_read_takes_its_own_flags_each_once() {
    assert_eq!(
        remote(&unread(FAMILY, "list", &[]), &[]),
        parsed(FAMILY, "list")
    );
    assert_eq!(
        remote(&unread(FAMILY, "get", &["--entry", "egr_1"]), &[]),
        parsed(FAMILY, "get")
    );
    assert_eq!(
        remote(&unread(FAMILY, "get", &[]), &[]),
        usage("--entry is required")
    );
    let long = "a".repeat(128);
    let too_long = "a".repeat(129);
    assert_eq!(
        remote(&unread(FAMILY, "list", &["--tenant", "ten_a"]), &[]),
        parsed(FAMILY, "list")
    );
    for (command, flag) in [
        ("list", "--after"),
        ("list", "--tenant"),
        ("get", "--entry"),
    ] {
        for value in [long.as_str(), "egr_1", "-x", "a--"] {
            assert_eq!(
                remote(&unread(FAMILY, command, &[flag, value]), &[]),
                parsed(FAMILY, command),
                "{flag} {value}"
            );
        }
        assert_eq!(
            remote(&unread(FAMILY, command, &[&format!("{flag}=--x")]), &[]),
            parsed(FAMILY, command),
            "{flag}"
        );
        for value in [
            "Egr_1",
            "egr 1",
            "egr/1",
            "egr%2f1",
            "egr.1",
            "egr?after=x",
            "\u{e9}",
            too_long.as_str(),
        ] {
            assert_eq!(
                remote(&unread(FAMILY, command, &[flag, value]), &[]),
                usage(&format!(
                    "{flag} is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"
                )),
                "{flag} {value}"
            );
        }
        let name = format!("remote egress-allowlist {command}");
        let own: &[&str] = if command == "get" {
            &["--entry", "egr_1"]
        } else {
            &[]
        };
        let others: &[&str] = if command == "get" {
            &["--after", "--tenant", "--limit", "--source", "--version"]
        } else {
            &["--entry", "--limit", "--operation", "--keyset"]
        };
        for other in others {
            let mut more = own.to_vec();
            more.extend([*other, "x"]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!("{name} has no flag {other}")),
                "{name} {other}"
            );
        }
        assert_eq!(
            remote(
                &unread(FAMILY, command, &[flag, "egr_1", flag, "egr_1"]),
                &[]
            ),
            usage(&format!("{flag} is given more than once")),
            "{name}"
        );
    }
    // No other command (the writes are `remote_egress_writes`'s).
    for command in ["update", "List", "Create", "delete", "approve"] {
        assert_eq!(
            remote(&["remote", "egress-allowlist", command], &[]),
            usage("unknown remote egress-allowlist command (argument 3)"),
            "{command}"
        );
    }
    assert_eq!(
        remote(&["remote", "egress-allowlist"], &[]),
        usage("remote egress-allowlist needs a command (argument 3)")
    );
    for family in ["egress", "egress-allowlists", "egress_allowlist"] {
        assert_eq!(
            remote(&["remote", family, "list"], &[]),
            usage("unknown remote command (argument 2)"),
            "{family}"
        );
    }
}

// Mutant: the commands' lines or their paragraph dropped from the help;
// the family's help arms dropped.
#[test]
fn the_help_shows_the_egress_reads() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote egress-allowlist list CONN [--tenant ID]\n      \
         [--after ID]                                                 (Unix only)",
        "skyoauth-operator remote egress-allowlist get CONN --entry ID    (Unix only)",
        "remote egress-allowlist\nreads the instance's egress allowlist, each entry's id",
        "list with --tenant reads the tenant's view of the\nsame entries instead",
        "with no revision, and get\ntakes no --tenant",
        "--keyset, --version, --entry,\n--operator, --credential, --binding and --after are IDs: 1 to 128",
        "an entry's\nexact_destination at most 2048 bytes",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "egress-allowlist", "--help"],
        vec!["remote", "egress-allowlist", "help"],
        vec!["remote", "egress-allowlist", "list", "-h"],
        vec![
            "remote",
            "egress-allowlist",
            "get",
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
    use std::{ffi::OsString, fs};

    use serde_json::Value;

    use super::FAMILY;
    use crate::{
        cli::{
            Run,
            remote::{
                INSTANCE, UNCHANGED_NEXT, remote_command,
                unix::{Files, ask_read, failed, json_ok, ok, request, shared, tls_fixture},
            },
        },
        remote::exchange::{Reply, Script, Server, good_server, kept_identity, response},
    };

    // The shared bodies read here: `egress_entry`, a `jwks` entry whose
    // destination holds a quote, a backslash and a non-ASCII character;
    // `egress_page`, a full page of two entries, its `next` the last ID.

    /// An entry `id` of `purpose`, `exact_destination` as given (JSON
    /// text).
    fn entry(id: &str, purpose: &str, destination: &str) -> String {
        format!(
            r#"{{"id":"{id}","purpose":"{purpose}","exact_destination":"{destination}","status":"enabled","revision":1}}"#
        )
    }

    /// A page of `entries` with `next` (JSON).
    fn page(entries: &[String], next: &str) -> String {
        format!(
            r#"{{"egress_allowlist":[{}],"next":{next}}}"#,
            entries.join(",")
        )
    }

    /// The shared page's text lines.
    const PAGE_TEXT: &str = "egress_allowlist: 2\n\
        egress_allowlist[0].id: \"egr_1\"\n\
        egress_allowlist[0].purpose: \"oidc_discovery\"\n\
        egress_allowlist[0].exact_destination: \
        \"https://issuer.example/.well-known/openid-configuration\"\n\
        egress_allowlist[0].status: \"disabled\"\n\
        egress_allowlist[0].revision: 1\n\
        egress_allowlist[1].id: \"egr_2\"\n\
        egress_allowlist[1].purpose: \"token_review\"\n\
        egress_allowlist[1].exact_destination: \
        \"https://k8s.example/apis/authentication.k8s.io/v1/tokenreviews\"\n\
        egress_allowlist[1].status: \"enabled\"\n\
        egress_allowlist[1].revision: 2\n\
        next: \"egr_2\"\nresult: ok\n";

    // Mutants: the list's or the get's path wrong (under a tenant, the
    // entry dropped); `after` not sent, or a `limit` sent; a member printed
    // in another form, out of order or left out; the destination not
    // printed as received (its quote, backslash or non-ASCII character not
    // escaped as every string is); `--json` ignored, or its strings not
    // escaped; the page's `next` refused although it is its last ID.
    #[test]
    fn each_egress_read_sends_its_request_and_prints_its_answer() {
        let listed = shared("egress_page");
        let (run, seen, host) = ask_read(FAMILY, "list", &[], response("200 OK", &listed), &[]);
        assert_eq!(run, ok(PAGE_TEXT.to_owned()));
        assert_eq!(
            seen.requests[1],
            request(&host, "/admin/v1/egress-allowlist")
        );
        assert!(!seen.requests.concat().windows(5).any(|w| w == b"limit"));

        for after in [["--after", "egr_0"], ["--after=egr_0", "--json"]] {
            let (run, seen, host) =
                ask_read(FAMILY, "list", &after, response("200 OK", &listed), &[]);
            if after[1] == "--json" {
                assert_eq!(run, json_ok(&listed));
                let shown: Value = serde_json::from_str(&run.stdout).unwrap();
                assert_eq!(shown["next"], "egr_2");
                assert_eq!(shown["egress_allowlist"][1]["revision"], 2);
            } else {
                assert_eq!(run, ok(PAGE_TEXT.to_owned()));
            }
            assert_eq!(
                seen.requests[1],
                request(&host, "/admin/v1/egress-allowlist?after=egr_0")
            );
        }

        // The last page, empty.
        let empty = r#"{"egress_allowlist":[],"next":null}"#;
        let (run, _, _) = ask_read(
            FAMILY,
            "list",
            &["--after", "egr_2"],
            response("200 OK", empty),
            &[],
        );
        assert_eq!(
            run,
            ok("egress_allowlist: 0\nnext: null\nresult: ok\n".to_owned())
        );

        let object = shared("egress_entry");
        let (run, seen, host) = ask_read(
            FAMILY,
            "get",
            &["--entry", "egr_1"],
            response("200 OK", &object),
            &[],
        );
        assert_eq!(
            run,
            ok("id: \"egr_1\"\npurpose: \"jwks\"\nexact_destination: \
                \"https://jwks.example/k\\u{e9}ys?a=\\\"b\\\"&c=\\\\d\"\nstatus: \"enabled\"\n\
                revision: 3\nresult: ok\n"
                .to_owned())
        );
        assert_eq!(
            seen.requests[1],
            request(&host, "/admin/v1/egress-allowlist/egr_1")
        );
        let (run, _, _) = ask_read(
            FAMILY,
            "get",
            &["--entry=egr_1", "--json"],
            response("200 OK", &object),
            &[],
        );
        assert_eq!(run, json_ok(&object));
        let shown: Value = serde_json::from_str(&run.stdout).unwrap();
        assert_eq!(
            shown["exact_destination"],
            "https://jwks.example/k\u{e9}ys?a=\"b\"&c=\\d"
        );
    }

    /// The shared tenant view page's text lines: the shared page's without
    /// the revisions.
    const VIEW_TEXT: &str = "egress_allowlist: 2\n\
        egress_allowlist[0].id: \"egr_1\"\n\
        egress_allowlist[0].purpose: \"oidc_discovery\"\n\
        egress_allowlist[0].exact_destination: \
        \"https://issuer.example/.well-known/openid-configuration\"\n\
        egress_allowlist[0].status: \"disabled\"\n\
        egress_allowlist[1].id: \"egr_2\"\n\
        egress_allowlist[1].purpose: \"token_review\"\n\
        egress_allowlist[1].exact_destination: \
        \"https://k8s.example/apis/authentication.k8s.io/v1/tokenreviews\"\n\
        egress_allowlist[1].status: \"enabled\"\n\
        next: \"egr_2\"\nresult: ok\n";

    // Mutants: `--tenant` ignored (the instance's path sent, or the
    // instance page's shape read); the tenant's path wrong (another family,
    // the tenant dropped); `after` not sent; the view's page taken without
    // `--tenant`, or the instance's page with it; a refusal not exit 1.
    #[test]
    fn the_tenant_view_is_read_on_the_tenants_path() {
        let view = shared("tenant_egress_page");
        let tenant = ["--tenant", "ten_a"];
        let (run, seen, host) = ask_read(FAMILY, "list", &tenant, response("200 OK", &view), &[]);
        assert_eq!(run, ok(VIEW_TEXT.to_owned()));
        assert_eq!(
            seen.requests[1],
            request(&host, "/admin/v1/tenants/ten_a/egress-allowlist")
        );
        assert!(!seen.requests.concat().windows(5).any(|w| w == b"limit"));
        let (run, seen, host) = ask_read(
            FAMILY,
            "list",
            &["--tenant=ten_a", "--after", "egr_0", "--json"],
            response("200 OK", &view),
            &[],
        );
        assert_eq!(run, json_ok(&view));
        assert_eq!(
            seen.requests[1],
            request(
                &host,
                "/admin/v1/tenants/ten_a/egress-allowlist?after=egr_0"
            )
        );

        // Each page is read with its own route's shape only.
        let instance = shared("egress_page");
        let (run, _, _) = ask_read(
            FAMILY,
            "list",
            &tenant,
            response("200 OK", &instance),
            &["egr_"],
        );
        assert_eq!(run, unchanged("list"));
        let (run, _, _) = ask_read(FAMILY, "list", &[], response("200 OK", &view), &["egr_"]);
        assert_eq!(run, unchanged("list"));

        for (status, code) in [
            ("403 Forbidden", "forbidden"),
            ("401 Unauthorized", "unauthenticated"),
        ] {
            let error = response(status, &format!("{{\"error\":\"{code}\"}}"));
            let (run, _, _) = ask_read(FAMILY, "list", &tenant, error, &["ten_a"]);
            assert_eq!(
                run,
                failed(
                    1,
                    &format!("remote egress-allowlist list: refused by the server: {code}")
                ),
                "{code}"
            );
        }
    }

    /// The exit 6 of `command`'s shape failure.
    fn unchanged(command: &str) -> Run {
        Run {
            code: 6,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: remote egress-allowlist {command}: the request was sent, but \
                 its response is not of the route's shape\n{UNCHANGED_NEXT}"
            ),
        }
    }

    // Mutants: a member's check dropped or loosened (its name, its order,
    // the count, `purpose` or `status` outside their values, a revision of
    // 0, a destination over 2048 bytes or not a string, an empty ID); a
    // get's `id` not compared with `--entry`; a page's IDs not increasing,
    // at or below `--after`, or its `next` not its last ID (an empty page's
    // included); a shape failure mapped to exit 1, or printing a byte of
    // the answer.
    #[test]
    fn every_shape_failure_of_an_egress_read_is_exit_6() {
        // Printed by a read that succeeds, so not a `sentinel` (which no
        // run may print).
        let destination = "https://leak-marker.example/x";
        let good = entry("egr_1", "jwks", destination);
        let swap = |from: &str, to: &str| {
            assert!(good.contains(from), "{from}");
            good.replacen(from, to, 1)
        };
        let bad_entries = [
            swap(r#""jwks""#, r#""uploaded_jwks""#),
            swap(r#""enabled""#, r#""pending""#),
            swap(r#""revision":1"#, r#""revision":0"#),
            swap(r#""revision":1"#, r#""revision":"1""#),
            swap(r#","revision":1}"#, r#","revision":1,"tenant_id":null}"#),
            swap(r#","revision":1}"#, "}"),
            swap(r#""id":"egr_1""#, r#""id":"""#),
            swap(&format!(r#""{destination}""#), "null"),
            swap(
                destination,
                &format!("https://leak-marker.example/{}", "a".repeat(2021)),
            ),
            swap(
                r#""status":"enabled","revision":1"#,
                r#""revision":1,"status":"enabled""#,
            ),
        ];
        let hidden = ["leak-marker", "egr_"];
        for element in &bad_entries {
            let (run, _, _) = ask_read(
                FAMILY,
                "list",
                &[],
                response("200 OK", &page(std::slice::from_ref(element), "null")),
                &hidden,
            );
            assert_eq!(run, unchanged("list"), "{element}");
            let (run, _, _) = ask_read(
                FAMILY,
                "get",
                &["--entry", "egr_1"],
                response("200 OK", element),
                &hidden,
            );
            assert_eq!(run, unchanged("get"), "{element}");
        }
        // The bound itself is taken: 2048 bytes (28 and 2020).
        let at_bound = swap(
            destination,
            &format!("https://leak-marker.example/{}", "a".repeat(2020)),
        );
        assert!(at_bound.contains(&format!(
            "\"https://leak-marker.example/{}\"",
            "a".repeat(2020)
        )));
        assert_eq!("https://leak-marker.example/".len(), 28);
        let (run, _, _) = ask_read(
            FAMILY,
            "get",
            &["--entry", "egr_1"],
            response("200 OK", &at_bound),
            &[],
        );
        assert_eq!(run.code, 0, "{run:?}");

        let two = [good.clone(), entry("egr_2", "token_review", destination)];
        for (body, more) in [
            (page(&two, r#""egr_1""#), &[][..]),
            (page(&two, r#""egr_3""#), &[]),
            (page(&[], r#""egr_1""#), &[]),
            (page(&[two[1].clone(), two[0].clone()], "null"), &[]),
            (page(&[good.clone(), good.clone()], "null"), &[]),
            (page(&two, "null"), &["--after", "egr_1"]),
            (page(&two, "null"), &["--after", "egr_3"]),
            (page(&two, r#""--x""#), &[]),
            (
                format!(r#"{{"egress_allowlist":[{good}],"next":null,"limit":100}}"#),
                &[],
            ),
            (format!(r#"{{"entries":[{good}],"next":null}}"#), &[]),
            (good.clone(), &[]),
        ] {
            let (run, _, _) = ask_read(FAMILY, "list", more, response("200 OK", &body), &hidden);
            assert_eq!(run, unchanged("list"), "{body} {more:?}");
        }
        let (run, _, _) = ask_read(
            FAMILY,
            "list",
            &["--after", "egr_0"],
            response("200 OK", &page(&two, r#""egr_2""#)),
            &[],
        );
        assert_eq!(run.code, 0, "{run:?}");

        // A get of another entry, or answered with a page.
        for (asked, body) in [
            ("egr_2", good.clone()),
            ("egr_1", page(std::slice::from_ref(&good), "null")),
        ] {
            let (run, _, _) = ask_read(
                FAMILY,
                "get",
                &["--entry", asked],
                response("200 OK", &body),
                &["leak-marker"],
            );
            assert_eq!(run, unchanged("get"), "{asked} {body}");
        }
    }

    // Mutants: a refusal of the catalogue mapped to exit 6, or printed
    // with its body; the get's 404 not the existing refusal.
    #[test]
    fn each_refusal_of_an_egress_read_is_exit_1() {
        for (status, code) in [
            ("403 Forbidden", "forbidden"),
            ("404 Not Found", "not_found"),
            ("401 Unauthorized", "unauthenticated"),
            ("503 Service Unavailable", "auth_unavailable"),
        ] {
            let error = || response(status, &format!("{{\"error\":\"{code}\"}}"));
            let (run, seen, _) =
                ask_read(FAMILY, "get", &["--entry", "egr_1"], error(), &["egr_1"]);
            assert_eq!(
                run,
                failed(
                    1,
                    &format!("remote egress-allowlist get: refused by the server: {code}")
                ),
                "{code}"
            );
            assert_eq!(seen.requests.len(), 2);
            let (run, _, _) = ask_read(FAMILY, "list", &[], error(), &[]);
            assert_eq!(
                run,
                failed(
                    1,
                    &format!("remote egress-allowlist list: refused by the server: {code}")
                ),
                "{code}"
            );
        }
    }

    // Mutant: a read whose output cannot be written taken as exit 0, or
    // given a write's line that something committed.
    #[test]
    fn an_egress_read_whose_output_is_read_only_is_exit_3() {
        for (command, more, body) in [
            ("list", &[][..], shared("egress_page")),
            ("get", &["--entry", "egr_1"], shared("egress_entry")),
        ] {
            let fixture = tls_fixture();
            let files = Files::new(&fixture, "client_ed25519");
            let read_only = files.ca.with_file_name("read-only.txt");
            fs::write(&read_only, b"").unwrap();
            let server = Server::start(Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![kept_identity(INSTANCE), response("200 OK", &body)]),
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
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_skyoauth-operator"))
                .args(&arguments)
                .stdin(std::process::Stdio::null())
                .stdout(fs::File::open(&read_only).unwrap())
                .stderr(std::process::Stdio::piped())
                .output()
                .unwrap();
            assert!(fs::read(&read_only).unwrap().is_empty());
            assert_eq!(server.seen().requests.len(), 2);
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.code(), Some(3), "{command} {stderr}");
            assert!(
                stderr.starts_with("skyoauth-operator: the output cannot be written ("),
                "{stderr}"
            );
            assert!(stderr.ends_with(")\n"), "{stderr}");
            assert_eq!(stderr.lines().count(), 1, "{stderr}");
            assert!(!stderr.contains(&host), "{stderr}");
        }
    }
}
