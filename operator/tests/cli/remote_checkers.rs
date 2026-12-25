//! The checker identity reads (docs/proposals/operator-cli-remote.md,
//! S10b-4: `remote checkers list` and `get`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read):
//! `--resource-server` required by both, `--checker` by the get, both and
//! `--after` checked as path values, each flag of another read refused,
//! each ID once, no other command (no `disable`, no `delete`); and the
//! help. Unix: against `exchange`'s in-process TLS server, the request's
//! exact path (under the resource server, `after` alone as its query),
//! the shared fixture's checkers printed (`--json` too, the tenant set as
//! an array), the page's `next` and advance rules, the get's IDs and the
//! `resource_server_id` pinned to `--resource-server`, the column rules of
//! a member (an unsorted or repeated tenant set, a NUL in a tenant ID),
//! the catalogue's refusals (exit 1) and a body of another shape (exit 6).
//! Every run is checked as `super::remote::remote` checks one, and a
//! failure prints no byte of the answer.

use super::remote::{parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "checkers";

/// The flags of a get that parse.
const GET: [&str; 4] = ["--resource-server", "rsrv_1", "--checker", "chk_1"];

// Mutants: `--resource-server` or `--checker` made optional;
// `PathValue::parse` not called for a flag (a bad ID taken); a flag of
// another read taken (a `--tenant`, an `--action` or a `--limit` among
// them, `--after` on the get, `--checker` on the list); the "more than
// once" check dropped; another command taken (a `disable` among them).
#[test]
fn a_checker_read_takes_its_own_flags_each_once() {
    let list = ["--resource-server", "rsrv_1"];
    assert_eq!(
        remote(&unread(FAMILY, "list", &list), &[]),
        parsed(FAMILY, "list")
    );
    assert_eq!(
        remote(
            &unread(
                FAMILY,
                "list",
                &["--resource-server=rsrv_1", "--after=chk_1"]
            ),
            &[]
        ),
        parsed(FAMILY, "list")
    );
    assert_eq!(
        remote(&unread(FAMILY, "get", &GET), &[]),
        parsed(FAMILY, "get")
    );
    for (command, more) in [
        ("list", &[][..]),
        ("list", &["--after", "chk_1"]),
        ("get", &["--checker", "chk_1"]),
    ] {
        assert_eq!(
            remote(&unread(FAMILY, command, more), &[]),
            usage("--resource-server is required"),
            "{command}"
        );
    }
    assert_eq!(
        remote(&unread(FAMILY, "get", &list), &[]),
        usage("--checker is required")
    );
    for (command, flags) in [
        (
            "list",
            vec!["--resource-server", "rsrv_1", "--after", "chk.1"],
        ),
        ("list", vec!["--resource-server", "Rsrv_1"]),
        (
            "get",
            vec!["--resource-server", "rsrv_1", "--checker", "chk/1"],
        ),
    ] {
        let flag = flags[flags.len() - 2];
        assert_eq!(
            remote(&unread(FAMILY, command, &flags), &[]),
            usage(&format!(
                "{flag} is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"
            )),
            "{command} {flag}"
        );
    }
    let mut twice = GET.to_vec();
    twice.extend(["--checker", "chk_1"]);
    assert_eq!(
        remote(&unread(FAMILY, "get", &twice), &[]),
        usage("--checker is given more than once")
    );
    for (command, own, others) in [
        (
            "get",
            &GET[..],
            &["--after", "--tenant", "--limit", "--action", "--public-key"][..],
        ),
        (
            "list",
            &list,
            &["--checker", "--tenant", "--limit", "--action"],
        ),
    ] {
        for other in others {
            let mut more = own.to_vec();
            more.extend([*other, "x"]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!("remote checkers {command} has no flag {other}")),
                "{command} {other}"
            );
        }
    }
    // No other command (the writes are `remote_checker_writes`'s; the
    // service serves no short disable of a checker).
    for command in ["disable", "enable", "delete", "List", "rotate", "tenant"] {
        assert_eq!(
            remote(&["remote", "checkers", command], &[]),
            usage("unknown remote checkers command (argument 3)"),
            "{command}"
        );
    }
    assert_eq!(
        remote(&["remote", "checkers"], &[]),
        usage("remote checkers needs a command (argument 3)")
    );
    for family in ["checker", "Checkers", "checker-identities"] {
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
fn the_help_shows_the_checker_reads() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    let list = format!(
        "skyoauth-operator remote checkers list CONN --resource-server ID\n      {:<61}(Unix only)",
        "[--after ID]"
    );
    let get = format!(
        "skyoauth-operator remote checkers get CONN --resource-server ID\n      {:<61}(Unix only)",
        "--checker ID"
    );
    for text in [
        list.as_str(),
        get.as_str(),
        "remote checkers list and get, remote tenants list and get, remote\nprincipals list and \
         get, remote services list and get, remote bindings\nlist and get and remote grants list \
         and get are reads of the admin\nAPI",
        "remote checkers\nreads the checker identities of --resource-server (required)",
        "allowed_tenant_ids, status and revision (never its key), and get takes\nits ID as \
         --checker (an ID as --after is);",
        "checker_identities: N, tenants: N,\nprincipals: N, services: N, bindings: N, grants: \
         N),\nthe",
        "a checker's public_mtls_identity as a\ncredential's public_identity, its key_algorithm \
         ed25519 or p256",
        "allowed_tenant_ids each 1 to 255 bytes without a NUL, in strictly\nincreasing byte \
         order",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "checkers", "--help"],
        vec!["remote", "checkers", "help"],
        vec!["remote", "checkers", "list", "-h"],
        vec![
            "remote",
            "checkers",
            "get",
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
    use serde_json::Value;

    use super::{FAMILY, GET};
    use crate::{
        cli::{
            Run,
            remote::{
                UNCHANGED_NEXT,
                unix::{ask_read, failed, json_ok, ok, request, shared},
            },
        },
        remote::exchange::response,
    };

    // The shared bodies read here: `checker` (as a create answers it, no
    // tenant) and `checker_tenants` (a P-256 key, two tenants, disabled).

    /// A checker `id` of `rsrv_1` whose tenant set is `tenants` (JSON).
    fn checker(id: &str, tenants: &str) -> String {
        format!(
            r#"{{"id":"{id}","resource_server_id":"rsrv_1","public_mtls_identity":"spki-sha256:06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9","key_algorithm":"ed25519","allowed_tenant_ids":{tenants},"status":"enabled","revision":1}}"#
        )
    }

    /// A page of `checkers` with `next` (JSON).
    fn page(checkers: &[String], next: &str) -> String {
        format!(
            r#"{{"checker_identities":[{}],"next":{next}}}"#,
            checkers.join(",")
        )
    }

    /// The shared `checker_tenants`'s text lines, without `result`.
    const CHECKER_TEXT: &str = "id: \"chk_1\"\n\
        resource_server_id: \"rsrv_1\"\n\
        public_mtls_identity: \
        \"spki-sha256:5a7a78cca4a0f420d9bc62bb669c3c2759e39f723d3ae10dcbe0f0815a07ecd4\"\n\
        key_algorithm: \"p256\"\n\
        allowed_tenant_ids: [\"ten_a\",\"ten_b\"]\n\
        status: \"disabled\"\n\
        revision: 4\n";

    const CHECKERS: &str = "/admin/v1/resource-servers/rsrv_1/checker-identities";

    // Mutants: the list's or the get's path wrong (the resource server or
    // the checker dropped, the actions' path); `after` not sent, or a
    // `limit` sent; a member printed in another form, out of order or left
    // out; `--json` ignored; the page's `next` refused although it is its
    // last ID.
    #[test]
    fn each_checker_read_sends_its_request_and_prints_its_answer() {
        let object = shared("checker_tenants");
        let (run, seen, host) = ask_read(FAMILY, "get", &GET, response("200 OK", &object), &[]);
        assert_eq!(run, ok(format!("{CHECKER_TEXT}result: ok\n")));
        assert_eq!(
            seen.requests[1],
            request(&host, &format!("{CHECKERS}/chk_1"))
        );
        let (run, _, _) = ask_read(
            FAMILY,
            "get",
            &["--resource-server=rsrv_1", "--checker=chk_1", "--json"],
            response("200 OK", &object),
            &[],
        );
        assert_eq!(run, json_ok(&object));
        let shown: Value = serde_json::from_str(&run.stdout).unwrap();
        assert_eq!(shown["allowed_tenant_ids"][1], "ten_b");

        let listed = page(&[object.clone(), checker("chk_2", "[]")], r#""chk_2""#);
        let list = ["--resource-server", "rsrv_1"];
        let (run, seen, host) = ask_read(FAMILY, "list", &list, response("200 OK", &listed), &[]);
        assert_eq!(run.code, 0, "{run:?}");
        assert!(
            run.stdout.starts_with(
                "checker_identities: 2\nchecker_identities[0].id: \"chk_1\"\n\
                 checker_identities[0].resource_server_id: \"rsrv_1\"\n"
            ),
            "{run:?}"
        );
        assert!(
            run.stdout.ends_with(
                "checker_identities[1].allowed_tenant_ids: []\n\
                 checker_identities[1].status: \"enabled\"\n\
                 checker_identities[1].revision: 1\nnext: \"chk_2\"\nresult: ok\n"
            ),
            "{run:?}"
        );
        assert_eq!(seen.requests[1], request(&host, CHECKERS));
        assert!(!seen.requests.concat().windows(5).any(|w| w == b"limit"));
        for after in [
            ["--resource-server", "rsrv_1", "--after", "chk_0"],
            ["--after=chk_0", "--json", "--resource-server", "rsrv_1"],
        ] {
            let (run, seen, host) =
                ask_read(FAMILY, "list", &after, response("200 OK", &listed), &[]);
            assert_eq!(run.code, 0, "{run:?}");
            if after[1] == "--json" {
                let shown: Value = serde_json::from_str(&run.stdout).unwrap();
                assert_eq!(shown["next"], "chk_2");
                assert_eq!(shown["checker_identities"][0]["key_algorithm"], "p256");
            }
            assert_eq!(
                seen.requests[1],
                request(&host, &format!("{CHECKERS}?after=chk_0"))
            );
        }
        // The last page, empty.
        let (run, _, _) = ask_read(
            FAMILY,
            "list",
            &["--resource-server", "rsrv_1", "--after", "chk_2"],
            response("200 OK", r#"{"checker_identities":[],"next":null}"#),
            &[],
        );
        assert_eq!(
            run,
            ok("checker_identities: 0\nnext: null\nresult: ok\n".to_owned())
        );
    }

    /// The exit 6 of `command`'s shape failure.
    fn unchanged(command: &str) -> Run {
        Run {
            code: 6,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: remote checkers {command}: the request was sent, but its \
                 response is not of the route's shape\n{UNCHANGED_NEXT}"
            ),
        }
    }

    // Mutants: a member's check dropped or loosened (its name, its order,
    // the count, an identity of another form, an algorithm outside its two
    // names, a tenant set unsorted, repeated, empty-named, with a NUL or
    // not an array, a status outside its names, a revision of 0, an empty
    // ID); a checker of another resource server taken; a get's `id` not
    // compared with `--checker`; a page's IDs not increasing, at or below
    // `--after`, or its `next` not its last ID; a shape failure mapped to
    // exit 1, or printing a byte of the answer.
    #[test]
    fn every_shape_failure_of_a_checker_read_is_exit_6() {
        let tenants = r#"["leak-marker"]"#;
        let good = checker("chk_1", tenants);
        let swap = |from: &str, to: &str| {
            assert!(good.contains(from), "{from}");
            good.replacen(from, to, 1)
        };
        let bad_checkers = [
            swap(tenants, r#"["leak-marker","leak-marker"]"#),
            swap(tenants, r#"["leak-marker","leak-mark"]"#),
            swap(tenants, r#"[""]"#),
            swap(tenants, r#"["leak\u0000marker"]"#),
            swap(tenants, r#""leak-marker""#),
            swap(tenants, "null"),
            swap(tenants, "[1]"),
            swap(r#""rsrv_1""#, r#""rsrv_2""#),
            swap("spki-sha256:06e3", "spki-sha256:06E3"),
            swap("spki-sha256:", "spki-sha512:"),
            swap(r#""ed25519""#, r#""rsa""#),
            swap(r#""ed25519""#, r#""Ed25519""#),
            swap(r#""enabled""#, r#""pending""#),
            swap(r#""revision":1"#, r#""revision":0"#),
            swap(r#""id":"chk_1""#, r#""id":"""#),
            swap(
                r#","revision":1}"#,
                r#","revision":1,"public_key_der":null}"#,
            ),
            swap(r#""allowed_tenant_ids""#, r#""tenant_ids""#),
            swap(
                r#""status":"enabled","revision":1"#,
                r#""revision":1,"status":"enabled""#,
            ),
        ];
        let hidden = ["leak-marker", "chk_", "rsrv_"];
        for element in &bad_checkers {
            let (run, _, _) = ask_read(
                FAMILY,
                "list",
                &["--resource-server", "rsrv_1"],
                response("200 OK", &page(std::slice::from_ref(element), "null")),
                &hidden,
            );
            assert_eq!(run, unchanged("list"), "{element}");
            let (run, _, _) = ask_read(FAMILY, "get", &GET, response("200 OK", element), &hidden);
            assert_eq!(run, unchanged("get"), "{element}");
        }
        let two = [good.clone(), checker("chk_2", tenants)];
        let list = ["--resource-server", "rsrv_1"];
        let after = ["--resource-server", "rsrv_1", "--after", "chk_1"];
        for (body, more) in [
            (page(&two, r#""chk_1""#), &list[..]),
            (page(&two, r#""chk_3""#), &list),
            (page(&[], r#""chk_1""#), &list),
            (page(&[two[1].clone(), two[0].clone()], "null"), &list),
            (page(&two, "null"), &after),
            (format!(r#"{{"checkers":[{good}],"next":null}}"#), &list),
            (good.clone(), &list),
        ] {
            let (run, _, _) = ask_read(FAMILY, "list", more, response("200 OK", &body), &hidden);
            assert_eq!(run, unchanged("list"), "{body} {more:?}");
        }
        // A get of another checker or another resource server's, or
        // answered with a page.
        for (asked, body) in [
            (
                ["--resource-server", "rsrv_1", "--checker", "chk_2"],
                good.clone(),
            ),
            (
                ["--resource-server", "rsrv_2", "--checker", "chk_1"],
                good.clone(),
            ),
            (GET, page(std::slice::from_ref(&good), "null")),
        ] {
            let (run, _, _) = ask_read(
                FAMILY,
                "get",
                &asked,
                response("200 OK", &body),
                &["leak-marker"],
            );
            assert_eq!(run, unchanged("get"), "{asked:?} {body}");
        }
        let (run, _, _) = ask_read(
            FAMILY,
            "list",
            &["--resource-server", "rsrv_2"],
            response("200 OK", &page(&two, "null")),
            &["leak-marker"],
        );
        assert_eq!(run, unchanged("list"));
    }

    // Mutants: a refusal of the catalogue mapped to exit 6, or printed
    // with its body.
    #[test]
    fn each_refusal_of_a_checker_read_is_exit_1() {
        for (status, code) in [
            ("403 Forbidden", "forbidden"),
            ("404 Not Found", "not_found"),
            ("401 Unauthorized", "unauthenticated"),
        ] {
            let error = || response(status, &format!("{{\"error\":\"{code}\"}}"));
            for (command, more) in [
                ("get", &GET[..]),
                ("list", &["--resource-server", "rsrv_1"]),
            ] {
                let (run, seen, _) = ask_read(FAMILY, command, more, error(), &["chk_1"]);
                assert_eq!(
                    run,
                    failed(
                        1,
                        &format!("remote checkers {command}: refused by the server: {code}")
                    ),
                    "{command} {code}"
                );
                assert_eq!(seen.requests.len(), 2);
            }
        }
    }
}
