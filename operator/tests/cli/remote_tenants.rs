//! The tenant reads (docs/proposals/operator-cli-remote.md, S10b-5:
//! `remote tenants list` and `get`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read):
//! `--tenant` required by the get, it and `--after` checked as path
//! values, each flag of another read refused, each ID once, no other
//! command (no `enable`, no `delete`); and the help. Unix: against
//! `exchange`'s in-process TLS server, the request's exact path (the
//! instance's tenants, `after` alone as its query), the shared fixture's
//! tenants printed (`--json` too, the name's escapes decoded), the page's
//! `next` and advance rules, the get's ID, the column rules of a member (an
//! empty name, a NUL in it or in the namespace, a time out of range), the
//! catalogue's refusals (exit 1) and a body of another shape (exit 6).
//! Every run is checked as `super::remote::remote` checks one, and a
//! failure prints no byte of the answer.

use super::remote::{parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "tenants";

/// The flags of a get that parse.
const GET: [&str; 2] = ["--tenant", "ten_1"];

// Mutants: `--tenant` made optional on the get; `PathValue::parse` not
// called for a flag (a bad ID taken); a flag of another read taken (a
// `--resource-server`, a `--name` or a `--limit` among them, `--after` on
// the get, `--tenant` on the list); the "more than once" check dropped;
// another command taken (an `enable` among them).
#[test]
fn a_tenant_read_takes_its_own_flags_each_once() {
    assert_eq!(
        remote(&unread(FAMILY, "list", &[]), &[]),
        parsed(FAMILY, "list")
    );
    assert_eq!(
        remote(&unread(FAMILY, "list", &["--after=ten_1"]), &[]),
        parsed(FAMILY, "list")
    );
    assert_eq!(
        remote(&unread(FAMILY, "get", &GET), &[]),
        parsed(FAMILY, "get")
    );
    assert_eq!(
        remote(&unread(FAMILY, "get", &[]), &[]),
        usage("--tenant is required")
    );
    for (command, flags) in [
        ("list", ["--after", "ten.1"]),
        ("get", ["--tenant", "Ten_1"]),
        ("get", ["--tenant", "ten/1"]),
    ] {
        let flag = flags[0];
        assert_eq!(
            remote(&unread(FAMILY, command, &flags), &[]),
            usage(&format!(
                "{flag} is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"
            )),
            "{command} {flag}"
        );
    }
    let mut twice = GET.to_vec();
    twice.extend(["--tenant", "ten_1"]);
    assert_eq!(
        remote(&unread(FAMILY, "get", &twice), &[]),
        usage("--tenant is given more than once")
    );
    for (command, own, others) in [
        (
            "get",
            &GET[..],
            &[
                "--after",
                "--resource-server",
                "--limit",
                "--name",
                "--status",
            ][..],
        ),
        (
            "list",
            &[],
            &["--tenant", "--resource-server", "--limit", "--name"],
        ),
    ] {
        for other in others {
            let mut more = own.to_vec();
            more.extend([*other, "x"]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!("remote tenants {command} has no flag {other}")),
                "{command} {other}"
            );
        }
    }
    // No other command (the writes are `remote_tenant_writes`'s).
    for command in ["enable", "delete", "List", "add", "remove", "tenants"] {
        assert_eq!(
            remote(&["remote", "tenants", command], &[]),
            usage("unknown remote tenants command (argument 3)"),
            "{command}"
        );
    }
    assert_eq!(
        remote(&["remote", "tenants"], &[]),
        usage("remote tenants needs a command (argument 3)")
    );
    for family in ["tenant", "Tenants"] {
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
fn the_help_shows_the_tenant_reads() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    let list = format!(
        "{:<65}(Unix only)",
        "skyoauth-operator remote tenants list CONN [--after ID]"
    );
    let get = format!(
        "{:<65}(Unix only)",
        "skyoauth-operator remote tenants get CONN --tenant ID"
    );
    for text in [
        list.as_str(),
        get.as_str(),
        "remote checkers list and get, remote tenants list and get, remote\nprincipals list and \
         get, remote services list and get, remote bindings\nlist and get and remote grants list \
         and get are reads of the admin\nAPI",
        "remote tenants reads the\ninstance's tenants, each one's id, name, secret_namespace, \
         status,\ncreated_at, revision, single_actor_mode and widening_second_approver",
        "and get takes its ID as --tenant.",
        "checker_identities: N, tenants: N,\nprincipals: N, services: N, bindings: N, grants: \
         N),\nthe page's length",
        "an empty page of versions,",
        "actions, checkers, tenants, principals, services, bindings\nor grants carries null",
        "actions, checkers, tenants, principals, services, bindings or grants\npage's the same",
        "a tenant's name not empty, its\nsecret_namespace 1 to 255 bytes (its form not \
         checked), neither with a\nNUL, its created_at in that range, its single_actor_mode \
         and\nwidening_second_approver true or false, no member null;",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "tenants", "--help"],
        vec!["remote", "tenants", "help"],
        vec!["remote", "tenants", "list", "-h"],
        vec!["remote", "tenants", "get", "--tenant", "ten_1", "--help"],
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

    // The shared bodies read here: `tenant` (as a create answers it, its
    // name with an escaped quote and a non-ASCII character) and
    // `tenant_disabled` (after a rename and a disable).

    /// A tenant `id` named `name` (a JSON string's content).
    fn tenant(id: &str, name: &str) -> String {
        format!(
            r#"{{"id":"{id}","name":"{name}","secret_namespace":"tns-0123456789abcdefghjkmnpqrs","status":"enabled","created_at":1790000000123456,"revision":1,"single_actor_mode":false,"widening_second_approver":true}}"#
        )
    }

    /// A page of `tenants` with `next` (JSON).
    fn page(tenants: &[String], next: &str) -> String {
        format!(r#"{{"tenants":[{}],"next":{next}}}"#, tenants.join(","))
    }

    /// The shared `tenant`'s text lines, without `result`.
    const TENANT_TEXT: &str = "id: \"ten_1\"\n\
        name: \"Tenant \\\"A\\\" \\u{e9}\"\n\
        secret_namespace: \"tns-0123456789abcdefghjkmnpqrs\"\n\
        status: \"enabled\"\n\
        created_at: 1790000000123456\n\
        revision: 1\n\
        single_actor_mode: false\n\
        widening_second_approver: true\n";

    const TENANTS: &str = "/admin/v1/tenants";

    // Mutants: the list's or the get's path wrong (the tenant dropped, a
    // resource server's path); `after` not sent, or a `limit` sent; a member
    // printed in another form, out of order or left out; `--json` ignored;
    // the page's `next` refused although it is its last ID.
    #[test]
    fn each_tenant_read_sends_its_request_and_prints_its_answer() {
        let object = shared("tenant");
        let (run, seen, host) = ask_read(FAMILY, "get", &GET, response("200 OK", &object), &[]);
        assert_eq!(run, ok(format!("{TENANT_TEXT}result: ok\n")));
        assert_eq!(
            seen.requests[1],
            request(&host, &format!("{TENANTS}/ten_1"))
        );
        let (run, _, _) = ask_read(
            FAMILY,
            "get",
            &["--tenant=ten_1", "--json"],
            response("200 OK", &object),
            &[],
        );
        assert_eq!(run, json_ok(&object));
        let shown: Value = serde_json::from_str(&run.stdout).unwrap();
        assert_eq!(shown["name"], "Tenant \"A\" \u{e9}");
        assert_eq!(shown["widening_second_approver"], true);

        let listed = page(
            &[
                object.clone(),
                shared("tenant_disabled").replace("ten_1", "ten_2"),
            ],
            r#""ten_2""#,
        );
        let (run, seen, host) = ask_read(FAMILY, "list", &[], response("200 OK", &listed), &[]);
        assert_eq!(run.code, 0, "{run:?}");
        assert!(
            run.stdout
                .starts_with("tenants: 2\ntenants[0].id: \"ten_1\"\ntenants[0].name: "),
            "{run:?}"
        );
        assert!(
            run.stdout.ends_with(
                "tenants[1].revision: 3\ntenants[1].single_actor_mode: true\n\
                 tenants[1].widening_second_approver: false\nnext: \"ten_2\"\nresult: ok\n"
            ),
            "{run:?}"
        );
        assert_eq!(seen.requests[1], request(&host, TENANTS));
        assert!(!seen.requests.concat().windows(5).any(|w| w == b"limit"));
        for after in [&["--after", "ten_0"][..], &["--after=ten_0", "--json"]] {
            let (run, seen, host) =
                ask_read(FAMILY, "list", after, response("200 OK", &listed), &[]);
            assert_eq!(run.code, 0, "{run:?}");
            if after.len() == 2 && after[1] == "--json" {
                let shown: Value = serde_json::from_str(&run.stdout).unwrap();
                assert_eq!(shown["next"], "ten_2");
                assert_eq!(shown["tenants"][1]["status"], "disabled");
            }
            assert_eq!(
                seen.requests[1],
                request(&host, &format!("{TENANTS}?after=ten_0"))
            );
        }
        // The last page, empty.
        let (run, _, _) = ask_read(
            FAMILY,
            "list",
            &["--after", "ten_2"],
            response("200 OK", r#"{"tenants":[],"next":null}"#),
            &[],
        );
        assert_eq!(run, ok("tenants: 0\nnext: null\nresult: ok\n".to_owned()));
    }

    /// The exit 6 of `command`'s shape failure.
    fn unchanged(command: &str) -> Run {
        Run {
            code: 6,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: remote tenants {command}: the request was sent, but its \
                 response is not of the route's shape\n{UNCHANGED_NEXT}"
            ),
        }
    }

    // Mutants: a member's check dropped or loosened (its name, its order,
    // the count, an empty name or one with a NUL, an empty, NUL-holding or
    // over-long namespace, a time out of range, a mirror not a boolean, a
    // status outside its names, a revision of 0, an empty ID); a get's `id`
    // not compared with `--tenant`; a page's IDs not increasing, at or
    // below `--after`, or its `next` not its last ID; a shape failure
    // mapped to exit 1, or printing a byte of the answer.
    #[test]
    fn every_shape_failure_of_a_tenant_read_is_exit_6() {
        let good = tenant("ten_1", "leak-marker");
        let swap = |from: &str, to: &str| {
            assert!(good.contains(from), "{from}");
            good.replacen(from, to, 1)
        };
        let long_namespace = format!("tns-{}", "a".repeat(252));
        let bad_tenants = [
            swap(r#""name":"leak-marker""#, r#""name":"""#),
            swap("leak-marker", r"leak\u0000marker"),
            swap(r#""name":"leak-marker""#, r#""name":null"#),
            swap("tns-0123456789abcdefghjkmnpqrs", ""),
            swap("tns-0123456789abcdefghjkmnpqrs", r"tns\u0000"),
            swap("tns-0123456789abcdefghjkmnpqrs", &long_namespace),
            swap("1790000000123456", "9223372036854775807"),
            swap("1790000000123456", r#""1790000000123456""#),
            swap(r#""single_actor_mode":false"#, r#""single_actor_mode":0"#),
            swap(
                r#""widening_second_approver":true"#,
                r#""widening_second_approver":null"#,
            ),
            swap(r#""enabled""#, r#""pending""#),
            swap(r#""revision":1"#, r#""revision":0"#),
            swap(r#""id":"ten_1""#, r#""id":"""#),
            swap("true}", r#"true,"tenant_id":"ten_1"}"#),
            swap(r#""secret_namespace""#, r#""namespace""#),
            swap(
                r#""status":"enabled","created_at":1790000000123456"#,
                r#""created_at":1790000000123456,"status":"enabled""#,
            ),
        ];
        let hidden = ["leak-marker", "ten_", "tns-"];
        for element in &bad_tenants {
            let (run, _, _) = ask_read(
                FAMILY,
                "list",
                &[],
                response("200 OK", &page(std::slice::from_ref(element), "null")),
                &hidden,
            );
            assert_eq!(run, unchanged("list"), "{element}");
            let (run, _, _) = ask_read(FAMILY, "get", &GET, response("200 OK", element), &hidden);
            assert_eq!(run, unchanged("get"), "{element}");
        }
        let two = [good.clone(), tenant("ten_2", "leak-marker")];
        let after = ["--after", "ten_1"];
        for (body, more) in [
            (page(&two, r#""ten_1""#), &[][..]),
            (page(&two, r#""ten_3""#), &[]),
            (page(&[], r#""ten_1""#), &[]),
            (page(&[two[1].clone(), two[0].clone()], "null"), &[]),
            (page(&two, "null"), &after),
            (format!(r#"{{"tenant":[{good}],"next":null}}"#), &[]),
            (good.clone(), &[]),
        ] {
            let (run, _, _) = ask_read(FAMILY, "list", more, response("200 OK", &body), &hidden);
            assert_eq!(run, unchanged("list"), "{body} {more:?}");
        }
        // A get of another tenant, or answered with a page.
        for (asked, body) in [
            (["--tenant", "ten_2"], good.clone()),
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
    }

    // Mutants: a refusal of the catalogue mapped to exit 6, or printed
    // with its body.
    #[test]
    fn each_refusal_of_a_tenant_read_is_exit_1() {
        for (status, code) in [
            ("403 Forbidden", "forbidden"),
            ("404 Not Found", "not_found"),
            ("401 Unauthorized", "unauthenticated"),
        ] {
            let error = || response(status, &format!("{{\"error\":\"{code}\"}}"));
            for (command, more) in [("get", &GET[..]), ("list", &[])] {
                let (run, seen, _) = ask_read(FAMILY, command, more, error(), &["ten_1"]);
                assert_eq!(
                    run,
                    failed(
                        1,
                        &format!("remote tenants {command}: refused by the server: {code}")
                    ),
                    "{command} {code}"
                );
                assert_eq!(seen.requests.len(), 2);
            }
        }
    }
}
