//! The principal reads (docs/proposals/workload-admin-routes.md, S10b-6:
//! `remote principals list` and `get`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read):
//! `--tenant` required by both, `--principal` by the get, each checked
//! as a path value with `--after`, each flag of another read refused, each
//! ID once, no other command (no `enable`, no `delete`); and the help.
//! Unix: against `exchange`'s in-process TLS server, the request's exact
//! path (the tenant's principals, `after` alone as its query), the shared
//! fixture's principals printed (`--json` too, the name's escapes
//! decoded), the page's `next` and advance rules, the get's IDs, the
//! column rules of a member (an empty name, one over 2048 bytes or with a
//! control character, a kind other than workload or service, a time out of
//! range), the catalogue's refusals (exit 1) and a body of another shape
//! (exit 6). Every run is checked as `super::remote::remote` checks one,
//! and a failure prints no byte of the answer.

use super::remote::{parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "principals";

/// The flags of a list that parse.
const LIST: [&str; 2] = ["--tenant", "ten_a"];

/// The flags of a get that parse.
const GET: [&str; 4] = ["--tenant", "ten_a", "--principal", "wld_1"];

// Mutants: `--tenant` made optional on either read, or `--principal` on
// the get; `PathValue::parse` not called for a flag (a bad ID taken); a
// flag of another read taken (a `--resource-server`, a `--name` or a
// `--limit` among them, `--after` on the get, `--principal` on the list);
// the "more than once" check dropped; another command taken (an `enable`
// among them).
#[test]
fn a_principal_read_takes_its_own_flags_each_once() {
    assert_eq!(
        remote(&unread(FAMILY, "list", &LIST), &[]),
        parsed(FAMILY, "list")
    );
    assert_eq!(
        remote(
            &unread(FAMILY, "list", &["--tenant=ten_a", "--after=wld_1"]),
            &[]
        ),
        parsed(FAMILY, "list")
    );
    assert_eq!(
        remote(&unread(FAMILY, "get", &GET), &[]),
        parsed(FAMILY, "get")
    );
    for (command, flags, missing) in [
        ("list", &[][..], "--tenant"),
        ("list", &["--after", "wld_1"][..], "--tenant"),
        ("get", &["--principal", "wld_1"][..], "--tenant"),
        ("get", &["--tenant", "ten_a"][..], "--principal"),
    ] {
        assert_eq!(
            remote(&unread(FAMILY, command, flags), &[]),
            usage(&format!("{missing} is required")),
            "{command} {flags:?}"
        );
    }
    for (command, at, value) in [
        ("list", 1, "Ten_a"),
        ("get", 1, "ten/a"),
        ("get", 3, "wld.1"),
        ("get", 3, "Wld_1"),
    ] {
        let mut flags = if command == "list" {
            LIST.to_vec()
        } else {
            GET.to_vec()
        };
        flags[at] = value;
        let flag = flags[at - 1];
        assert_eq!(
            remote(&unread(FAMILY, command, &flags), &[]),
            usage(&format!(
                "{flag} is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"
            )),
            "{command} {flag}"
        );
    }
    let mut after = LIST.to_vec();
    after.extend(["--after", "wld.1"]);
    assert_eq!(
        remote(&unread(FAMILY, "list", &after), &[]),
        usage("--after is refused: not 1 to 128 bytes of 0-9, a-z, _ and -")
    );
    for flag in ["--tenant", "--principal"] {
        let mut twice = GET.to_vec();
        twice.extend([flag, "x_1"]);
        assert_eq!(
            remote(&unread(FAMILY, "get", &twice), &[]),
            usage(&format!("{flag} is given more than once")),
            "{flag}"
        );
    }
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
                "--operator",
            ][..],
        ),
        (
            "list",
            &LIST[..],
            &["--principal", "--resource-server", "--limit", "--name"],
        ),
    ] {
        for other in others {
            let mut more = own.to_vec();
            more.extend([*other, "x"]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!("remote principals {command} has no flag {other}")),
                "{command} {other}"
            );
        }
    }
    // No other command (the writes are `remote_principal_writes`'s).
    for command in ["enable", "delete", "List", "add", "remove", "principals"] {
        assert_eq!(
            remote(&["remote", "principals", command], &[]),
            usage("unknown remote principals command (argument 3)"),
            "{command}"
        );
    }
    assert_eq!(
        remote(&["remote", "principals"], &[]),
        usage("remote principals needs a command (argument 3)")
    );
    for family in ["principal", "Principals", "workloads"] {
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
fn the_help_shows_the_principal_reads() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    let list = format!(
        "skyoauth-operator remote principals list CONN --tenant ID\n      {:<61}(Unix only)",
        "[--after ID]"
    );
    let get = format!(
        "skyoauth-operator remote principals get CONN --tenant ID\n      {:<61}(Unix only)",
        "--principal ID"
    );
    for text in [
        list.as_str(),
        get.as_str(),
        "remote checkers list and get, remote tenants list and get, remote\nprincipals list and \
         get, remote services list and get, remote bindings\nlist and get and remote grants list \
         and get are reads of the admin\nAPI",
        "remote principals reads the workload\nand service principals of --tenant (required; a \
         human principal is never\nlisted, and its get is the 404 of a missing one), each one's \
         id,\ntenant_id, kind, name, status, created_at and revision, and get takes its\nID as \
         --principal (an ID as --after is).",
        "tenants: N,\nprincipals: N, services: N, bindings: N, grants: N),\nthe page's length",
        "actions, checkers, tenants, principals, services, bindings\nor grants carries null",
        "actions, checkers, tenants, principals, services, bindings or grants\npage's the same",
        "a principal's\ntenant_id the --tenant, its kind workload or service, its name 1 to 2048\n\
         bytes with no control character, its created_at in that range, no member\nnull;",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "principals", "--help"],
        vec!["remote", "principals", "help"],
        vec!["remote", "principals", "list", "-h"],
        vec!["remote", "principals", "get", "--tenant", "ten_a", "--help"],
    ] {
        assert_eq!(remote(&arguments, &[]), help, "{arguments:?}");
    }
}

#[cfg(unix)]
mod unix {
    use serde_json::Value;

    use super::{FAMILY, GET, LIST};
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

    // The shared bodies read here: `principal` (`wld_1` of `ten_a`, a
    // workload principal as a create answers it, its name with an escaped
    // quote and a non-ASCII character) and `principal_service` (`svc_1`, a
    // service principal, disabled, at revision 3).

    /// A workload principal `id` of `ten_a` named `name` (a JSON string's
    /// content).
    fn principal(id: &str, name: &str) -> String {
        format!(
            r#"{{"id":"{id}","tenant_id":"ten_a","kind":"workload","name":"{name}","status":"enabled","created_at":1790000000123456,"revision":1}}"#
        )
    }

    /// A page of `principals` with `next` (JSON).
    fn page(principals: &[String], next: &str) -> String {
        format!(
            r#"{{"principals":[{}],"next":{next}}}"#,
            principals.join(",")
        )
    }

    /// The shared `principal`'s text lines, without `result`.
    const PRINCIPAL_TEXT: &str = "id: \"wld_1\"\n\
        tenant_id: \"ten_a\"\n\
        kind: \"workload\"\n\
        name: \"deployer \\\"A\\\" \\u{e9}\"\n\
        status: \"enabled\"\n\
        created_at: 1790000000123456\n\
        revision: 1\n";

    const PRINCIPALS: &str = "/admin/v1/tenants/ten_a/principals";

    // Mutants: the list's or the get's path wrong (the tenant or the
    // principal dropped, a tenant's path); `after` not sent, or a `limit`
    // sent; a member printed in another form, out of order or left out;
    // `--json` ignored; the page's `next` refused although it is its last
    // ID.
    #[test]
    fn each_principal_read_sends_its_request_and_prints_its_answer() {
        let object = shared("principal");
        let (run, seen, host) = ask_read(FAMILY, "get", &GET, response("200 OK", &object), &[]);
        assert_eq!(run, ok(format!("{PRINCIPAL_TEXT}result: ok\n")));
        assert_eq!(
            seen.requests[1],
            request(&host, &format!("{PRINCIPALS}/wld_1"))
        );
        let mut json = GET.to_vec();
        json.push("--json");
        let (run, _, _) = ask_read(FAMILY, "get", &json, response("200 OK", &object), &[]);
        assert_eq!(run, json_ok(&object));
        let shown: Value = serde_json::from_str(&run.stdout).unwrap();
        assert_eq!(shown["name"], "deployer \"A\" \u{e9}");
        assert_eq!(shown["kind"], "workload");

        let listed = page(&[shared("principal_service"), object.clone()], r#""wld_1""#);
        let (run, seen, host) = ask_read(FAMILY, "list", &LIST, response("200 OK", &listed), &[]);
        assert_eq!(run.code, 0, "{run:?}");
        assert!(
            run.stdout.starts_with(
                "principals: 2\nprincipals[0].id: \"svc_1\"\nprincipals[0].tenant_id: \
                 \"ten_a\"\nprincipals[0].kind: \"service\"\nprincipals[0].name: \"billing\"\n"
            ),
            "{run:?}"
        );
        assert!(
            run.stdout.ends_with(
                "principals[1].created_at: 1790000000123456\nprincipals[1].revision: 1\nnext: \
                 \"wld_1\"\nresult: ok\n"
            ),
            "{run:?}"
        );
        assert_eq!(seen.requests[1], request(&host, PRINCIPALS));
        assert!(!seen.requests.concat().windows(5).any(|w| w == b"limit"));
        for json in [false, true] {
            let mut more = LIST.to_vec();
            more.extend(["--after", "svc_0"]);
            if json {
                more.push("--json");
            }
            let (run, seen, host) =
                ask_read(FAMILY, "list", &more, response("200 OK", &listed), &[]);
            assert_eq!(run.code, 0, "{run:?}");
            if json {
                let shown: Value = serde_json::from_str(&run.stdout).unwrap();
                assert_eq!(shown["next"], "wld_1");
                assert_eq!(shown["principals"][0]["status"], "disabled");
                assert_eq!(shown["principals"][1]["name"], "deployer \"A\" \u{e9}");
            }
            assert_eq!(
                seen.requests[1],
                request(&host, &format!("{PRINCIPALS}?after=svc_0"))
            );
        }
        // The last page, empty.
        let mut last = LIST.to_vec();
        last.extend(["--after", "wld_1"]);
        let (run, _, _) = ask_read(
            FAMILY,
            "list",
            &last,
            response("200 OK", r#"{"principals":[],"next":null}"#),
            &[],
        );
        assert_eq!(
            run,
            ok("principals: 0\nnext: null\nresult: ok\n".to_owned())
        );
    }

    /// The exit 6 of `command`'s shape failure.
    fn unchanged(command: &str) -> Run {
        Run {
            code: 6,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: remote principals {command}: the request was sent, but its \
                 response is not of the route's shape\n{UNCHANGED_NEXT}"
            ),
        }
    }

    // Mutants: a member's check dropped or loosened (its name, its order,
    // the count, an empty name, one over 2048 bytes or holding a control
    // character, C1 ones among them, a kind of human or another, a
    // `tenant_id` not the `--tenant`, a time out of range or a string, a
    // status outside its names, a revision of 0, an empty ID, a member
    // null); a get's `id` not compared with `--principal`; a page's IDs not
    // increasing, at or below `--after`, or its `next` not its last ID; a
    // page read under another name; a shape failure mapped to exit 1, or
    // printing a byte of the answer.
    #[test]
    fn every_shape_failure_of_a_principal_read_is_exit_6() {
        let good = principal("wld_1", "leak-marker");
        let swap = |from: &str, to: &str| {
            assert!(good.contains(from), "{from}");
            good.replacen(from, to, 1)
        };
        let long_name = format!("leak-marker{}", "a".repeat(2048 - 10));
        let bad_principals = [
            swap(r#""name":"leak-marker""#, r#""name":"""#),
            swap("leak-marker", r"leak\u0000marker"),
            swap("leak-marker", r"leak\u0001marker"),
            swap("leak-marker", "leak\u{7f}marker"),
            swap("leak-marker", "leak\u{85}marker"),
            swap("leak-marker", "leak\u{9f}marker"),
            swap("leak-marker", &long_name),
            swap(r#""name":"leak-marker""#, r#""name":null"#),
            swap(r#""kind":"workload""#, r#""kind":"human""#),
            swap(r#""kind":"workload""#, r#""kind":"Workload""#),
            swap(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
            swap(r#""tenant_id":"ten_a""#, r#""tenant_id":"""#),
            swap(r#""tenant_id":"ten_a""#, r#""tenant_id":null"#),
            swap("1790000000123456", "9223372036854775807"),
            swap("1790000000123456", r#""1790000000123456""#),
            swap(r#""enabled""#, r#""pending""#),
            swap(r#""revision":1"#, r#""revision":0"#),
            swap(r#""id":"wld_1""#, r#""id":"""#),
            swap("\"revision\":1}", r#""revision":1,"secret_namespace":"x"}"#),
            swap(r#""tenant_id""#, r#""tenant""#),
            swap(
                r#""kind":"workload","name":"leak-marker""#,
                r#""name":"leak-marker","kind":"workload""#,
            ),
        ];
        let hidden = ["leak-marker", "wld_", "svc_"];
        for element in &bad_principals {
            let (run, _, _) = ask_read(
                FAMILY,
                "list",
                &LIST,
                response("200 OK", &page(std::slice::from_ref(element), "null")),
                &hidden,
            );
            assert_eq!(run, unchanged("list"), "{element}");
            let (run, _, _) = ask_read(FAMILY, "get", &GET, response("200 OK", element), &hidden);
            assert_eq!(run, unchanged("get"), "{element}");
        }
        // The longest name the column stores is read.
        let longest = format!("leak-marker{}", "a".repeat(2048 - 11));
        let (run, _, _) = ask_read(
            FAMILY,
            "get",
            &GET,
            response("200 OK", &swap("leak-marker", &longest)),
            &[],
        );
        assert_eq!(run.code, 0, "{run:?}");
        // Two workload principals of a tenant never share a name.
        let two = [good.clone(), principal("wld_2", "leak-marker-two")];
        let mut after = LIST.to_vec();
        after.extend(["--after", "wld_1"]);
        for (body, more) in [
            (page(&two, r#""wld_1""#), &LIST[..]),
            (page(&two, r#""wld_3""#), &LIST),
            (page(&[], r#""wld_1""#), &LIST),
            (page(&[two[1].clone(), two[0].clone()], "null"), &LIST),
            (page(&two, "null"), &after),
            (format!(r#"{{"principal":[{good}],"next":null}}"#), &LIST),
            (format!(r#"{{"tenants":[{good}],"next":null}}"#), &LIST),
            (good.clone(), &LIST),
        ] {
            let (run, _, _) = ask_read(FAMILY, "list", more, response("200 OK", &body), &hidden);
            assert_eq!(run, unchanged("list"), "{body} {more:?}");
        }
        // A get of another principal or tenant, or answered with a page.
        let other_tenant = ["--tenant", "ten_b", "--principal", "wld_1"];
        let other_principal = ["--tenant", "ten_a", "--principal", "wld_2"];
        for (asked, body) in [
            (other_principal, good.clone()),
            (other_tenant, good.clone()),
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
        // A list of another tenant's principals.
        let mut other = LIST.to_vec();
        other[1] = "ten_b";
        let (run, _, _) = ask_read(
            FAMILY,
            "list",
            &other,
            response("200 OK", &page(std::slice::from_ref(&good), "null")),
            &hidden,
        );
        assert_eq!(run, unchanged("list"));
    }

    // Mutants: a refusal of the catalogue mapped to exit 6, or printed
    // with its body.
    #[test]
    fn each_refusal_of_a_principal_read_is_exit_1() {
        for (status, code) in [
            ("403 Forbidden", "forbidden"),
            ("404 Not Found", "not_found"),
            ("401 Unauthorized", "unauthenticated"),
        ] {
            let error = || response(status, &format!("{{\"error\":\"{code}\"}}"));
            for (command, more) in [("get", &GET[..]), ("list", &LIST[..])] {
                let (run, seen, _) = ask_read(FAMILY, command, more, error(), &["wld_1"]);
                assert_eq!(
                    run,
                    failed(
                        1,
                        &format!("remote principals {command}: refused by the server: {code}")
                    ),
                    "{command} {code}"
                );
                assert_eq!(seen.requests.len(), 2);
            }
        }
    }
}
