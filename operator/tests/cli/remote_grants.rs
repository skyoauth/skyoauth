//! The service grant reads (docs/proposals/workload-admin-routes.md,
//! S10b-9: `remote grants list` and `get`), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read):
//! `--tenant` required by both, `--grant` by the get, each checked as a
//! path value with `--after`, each flag of another read refused, each ID
//! once, no other command (no write: those are not built yet); and the
//! help. Unix: against `exchange`'s in-process TLS server, the request's
//! exact path (the tenant's grants, `after` alone as its query), the
//! service's own grants printed (`--json` too), a list paged with
//! `--after` to its last page, the page's `next`, advance and name rules,
//! the get's IDs, the column rules of a member (a name the column refuses,
//! a reference empty, over 255 bytes or holding a NUL, a mode, status or
//! activation state the column refuses, a scope that is no token, defaults
//! empty or not among the scopes, constraints that are no object or hold
//! a NUL, a TTL outside 1 to 300, a time out of the registry's range, the
//! table's checks across members), the catalogue's refusals (exit 1) and a
//! body of another shape (exit 6). Every run is checked as
//! `super::remote::remote` checks one, and a failure prints no byte of the
//! answer.

use super::remote::{parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "grants";

/// The flags of a list that parse.
const LIST: [&str; 2] = ["--tenant", "ten_a"];

/// The flags of a get that parse.
const GET: [&str; 4] = ["--tenant", "ten_a", "--grant", "grnt_1"];

// Mutants: `--tenant` made optional on either read, or `--grant` on the
// get; `PathValue::parse` not called for a flag (a bad ID taken); a flag
// of another read taken (`--after` on the get, `--grant` on the list, a
// `--body` or a `--binding`); the "more than once" check dropped; another
// command taken (a write among them).
#[test]
fn a_grant_read_takes_its_own_flags_each_once() {
    assert_eq!(
        remote(&unread(FAMILY, "list", &LIST), &[]),
        parsed(FAMILY, "list")
    );
    assert_eq!(
        remote(
            &unread(FAMILY, "list", &["--tenant=ten_a", "--after=grnt_1"]),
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
        ("list", &["--after", "grnt_1"][..], "--tenant"),
        ("get", &["--grant", "grnt_1"][..], "--tenant"),
        ("get", &["--tenant", "ten_a"][..], "--grant"),
    ] {
        assert_eq!(
            remote(&unread(FAMILY, command, flags), &[]),
            usage(&format!("{missing} is required")),
            "{command} {flags:?}"
        );
    }
    // A refused value is never echoed: one over 128 bytes, a control
    // character, a character past ASCII.
    let long = "g".repeat(129);
    for (command, at, value) in [
        ("list", 1, "Ten_a"),
        ("get", 1, "ten/a"),
        ("get", 3, "grnt.1"),
        ("get", 3, "Grnt_1"),
        ("get", 3, "grnt\u{1}1"),
        ("get", 3, long.as_str()),
        ("get", 3, "grnt_\u{e9}"),
    ] {
        let mut flags = if command == "list" {
            LIST.to_vec()
        } else {
            GET.to_vec()
        };
        flags[at] = value;
        let flag = flags[at - 1];
        let run = remote(&unread(FAMILY, command, &flags), &[]);
        assert_eq!(
            run,
            usage(&format!(
                "{flag} is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"
            )),
            "{command} {flag}"
        );
        assert!(!run.stderr.contains(value), "{command} {flag}");
    }
    assert_eq!(
        remote(
            &unread(FAMILY, "get", &["--tenant", "ten_a", "--grant", ""]),
            &[]
        ),
        usage("--grant has an empty value")
    );
    let mut after = LIST.to_vec();
    after.extend(["--after", "grnt.1"]);
    assert_eq!(
        remote(&unread(FAMILY, "list", &after), &[]),
        usage("--after is refused: not 1 to 128 bytes of 0-9, a-z, _ and -")
    );
    for flag in ["--tenant", "--grant"] {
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
            &["--after", "--binding", "--service", "--body", "--limit"][..],
        ),
        ("list", &LIST[..], &["--grant", "--binding", "--limit"]),
    ] {
        for other in others {
            let mut more = own.to_vec();
            more.extend([*other, "x"]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!("remote grants {command} has no flag {other}")),
                "{command} {other}"
            );
        }
    }
    // No other command: the writes are not built yet.
    for command in [
        "create", "update", "enable", "disable", "approve", "List", "grants",
    ] {
        assert_eq!(
            remote(&["remote", "grants", command], &[]),
            usage("unknown remote grants command (argument 3)"),
            "{command}"
        );
    }
    assert_eq!(
        remote(&["remote", "grants"], &[]),
        usage("remote grants needs a command (argument 3)")
    );
    for family in ["grant", "Grants", "service-grants"] {
        assert_eq!(
            remote(&["remote", family, "list"], &[]),
            usage("unknown remote command (argument 2)"),
            "{family}"
        );
    }
}

// Mutant: the commands' lines or their paragraph dropped from the help;
// the family's help arms dropped; a write of grants claimed.
#[test]
fn the_help_shows_the_grant_reads() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    let list = format!(
        "skyoauth-operator remote grants list CONN --tenant ID\n      {:<61}(Unix only)",
        "[--after ID]"
    );
    let get = format!(
        "skyoauth-operator remote grants get CONN --tenant ID\n      {:<61}(Unix only)",
        "--grant ID"
    );
    for text in [
        list.as_str(),
        get.as_str(),
        "remote bindings\nlist and get and remote grants list and get are reads of the admin\nAPI",
        "remote grants reads the service grants of --tenant (required), each\none's id, \
         tenant_id, name, actor_principal_id, target_service_id, mode,\nscopes, default_scopes, \
         resource_constraints (null for a stored value\nthe service cannot render), max_ttl (in \
         seconds), valid_until\n(microseconds since the Unix epoch, or null), status, \
         activation_state,\nallowed_binding_ids, resource_server_ids (its audiences) and \
         revision,\nand get takes its ID as --grant (an ID as --after is).",
        "principals: N, services: N, bindings: N, grants: N),",
        "services, bindings\nor grants carries null",
        "a grants page's names each different",
        "a service grant's tenant_id the --tenant, its name\nas an entry's exact_destination",
        "its max_ttl 1 to\n300,",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for verb in [
        "grants create",
        "grants update",
        "grants enable",
        "grants approve",
    ] {
        assert!(!help.stdout.contains(verb), "{verb}");
    }
    for arguments in [
        vec!["remote", "grants", "--help"],
        vec!["remote", "grants", "help"],
        vec!["remote", "grants", "list", "-h"],
        vec!["remote", "grants", "get", "--tenant", "ten_a", "--help"],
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

    // The shared bodies read here, three grants of `ten_a` a table stores
    // together (their names differ): `grant` (`grnt_1`, a delegation to
    // `svc_1`, enabled, with default scopes, constraints holding a
    // fraction, an integer and an array, a `valid_until`, two bindings and
    // two audiences), `grant_unrendered` (`grnt_2`, a direct grant,
    // disabled, no default scopes, its constraints `null`, a TTL of 1, a
    // `valid_until` before the epoch, no audience) and `grant_dormant`
    // (`grnt_3`, an impersonation, disabled and waiting for reapproval,
    // empty constraints, no `valid_until`).

    /// A direct grant `id` of `ten_a` named `name` (a JSON string's
    /// content), enabled at revision 1.
    fn grant(id: &str, name: &str) -> String {
        format!(
            r#"{{"id":"{id}","tenant_id":"ten_a","name":"{name}","actor_principal_id":"wld_1","target_service_id":null,"mode":"direct","scopes":["orders:read"],"default_scopes":null,"resource_constraints":{{"region":"eu"}},"max_ttl":120,"valid_until":null,"status":"enabled","activation_state":"not_required","allowed_binding_ids":["bnd_1"],"resource_server_ids":["rsrv_1"],"revision":1}}"#
        )
    }

    /// A page of `grants` with `next` (JSON).
    fn page(grants: &[String], next: &str) -> String {
        format!(r#"{{"grants":[{}],"next":{next}}}"#, grants.join(","))
    }

    /// The shared `grant`'s text lines, without `result`.
    const GRANT_TEXT: &str = "id: \"grnt_1\"\n\
        tenant_id: \"ten_a\"\n\
        name: \"billing-delegate\"\n\
        actor_principal_id: \"wld_1\"\n\
        target_service_id: \"svc_1\"\n\
        mode: \"delegation\"\n\
        scopes: [\"orders:read\",\"orders:write\"]\n\
        default_scopes: [\"orders:read\"]\n\
        resource_constraints: {\"limit\":1.5,\"n\":100,\"region\":[\"eu\"]}\n\
        max_ttl: 300\n\
        valid_until: 1798761600123456\n\
        status: \"enabled\"\n\
        activation_state: \"not_required\"\n\
        allowed_binding_ids: [\"bnd_1\",\"bnd_9\"]\n\
        resource_server_ids: [\"rsrv_1\",\"rsrv_2\"]\n\
        revision: 1\n";

    const GRANTS: &str = "/admin/v1/tenants/ten_a/grants";

    // Mutants: the list's or the get's path wrong (the tenant or the grant
    // dropped, a service's path); `after` not sent, or a `limit` sent; a
    // member printed in another form, out of order or left out; `--json`
    // ignored or not the page as served; the page's `next` refused
    // although it is its last ID; `null` constraints, defaults, target or
    // `valid_until` refused.
    #[test]
    fn each_grant_read_sends_its_request_and_prints_its_answer() {
        let object = shared("grant");
        let (run, seen, host) = ask_read(FAMILY, "get", &GET, response("200 OK", &object), &[]);
        assert_eq!(run, ok(format!("{GRANT_TEXT}result: ok\n")));
        assert_eq!(
            seen.requests[1],
            request(&host, &format!("{GRANTS}/grnt_1"))
        );
        let mut json = GET.to_vec();
        json.push("--json");
        let (run, _, _) = ask_read(FAMILY, "get", &json, response("200 OK", &object), &[]);
        assert_eq!(run, json_ok(&object));
        let shown: Value = serde_json::from_str(&run.stdout).unwrap();
        assert_eq!(shown["resource_constraints"]["limit"], 1.5);
        assert_eq!(shown["valid_until"], 1_798_761_600_123_456_i64);
        assert_eq!(shown["allowed_binding_ids"][1], "bnd_9");

        let unrendered = shared("grant_unrendered");
        let direct = ["--tenant", "ten_a", "--grant", "grnt_2"];
        let (run, seen, host) =
            ask_read(FAMILY, "get", &direct, response("200 OK", &unrendered), &[]);
        assert_eq!(run.code, 0, "{run:?}");
        assert!(
            run.stdout.contains(
                "target_service_id: null\nmode: \"direct\"\nscopes: \
                 [\"orders:read\",\"orders:write\"]\ndefault_scopes: null\nresource_constraints: \
                 null\nmax_ttl: 1\nvalid_until: -5\n"
            ),
            "{run:?}"
        );
        assert_eq!(
            seen.requests[1],
            request(&host, &format!("{GRANTS}/grnt_2"))
        );
        let dormant = shared("grant_dormant");
        let impersonation = ["--tenant", "ten_a", "--grant", "grnt_3"];
        let (run, _, _) = ask_read(
            FAMILY,
            "get",
            &impersonation,
            response("200 OK", &dormant),
            &[],
        );
        assert_eq!(run.code, 0, "{run:?}");
        assert!(
            run.stdout.contains(
                "resource_constraints: {}\nmax_ttl: 300\nvalid_until: null\nstatus: \
                 \"disabled\"\nactivation_state: \"requires_reapproval\"\n"
            ),
            "{run:?}"
        );

        // A list of two pages: the first ends at its last ID, the second,
        // asked after it, at `null`.
        let first = page(&[object.clone(), unrendered.clone()], r#""grnt_2""#);
        let second = page(std::slice::from_ref(&dormant), "null");
        let (run, seen, host) = ask_read(FAMILY, "list", &LIST, response("200 OK", &first), &[]);
        assert_eq!(run.code, 0, "{run:?}");
        assert!(
            run.stdout.starts_with(
                "grants: 2\ngrants[0].id: \"grnt_1\"\ngrants[0].tenant_id: \
                 \"ten_a\"\ngrants[0].name: \"billing-delegate\"\n"
            ),
            "{run:?}"
        );
        assert!(
            run.stdout.ends_with(
                "grants[1].resource_server_ids: []\ngrants[1].revision: 4\nnext: \
                 \"grnt_2\"\nresult: ok\n"
            ),
            "{run:?}"
        );
        assert_eq!(seen.requests[1], request(&host, GRANTS));
        assert!(!seen.requests.concat().windows(5).any(|w| w == b"limit"));
        let mut json = LIST.to_vec();
        json.push("--json");
        let (run, _, _) = ask_read(FAMILY, "list", &json, response("200 OK", &first), &[]);
        assert_eq!(run, json_ok(&first));
        let shown: Value = serde_json::from_str(&run.stdout).unwrap();
        assert_eq!(shown["next"], "grnt_2");
        assert_eq!(shown["grants"][1]["mode"], "direct");
        assert_eq!(shown["grants"][1]["valid_until"], -5);
        for json in [false, true] {
            let mut more = LIST.to_vec();
            more.extend(["--after", "grnt_2"]);
            if json {
                more.push("--json");
            }
            let (run, seen, host) =
                ask_read(FAMILY, "list", &more, response("200 OK", &second), &[]);
            if json {
                assert_eq!(run, json_ok(&second));
                let shown: Value = serde_json::from_str(&run.stdout).unwrap();
                assert_eq!(shown["next"], Value::Null);
                assert_eq!(shown["grants"][0]["id"], "grnt_3");
                assert_eq!(shown["grants"][0]["mode"], "impersonation");
            } else {
                assert_eq!(run.code, 0, "{run:?}");
                assert!(
                    run.stdout
                        .starts_with("grants: 1\ngrants[0].id: \"grnt_3\"\n"),
                    "{run:?}"
                );
                assert!(run.stdout.ends_with("next: null\nresult: ok\n"), "{run:?}");
            }
            assert_eq!(
                seen.requests[1],
                request(&host, &format!("{GRANTS}?after=grnt_2"))
            );
        }
        // The first page again, asked after `grnt_2`, is refused: it does
        // not advance.
        let mut stale = LIST.to_vec();
        stale.extend(["--after", "grnt_2"]);
        let (run, _, _) = ask_read(FAMILY, "list", &stale, response("200 OK", &first), &[]);
        assert_eq!(run.code, 6, "{run:?}");
        // The last page, empty.
        let mut last = LIST.to_vec();
        last.extend(["--after", "grnt_3"]);
        let (run, _, _) = ask_read(
            FAMILY,
            "list",
            &last,
            response("200 OK", r#"{"grants":[],"next":null}"#),
            &[],
        );
        assert_eq!(run, ok("grants: 0\nnext: null\nresult: ok\n".to_owned()));
        // A page of other grants a table stores together is read too.
        let listed = page(
            &[grant("grnt_4", "reports"), grant("grnt_5", "reports-2")],
            r#""grnt_5""#,
        );
        let (run, _, _) = ask_read(FAMILY, "list", &LIST, response("200 OK", &listed), &[]);
        assert_eq!(run.code, 0, "{run:?}");
    }

    /// The exit 6 of `command`'s shape failure.
    fn unchanged(command: &str) -> Run {
        Run {
            code: 6,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: remote grants {command}: the request was sent, but its \
                 response is not of the route's shape\n{UNCHANGED_NEXT}"
            ),
        }
    }

    // Mutants: a member's check dropped or loosened (its name, its order,
    // the count, a name the column refuses, a reference empty, over 255
    // bytes or holding a NUL, a mode, status or activation state outside
    // its names, a scope that is no token, defaults empty or not among the
    // scopes, constraints an array or holding a NUL, a TTL of 0, 301, a
    // fraction or past `i32`, a time out of range, a target without its
    // mode, reapproval without impersonation, an enabled impersonation, no
    // binding, IDs out of order, a `tenant_id` not the `--tenant`, a
    // revision of 0, a member taken that the service does not write); a
    // get's `id` not compared with `--grant`; a page's IDs not increasing,
    // at or below `--after`, its `next` not its last ID, or two of its
    // grants of one name; a page read under another name; a shape failure
    // mapped to exit 1, or printing a byte of the answer.
    #[test]
    fn every_shape_failure_of_a_grant_read_is_exit_6() {
        let good = grant("grnt_1", "leak-marker");
        let swap = |from: &str, to: &str| {
            assert!(good.contains(from), "{from}");
            good.replacen(from, to, 1)
        };
        let long_name = format!("leak-marker{}", "a".repeat(2048 - 10));
        let long_id = "t".repeat(256);
        let target = r#""target_service_id":null,"mode":"direct""#;
        let activation = r#""status":"enabled","activation_state":"not_required""#;
        let bad_grants = [
            swap(r#""name":"leak-marker""#, r#""name":"""#),
            swap("leak-marker", r"leak\u0000marker"),
            swap("leak-marker", r"leak\u0001marker"),
            swap("leak-marker", "leak marker"),
            swap("leak-marker", &long_name),
            swap(r#""name":"leak-marker""#, r#""name":null"#),
            swap(r#""wld_1""#, r#""""#),
            swap(r#""wld_1""#, &format!(r#""{long_id}""#)),
            swap(r#""wld_1""#, r#""wld\u0000""#),
            swap(target, r#""target_service_id":"svc_1","mode":"direct""#),
            swap(target, r#""target_service_id":null,"mode":"delegation""#),
            swap(target, r#""target_service_id":"","mode":"delegation""#),
            swap(target, r#""target_service_id":null,"mode":"Direct""#),
            swap(
                activation,
                r#""status":"enabled","activation_state":"requires_reapproval""#,
            ),
            swap(
                &format!("{target},"),
                r#""target_service_id":"svc_1","mode":"impersonation","#,
            ),
            swap(r#""scopes":["orders:read"]"#, r#""scopes":["a b"]"#),
            swap(r#""default_scopes":null"#, r#""default_scopes":[]"#),
            swap(
                r#""default_scopes":null"#,
                r#""default_scopes":["orders:write"]"#,
            ),
            swap(r#"{"region":"eu"}"#, r#"["eu"]"#),
            swap(r#"{"region":"eu"}"#, r#"{"region":"e\u0000u"}"#),
            swap(r#""max_ttl":120"#, r#""max_ttl":0"#),
            swap(r#""max_ttl":120"#, r#""max_ttl":301"#),
            swap(r#""max_ttl":120"#, r#""max_ttl":1.5"#),
            swap(r#""max_ttl":120"#, r#""max_ttl":4294967416"#),
            swap(
                r#""valid_until":null"#,
                r#""valid_until":9223372036854775807"#,
            ),
            swap(
                r#""valid_until":null"#,
                r#""valid_until":-210866803200000001"#,
            ),
            swap(
                r#""allowed_binding_ids":["bnd_1"]"#,
                r#""allowed_binding_ids":[]"#,
            ),
            swap(
                r#""resource_server_ids":["rsrv_1"]"#,
                r#""resource_server_ids":["rsrv_2","rsrv_1"]"#,
            ),
            swap(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
            swap(r#""enabled""#, r#""pending""#),
            swap(r#""revision":1"#, r#""revision":0"#),
            swap(r#""id":"grnt_1""#, r#""id":"""#),
            swap(
                "\"revision\":1}",
                r#""revision":1,"requires_reapproval":false}"#,
            ),
            swap(
                r#""max_ttl":120,"valid_until":null"#,
                r#""valid_until":null,"max_ttl":120"#,
            ),
        ];
        let hidden = ["leak-marker", "grnt_", "wld_", "orders:"];
        for element in &bad_grants {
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
        // The longest name and reference the columns store, and the bounds
        // of the TTL and of the registry's times, are read.
        let longest = format!("leak-marker{}", "a".repeat(2048 - 11));
        for body in [
            swap("leak-marker", &longest),
            swap(r#""wld_1""#, &format!(r#""{}""#, "t".repeat(255))),
            swap(r#""max_ttl":120"#, r#""max_ttl":1"#),
            swap(r#""max_ttl":120"#, r#""max_ttl":300"#),
            swap(
                r#""valid_until":null"#,
                r#""valid_until":9223372036854775806"#,
            ),
            swap(
                r#""valid_until":null"#,
                r#""valid_until":-210866803200000000"#,
            ),
        ] {
            let (run, _, _) = ask_read(FAMILY, "get", &GET, response("200 OK", &body), &[]);
            assert_eq!(run.code, 0, "{run:?}");
        }
        let two = [good.clone(), grant("grnt_2", "leak-marker-two")];
        let mut after = LIST.to_vec();
        after.extend(["--after", "grnt_1"]);
        for (body, more) in [
            (page(&two, r#""grnt_1""#), &LIST[..]),
            (page(&two, r#""grnt_3""#), &LIST),
            (page(&[], r#""grnt_1""#), &LIST),
            (page(&[two[1].clone(), two[0].clone()], "null"), &LIST),
            (page(&two, "null"), &after),
            // Two grants of a tenant never share a name.
            (
                page(&[good.clone(), grant("grnt_2", "leak-marker")], "null"),
                &LIST,
            ),
            (format!(r#"{{"grant":[{good}],"next":null}}"#), &LIST),
            (format!(r#"{{"bindings":[{good}],"next":null}}"#), &LIST),
            (good.clone(), &LIST),
        ] {
            let (run, _, _) = ask_read(FAMILY, "list", more, response("200 OK", &body), &hidden);
            assert_eq!(run, unchanged("list"), "{body} {more:?}");
        }
        // A get of another grant or tenant, or answered with a page.
        let other_tenant = ["--tenant", "ten_b", "--grant", "grnt_1"];
        let other_grant = ["--tenant", "ten_a", "--grant", "grnt_2"];
        for (asked, body) in [
            (other_grant, good.clone()),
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
    }

    // Mutants: a refusal of the catalogue mapped to exit 6, or printed
    // with its body.
    #[test]
    fn each_refusal_of_a_grant_read_is_exit_1() {
        for (status, code) in [
            ("403 Forbidden", "forbidden"),
            ("404 Not Found", "not_found"),
            ("401 Unauthorized", "unauthenticated"),
        ] {
            let error = || response(status, &format!("{{\"error\":\"{code}\"}}"));
            for (command, more) in [("get", &GET[..]), ("list", &LIST[..])] {
                let (run, seen, _) = ask_read(FAMILY, command, more, error(), &["grnt_1"]);
                assert_eq!(
                    run,
                    failed(
                        1,
                        &format!("remote grants {command}: refused by the server: {code}")
                    ),
                    "{command} {code}"
                );
                assert_eq!(seen.requests.len(), 2);
            }
        }
    }
}
