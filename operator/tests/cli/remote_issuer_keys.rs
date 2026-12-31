//! The issuer key reads (the M2 decision record, "Operator CLI commands
//! for issuer keys": `remote issuer-keys list` and `get`, the instance's
//! keys, of no tenant), run as a process.
//!
//! Portable: their usage errors (exit 2, before any file is read): `--kid`
//! required by the get, checked as a path value with `--after`, each flag
//! of another read or of a write refused (`--tenant` among them), each ID
//! once, no other command; and the help. Unix: against `exchange`'s
//! in-process TLS server, the request's exact path (the instance's issuer
//! keys, `after` alone as its query), the shared fixture's keys printed
//! (`--json` too), the page's `next` and advance rules, the get's ID, the
//! rules of a member (a state or a status outside its names, a publication
//! wait under 420 seconds, an end not after the activation, a member
//! missing, renamed, reordered or `null`), the catalogue's refusals, exit
//! 1, and a body of another shape, exit 6. Every run is checked as
//! `super::remote::remote` checks one, and a failure prints no byte of the
//! answer.

use super::remote::{parsed, remote, unread, usage};

/// The family of every command here.
const FAMILY: &str = "issuer-keys";

/// The flags of a get that parse.
const GET: [&str; 2] = ["--kid", "isk_1"];

// Mutants: `--kid` made optional on the get; `PathValue::parse` not called
// for a flag (a bad ID taken); a flag of another read or of a write taken
// (`--tenant`, `--algorithm`, `--expected-revision` or `--limit` among
// them, `--after` on the get, `--kid` on the list); the "more than once"
// check dropped; another command taken.
#[test]
fn an_issuer_key_read_takes_its_own_flags_each_once() {
    assert_eq!(
        remote(&unread(FAMILY, "list", &[]), &[]),
        parsed(FAMILY, "list")
    );
    assert_eq!(
        remote(&unread(FAMILY, "list", &["--after=isk_1"]), &[]),
        parsed(FAMILY, "list")
    );
    assert_eq!(
        remote(&unread(FAMILY, "get", &GET), &[]),
        parsed(FAMILY, "get")
    );
    assert_eq!(
        remote(&unread(FAMILY, "get", &[]), &[]),
        usage("--kid is required")
    );
    for (command, flags) in [
        ("get", ["--kid", "isk.1"]),
        ("get", ["--kid", "Isk_1"]),
        ("list", ["--after", "isk/1"]),
    ] {
        assert_eq!(
            remote(&unread(FAMILY, command, &flags), &[]),
            usage(&format!(
                "{} is refused: not 1 to 128 bytes of 0-9, a-z, _ and -",
                flags[0]
            )),
            "{command} {flags:?}"
        );
    }
    let mut twice = GET.to_vec();
    twice.extend(["--kid", "isk_2"]);
    assert_eq!(
        remote(&unread(FAMILY, "get", &twice), &[]),
        usage("--kid is given more than once")
    );
    for (command, own, others) in [
        (
            "get",
            &GET[..],
            &[
                "--after",
                "--tenant",
                "--limit",
                "--algorithm",
                "--status",
                "--expected-revision",
            ][..],
        ),
        (
            "list",
            &[][..],
            &["--kid", "--tenant", "--limit", "--public-key"][..],
        ),
    ] {
        for other in others {
            let mut more = own.to_vec();
            more.extend([*other, "x"]);
            assert_eq!(
                remote(&unread(FAMILY, command, &more), &[]),
                usage(&format!("remote issuer-keys {command} has no flag {other}")),
                "{command} {other}"
            );
        }
    }
    for command in ["enable", "delete", "List", "rotate", "keys"] {
        assert_eq!(
            remote(&["remote", FAMILY, command], &[]),
            usage("unknown remote issuer-keys command (argument 3)"),
            "{command}"
        );
    }
    assert_eq!(
        remote(&["remote", FAMILY], &[]),
        usage("remote issuer-keys needs a command (argument 3)")
    );
    for family in ["issuer-key", "issuer_keys", "Issuer-keys", "signing-keys"] {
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
fn the_help_shows_the_issuer_key_reads() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    let list = format!(
        "skyoauth-operator remote issuer-keys list CONN [--after ID]{:<6}(Unix only)",
        ""
    );
    let get = format!(
        "skyoauth-operator remote issuer-keys get CONN --kid ID{:<11}(Unix only)",
        ""
    );
    for text in [
        list.as_str(),
        get.as_str(),
        "remote grants list and get are reads of the admin\nAPI, as are remote issuer-keys list \
         and get: each makes one connection",
        "remote issuer-keys reads the instance's issuer keys, the keys that sign\nits access \
         tokens (no --tenant; retired and disabled keys too)",
        "get takes its ID as --kid (an ID as --after is).",
        "egress_allowlist: N, issuer_keys: N,\noperators: N,",
        "or grants carries null, as does an empty page of issuer keys)",
        "page's are; an issuer keys page's IDs as a keysets page's)",
        "an issuer key's id 1 to 255 bytes, its algorithm,\npublic_key_der and private key's \
         file name not empty",
        "activate_after at least 420 seconds\nafter published_at",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", FAMILY, "--help"],
        vec!["remote", FAMILY, "help"],
        vec!["remote", FAMILY, "list", "-h"],
        vec!["remote", FAMILY, "get", "--kid", "isk_1", "--help"],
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

    // The shared bodies read here: `issuer_key` (`isk_1`, RFC 6979's P-256
    // key, an enabled standby with an end, at revision 1, as an enrollment
    // answers it) and `issuer_key_active` (the same key active, with no
    // end, at revision 2).

    /// A page of `keys` with `next` (JSON).
    fn page(keys: &[String], next: &str) -> String {
        format!(r#"{{"issuer_keys":[{}],"next":{next}}}"#, keys.join(","))
    }

    /// The shared `issuer_key`'s text lines, without `result`.
    const KEY_TEXT: &str = "id: \"isk_1\"\n\
        algorithm: \"ES256\"\n\
        public_key_der: \
        \"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEYP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Z5A_\
        4QCLi8maQa6elWKLxk8vGyDC1-n1F3o8KU1EYimQ\"\n\
        signing_key_reference: \"issuer-2.pem\"\n\
        published_at: 1790000000123456\n\
        activate_after: 1790000450123456\n\
        valid_until: 1797776000123456\n\
        signing_state: \"standby\"\n\
        status: \"enabled\"\n\
        revision: 1\n";

    const KEYS: &str = "/admin/v1/issuer-keys";

    /// The second key of a page: the shared active key as `isk_2`, with a
    /// public key of its own.
    fn second() -> String {
        shared("issuer_key_active")
            .replace(r#""id":"isk_1""#, r#""id":"isk_2""#)
            .replace(r#""public_key_der":""#, r#""public_key_der":"B"#)
    }

    // Mutants: the list's or the get's path wrong (a tenant's path, the kid
    // dropped); `after` not sent, or a `limit` sent; a member printed in
    // another form, out of order or left out; `--json` ignored; the page's
    // `next` refused although it is its last ID.
    #[test]
    fn each_issuer_key_read_sends_its_request_and_prints_its_answer() {
        let object = shared("issuer_key");
        let (run, seen, host) = ask_read(FAMILY, "get", &GET, response("200 OK", &object), &[]);
        assert_eq!(run, ok(format!("{KEY_TEXT}result: ok\n")));
        assert_eq!(seen.requests[1], request(&host, &format!("{KEYS}/isk_1")));
        let mut json = GET.to_vec();
        json.push("--json");
        let (run, _, _) = ask_read(FAMILY, "get", &json, response("200 OK", &object), &[]);
        assert_eq!(run, json_ok(&object));
        let shown: Value = serde_json::from_str(&run.stdout).unwrap();
        assert_eq!(shown["signing_state"], "standby");
        assert_eq!(shown["valid_until"], 1_797_776_000_123_456_i64);

        let listed = page(&[object.clone(), second()], r#""isk_2""#);
        let (run, seen, host) = ask_read(FAMILY, "list", &[], response("200 OK", &listed), &[]);
        assert_eq!(run.code, 0, "{run:?}");
        assert!(
            run.stdout.starts_with(
                "issuer_keys: 2\nissuer_keys[0].id: \"isk_1\"\nissuer_keys[0].algorithm: \
                 \"ES256\"\n"
            ),
            "{run:?}"
        );
        assert!(
            run.stdout.ends_with(
                "issuer_keys[1].valid_until: null\nissuer_keys[1].signing_state: \"active\"\n\
                 issuer_keys[1].status: \"enabled\"\nissuer_keys[1].revision: 2\n\
                 next: \"isk_2\"\nresult: ok\n"
            ),
            "{run:?}"
        );
        assert_eq!(seen.requests[1], request(&host, KEYS));
        assert!(!seen.requests.concat().windows(5).any(|w| w == b"limit"));
        for json in [false, true] {
            let mut more = vec!["--after", "isk_0"];
            if json {
                more.push("--json");
            }
            let (run, seen, host) =
                ask_read(FAMILY, "list", &more, response("200 OK", &listed), &[]);
            assert_eq!(run.code, 0, "{run:?}");
            if json {
                let shown: Value = serde_json::from_str(&run.stdout).unwrap();
                assert_eq!(shown["next"], "isk_2");
                assert_eq!(shown["issuer_keys"][1]["signing_state"], "active");
                assert_eq!(shown["issuer_keys"][1]["valid_until"], Value::Null);
            }
            assert_eq!(
                seen.requests[1],
                request(&host, &format!("{KEYS}?after=isk_0"))
            );
        }
        // The last page, empty.
        let (run, _, _) = ask_read(
            FAMILY,
            "list",
            &["--after", "isk_2"],
            response("200 OK", r#"{"issuer_keys":[],"next":null}"#),
            &[],
        );
        assert_eq!(
            run,
            ok("issuer_keys: 0\nnext: null\nresult: ok\n".to_owned())
        );
    }

    /// The exit 6 of `command`'s shape failure.
    fn unchanged(command: &str) -> Run {
        Run {
            code: 6,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: remote issuer-keys {command}: the request was sent, but its \
                 response is not of the route's shape\n{UNCHANGED_NEXT}"
            ),
        }
    }

    // Mutants: a member's check dropped or loosened (its name, its order,
    // the count, a state or a status outside its names, an empty algorithm
    // or file name, a time out of the service's range or a string, the
    // publication wait or the end not checked, a revision of 0, an empty
    // ID, a member null); a get's `id` not compared with `--kid`; a page's
    // IDs not increasing, at or below `--after`, or its `next` not its last
    // ID; a page read under another name; a shape failure mapped to exit 1,
    // or printing a byte of the answer.
    #[test]
    fn every_shape_failure_of_an_issuer_key_read_is_exit_6() {
        let good = shared("issuer_key").replace("issuer-2.pem", "leak-marker.pem");
        let swap = |from: &str, to: &str| {
            assert!(good.contains(from), "{from}");
            good.replacen(from, to, 1)
        };
        let bad_keys = [
            swap(r#""standby""#, r#""pending""#),
            swap(r#""standby""#, r#""Standby""#),
            swap(r#""enabled""#, r#""revoked""#),
            swap(r#""ES256""#, r#""""#),
            swap(r#""ES256""#, "null"),
            swap(r#""leak-marker.pem""#, r#""""#),
            swap(r#""leak-marker.pem""#, "null"),
            swap(
                r#""activate_after":1790000450123456"#,
                r#""activate_after":1790000419123456"#,
            ),
            swap(
                r#""valid_until":1797776000123456"#,
                r#""valid_until":1790000450123456"#,
            ),
            swap(
                r#""valid_until":1797776000123456"#,
                r#""valid_until":"1797776000123456""#,
            ),
            swap(
                r#""published_at":1790000000123456"#,
                r#""published_at":-210866803200000001"#,
            ),
            swap(r#""revision":1"#, r#""revision":0"#),
            swap(r#""id":"isk_1""#, r#""id":"""#),
            swap("\"revision\":1}", r#""revision":1,"tenant_id":"ten_a"}"#),
            swap(r#","status":"enabled""#, ""),
            swap(r#""signing_state""#, r#""state""#),
            swap(
                r#""signing_state":"standby","status":"enabled""#,
                r#""status":"enabled","signing_state":"standby""#,
            ),
        ];
        let hidden = ["leak-marker", "MFkw"];
        for element in &bad_keys {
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
        let other = good.replace(r#""id":"isk_1""#, r#""id":"isk_2""#);
        let two = [good.clone(), other.clone()];
        for (body, more) in [
            (page(&two, r#""isk_1""#), &[][..]),
            (page(&two, r#""isk_3""#), &[]),
            (page(&[], r#""isk_1""#), &[]),
            (page(&[other.clone(), good.clone()], "null"), &[]),
            (page(&two, "null"), &["--after", "isk_1"]),
            (format!(r#"{{"keys":[{good}],"next":null}}"#), &[]),
            (format!(r#"{{"keysets":[{good}],"next":null}}"#), &[]),
            (good.clone(), &[]),
        ] {
            let (run, _, _) = ask_read(FAMILY, "list", more, response("200 OK", &body), &hidden);
            assert_eq!(run, unchanged("list"), "{body} {more:?}");
        }
        // A get of another key, or answered with a page.
        for (asked, body) in [
            (["--kid", "isk_2"], good.clone()),
            (GET, page(std::slice::from_ref(&good), "null")),
        ] {
            let (run, _, _) = ask_read(FAMILY, "get", &asked, response("200 OK", &body), &hidden);
            assert_eq!(run, unchanged("get"), "{asked:?} {body}");
        }
    }

    // Mutants: a refusal of the catalogue mapped to exit 6, or printed with
    // its body.
    #[test]
    fn each_refusal_of_an_issuer_key_read_is_exit_1() {
        for (status, code) in [
            ("403 Forbidden", "forbidden"),
            ("404 Not Found", "not_found"),
            ("401 Unauthorized", "unauthenticated"),
        ] {
            let error = || response(status, &format!("{{\"error\":\"{code}\"}}"));
            for (command, more) in [("get", &GET[..]), ("list", &[][..])] {
                let (run, seen, _) = ask_read(FAMILY, command, more, error(), &["isk_1"]);
                assert_eq!(
                    run,
                    failed(
                        1,
                        &format!("remote issuer-keys {command}: refused by the server: {code}")
                    ),
                    "{command} {code}"
                );
                assert_eq!(seen.requests.len(), 2);
            }
        }
    }
}
