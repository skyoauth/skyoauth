//! The remote reads (docs/proposals/operator-cli-remote.md, S9b PR 1a:
//! `remote operations list` and `get`, `remote trust-sources list` and
//! `get`; S9b PR 2a: `remote keyset-versions list` and `get`), run as a
//! process. A versions page's `next` must be its last version's ID.
//!
//! Portable: their usage errors (exit 2, before any file is read: the
//! files named do not exist, and a read would be exit 3), the IDs checked
//! as path values, and the help. Unix: each read against `exchange`'s
//! in-process TLS server answering the instance read and then the read's
//! request on the same connection: the request's exact bytes (the
//! instance's or the tenant's path, `after` alone as its query, never a
//! `limit`), the page or the object printed (`--json` too, its strings
//! escaped, each list's output parsed as JSON), `next` (sent back as
//! `--after`), and each failure's exit code: 1 for the server's catalogue
//! and another instance (whether or not the instance read closes), 6 for a
//! body not of its route's shape, a `next` that is no ID or that the
//! command line would read as a flag, a body over 1 MiB, a matching
//! instance read's `Connection: close`. Every run is checked as
//! `super::remote::remote` checks one: the endpoint, the server name, a path and the key file
//! never printed.

use std::ffi::OsString;

use super::{
    HINT, Run,
    remote::{ENDPOINT, INSTANCE, remote, usage},
};

/// A file that does not exist: a usage error comes before it is read.
const NONE: &str = "no-such-file";

/// The six reads, each with the IDs that make it parse.
const READS: [(&str, &str, &[&str]); 6] = [
    ("operations", "list", &[]),
    ("operations", "get", &["--operation", "op_1"]),
    ("trust-sources", "list", &["--tenant", "ten_a"]),
    (
        "trust-sources",
        "get",
        &["--tenant", "ten_a", "--source", "src_1"],
    ),
    (
        "keyset-versions",
        "list",
        &["--tenant", "ten_a", "--keyset", "kset_1"],
    ),
    (
        "keyset-versions",
        "get",
        &[
            "--tenant",
            "ten_a",
            "--keyset",
            "kset_1",
            "--version",
            "kver_1",
        ],
    ),
];

/// `remote FAMILY COMMAND` with CONN at `endpoint` and the files `ca`,
/// `cert` and `key`, then `more`.
fn read(
    family: &str,
    command: &str,
    endpoint: &str,
    files: [&OsString; 3],
    more: &[&str],
) -> Vec<OsString> {
    let mut arguments: Vec<OsString> = ["remote", family, command, "--endpoint", endpoint]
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

/// [`read`] at [`ENDPOINT`] with files that do not exist.
fn unread(family: &str, command: &str, more: &[&str]) -> Vec<OsString> {
    let none = OsString::from(NONE);
    read(family, command, ENDPOINT, [&none, &none, &none], more)
}

/// The run of a read whose flags parse: off Unix exit 2 with its fixed
/// text; on Unix exit 3, the first file read and missing.
fn parsed(family: &str, command: &str) -> Run {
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
                "skyoauth-operator: remote {family} {command} needs a Unix system: the first \
                 release is Linux only\n{HINT}"
            ),
        }
    }
}

// Mutants: `PathValue::parse` not called for an ID flag (a bad ID taken,
// then exit 3 on the missing files); the bound of 128 bytes off by one; a
// message that repeats the value.
#[test]
fn a_read_refuses_an_id_that_is_not_a_path_value_before_any_file_is_read() {
    let long = "a".repeat(128);
    let too_long = "a".repeat(129);
    for (family, command, ids) in READS {
        assert_eq!(
            remote(&unread(family, command, ids), &[]),
            parsed(family, command),
            "{family} {command}"
        );
        let flags: Vec<&str> = ids.iter().step_by(2).copied().collect();
        let mut all = flags.clone();
        if command == "list" {
            all.push("--after");
        }
        if family == "operations" {
            all.push("--tenant");
        }
        for flag in all {
            let with = |value: &str| {
                let mut more: Vec<&str> = Vec::new();
                for pair in ids.chunks(2) {
                    if pair[0] != flag {
                        more.extend(pair);
                    }
                }
                let mut arguments = unread(family, command, &more);
                arguments.extend([OsString::from(flag), OsString::from(value)]);
                arguments
            };
            assert_eq!(
                remote(&with(&long), &[]),
                parsed(family, command),
                "{family} {command} {flag}"
            );
            for value in [
                "Op_1",
                "op 1",
                "op/1",
                "op%2f1",
                "op.1",
                "op?after=x",
                "\u{e9}",
                too_long.as_str(),
            ] {
                assert_eq!(
                    remote(&with(value), &[]),
                    usage(&format!(
                        "{flag} is refused: not 1 to 128 bytes of 0-9, a-z, _ and -"
                    )),
                    "{family} {command} {flag} {value}"
                );
            }
        }
    }
}

// Mutants: a required ID made optional; a flag of another read taken (a
// `--limit` among them); the "more than once" check dropped for an ID;
// the read's first position off by one in a message.
#[test]
fn a_read_takes_its_own_flags_each_once() {
    for (family, command, flag) in [
        ("operations", "get", "--operation"),
        ("trust-sources", "list", "--tenant"),
        ("trust-sources", "get", "--tenant"),
        ("trust-sources", "get", "--source"),
        ("keyset-versions", "list", "--tenant"),
        ("keyset-versions", "list", "--keyset"),
        ("keyset-versions", "get", "--tenant"),
        ("keyset-versions", "get", "--keyset"),
        ("keyset-versions", "get", "--version"),
    ] {
        let ids = READS
            .iter()
            .find(|read| read.0 == family && read.1 == command)
            .unwrap()
            .2;
        let more: Vec<&str> = ids
            .chunks(2)
            .filter(|pair| pair[0] != flag)
            .flatten()
            .copied()
            .collect();
        assert_eq!(
            remote(&unread(family, command, &more), &[]),
            usage(&format!("{flag} is required")),
            "{family} {command} {flag}"
        );
    }
    for (family, command, ids) in READS {
        let name = format!("remote {family} {command}");
        let others: &[&str] = match (family, command) {
            ("operations", "list") => &["--operation", "--source", "--limit"],
            ("operations", "get") => &["--after", "--source", "--limit"],
            ("trust-sources", "list") => &["--operation", "--source", "--keyset", "--limit"],
            ("trust-sources", "get") => &["--after", "--operation", "--version", "--limit"],
            ("keyset-versions", "list") => &["--operation", "--source", "--version", "--limit"],
            _ => &["--after", "--source", "--operation", "--limit"],
        };
        for other in others {
            let mut arguments = unread(family, command, ids);
            arguments.extend([OsString::from(*other), OsString::from("x")]);
            assert_eq!(
                remote(&arguments, &[]),
                usage(&format!("{name} has no flag {other}")),
                "{name} {other}"
            );
        }
        let mut arguments = unread(family, command, ids);
        arguments.extend(["--tenant", "ten_a", "--tenant", "ten_a"].map(OsString::from));
        let twice = if family != "operations" {
            arguments.drain(arguments.len() - 2..);
            arguments.extend(["--tenant", "ten_a"].map(OsString::from));
            arguments
        } else {
            arguments
        };
        assert_eq!(
            remote(&twice, &[]),
            usage("--tenant is given more than once"),
            "{name}"
        );
        let mut arguments = unread(family, command, ids);
        arguments.push("help".into());
        let position = arguments.len();
        assert_eq!(
            remote(&arguments, &[]),
            usage(&format!("argument {position} is not a flag of {name}")),
            "{name}"
        );
        assert_eq!(
            remote(&["remote", family, command, "-k", "x"], &[]),
            usage(&format!("argument 4 is not a flag of {name}")),
            "{name}"
        );
    }
}

// Mutants: a family without its command taken; another command than
// `list` and `get` taken; the help's arms of a family dropped; the reads'
// lines dropped from the help.
#[test]
fn a_family_takes_list_or_get_and_the_help() {
    let help = remote(&["--help"], &[]);
    assert_eq!(help.code, 0);
    for text in [
        "skyoauth-operator remote operations list CONN [--tenant ID]\n      [--after ID]",
        "skyoauth-operator remote operations get CONN [--tenant ID]\n      --operation ID",
        "skyoauth-operator remote trust-sources list CONN --tenant ID\n      [--after ID]",
        "skyoauth-operator remote trust-sources get CONN --tenant ID\n      --source ID",
        "skyoauth-operator remote keyset-versions list CONN --tenant ID\n      --keyset ID \
         [--after ID]",
        "skyoauth-operator remote keyset-versions get CONN --tenant ID\n      --keyset ID \
         --version ID",
        "remote keyset-versions reads the versions of a tenant's keyset\n(--tenant and \
         --keyset required)",
        "never its keys",
        "A list prints one page and sends no limit",
        "1 to 128\nbytes of 0-9, a-z, _ and -",
    ] {
        assert!(help.stdout.contains(text), "{text}: {help:?}");
    }
    for arguments in [
        vec!["remote", "operations", "--help"],
        vec!["remote", "trust-sources", "-h"],
        vec!["remote", "operations", "help"],
        vec!["remote", "operations", "list", "--help"],
        vec!["remote", "trust-sources", "get", "--tenant", "ten_a", "-h"],
        vec!["remote", "keyset-versions", "--help"],
        vec![
            "remote",
            "keyset-versions",
            "list",
            "--tenant",
            "ten_a",
            "-h",
        ],
    ] {
        assert_eq!(remote(&arguments, &[]), help, "{arguments:?}");
    }
    // The keyset versions' writes are create, enable and disable alone
    // (`operator/tests/cli/remote_keyset_writes.rs`).
    for write in ["update", "approve", "Enable"] {
        assert_eq!(
            remote(&["remote", "keyset-versions", write], &[]),
            usage("unknown remote keyset-versions command (argument 3)"),
            "{write}"
        );
    }
    for family in ["operations", "trust-sources", "keyset-versions"] {
        for (arguments, message) in [
            (
                vec!["remote", family],
                format!("remote {family} needs a command (argument 3)"),
            ),
            (
                // No family has a delete (`create` is a trust source write).
                vec!["remote", family, "delete"],
                format!("unknown remote {family} command (argument 3)"),
            ),
            (
                vec!["remote", family, "List"],
                format!("unknown remote {family} command (argument 3)"),
            ),
            (
                vec!["remote", family, "--tenant"],
                format!("unknown remote {family} command (argument 3)"),
            ),
            (
                vec!["remote", family, "help", "list"],
                "the help takes no other argument".to_owned(),
            ),
        ] {
            assert_eq!(remote(&arguments, &[]), usage(&message), "{arguments:?}");
        }
    }
    for family in ["operation", "keyset-version", "keysets", "versions"] {
        assert_eq!(
            remote(&["remote", family, "list"], &[]),
            usage("unknown remote command (argument 2)"),
            "{family}"
        );
    }
}

#[cfg(unix)]
mod unix {
    use std::ffi::OsString;

    use serde_json::Value;

    use super::{INSTANCE, read};
    use crate::{
        cli::{
            Run,
            remote::{
                UNCHANGED_NEXT, remote,
                unix::{Files, failed, tls_fixture},
            },
        },
        remote::exchange::{
            OTHER_INSTANCE, Reply, Script, Seen, Server, good_server, identity, kept_identity,
            response,
        },
    };

    /// A request's digest, base64url of 32 zero bytes.
    const DIGEST: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    /// An operation object, `tenant_id` as given (JSON).
    fn operation(id: &str, tenant: &str) -> String {
        format!(
            r#"{{"id":"{id}","tenant_id":{tenant},"actor_id":"op_actor","kind":"operator_enroll","request_digest":"{DIGEST}","expected_revision":3,"expires_at":1767225600000000,"plan":"{{\"a\":1}}","outcome":"pending","revision":1}}"#
        )
    }

    /// The operation's text lines, each after `prefix`.
    fn operation_text(prefix: &str, id: &str, tenant: &str) -> String {
        [
            format!("id: \"{id}\""),
            format!("tenant_id: {tenant}"),
            "actor_id: \"op_actor\"".to_owned(),
            "kind: \"operator_enroll\"".to_owned(),
            format!("request_digest: \"{DIGEST}\""),
            "expected_revision: 3".to_owned(),
            "expires_at: 1767225600000000".to_owned(),
            "plan: \"{\\\"a\\\":1}\"".to_owned(),
            "outcome: \"pending\"".to_owned(),
            "revision: 1".to_owned(),
        ]
        .iter()
        .map(|line| format!("{prefix}{line}\n"))
        .collect()
    }

    /// A trust source of `ten_a`, its `name` as given (JSON text).
    fn source(id: &str, name: &str) -> String {
        format!(
            r#"{{"id":"{id}","tenant_id":"ten_a","name":"{name}","kind":"uploaded_jwks","exact_issuer":"https://issuer.example","discovery_url":null,"jwks_keyset_id":"ks_1","cluster_id":null,"token_review_endpoint":null,"ca_bundle_ref":null,"ca_fingerprint":null,"reviewer_credential_ref":null,"review_timeout_ms":null,"audiences":["a","b"],"algorithms":null,"proof_bounds":{{"max":1e15,"n":[true,null]}},"assertion_profile":"reusable_jwt","stale_revocation_acknowledged":false,"replay_mode":"reusable","status":"disabled","revision":7}}"#
        )
    }

    /// The request of a read, the connection's last.
    fn request(host: &str, target: &str) -> Vec<u8> {
        format!(
            "GET {target} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nConnection: \
             close\r\n\r\n"
        )
        .into_bytes()
    }

    /// A server answering the instance read, then `answer`.
    fn serve(answer: Vec<u8>) -> Server {
        let fixture = tls_fixture();
        Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(INSTANCE), answer]),
        ))
    }

    /// Runs `remote FAMILY COMMAND` with `files` against `server`, `more`
    /// after CONN; the run and what the server saw.
    fn ask(
        files: &Files,
        server: Server,
        family: &str,
        command: &str,
        more: &[&str],
    ) -> (Run, Seen, String) {
        let host = server.endpoint();
        let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
        let arguments = read(
            family,
            command,
            &host,
            [&paths[0], &paths[1], &paths[2]],
            more,
        );
        let mut hidden = files.hidden.clone();
        hidden.extend([host.clone(), OTHER_INSTANCE.to_owned()]);
        let run = remote(&arguments, &hidden);
        (run, server.seen(), host)
    }

    fn ok(stdout: String) -> Run {
        Run {
            code: 0,
            stdout,
            stderr: String::new(),
        }
    }

    /// A `--json` list's output, parsed: one line, a JSON object of
    /// exactly the page's array `name` (`count` objects), `next` (`null`
    /// or a string) and `"result":"ok"`. The array's elements and `next`.
    fn listed(run: &Run, name: &str, count: usize) -> (Vec<Value>, Value) {
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
        let line = run.stdout.strip_suffix('\n').unwrap();
        assert!(!line.contains('\n'), "{line}");
        let value: Value = serde_json::from_str(line).unwrap();
        let members = value.as_object().unwrap();
        let mut keys: Vec<&str> = members.keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut expected = [name, "next", "result"];
        expected.sort_unstable();
        assert_eq!(keys, expected, "{line}");
        assert_eq!(members["result"], "ok", "{line}");
        let elements = members[name].as_array().unwrap().clone();
        assert_eq!(elements.len(), count, "{line}");
        assert!(elements.iter().all(Value::is_object), "{line}");
        let next = members["next"].clone();
        assert!(next.is_null() || next.is_string(), "{line}");
        (elements, next)
    }

    // Mutants: the path built wrong (the tenant's for the instance's, or
    // the other way round); `after` not sent, or a `limit` sent; a page's
    // length, an element's member, `next` or `result` printed in another
    // form or left out; `--json` ignored or its strings not escaped; the
    // member order changed.
    #[test]
    fn each_read_sends_its_request_and_prints_its_answer() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");

        let page = format!(
            r#"{{"operations":[{},{}],"next":"op_2"}}"#,
            operation("op_1", "null"),
            operation("op_2", "null")
        );
        let (run, seen, host) = ask(
            &files,
            serve(response("200 OK", &page)),
            "operations",
            "list",
            &[],
        );
        assert_eq!(
            run,
            ok(format!(
                "operations: 2\n{}{}next: \"op_2\"\nresult: ok\n",
                operation_text("operations[0].", "op_1", "null"),
                operation_text("operations[1].", "op_2", "null")
            ))
        );
        assert_eq!(seen.requests[1], request(&host, "/admin/v1/operations"));

        // The same page with `--json`: its elements comma-separated.
        let (run, _, _) = ask(
            &files,
            serve(response("200 OK", &page)),
            "operations",
            "list",
            &["--json"],
        );
        assert_eq!(
            run,
            ok(format!("{},\"result\":\"ok\"}}\n", &page[..page.len() - 1]))
        );
        let (elements, next) = listed(&run, "operations", 2);
        assert_eq!([&elements[0]["id"], &elements[1]["id"]], ["op_1", "op_2"]);
        assert_eq!(next, "op_2");

        let page = format!(
            r#"{{"operations":[{}],"next":null}}"#,
            operation("op_3", r#""ten_a""#)
        );
        let (run, seen, host) = ask(
            &files,
            serve(response("200 OK", &page)),
            "operations",
            "list",
            &["--tenant", "ten_a", "--after", "op_2", "--json"],
        );
        assert_eq!(
            run,
            ok(format!("{},\"result\":\"ok\"}}\n", &page[..page.len() - 1]))
        );
        let (elements, next) = listed(&run, "operations", 1);
        assert_eq!(elements[0]["tenant_id"], "ten_a");
        assert!(next.is_null());
        assert_eq!(
            seen.requests[1],
            request(&host, "/admin/v1/tenants/ten_a/operations?after=op_2")
        );

        let object = operation("op_1", "null");
        let (run, seen, host) = ask(
            &files,
            serve(response("200 OK", &object)),
            "operations",
            "get",
            &["--operation", "op_1"],
        );
        assert_eq!(
            run,
            ok(format!(
                "{}result: ok\n",
                operation_text("", "op_1", "null")
            ))
        );
        assert_eq!(
            seen.requests[1],
            request(&host, "/admin/v1/operations/op_1")
        );

        let object = operation("op_1", r#""ten_a""#);
        let (run, seen, host) = ask(
            &files,
            serve(response("200 OK", &object)),
            "operations",
            "get",
            &["--tenant", "ten_a", "--operation", "op_1", "--json"],
        );
        assert_eq!(
            run,
            ok(format!(
                "{},\"result\":\"ok\"}}\n",
                &object[..object.len() - 1]
            ))
        );
        assert_eq!(
            seen.requests[1],
            request(&host, "/admin/v1/tenants/ten_a/operations/op_1")
        );

        // A source's name with a quote, a backslash, a control character,
        // an accented letter and an emoji: quoted in text, escaped in JSON.
        let name = "q\\\"b\\\\s\\u001b\u{e9}\u{1f4a1}";
        let object = source("src_1", name);
        let (run, seen, host) = ask(
            &files,
            serve(response("200 OK", &object)),
            "trust-sources",
            "get",
            &["--tenant", "ten_a", "--source", "src_1"],
        );
        assert_eq!(
            run,
            ok([
                "id: \"src_1\"",
                "tenant_id: \"ten_a\"",
                "name: \"q\\\"b\\\\s\\u{1b}\\u{e9}\\u{1f4a1}\"",
                "kind: \"uploaded_jwks\"",
                "exact_issuer: \"https://issuer.example\"",
                "discovery_url: null",
                "jwks_keyset_id: \"ks_1\"",
                "cluster_id: null",
                "token_review_endpoint: null",
                "ca_bundle_ref: null",
                "ca_fingerprint: null",
                "reviewer_credential_ref: null",
                "review_timeout_ms: null",
                "audiences: [\"a\",\"b\"]",
                "algorithms: null",
                "proof_bounds: {\"max\":1e15,\"n\":[true,null]}",
                "assertion_profile: \"reusable_jwt\"",
                "stale_revocation_acknowledged: false",
                "replay_mode: \"reusable\"",
                "status: \"disabled\"",
                "revision: 7",
                "result: ok",
            ]
            .iter()
            .map(|line| format!("{line}\n"))
            .collect())
        );
        assert_eq!(
            seen.requests[1],
            request(&host, "/admin/v1/tenants/ten_a/trust-sources/src_1")
        );
        let (run, _, _) = ask(
            &files,
            serve(response("200 OK", &object)),
            "trust-sources",
            "get",
            &["--tenant", "ten_a", "--source", "src_1", "--json"],
        );
        let escaped = source("src_1", "q\\\"b\\\\s\\u001b\\u00e9\\ud83d\\udca1");
        assert_eq!(
            run,
            ok(format!(
                "{},\"result\":\"ok\"}}\n",
                &escaped[..escaped.len() - 1]
            ))
        );

        let page = format!(
            r#"{{"sources":[{}],"next":"src_1"}}"#,
            source("src_1", "ci")
        );
        let (run, seen, host) = ask(
            &files,
            serve(response("200 OK", &page)),
            "trust-sources",
            "list",
            &["--tenant", "ten_a", "--after", "src_0", "--json"],
        );
        assert_eq!(
            run,
            ok(format!("{},\"result\":\"ok\"}}\n", &page[..page.len() - 1]))
        );
        let (elements, next) = listed(&run, "sources", 1);
        assert_eq!(elements[0]["name"], "ci");
        assert_eq!(next, "src_1");
        assert_eq!(
            seen.requests[1],
            request(&host, "/admin/v1/tenants/ten_a/trust-sources?after=src_0")
        );

        // An empty page, last or not.
        for (next, shown) in [("null", "null"), (r#""src_9""#, "\"src_9\"")] {
            let page = format!(r#"{{"sources":[],"next":{next}}}"#);
            let (run, seen, host) = ask(
                &files,
                serve(response("200 OK", &page)),
                "trust-sources",
                "list",
                &["--tenant", "ten_a"],
            );
            assert_eq!(
                run,
                ok(format!("sources: 0\nnext: {shown}\nresult: ok\n")),
                "{next}"
            );
            assert_eq!(
                seen.requests[1],
                request(&host, "/admin/v1/tenants/ten_a/trust-sources")
            );
            assert!(
                !seen.requests.concat().windows(5).any(|w| w == b"limit"),
                "{next}"
            );
        }
    }

    // Why a reconcile matches a plan from the `--json` output: the text
    // output's escape of a character outside printable ASCII (`\u{fc}`) is
    // not JSON, so only `--json`'s `plan` decodes.
    // Mutant: the text output's strings escaped as JSON, or `--json`'s not.
    #[test]
    fn only_the_json_output_of_a_plan_decodes() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let object = operation("op_1", "null").replacen(
            r#""plan":"{\"a\":1}""#,
            "\"plan\":\"{\\\"name\\\":\\\"z\u{fc}rich\\\"}\"",
            1,
        );
        assert!(object.contains('\u{fc}'), "{object}");
        let plan_of = |more: &[&str]| {
            let (run, _, _) = ask(
                &files,
                serve(response("200 OK", &object)),
                "operations",
                "get",
                &[&["--operation", "op_1"], more].concat(),
            );
            assert_eq!(run.code, 0, "{run:?}");
            run.stdout
        };
        let text = plan_of(&[]);
        let line = text
            .lines()
            .find_map(|line| line.strip_prefix("plan: "))
            .unwrap();
        assert_eq!(line, r#""{\"name\":\"z\u{fc}rich\"}""#);
        assert!(serde_json::from_str::<Value>(line).is_err(), "{line}");
        let json: Value = serde_json::from_str(plan_of(&["--json"]).trim_end()).unwrap();
        let plan: Value = serde_json::from_str(json["plan"].as_str().unwrap()).unwrap();
        assert_eq!(plan["name"], "z\u{fc}rich");
    }

    // Mutants: `next` printed in a form `--after` does not take back (its
    // quotes kept, escaped); a value with one leading `-` refused by the
    // command line or by the page check.
    #[test]
    fn a_pages_next_is_sent_back_as_after() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let first = format!(
            r#"{{"operations":[{}],"next":"-op_2"}}"#,
            operation("op_1", "null")
        );
        let (run, _, _) = ask(
            &files,
            serve(response("200 OK", &first)),
            "operations",
            "list",
            &["--json"],
        );
        let (_, next) = listed(&run, "operations", 1);
        let next = next.as_str().unwrap().to_owned();
        let last = format!(
            r#"{{"operations":[{}],"next":null}}"#,
            operation("op_2", "null")
        );
        let (run, seen, host) = ask(
            &files,
            serve(response("200 OK", &last)),
            "operations",
            "list",
            &["--after", &next, "--json"],
        );
        let (elements, next) = listed(&run, "operations", 1);
        assert_eq!(elements[0]["id"], "op_2");
        assert!(next.is_null());
        assert_eq!(
            seen.requests[1],
            request(&host, "/admin/v1/operations?after=-op_2")
        );
    }

    // Mutants: a step line left out or out of order; the request's step
    // not told.
    #[test]
    fn verbose_tells_both_requests() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_p256");
        let page = r#"{"operations":[],"next":null}"#;
        let (run, _, _) = ask(
            &files,
            serve(response("200 OK", page)),
            "operations",
            "list",
            &["--verbose"],
        );
        let steps: String = [
            "resolve",
            "connect",
            "handshake",
            "checks",
            "instance read",
            "response 200",
            "request",
            "response 200",
        ]
        .iter()
        .map(|step| format!("skyoauth-operator: step: {step}\n"))
        .collect();
        assert_eq!(
            run,
            Run {
                code: 0,
                stdout: "operations: 0\nnext: null\nresult: ok\n".to_owned(),
                stderr: steps,
            }
        );
    }

    /// The exit 6 of `command`'s `message`, with its next line.
    fn unchanged(command: &str, message: &str) -> Run {
        Run {
            code: 6,
            stdout: String::new(),
            stderr: format!("skyoauth-operator: {command}: {message}\n{UNCHANGED_NEXT}"),
        }
    }

    // Mutants: a member's check dropped (an unknown member, a wrong type,
    // a value outside its closed set taken); `next` taken whatever it
    // holds; a get's ID or a page's tenant not compared; the 1 MiB cap off
    // by one; a shape failure mapped to exit 1, or a catalogue error to 6;
    // the instance read's `Connection: close` taken.
    #[test]
    fn every_failure_of_a_read_has_its_exit() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let shape = "the request was sent, but its response is not of the route's shape";
        let good = operation("op_1", "null");
        let list =
            |objects: &str, next: &str| format!(r#"{{"operations":[{objects}],"next":{next}}}"#);
        for body in [
            list(
                &good.replacen(r#","revision":1}"#, r#","revision":1,"x":1}"#, 1),
                "null",
            ),
            list(
                &good.replacen(r#""revision":1"#, r#""revision":"1""#, 1),
                "null",
            ),
            list(&good.replacen(r#""pending""#, r#""expired""#, 1), "null"),
            list(&operation("op_1", r#""ten_a""#), "null"),
            list(&good, r#""Op_2""#),
            list(&good, r#""op/2""#),
            list(&good, &format!(r#""{}""#, "a".repeat(129))),
            list(&good, "2"),
            // A path value, but `--after --x` is a usage error: it could
            // not be sent back.
            list(&good, r#""--x""#),
            format!(r#"{{"operations":[{good}],"next":null,"limit":100}}"#),
            format!(r#"{{"operations":[{good}], "next":null}}"#),
            "[]".to_owned(),
        ] {
            let (run, _, _) = ask(
                &files,
                serve(response("200 OK", &body)),
                "operations",
                "list",
                &[],
            );
            assert_eq!(run, unchanged("remote operations list", shape), "{body}");
        }
        for (more, body) in [
            (["--operation", "op_2"], operation("op_1", "null")),
            (["--operation", "op_1"], operation("op_1", r#""ten_a""#)),
        ] {
            let (run, _, _) = ask(
                &files,
                serve(response("200 OK", &body)),
                "operations",
                "get",
                &more,
            );
            assert_eq!(run, unchanged("remote operations get", shape), "{more:?}");
        }
        let other_tenant = source("src_1", "ci").replacen("ten_a", "ten_b", 1);
        let (run, _, _) = ask(
            &files,
            serve(response("200 OK", &other_tenant)),
            "trust-sources",
            "get",
            &["--tenant", "ten_a", "--source", "src_1"],
        );
        assert_eq!(run, unchanged("remote trust-sources get", shape));

        // The 1 MiB cap: a page of exactly 1 MiB is read, one byte more is
        // refused before its shape is looked at.
        let element = source("src_1", "ci");
        let envelope = r#"{"sources":[],"next":null}"#.len() + element.len();
        let padded = |length: usize| {
            let name = "n".repeat(length - envelope + 2);
            format!(r#"{{"sources":[{}],"next":null}}"#, source("src_1", &name))
        };
        let at_cap = padded(1024 * 1024);
        assert_eq!(at_cap.len(), 1024 * 1024);
        let (run, _, _) = ask(
            &files,
            serve(response("200 OK", &at_cap)),
            "trust-sources",
            "list",
            &["--tenant", "ten_a", "--json"],
        );
        assert_eq!(run.code, 0);
        assert_eq!(run.stdout.len(), 1024 * 1024 + ",\"result\":\"ok\"\n".len());
        let (elements, next) = listed(&run, "sources", 1);
        assert_eq!(elements[0]["id"], "src_1");
        assert!(next.is_null());
        let over = padded(1024 * 1024 + 1);
        let (run, _, _) = ask(
            &files,
            serve(response("200 OK", &over)),
            "trust-sources",
            "list",
            &["--tenant", "ten_a"],
        );
        assert_eq!(
            run,
            unchanged(
                "remote trust-sources list",
                "the request was sent, but its response is malformed: its body is over the \
                 client's cap"
            )
        );

        for (status, code) in [
            ("400 Bad Request", "invalid_request"),
            ("401 Unauthorized", "unauthenticated"),
            ("403 Forbidden", "forbidden"),
            ("404 Not Found", "not_found"),
            ("500 Internal Server Error", "server_error"),
            ("503 Service Unavailable", "auth_unavailable"),
        ] {
            let error = response(status, &format!("{{\"error\":\"{code}\"}}"));
            let (run, _, _) = ask(
                &files,
                serve(error),
                "trust-sources",
                "get",
                &["--tenant", "ten_a", "--source", "src_1"],
            );
            assert_eq!(
                run,
                failed(
                    1,
                    &format!("remote trust-sources get: refused by the server: {code}")
                ),
                "{code}"
            );
        }
        let (run, _, _) = ask(
            &files,
            serve(response("418 Teapot", "{\"error\":\"teapot\"}")),
            "operations",
            "get",
            &["--operation", "op_1"],
        );
        assert_eq!(
            run,
            unchanged(
                "remote operations get",
                "the request was sent, but its error response is outside the error catalogue"
            )
        );

        // The instance read, classified before the close is looked at:
        // another instance or a refusal is exit 1, with `Connection: close`
        // or without; only a matching response that says
        // `Connection: close` is exit 6. The request is never sent.
        let mismatch = failed(
            1,
            "remote operations list: the server's instance_id is not --instance-id: this \
             endpoint is not the expected installation, or --instance-id is wrong",
        );
        for first in [kept_identity(OTHER_INSTANCE), identity(OTHER_INSTANCE)] {
            let server = Server::start(Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![first, Vec::new()]),
            ));
            let (run, seen, _) = ask(&files, server, "operations", "list", &[]);
            assert_eq!(run, mismatch);
            assert_eq!(seen.requests.len(), 1);
        }
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![
                response("401 Unauthorized", "{\"error\":\"unauthenticated\"}"),
                Vec::new(),
            ]),
        ));
        let (run, seen, _) = ask(&files, server, "operations", "list", &[]);
        assert_eq!(
            run,
            failed(
                1,
                "remote operations list: refused by the server: unauthenticated"
            )
        );
        assert_eq!(seen.requests.len(), 1);
        let server = Server::start(Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![identity(INSTANCE), Vec::new()]),
        ));
        let (run, seen, _) = ask(&files, server, "operations", "list", &[]);
        assert_eq!(
            run,
            unchanged(
                "remote operations list",
                "the instance read was sent, but the server closed the connection, or said it \
                 would, after a response that was not the connection's last"
            )
        );
        assert_eq!(seen.requests.len(), 1);
    }

    /// A version's fingerprint, base64url of a SHA-256 (43 characters).
    const FINGERPRINT: &str = "KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI";

    /// A version's provenance: an object of any members, an accented
    /// letter in its own UTF-8 as the service writes it.
    const PROVENANCE: &str = "{\"by\":\"ci\",\"n\":[1.5,null,{}],\"s\":\"\u{e9}\"}";

    /// `body` with `--json`'s `"result":"ok"`, its accented letters escaped.
    fn json_ok(body: &str) -> Run {
        let escaped = body[..body.len() - 1].replace('\u{e9}', "\\u00e9");
        ok(format!("{escaped},\"result\":\"ok\"}}\n"))
    }

    /// A keyset version of `ten_a`'s `kset_1`, as the service writes it,
    /// its `expires_at` as given (JSON).
    fn version(id: &str, expires_at: &str) -> String {
        format!(
            r#"{{"id":"{id}","tenant_id":"ten_a","keyset_id":"kset_1","fingerprint":"{FINGERPRINT}","effective_at":1767225600000000,"expires_at":{expires_at},"status":"enabled","provenance":{PROVENANCE},"revision":2}}"#
        )
    }

    /// The version's text lines, each after `prefix`.
    fn version_text(prefix: &str, id: &str, expires_at: &str) -> String {
        [
            format!("id: \"{id}\""),
            "tenant_id: \"ten_a\"".to_owned(),
            "keyset_id: \"kset_1\"".to_owned(),
            format!("fingerprint: \"{FINGERPRINT}\""),
            "effective_at: 1767225600000000".to_owned(),
            format!("expires_at: {expires_at}"),
            "status: \"enabled\"".to_owned(),
            "provenance: {\"by\":\"ci\",\"n\":[1.5,null,{}],\"s\":\"\\u{e9}\"}".to_owned(),
            "revision: 2".to_owned(),
        ]
        .iter()
        .map(|line| format!("{prefix}{line}\n"))
        .collect()
    }

    // Mutants: the keyset's path built wrong (`--keyset` or `--version`
    // left out, `after` not sent); a version's member printed in another
    // form; the provenance object split over lines.
    #[test]
    fn the_keyset_version_reads_send_their_request_and_print_their_answer() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");

        let page = format!(
            r#"{{"versions":[{},{}],"next":"kver_2"}}"#,
            version("kver_1", "null"),
            version("kver_2", "1798761600000000")
        );
        let (run, seen, host) = ask(
            &files,
            serve(response("200 OK", &page)),
            "keyset-versions",
            "list",
            &["--tenant", "ten_a", "--keyset", "kset_1"],
        );
        assert_eq!(
            run,
            ok(format!(
                "versions: 2\n{}{}next: \"kver_2\"\nresult: ok\n",
                version_text("versions[0].", "kver_1", "null"),
                version_text("versions[1].", "kver_2", "1798761600000000")
            ))
        );
        assert_eq!(
            seen.requests[1],
            request(&host, "/admin/v1/tenants/ten_a/keysets/kset_1/versions")
        );
        assert!(!seen.requests.concat().windows(5).any(|w| w == b"limit"));

        let (run, seen, host) = ask(
            &files,
            serve(response("200 OK", &page)),
            "keyset-versions",
            "list",
            &[
                "--tenant", "ten_a", "--keyset", "kset_1", "--after", "kver_0", "--json",
            ],
        );
        assert_eq!(run, json_ok(&page));
        let (elements, next) = listed(&run, "versions", 2);
        assert_eq!(elements[1]["expires_at"], 1_798_761_600_000_000_i64);
        assert_eq!(elements[0]["provenance"]["s"], "\u{e9}");
        assert_eq!(next, "kver_2");
        assert_eq!(
            seen.requests[1],
            request(
                &host,
                "/admin/v1/tenants/ten_a/keysets/kset_1/versions?after=kver_0"
            )
        );

        // The last page, empty or not.
        for page in [
            r#"{"versions":[],"next":null}"#.to_owned(),
            format!(
                r#"{{"versions":[{}],"next":null}}"#,
                version("kver_3", "null")
            ),
        ] {
            let (run, _, _) = ask(
                &files,
                serve(response("200 OK", &page)),
                "keyset-versions",
                "list",
                &["--tenant", "ten_a", "--keyset", "kset_1", "--json"],
            );
            assert_eq!(run, json_ok(&page), "{page}");
        }

        let object = version("kver_1", "null");
        let (run, seen, host) = ask(
            &files,
            serve(response("200 OK", &object)),
            "keyset-versions",
            "get",
            &[
                "--tenant",
                "ten_a",
                "--keyset",
                "kset_1",
                "--version",
                "kver_1",
            ],
        );
        assert_eq!(
            run,
            ok(format!(
                "{}result: ok\n",
                version_text("", "kver_1", "null")
            ))
        );
        assert_eq!(
            seen.requests[1],
            request(
                &host,
                "/admin/v1/tenants/ten_a/keysets/kset_1/versions/kver_1"
            )
        );
        let (run, _, _) = ask(
            &files,
            serve(response("200 OK", &object)),
            "keyset-versions",
            "get",
            &[
                "--tenant",
                "ten_a",
                "--keyset",
                "kset_1",
                "--version",
                "kver_1",
                "--json",
            ],
        );
        assert_eq!(run, json_ok(&object));
        assert!(run.stdout.contains(r#""s":"\u00e9"}"#), "{run:?}");
    }

    // Mutants: a member's check dropped or loosened (the count, the order,
    // a type, the status's closed set, the revision from 1, the provenance
    // an object, `expires_at` an integer or null); an element of another
    // keyset or tenant taken; `next` taken when it is not the page's last
    // version; a get's ID, keyset or tenant not compared; a shape failure
    // mapped to exit 1, or a catalogue error to 6.
    #[test]
    fn every_failure_of_a_keyset_version_read_has_its_exit() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let shape = "the request was sent, but its response is not of the route's shape";
        let good = version("kver_1", "null");
        let swap = |from: &str, to: &str| {
            assert!(good.contains(from), "{from}");
            good.replacen(from, to, 1)
        };
        let page =
            |objects: &str, next: &str| format!(r#"{{"versions":[{objects}],"next":{next}}}"#);
        let mut bodies = vec![
            swap(r#","revision":2}"#, r#","revision":2,"x":1}"#),
            swap(r#","revision":2}"#, "}"),
            swap(r#""revision":2"#, r#""revision":0"#),
            swap(r#""revision":2"#, r#""revision":-1"#),
            swap(r#""revision":2"#, r#""revision":"2""#),
            swap(r#""status":"enabled""#, r#""status":"pending""#),
            swap(r#""status":"enabled""#, r#""status":null"#),
            swap(PROVENANCE, "null"),
            swap(PROVENANCE, "[]"),
            swap(PROVENANCE, r#""{}""#),
            swap(r#""expires_at":null"#, r#""expires_at":"1""#),
            swap(r#""expires_at":null"#, r#""expires_at":1.5"#),
            swap(
                r#""effective_at":1767225600000000"#,
                r#""effective_at":null"#,
            ),
            swap(&format!(r#""{FINGERPRINT}""#), "null"),
            swap(r#""keyset_id":"kset_1""#, r#""keyset_id":"kset_2""#),
            swap(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
            swap(r#""tenant_id":"ten_a""#, r#""tenant_id":null"#),
            // Two members out of order.
            swap(
                r#""effective_at":1767225600000000,"expires_at":null"#,
                r#""expires_at":null,"effective_at":1767225600000000"#,
            ),
        ]
        .into_iter()
        .map(|element| page(&element, "null"))
        .collect::<Vec<_>>();
        bodies.extend([
            // `next` must be the page's last version's ID.
            page(&good, r#""kver_2""#),
            page(
                &format!("{good},{}", version("kver_2", "null")),
                r#""kver_1""#,
            ),
            r#"{"versions":[],"next":"kver_1"}"#.to_owned(),
            page(&good, r#""--x""#),
            format!(r#"{{"versions":[{good}],"next":null,"limit":100}}"#),
            format!(r#"{{"sources":[{good}],"next":null}}"#),
            "[]".to_owned(),
        ]);
        for body in &bodies {
            let (run, _, _) = ask(
                &files,
                serve(response("200 OK", body)),
                "keyset-versions",
                "list",
                &["--tenant", "ten_a", "--keyset", "kset_1"],
            );
            assert_eq!(
                run,
                unchanged("remote keyset-versions list", shape),
                "{body}"
            );
        }
        // The page's own last ID is taken.
        let (run, _, _) = ask(
            &files,
            serve(response("200 OK", &page(&good, r#""kver_1""#))),
            "keyset-versions",
            "list",
            &["--tenant", "ten_a", "--keyset", "kset_1"],
        );
        assert_eq!(run.code, 0, "{run:?}");

        for (more, body) in [
            (["ten_a", "kset_1", "kver_2"], good.clone()),
            (["ten_a", "kset_2", "kver_1"], good.clone()),
            (["ten_b", "kset_1", "kver_1"], good.clone()),
            (
                ["ten_a", "kset_1", "kver_1"],
                swap(r#""revision":2"#, r#""revision":0"#),
            ),
            (["ten_a", "kset_1", "kver_1"], page(&good, "null")),
        ] {
            let (run, _, _) = ask(
                &files,
                serve(response("200 OK", &body)),
                "keyset-versions",
                "get",
                &[
                    "--tenant",
                    more[0],
                    "--keyset",
                    more[1],
                    "--version",
                    more[2],
                ],
            );
            assert_eq!(
                run,
                unchanged("remote keyset-versions get", shape),
                "{more:?} {body}"
            );
        }

        let error = response("404 Not Found", "{\"error\":\"not_found\"}");
        let (run, _, _) = ask(
            &files,
            serve(error),
            "keyset-versions",
            "get",
            &[
                "--tenant",
                "ten_a",
                "--keyset",
                "kset_1",
                "--version",
                "kver_1",
            ],
        );
        assert_eq!(
            run,
            failed(
                1,
                "remote keyset-versions get: refused by the server: not_found"
            )
        );
        let error = response("404 Not Found", "{\"error\":\"not_found\"}");
        let (run, _, _) = ask(
            &files,
            serve(error),
            "keyset-versions",
            "list",
            &["--tenant", "ten_a", "--keyset", "kset_1"],
        );
        assert_eq!(
            run,
            failed(
                1,
                "remote keyset-versions list: refused by the server: not_found"
            )
        );
    }

    // Mutants: `--after` not passed to the page's check; the page's IDs
    // compared with the cursor by `>=`, or not compared with each other.
    #[test]
    fn a_keyset_versions_page_must_advance_past_its_after() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let shape = "the request was sent, but its response is not of the route's shape";
        let page = |ids: &[&str], next: &str| {
            let objects: Vec<String> = ids.iter().map(|id| version(id, "null")).collect();
            format!(r#"{{"versions":[{}],"next":{next}}}"#, objects.join(","))
        };
        let list = |body: &str, after: &str| {
            ask(
                &files,
                serve(response("200 OK", body)),
                "keyset-versions",
                "list",
                &[
                    "--tenant", "ten_a", "--keyset", "kset_1", "--after", after, "--json",
                ],
            )
            .0
        };
        // Above the cursor: the page and its `next`, which goes back as
        // the next `--after`.
        let first = page(&["kver_2", "kver_3"], r#""kver_3""#);
        let run = list(&first, "kver_1");
        assert_eq!(run, json_ok(&first));
        let (_, next) = listed(&run, "versions", 2);
        assert_eq!(next, "kver_3");
        for (body, after) in [
            // The same page again at its own `next`: paging would not
            // advance.
            (first.clone(), "kver_3"),
            // The first ID the cursor's.
            (page(&["kver_3", "kver_4"], "null"), "kver_3"),
            // The IDs not strictly increasing.
            (page(&["kver_4", "kver_4"], "null"), "kver_3"),
            (page(&["kver_5", "kver_4"], "null"), "kver_3"),
        ] {
            assert_eq!(
                list(&body, after),
                unchanged("remote keyset-versions list", shape),
                "{body} {after}"
            );
        }
        let last = page(&["kver_4", "kver_5"], "null");
        assert_eq!(list(&last, "kver_3"), json_ok(&last));
    }

    // Mutant: the read chosen by the flags (the last one given, or their
    // order) rather than by the command.
    #[test]
    fn a_keyset_read_is_its_command_whatever_the_order_of_its_flags() {
        let fixture = tls_fixture();
        let files = Files::new(&fixture, "client_ed25519");
        let orders = |pairs: [[&'static str; 2]; 3]| {
            let mut all = Vec::new();
            for first in 0..3 {
                for second in 0..3 {
                    if second != first {
                        let third = 3 - first - second;
                        all.push(
                            [pairs[first], pairs[second], pairs[third]]
                                .concat()
                                .to_vec(),
                        );
                    }
                }
            }
            all
        };
        let page = format!(
            r#"{{"versions":[{}],"next":null}}"#,
            version("kver_1", "null")
        );
        for flags in orders([
            ["--tenant", "ten_a"],
            ["--keyset", "kset_1"],
            ["--after", "kver_0"],
        ]) {
            let (run, seen, host) = ask(
                &files,
                serve(response("200 OK", &page)),
                "keyset-versions",
                "list",
                &flags,
            );
            assert_eq!(run.code, 0, "{flags:?} {run:?}");
            assert_eq!(
                seen.requests[1],
                request(
                    &host,
                    "/admin/v1/tenants/ten_a/keysets/kset_1/versions?after=kver_0"
                ),
                "{flags:?}"
            );
        }
        let object = version("kver_1", "null");
        for flags in orders([
            ["--tenant", "ten_a"],
            ["--keyset", "kset_1"],
            ["--version", "kver_1"],
        ]) {
            let (run, seen, host) = ask(
                &files,
                serve(response("200 OK", &object)),
                "keyset-versions",
                "get",
                &flags,
            );
            assert_eq!(run.code, 0, "{flags:?} {run:?}");
            assert_eq!(
                seen.requests[1],
                request(
                    &host,
                    "/admin/v1/tenants/ten_a/keysets/kset_1/versions/kver_1"
                ),
                "{flags:?}"
            );
        }
    }
}
