//! Self-tests of the GitHub OIDC mock (`skyoauth_scenarios::github_oidc`)
//! and of its signer (`skyoauth_scenarios::jws`): the served documents,
//! the per-mock fetch counter, held and replaced replies, key rotation,
//! the enterprise slug, TLS, and tokens that verify under the served key;
//! and that contact which never reaches the handler (a bare connect, plain
//! HTTP to a TLS mock, a failed handshake, a request the parser refuses)
//! is still seen, so a "no contact" negative cannot pass vacuously.
//!
//! Signatures are checked with rustls's own aws-lc-rs verifier for
//! RSA_PKCS1_SHA256 over the key the mock served in its JWKS, so neither
//! the signer nor the JWK encoder checks itself. A helper's tests, not
//! scenario tests: no name here matches `a\d\d_`.

use std::{
    io::{Read, Write},
    net::TcpStream,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use rustls::{
    ClientConfig, ClientConnection, RootCertStore, SignatureScheme, StreamOwned, crypto::aws_lc_rs,
};
use serde_json::{Value, json};
use skyoauth_scenarios::{
    fixtures,
    github_oidc::{
        DEFAULT_KID, DEFAULT_RSA_ENTRY, DISCOVERY_PATH, Fetches, GITHUB_ISSUER, GithubClaims,
        GithubOidc, JWKS_PATH, OTHER_RSA_ENTRY, REPOSITORY, WORKFLOW_REF,
    },
    jws::{RsaKey, b64url, b64url_decode},
    mock_http::{DEADLINE, Gate, Logged, Reply, Response},
};

use super::mock_client::{get, request};

/// The fixture clock of `_tls/tls.test-key.json`, as a token's `iat`.
const IAT: i64 = 1_780_272_000;

fn fetches(discovery: u64, jwks: u64, other: u64) -> Fetches {
    Fetches {
        discovery,
        jwks,
        other,
    }
}

/// DER of one INTEGER holding the unsigned big-endian `value`.
fn der_integer(value: &[u8]) -> Vec<u8> {
    let mut contents = value.to_vec();
    if contents[0] & 0x80 != 0 {
        contents.insert(0, 0);
    }
    der(0x02, &contents)
}

fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = contents.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let octets: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | octets.len() as u8);
        out.extend(octets);
    }
    out.extend_from_slice(contents);
    out
}

/// Whether compact JWS `token` verifies as RS256 under the RSA `jwk`
/// (its `n` and `e` only), with rustls's verifier.
fn verifies(token: &str, jwk: &Value) -> bool {
    let (input, signature) = token.rsplit_once('.').expect("a compact JWS");
    let n = b64url_decode(jwk["n"].as_str().unwrap()).unwrap();
    let e = b64url_decode(jwk["e"].as_str().unwrap()).unwrap();
    let public_key = der(0x30, &[der_integer(&n), der_integer(&e)].concat());
    let Some(signature) = b64url_decode(signature) else {
        return false;
    };
    let provider = aws_lc_rs::default_provider();
    let (_, algorithms) = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == SignatureScheme::RSA_PKCS1_SHA256)
        .expect("the provider verifies RSA_PKCS1_SHA256");
    algorithms.iter().any(|algorithm| {
        algorithm
            .verify_signature(&public_key, input.as_bytes(), &signature)
            .is_ok()
    })
}

/// The decoded header and payload of compact JWS `token`.
fn parts(token: &str) -> (Value, Value) {
    let mut parts = token.split('.');
    let mut decode = |what| {
        let text = parts.next().unwrap_or_else(|| panic!("a {what}"));
        serde_json::from_slice(&b64url_decode(text).unwrap()).unwrap()
    };
    (decode("header"), decode("payload"))
}

fn served_key(mock: &GithubOidc, kid: &str) -> Value {
    let jwks = get(&mock.jwks_uri()).json();
    jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == kid)
        .unwrap_or_else(|| panic!("the served JWKS has {kid}"))
        .clone()
}

#[test]
fn b64url_matches_rfc_4648_and_decodes_strictly() {
    for (bytes, text) in [
        (&b""[..], ""),
        (b"f", "Zg"),
        (b"fo", "Zm8"),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg"),
        (b"fooba", "Zm9vYmE"),
        (b"foobar", "Zm9vYmFy"),
        (&[0xfb, 0xff][..], "-_8"),
    ] {
        assert_eq!(b64url(bytes), text);
        assert_eq!(b64url_decode(text).as_deref(), Some(bytes));
    }
    for bad in ["Z", "Zh", "Zm9=", "Zg==", "Zm+v", "Zm/v", "Zm9v Yg"] {
        assert_eq!(b64url_decode(bad), None, "{bad:?}");
    }
}

#[test]
fn the_discovery_document_names_the_issuer_and_the_served_jwks() {
    let mock = GithubOidc::start();
    assert_eq!(mock.issuer(), GITHUB_ISSUER);
    let base = mock.server().base_url();
    assert!(base.starts_with("http://127.0.0.1:"), "{base}");
    assert_eq!(mock.discovery_url(), format!("{base}{DISCOVERY_PATH}"));
    assert_eq!(mock.jwks_uri(), format!("{base}{JWKS_PATH}"));

    let answer = get(&mock.discovery_url());
    assert_eq!(answer.status, 200);
    assert_eq!(answer.header("content-type"), Some("application/json"));
    let document = answer.json();
    assert_eq!(document["issuer"], GITHUB_ISSUER);
    assert_eq!(document["jwks_uri"], mock.jwks_uri());
    assert_eq!(
        document["id_token_signing_alg_values_supported"],
        json!(["RS256"])
    );
    assert_eq!(document, mock.discovery_document());
    assert_eq!(mock.fetches(), fetches(1, 0, 0));
}

#[test]
fn the_jwks_publishes_the_signing_key_with_public_members_only() {
    let mock = GithubOidc::start();
    let answer = get(&mock.jwks_uri());
    assert_eq!(answer.status, 200);
    let jwks = answer.json();
    assert_eq!(jwks, mock.jwks_document());
    let keys = jwks["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    let key = keys[0].as_object().unwrap();
    let members: Vec<&str> = key.keys().map(String::as_str).collect();
    assert_eq!(members, ["alg", "e", "kid", "kty", "n", "use"]);
    assert_eq!(key["kid"], DEFAULT_KID);
    assert_eq!(key["kty"], "RSA");
    assert_eq!(key["alg"], "RS256");
    assert_eq!(key["e"], "AQAB");
    let n = b64url_decode(key["n"].as_str().unwrap()).unwrap();
    assert_eq!((n.len(), n[0] & 0x80), (256, 0x80), "a 2048-bit modulus");
    assert_eq!(mock.key(DEFAULT_KID).bits(), 2048);
    assert_eq!(mock.fetches(), fetches(0, 1, 0));
}

#[test]
fn a_minted_token_verifies_under_the_served_key_with_the_push_claims() {
    let mock = GithubOidc::start();
    let claims = mock.push_claims(IAT).set("aud", "https://skyoauth.test");
    let token = mock.mint(&claims);
    let (header, payload) = parts(&token);
    assert_eq!(
        header,
        json!({"alg": "RS256", "kid": DEFAULT_KID, "typ": "JWT"})
    );
    assert_eq!(payload, claims.to_value());
    assert!(verifies(&token, &served_key(&mock, DEFAULT_KID)));

    // The values the A02 M1a claim maps hand-wrote, from a signed token.
    for (claim, value) in [
        ("iss", GITHUB_ISSUER),
        ("aud", "https://skyoauth.test"),
        ("jti", "gh-mock-jti-1"),
        ("repository_owner_id", "123456"),
        ("repository_id", "987654"),
        ("repository", REPOSITORY),
        ("event_name", "push"),
        ("ref", "refs/heads/main"),
        ("environment", "production"),
        ("workflow_ref", WORKFLOW_REF),
        ("job_workflow_ref", WORKFLOW_REF),
        ("sub", "repo:example/release:environment:production"),
        ("actor", "octocat"),
        ("run_id", "4711"),
    ] {
        assert_eq!(payload[claim], value, "{claim}");
    }
    assert_eq!(payload["iat"], IAT);
    assert_eq!(payload["nbf"], IAT - 600);
    assert_eq!(payload["exp"], IAT + 300);
    assert_eq!(mock.next_jti(), "gh-mock-jti-2");
}

#[test]
fn signing_is_deterministic_and_only_the_signed_bytes_verify() {
    let mock = GithubOidc::start();
    let claims = GithubClaims::push(GITHUB_ISSUER, IAT, "fixed");
    let token = mock.mint(&claims);
    assert_eq!(token, mock.mint(&claims), "RS256 is deterministic");
    let jwk = served_key(&mock, DEFAULT_KID);
    assert!(verifies(&token, &jwk));

    let (header, payload) = (b"{\"alg\":\"RS256\"}", b"{\"a\":1,\"a\":2}");
    let raw = mock.key(DEFAULT_KID).compact_raw(header, payload);
    assert!(raw.starts_with(&format!("{}.{}.", b64url(header), b64url(payload))));
    assert!(verifies(&raw, &jwk), "the bytes are signed as given");

    let altered = mock.mint(&claims.clone().set("event_name", "pull_request"));
    let (altered_input, _) = altered.rsplit_once('.').unwrap();
    let (_, signature) = token.rsplit_once('.').unwrap();
    let spliced = format!("{altered_input}.{signature}");
    assert!(
        !verifies(&spliced, &jwk),
        "another payload under the signature"
    );

    let other = RsaKey::fixture("other", OTHER_RSA_ENTRY);
    assert!(!verifies(&token, &other.public_jwk()), "another key");
}

/// Markers of calls made at once are not counted, by one another or by a
/// waiter: it returns only once a client has connected.
#[test]
fn contact_markers_are_never_counted_as_connections() {
    let mock = GithubOidc::start();
    let connected = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| {
            assert!(mock.server().wait_for_connections(1));
            assert!(connected.load(Ordering::SeqCst), "woken by a marker");
        });
        let snapshots: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    for _ in 0..50 {
                        assert_eq!(mock.server().contacts(), 0);
                    }
                })
            })
            .collect();
        for snapshot in snapshots {
            snapshot.join().unwrap();
        }
        connected.store(true, Ordering::SeqCst);
        let client = TcpStream::connect(mock.server().address()).unwrap();
        waiter.join().unwrap();
        drop(client);
    });
    assert_eq!(mock.server().contacts(), 1);
}

#[test]
#[should_panic(expected = "already has a key")]
fn the_builder_refuses_a_second_key_of_one_kid() {
    let _ = GithubOidc::builder()
        .key(RsaKey::fixture("one", DEFAULT_RSA_ENTRY))
        .key(RsaKey::fixture("one", OTHER_RSA_ENTRY));
}

#[test]
fn each_mock_counts_only_its_own_fetches() {
    let selected = GithubOidc::start();
    let other = GithubOidc::start();
    assert_ne!(selected.discovery_url(), other.discovery_url());
    assert_eq!(get(&selected.discovery_url()).status, 200);
    assert_eq!(get(&selected.jwks_uri()).status, 200);
    assert_eq!(get(&selected.jwks_uri()).status, 200);
    assert_eq!(selected.fetches(), fetches(1, 2, 0));
    assert_eq!(selected.fetches().total(), 3);
    assert_eq!(other.fetches(), Fetches::default());
    assert_eq!(other.server().contacts(), 0, "no contact with the other");
    assert!(other.requests().is_empty());
    let targets: Vec<String> = selected
        .requests()
        .into_iter()
        .map(|r| format!("{} {}", r.method, r.target))
        .collect();
    assert_eq!(
        targets,
        [
            format!("GET {DISCOVERY_PATH}"),
            format!("GET {JWKS_PATH}"),
            format!("GET {JWKS_PATH}"),
        ]
    );
}

#[test]
fn another_path_or_method_is_refused_and_counted() {
    let mock = GithubOidc::start();
    let base = mock.server().base_url();
    assert_eq!(get(&format!("{base}/.well-known/jwks.json")).status, 404);
    assert_eq!(
        get(&format!("{}?x=1", mock.jwks_uri())).status,
        200,
        "a query is ignored"
    );
    let answer = request("POST", &mock.jwks_uri(), &[], b"{}");
    assert_eq!(answer.status, 405);
    assert_eq!(answer.header("allow"), Some("GET"));
    assert_eq!(mock.fetches(), fetches(0, 2, 1));
}

#[test]
fn rotation_publishes_and_signs_with_another_key() {
    let mock = GithubOidc::start();
    let second = RsaKey::fixture("gh-mock-rsa-8192", OTHER_RSA_ENTRY);
    assert_eq!(second.bits(), 8192);
    mock.add_key(second, false);
    let kids = |mock: &GithubOidc| -> Vec<Value> {
        get(&mock.jwks_uri()).json()["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].clone())
            .collect()
    };
    assert_eq!(kids(&mock), [DEFAULT_KID]);

    // Signed by a key the issuer does not publish.
    mock.set_signing_key("gh-mock-rsa-8192");
    let unpublished = mock.mint(&mock.push_claims(IAT));
    assert_eq!(parts(&unpublished).0["kid"], "gh-mock-rsa-8192");
    assert!(!verifies(&unpublished, &served_key(&mock, DEFAULT_KID)));

    mock.publish("gh-mock-rsa-8192");
    mock.publish("gh-mock-rsa-8192");
    assert_eq!(kids(&mock), [DEFAULT_KID, "gh-mock-rsa-8192"]);
    let rotated = mock.mint(&mock.push_claims(IAT));
    assert!(verifies(&rotated, &served_key(&mock, "gh-mock-rsa-8192")));

    mock.unpublish(DEFAULT_KID);
    assert_eq!(kids(&mock), ["gh-mock-rsa-8192"]);
    mock.set_signing_key(DEFAULT_KID);
    assert_eq!(mock.signing_kid(), DEFAULT_KID);
    assert_eq!(mock.fetches().jwks, 5);
}

#[test]
fn a_replaced_reply_is_given_and_counted() {
    let mock = GithubOidc::start();
    mock.set_jwks_reply(Reply::Respond(Response::status(503)));
    assert_eq!(get(&mock.jwks_uri()).status, 503);
    mock.set_jwks_reply(Reply::Respond(Response::redirect(
        302,
        "http://127.0.0.1:9/elsewhere",
    )));
    let answer = get(&mock.jwks_uri());
    assert_eq!(answer.status, 302);
    assert_eq!(
        answer.header("location"),
        Some("http://127.0.0.1:9/elsewhere")
    );
    mock.set_jwks_reply(Reply::Respond(Response::bytes(
        200,
        "application/json",
        vec![b' '; 300_000],
    )));
    assert_eq!(get(&mock.jwks_uri()).body.len(), 300_000);
    mock.set_jwks_reply(Reply::Serve);
    assert_eq!(get(&mock.jwks_uri()).status, 200);
    assert_eq!(mock.fetches(), fetches(0, 4, 0));
}

#[test]
fn a_held_fetch_is_counted_before_it_is_answered() {
    let mock = GithubOidc::start();
    let gate = Gate::closed();
    mock.set_discovery_reply(Reply::HoldThenServe(gate.clone()));
    let url = mock.discovery_url();
    let held = thread::spawn(move || get(&url).status);
    assert!(gate.wait_for_waiters(1));
    assert!(mock.server().wait_for_in_flight(1));
    assert_eq!(mock.fetches(), fetches(1, 0, 0));
    assert_eq!(mock.requests().len(), 1);
    assert_eq!(mock.server().in_flight(), 1);
    gate.open();
    assert_eq!(held.join().unwrap(), 200);
    assert_eq!(gate.expired(), 0, "released by open, not by the deadline");
    assert_eq!(mock.server().in_flight(), 0);
    assert_eq!(mock.server().in_flight_peak(), 1);
}

#[test]
fn held_fetches_show_their_concurrency() {
    let mock = GithubOidc::start();
    let gate = Gate::closed();
    mock.set_jwks_reply(Reply::HoldThenRespond(gate.clone(), Response::status(500)));
    let calls: Vec<_> = (0..3)
        .map(|_| {
            let url = mock.jwks_uri();
            thread::spawn(move || get(&url).status)
        })
        .collect();
    assert!(gate.wait_for_waiters(3));
    assert!(mock.server().wait_for_in_flight(3));
    gate.open();
    for call in calls {
        assert_eq!(call.join().unwrap(), 500);
    }
    assert_eq!(gate.expired(), 0);
    assert_eq!(mock.server().in_flight_peak(), 3);
    assert_eq!(mock.fetches(), fetches(0, 3, 0));
}

#[test]
fn the_documents_can_be_replaced_and_restored() {
    let mock = GithubOidc::start();
    let foreign =
        json!({"issuer": "https://attacker.example", "jwks_uri": "https://attacker.example/jwks"});
    mock.set_discovery_document(Some(foreign.clone()));
    assert_eq!(get(&mock.discovery_url()).json(), foreign);
    let private =
        json!({"keys": [{"kty": "RSA", "kid": "x", "n": "AQAB", "e": "AQAB", "d": "AQAB"}]});
    mock.set_jwks_document(Some(private.clone()));
    assert_eq!(get(&mock.jwks_uri()).json(), private);
    mock.set_discovery_document(None);
    mock.set_jwks_document(None);
    assert_eq!(get(&mock.discovery_url()).json()["issuer"], GITHUB_ISSUER);
    assert_eq!(get(&mock.jwks_uri()).json()["keys"][0]["kid"], DEFAULT_KID);
}

#[test]
fn an_enterprise_slug_extends_the_issuer_and_the_paths() {
    let mock = GithubOidc::builder().enterprise("octo-corp").start();
    let base = mock.server().base_url();
    assert_eq!(mock.issuer(), format!("{GITHUB_ISSUER}/octo-corp"));
    assert_eq!(
        mock.discovery_url(),
        format!("{base}/octo-corp{DISCOVERY_PATH}")
    );
    assert_eq!(mock.jwks_uri(), format!("{base}/octo-corp{JWKS_PATH}"));
    let document = get(&mock.discovery_url()).json();
    assert_eq!(document["issuer"], mock.issuer());
    assert_eq!(document["jwks_uri"], mock.jwks_uri());
    assert_eq!(
        parts(&mock.mint(&mock.push_claims(IAT))).1["iss"],
        mock.issuer()
    );
    assert_eq!(get(&format!("{base}{DISCOVERY_PATH}")).status, 404);
    assert_eq!(mock.fetches(), fetches(1, 0, 1));

    let other = GithubOidc::builder().issuer("https://issuer.test").start();
    assert_eq!(other.issuer(), "https://issuer.test");
    assert_eq!(
        get(&other.discovery_url()).json()["issuer"],
        "https://issuer.test"
    );
}

#[test]
fn the_mock_serves_tls_with_the_fixture_leaf() {
    let mock = GithubOidc::builder().tls().start();
    assert!(mock.discovery_url().starts_with("https://127.0.0.1:"));
    assert!(mock.jwks_uri().starts_with("https://127.0.0.1:"));
    let document = get(&mock.discovery_url()).json();
    assert_eq!(document["jwks_uri"], mock.jwks_uri());
    let token = mock.mint(&mock.push_claims(IAT));
    assert!(verifies(&token, &served_key(&mock, DEFAULT_KID)));
    assert_eq!(mock.fetches(), fetches(1, 1, 0));
}

#[test]
fn pull_request_claims_differ_from_push_claims_together() {
    let push = GithubClaims::push(GITHUB_ISSUER, IAT, "j").to_value();
    let pull = GithubClaims::pull_request(GITHUB_ISSUER, IAT, "j").to_value();
    let mut changed: Vec<&str> = push
        .as_object()
        .unwrap()
        .keys()
        .filter(|name| push[name.as_str()] != pull[name.as_str()])
        .map(String::as_str)
        .collect();
    changed.sort_unstable();
    assert_eq!(
        changed,
        [
            "base_ref",
            "environment",
            "event_name",
            "head_ref",
            "job_workflow_ref",
            "ref",
            "ref_protected",
            "sub",
            "workflow_ref",
        ]
    );
    assert_eq!(pull["event_name"], "pull_request");
    assert_eq!(pull.get("environment"), None);
    let claims = GithubClaims::push(GITHUB_ISSUER, IAT, "j")
        .remove("job_workflow_ref")
        .set("run_attempt", 2);
    assert_eq!(claims.get("job_workflow_ref"), None);
    assert_eq!(claims.get("run_attempt"), Some(&json!(2)));
}

/// Sends `bytes` on a plain connection to `mock`, closes the sending half
/// and reads until the server closes it, whatever it answers.
fn send_raw(mock: &GithubOidc, bytes: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(mock.server().address()).unwrap();
    stream.set_read_timeout(Some(DEADLINE)).unwrap();
    stream.write_all(bytes).unwrap();
    // Nothing more comes: a TLS server waiting for the rest of what it
    // read as a record sees the end at once.
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    answer
}

fn status_line(answer: &[u8]) -> String {
    let text = String::from_utf8_lossy(answer);
    text.split("\r\n").next().unwrap_or_default().to_owned()
}

#[test]
fn a_bare_connect_is_a_connection_and_no_fetch() {
    let mock = GithubOidc::start();
    assert_eq!(mock.server().contacts(), 0, "no contact yet");
    // Made and closed, then counted at once: `contacts` waits for the
    // accept loop to take it, with no wait for a positive count first.
    drop(TcpStream::connect(mock.server().address()).unwrap());
    assert_eq!(mock.server().contacts(), 1);
    assert_eq!(mock.server().contacts(), 1, "markers are not counted");
    assert_eq!(mock.server().connections(), 1);
    for _ in 0..5 {
        drop(TcpStream::connect(mock.server().address()).unwrap());
    }
    assert_eq!(mock.server().contacts(), 6);
    assert_eq!(mock.fetches(), Fetches::default(), "no request was read");
    assert!(mock.requests().is_empty());
}

#[test]
fn plain_http_to_a_tls_mock_is_a_connection_and_no_fetch() {
    let mock = GithubOidc::builder().tls().start();
    let request = format!("GET {DISCOVERY_PATH} HTTP/1.1\r\nhost: x\r\n\r\n");
    let answer = send_raw(&mock, request.as_bytes());
    assert!(!answer.starts_with(b"HTTP/"), "no HTTP answer over TLS");
    assert_eq!(mock.server().contacts(), 1);
    assert_eq!(mock.fetches(), Fetches::default());
    assert!(mock.requests().is_empty());
}

#[test]
fn a_failed_handshake_is_a_connection_and_no_fetch() {
    let mock = GithubOidc::builder().tls().start();
    // A client that trusts another CA than the mock's leaf chains to.
    let mut roots = RootCertStore::empty();
    roots
        .add(fixtures::tls_certificate("unrelated_ca"))
        .unwrap();
    let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connection =
        ClientConnection::new(Arc::new(config), "127.0.0.1".try_into().unwrap()).unwrap();
    let stream = TcpStream::connect(mock.server().address()).unwrap();
    stream.set_read_timeout(Some(DEADLINE)).unwrap();
    let mut tls = StreamOwned::new(connection, stream);
    let request = format!("GET {DISCOVERY_PATH} HTTP/1.1\r\nhost: x\r\n\r\n");
    let sent = tls
        .write_all(request.as_bytes())
        .and_then(|()| tls.flush())
        .and_then(|()| tls.read_to_end(&mut Vec::new()));
    assert!(sent.is_err(), "the client refuses the mock's certificate");
    assert_eq!(mock.server().contacts(), 1);
    assert_eq!(mock.fetches(), Fetches::default());
    assert!(mock.requests().is_empty());
}

#[test]
fn a_request_the_parser_refuses_is_logged_and_counted_as_other() {
    let mock = GithubOidc::start();
    let chunked = format!(
        "POST {JWKS_PATH} HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n"
    );
    assert_eq!(
        status_line(&send_raw(&mock, chunked.as_bytes())),
        "HTTP/1.1 501 Not Implemented"
    );
    let oversized = format!(
        "POST {JWKS_PATH} HTTP/1.1\r\nhost: x\r\ncontent-length: {}\r\n\r\n",
        skyoauth_scenarios::mock_http::MAX_BODY + 1
    );
    assert_eq!(
        status_line(&send_raw(&mock, oversized.as_bytes())),
        "HTTP/1.1 413 Content Too Large"
    );
    assert_eq!(
        status_line(&send_raw(&mock, b"NONSENSE\r\n\r\n")),
        "HTTP/1.1 400 Bad Request"
    );
    assert_eq!(mock.server().contacts(), 3);
    assert_eq!(mock.server().refusals(), 3);
    assert_eq!(mock.fetches(), fetches(0, 0, 3), "refusals count as other");
    let refused = |method: &str, target: &str, status| Logged {
        method: method.to_owned(),
        target: target.to_owned(),
        refused: Some(status),
    };
    assert_eq!(
        mock.requests(),
        [
            refused("POST", JWKS_PATH, 501),
            refused("POST", JWKS_PATH, 413),
            refused("NONSENSE", "", 400),
        ]
    );
}

#[test]
fn a_gate_records_a_wait_its_deadline_ended() {
    let gate = Gate::closed_with_deadline(Duration::from_millis(20));
    assert!(!gate.wait(), "the gate stayed closed");
    assert_eq!(gate.expired(), 1);
    gate.open();
    assert!(gate.wait());
    assert_eq!(gate.expired(), 1, "an open gate's wait does not expire");
    assert_eq!(Gate::closed().expired(), 0);
}
