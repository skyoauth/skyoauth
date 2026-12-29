//! Self-tests of the TokenReview mock (`skyoauth_scenarios::token_review`):
//! an authenticated review and its user, the audience rule, unknown and
//! revoked tokens, a token swap, the reviewer credential, malformed
//! requests, replaced and held replies, two clusters and TLS. A helper's
//! tests, not scenario tests: no name here matches `a\d\d_`.

use std::{
    io::{Read, Write},
    net::TcpStream,
    thread,
};

use serde_json::{Value, json};
use skyoauth_scenarios::{
    mock_http::{DEADLINE, Gate, Reply, Response},
    token_review::{DEFAULT_AUDIENCE, ServiceAccountToken, TOKEN_REVIEW_PATH, TokenReviewMock},
};

use super::mock_client::{Answer, request};

const REVIEWER: &str = "reviewer-token-1";
const AUDIENCE: &str = "https://skyoauth.test";

fn review_body(token: &str, audiences: Option<&[&str]>) -> Vec<u8> {
    let mut spec = json!({ "token": token });
    if let Some(audiences) = audiences {
        spec["audiences"] = json!(audiences);
    }
    serde_json::to_vec(&json!({
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "TokenReview",
        "spec": spec,
    }))
    .unwrap()
}

fn review_as(mock: &TokenReviewMock, reviewer: &str, body: &[u8]) -> Answer {
    let bearer = format!("Bearer {reviewer}");
    request(
        "POST",
        &mock.review_url(),
        &[
            ("authorization", &bearer),
            ("content-type", "application/json"),
        ],
        body,
    )
}

fn review(mock: &TokenReviewMock, token: &str, audiences: Option<&[&str]>) -> Answer {
    review_as(mock, REVIEWER, &review_body(token, audiences))
}

fn workload() -> ServiceAccountToken {
    ServiceAccountToken::new("payments", "deployer", "sa-uid-1", AUDIENCE)
}

/// The `status` of a 201 review answer, after checking its envelope.
fn status(answer: &Answer, token: &str) -> Value {
    assert_eq!(answer.status, 201);
    let review = answer.json();
    assert_eq!(review["kind"], "TokenReview");
    assert_eq!(review["apiVersion"], "authentication.k8s.io/v1");
    assert_eq!(review["spec"]["token"], token);
    review["status"].clone()
}

#[test]
fn a_known_token_is_authenticated_with_its_service_account_and_pod() {
    let mock = TokenReviewMock::start(REVIEWER);
    let base = mock.server().base_url();
    assert!(base.starts_with("http://127.0.0.1:"), "{base}");
    assert_eq!(mock.endpoint(), format!("{base}/"), "the API server URL");
    assert_eq!(mock.review_url(), format!("{base}{TOKEN_REVIEW_PATH}"));
    mock.issue(
        "projected-1",
        workload()
            .pod("deployer-7d9f", "pod-uid-1")
            .node("node-a", "node-uid-a")
            .credential_id("JTI=jti-1"),
    );
    let answer = review(&mock, "projected-1", Some(&[AUDIENCE]));
    assert_eq!(answer.header("content-type"), Some("application/json"));
    assert_eq!(
        status(&answer, "projected-1"),
        json!({
            "authenticated": true,
            "audiences": [AUDIENCE],
            "user": {
                "username": "system:serviceaccount:payments:deployer",
                "uid": "sa-uid-1",
                "groups": [
                    "system:serviceaccounts",
                    "system:serviceaccounts:payments",
                    "system:authenticated"
                ],
                "extra": {
                    "authentication.kubernetes.io/credential-id": ["JTI=jti-1"],
                    "authentication.kubernetes.io/node-name": ["node-a"],
                    "authentication.kubernetes.io/node-uid": ["node-uid-a"],
                    "authentication.kubernetes.io/pod-name": ["deployer-7d9f"],
                    "authentication.kubernetes.io/pod-uid": ["pod-uid-1"]
                }
            }
        })
    );
    let calls = mock.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, "POST");
    assert_eq!(calls[0].reviewer.as_deref(), Some(REVIEWER));
    assert_eq!(calls[0].token.as_deref(), Some("projected-1"));
    assert_eq!(calls[0].audiences, Some(vec![AUDIENCE.to_owned()]));
    assert_eq!((calls[0].status, calls[0].authenticated), (201, true));
    assert_eq!(mock.calls_for("projected-1"), 1);
}

#[test]
fn an_unbound_token_has_no_extra() {
    let mock = TokenReviewMock::start(REVIEWER);
    mock.issue("plain", workload());
    let status = status(&review(&mock, "plain", Some(&[AUDIENCE])), "plain");
    assert_eq!(status["authenticated"], true);
    assert_eq!(status["user"].get("extra"), None);
}

#[test]
fn the_returned_audiences_are_those_the_token_and_the_review_share() {
    let mock = TokenReviewMock::start(REVIEWER);
    mock.issue(
        "multi",
        workload().audiences(&[AUDIENCE, "https://other.test"]),
    );
    let status_of = |audiences: &[&str]| status(&review(&mock, "multi", Some(audiences)), "multi");

    let both = status_of(&["https://other.test", "https://third.test", AUDIENCE]);
    assert_eq!(both["audiences"], json!(["https://other.test", AUDIENCE]));

    let none = status_of(&["https://third.test"]);
    assert_eq!(none.get("authenticated"), None);
    assert_eq!(none["user"], json!({}));
    assert_eq!(
        none["error"],
        "token audiences [\"https://skyoauth.test\", \"https://other.test\"] is invalid for the target audiences [\"https://third.test\"]"
    );
    assert_eq!(mock.calls().iter().filter(|c| c.authenticated).count(), 1);
}

#[test]
fn a_review_with_no_audiences_checks_the_default_ones() {
    let mock = TokenReviewMock::start(REVIEWER);
    mock.issue("default", workload().audiences(&[DEFAULT_AUDIENCE]));
    mock.issue("scoped", workload());
    let default = status(&review(&mock, "default", None), "default");
    assert_eq!(default["audiences"], json!([DEFAULT_AUDIENCE]));
    let empty = status(&review(&mock, "default", Some(&[])), "default");
    assert_eq!(empty["audiences"], json!([DEFAULT_AUDIENCE]));
    assert_eq!(
        status(&review(&mock, "scoped", None), "scoped").get("authenticated"),
        None
    );
    mock.set_default_audiences(&[AUDIENCE]);
    assert_eq!(
        status(&review(&mock, "scoped", None), "scoped")["audiences"],
        json!([AUDIENCE])
    );
    assert_eq!(mock.calls()[0].audiences, None);
    assert_eq!(mock.calls()[1].audiences, Some(vec![]));
}

#[test]
fn an_unknown_or_revoked_token_is_not_authenticated_and_a_swap_works() {
    let mock = TokenReviewMock::start(REVIEWER);
    let unknown = status(
        &review(&mock, "never-issued", Some(&[AUDIENCE])),
        "never-issued",
    );
    assert_eq!(
        unknown,
        json!({"user": {}, "error": "invalid bearer token"})
    );

    mock.issue("before-rotation", workload());
    assert_eq!(
        status(
            &review(&mock, "before-rotation", Some(&[AUDIENCE])),
            "before-rotation"
        )["authenticated"],
        true
    );
    // The kubelet rotates the projected token: the new one works, the old
    // one stops once revoked.
    mock.issue("after-rotation", workload());
    mock.revoke("before-rotation");
    assert_eq!(
        status(
            &review(&mock, "after-rotation", Some(&[AUDIENCE])),
            "after-rotation"
        )["authenticated"],
        true
    );
    assert_eq!(
        status(
            &review(&mock, "before-rotation", Some(&[AUDIENCE])),
            "before-rotation"
        )
        .get("authenticated"),
        None
    );
    assert_eq!(mock.calls_for("before-rotation"), 2);
    assert_eq!(mock.calls_for("after-rotation"), 1);
}

#[test]
fn a_reviewer_without_the_credential_gets_401_and_no_review() {
    let mock = TokenReviewMock::start(REVIEWER);
    mock.issue("t", workload());
    for answer in [
        review_as(
            &mock,
            "wrong-reviewer",
            &review_body("t", Some(&[AUDIENCE])),
        ),
        request(
            "POST",
            &mock.review_url(),
            &[],
            &review_body("t", Some(&[AUDIENCE])),
        ),
        request(
            "POST",
            &mock.review_url(),
            &[("authorization", &format!("Basic {REVIEWER}"))],
            &review_body("t", Some(&[AUDIENCE])),
        ),
    ] {
        assert_eq!(answer.status, 401);
        let body = answer.json();
        assert_eq!(
            (body["kind"].clone(), body["code"].clone()),
            (json!("Status"), json!(401))
        );
    }
    mock.set_reviewer_token("reviewer-token-2");
    assert_eq!(review(&mock, "t", Some(&[AUDIENCE])).status, 401);
    assert_eq!(
        review_as(
            &mock,
            "reviewer-token-2",
            &review_body("t", Some(&[AUDIENCE]))
        )
        .status,
        201
    );
    let calls = mock.calls();
    assert_eq!(calls.len(), 5);
    assert_eq!(calls.iter().filter(|c| c.status == 401).count(), 4);
    assert_eq!(calls[1].reviewer, None);
    assert!(calls.iter().all(|c| c.token.as_deref() == Some("t")));
}

#[test]
fn malformed_requests_are_refused() {
    let mock = TokenReviewMock::start(REVIEWER);
    let bearer = format!("Bearer {REVIEWER}");
    let auth = [("authorization", bearer.as_str())];
    let get = request("GET", &mock.review_url(), &auth, b"");
    assert_eq!(get.status, 405);
    for body in [
        &b"not json"[..],
        br#"{"apiVersion":"authentication.k8s.io/v1beta1","kind":"TokenReview","spec":{"token":"t"}}"#,
        br#"{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview","spec":{"token":"t"}}"#,
        br#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenReview","spec":{}}"#,
        br#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenReview","spec":{"token":""}}"#,
    ] {
        let answer = review_as(&mock, REVIEWER, body);
        assert_eq!(answer.status, 400, "{}", String::from_utf8_lossy(body));
        assert_eq!(answer.json()["reason"], "BadRequest");
    }
    let other = format!("{}api/v1/namespaces", mock.endpoint());
    assert_eq!(request("POST", &other, &auth, b"{}").status, 404);
    assert_eq!(
        mock.calls().len(),
        6,
        "a call to another path is not a review call"
    );
}

#[test]
fn a_replaced_or_held_reply_is_given_to_an_authorized_reviewer() {
    let mock = TokenReviewMock::start(REVIEWER);
    mock.issue("t", workload());
    mock.set_reply(Reply::Respond(Response::status(503)));
    assert_eq!(review(&mock, "t", Some(&[AUDIENCE])).status, 503);
    assert_eq!(
        review_as(&mock, "wrong", &review_body("t", None)).status,
        401
    );

    let gate = Gate::closed();
    mock.set_reply(Reply::HoldThenServe(gate.clone()));
    let calls: Vec<_> = (0..2)
        .map(|_| {
            let url = mock.review_url();
            thread::spawn(move || {
                request(
                    "POST",
                    &url,
                    &[("authorization", &format!("Bearer {REVIEWER}"))],
                    &review_body("t", Some(&[AUDIENCE])),
                )
                .status
            })
        })
        .collect();
    assert!(gate.wait_for_waiters(2));
    assert!(mock.server().wait_for_in_flight(2));
    assert_eq!(
        mock.calls().len(),
        2,
        "held calls are recorded when answered"
    );
    gate.open();
    for call in calls {
        assert_eq!(call.join().unwrap(), 201);
    }
    assert_eq!(gate.expired(), 0);
    assert_eq!(mock.server().in_flight_peak(), 2);
    assert_eq!(mock.calls_for("t"), 4);
}

#[test]
fn two_clusters_answer_independently() {
    let first = TokenReviewMock::start(REVIEWER);
    let second = TokenReviewMock::start(REVIEWER);
    first.issue("cluster-a-token", workload());
    second.issue("cluster-b-token", workload());
    assert_eq!(
        status(
            &review(&first, "cluster-a-token", Some(&[AUDIENCE])),
            "cluster-a-token"
        )["authenticated"],
        true
    );
    assert_eq!(
        status(
            &review(&second, "cluster-a-token", Some(&[AUDIENCE])),
            "cluster-a-token"
        )
        .get("authenticated"),
        None
    );
    assert_eq!(first.calls().len(), 1);
    assert_eq!(second.calls_for("cluster-a-token"), 1);
    assert_eq!(second.calls_for("cluster-b-token"), 0);
    let third = TokenReviewMock::start(REVIEWER);
    assert_eq!(third.server().contacts(), 0, "no probe of a third cluster");
}

#[test]
fn the_mock_serves_tls_with_the_fixture_leaf() {
    let mock = TokenReviewMock::start_tls(REVIEWER);
    assert!(mock.endpoint().starts_with("https://127.0.0.1:"));
    mock.issue("t", workload());
    assert_eq!(
        status(&review(&mock, "t", Some(&[AUDIENCE])), "t")["authenticated"],
        true
    );
    assert!(
        skyoauth_scenarios::mock_http::tls_server_ca_pem()
            .starts_with("-----BEGIN CERTIFICATE-----")
    );
}

#[test]
fn contact_outside_a_parsed_review_is_only_in_the_server_counts() {
    let mock = TokenReviewMock::start(REVIEWER);
    assert_eq!(mock.server().contacts(), 0, "no contact yet");
    drop(TcpStream::connect(mock.server().address()).unwrap());
    assert_eq!(mock.server().contacts(), 1);
    let mut stream = TcpStream::connect(mock.server().address()).unwrap();
    stream.set_read_timeout(Some(DEADLINE)).unwrap();
    let chunked = format!(
        "POST {TOKEN_REVIEW_PATH} HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {REVIEWER}\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n"
    );
    stream.write_all(chunked.as_bytes()).unwrap();
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    assert!(answer.starts_with(b"HTTP/1.1 501 "));
    assert_eq!(mock.server().contacts(), 2);
    assert!(mock.calls().is_empty(), "calls() sees parsed reviews only");
    let logged = mock.server().requests();
    assert_eq!(logged.len(), 1);
    assert_eq!(
        (logged[0].target.as_str(), logged[0].refused),
        (TOKEN_REVIEW_PATH, Some(501))
    );
}

#[test]
fn spec_audiences_must_be_a_list_of_strings() {
    let mock = TokenReviewMock::start(REVIEWER);
    mock.issue("t", workload().audiences(&[DEFAULT_AUDIENCE]));
    let body = |audiences: Value| {
        serde_json::to_vec(&json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": {"token": "t", "audiences": audiences},
        }))
        .unwrap()
    };
    for bad in [
        json!(DEFAULT_AUDIENCE),
        json!(7),
        json!({"a": DEFAULT_AUDIENCE}),
        json!([DEFAULT_AUDIENCE, 7]),
        json!([null]),
    ] {
        let answer = review_as(&mock, REVIEWER, &body(bad.clone()));
        assert_eq!(answer.status, 400, "{bad}");
        assert_eq!(
            answer.json()["message"],
            "spec.audiences must be a list of strings"
        );
    }
    // Omitted, `null` and empty keep the defaults.
    for (good, logged) in [
        (None, None),
        (Some(json!(null)), None),
        (Some(json!([])), Some(vec![])),
    ] {
        let answer = match good {
            None => review(&mock, "t", None),
            Some(value) => review_as(&mock, REVIEWER, &body(value)),
        };
        assert_eq!(status(&answer, "t")["audiences"], json!([DEFAULT_AUDIENCE]));
        assert_eq!(mock.calls().last().unwrap().audiences, logged);
    }
    let calls = mock.calls();
    assert_eq!(calls.len(), 8);
    assert!(
        calls[..5]
            .iter()
            .all(|c| c.status == 400 && c.audiences.is_none())
    );
    assert!(calls[5..].iter().all(|c| c.authenticated));
}

#[test]
fn calls_keep_their_arrival_order_and_are_listed_once_answered() {
    let mock = TokenReviewMock::start(REVIEWER);
    mock.issue("first", workload());
    mock.issue("second", workload());
    let gate = Gate::closed();
    mock.set_reply(Reply::HoldThenServe(gate.clone()));
    let url = mock.review_url();
    let first = thread::spawn(move || {
        request(
            "POST",
            &url,
            &[("authorization", &format!("Bearer {REVIEWER}"))],
            &review_body("first", Some(&[AUDIENCE])),
        )
        .status
    });
    assert!(gate.wait_for_waiters(1));
    mock.set_reply(Reply::Serve);
    assert_eq!(review(&mock, "second", Some(&[AUDIENCE])).status, 201);
    let tokens = |mock: &TokenReviewMock| -> Vec<String> {
        mock.calls().into_iter().map(|c| c.token.unwrap()).collect()
    };
    assert_eq!(tokens(&mock), ["second"], "the held call is not listed yet");
    gate.open();
    assert_eq!(first.join().unwrap(), 201);
    assert_eq!(
        tokens(&mock),
        ["first", "second"],
        "listed in arrival order"
    );
    assert_eq!(gate.expired(), 0);
}

#[test]
fn a_replaced_reply_is_recorded_as_it_was_sent() {
    let mock = TokenReviewMock::start(REVIEWER);
    let review_answer = |code: u16, authenticated: bool| {
        Response::json(
            code,
            &json!({
                "kind": "TokenReview",
                "apiVersion": "authentication.k8s.io/v1",
                "status": {"authenticated": authenticated, "user": {"username": "x"}},
            }),
        )
    };
    for (reply, expected) in [
        (review_answer(201, true), (201, true)),
        (review_answer(200, true), (200, true)),
        (review_answer(201, false), (201, false)),
        (review_answer(500, true), (500, false)),
        (Response::status(503), (503, false)),
    ] {
        mock.set_reply(Reply::Respond(reply));
        let answer = review(&mock, "never-issued", Some(&[AUDIENCE]));
        let call = mock.calls().pop().unwrap();
        assert_eq!(
            (answer.status, call.status, call.authenticated),
            (expected.0, expected.0, expected.1)
        );
    }
}
