//! The Kubernetes TokenReview mock (harness `TRm` of
//! docs/testing/conformance-layout.md §2): an in-process API server that
//! answers `POST /apis/authentication.k8s.io/v1/tokenreviews` on a loopback
//! port, from tokens the test issues and revokes, and records every call.
//!
//! One mock is one cluster's API server. Two clusters, including two that
//! share an issuer string (A28), are two mocks: a TokenReview answer names
//! no issuer, so nothing in one mock depends on the other. A renewal or a
//! projected-token swap (A54) is [`TokenReviewMock::issue`] of the new
//! token and, when the old one should stop working (a deleted Pod or
//! service account, A07), [`TokenReviewMock::revoke`].
//!
//! The answer follows the `authentication.k8s.io/v1` API
//! (kubernetes.io, "TokenReview"); its exact bytes are the mock's:
//! - the reviewer must present `Authorization: Bearer <reviewer token>`,
//!   else 401 with a `Status` body and no review;
//! - a review is answered 201 with the request's `spec` (token included, as
//!   the API server does) and a `status`;
//! - `spec.audiences` must be absent, `null` or a list of strings (else
//!   400); the audiences checked are that list, or the API server's
//!   default audiences when it is absent, `null` or empty; a known token is
//!   authenticated when its audiences meet them, and `status.audiences` is
//!   that intersection in the requested order;
//! - otherwise `status` is `{"user": {}, "error": ...}` with no
//!   `authenticated` member, as the API server omits a false one;
//! - an authenticated user is `system:serviceaccount:<ns>:<name>` with the
//!   account's UID, its three groups and, for a bound token, the `extra`
//!   members `authentication.kubernetes.io/pod-name`, `pod-uid`,
//!   `node-name`, `node-uid` and `credential-id` it was issued with.
//!
//! Like the GitHub mock it serves plain HTTP or TLS with the fixture leaf
//! `server_localhost` ([`TokenReviewMock::start_tls`]); the source's CA
//! bundle is then `mock_http::tls_server_ca_pem`. A mock the service's
//! TokenReview client calls is started with TLS: the source's endpoint is a
//! fixed HTTPS API endpoint (design §5.4); plain HTTP is for the
//! self-tests.
//!
//! [`TokenReviewMock::calls`] records only requests to
//! [`TOKEN_REVIEW_PATH`] that the server parsed: a request to another path
//! (404) and one the parser refused are in `server().requests()` only, and
//! contact that never became a request (a bare connect, a failed TLS
//! handshake) only in the server's connection count. A "no probe" negative
//! of a cluster that was not selected (A28) asserts `server().contacts() ==
//! 0`, which first waits until every connection already made is counted.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use serde_json::{Map, Value, json};

use crate::mock_http::{Handler, MockServer, Reply, Request, Response, tls_server_config};

/// The path a TokenReview is created at.
pub const TOKEN_REVIEW_PATH: &str = "/apis/authentication.k8s.io/v1/tokenreviews";
/// The API server's default audience, used when a review names none.
pub const DEFAULT_AUDIENCE: &str = "https://kubernetes.default.svc.cluster.local";

/// A service account token the mock authenticates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceAccountToken {
    pub namespace: String,
    pub name: String,
    pub uid: String,
    /// The token's audiences.
    pub audiences: Vec<String>,
    /// The bound Pod: (name, UID).
    pub pod: Option<(String, String)>,
    /// The bound Pod's node: (name, UID).
    pub node: Option<(String, String)>,
    /// `extra["authentication.kubernetes.io/credential-id"]`, e.g.
    /// `JTI=<jti>`.
    pub credential_id: Option<String>,
}

impl ServiceAccountToken {
    /// A token of service account `namespace/name` with UID `uid` for
    /// `audience`, bound to no Pod.
    pub fn new(namespace: &str, name: &str, uid: &str, audience: &str) -> Self {
        Self {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
            uid: uid.to_owned(),
            audiences: vec![audience.to_owned()],
            pod: None,
            node: None,
            credential_id: None,
        }
    }

    pub fn audiences(mut self, audiences: &[&str]) -> Self {
        self.audiences = audiences.iter().map(|a| (*a).to_owned()).collect();
        self
    }

    pub fn pod(mut self, name: &str, uid: &str) -> Self {
        self.pod = Some((name.to_owned(), uid.to_owned()));
        self
    }

    pub fn node(mut self, name: &str, uid: &str) -> Self {
        self.node = Some((name.to_owned(), uid.to_owned()));
        self
    }

    pub fn credential_id(mut self, id: &str) -> Self {
        self.credential_id = Some(id.to_owned());
        self
    }

    /// `system:serviceaccount:<namespace>:<name>`.
    pub fn username(&self) -> String {
        format!("system:serviceaccount:{}:{}", self.namespace, self.name)
    }

    /// The `status.user` of an authenticated review.
    pub fn user(&self) -> Value {
        let mut extra = Map::new();
        let mut add = |member: &str, value: &str| {
            extra.insert(
                format!("authentication.kubernetes.io/{member}"),
                json!([value]),
            );
        };
        if let Some(id) = &self.credential_id {
            add("credential-id", id);
        }
        if let Some((name, uid)) = &self.node {
            add("node-name", name);
            add("node-uid", uid);
        }
        if let Some((name, uid)) = &self.pod {
            add("pod-name", name);
            add("pod-uid", uid);
        }
        let mut user = json!({
            "username": self.username(),
            "uid": self.uid,
            "groups": [
                "system:serviceaccounts",
                format!("system:serviceaccounts:{}", self.namespace),
                "system:authenticated"
            ],
        });
        if !extra.is_empty() {
            user["extra"] = Value::Object(extra);
        }
        user
    }
}

/// One call the mock received at [`TOKEN_REVIEW_PATH`]. Its place in
/// [`TokenReviewMock::calls`] is taken when it arrives, and it is listed
/// once answered (a held call is in `server().in_flight()` until then).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewCall {
    pub method: String,
    /// The bearer token the reviewer presented, if any.
    pub reviewer: Option<String>,
    /// `spec.token`, when the body held one.
    pub token: Option<String>,
    /// `spec.audiences`, when the body held a list of strings there (an
    /// empty list included); `None` when it was absent, `null` or not such
    /// a list (the call is then answered 400).
    pub audiences: Option<Vec<String>>,
    /// The answer's status.
    pub status: u16,
    /// Whether the answer as sent authenticated the token: a 2xx
    /// `TokenReview` whose `status.authenticated` is `true`, whether the
    /// mock built it or a replaced reply ([`TokenReviewMock::set_reply`])
    /// gave it.
    pub authenticated: bool,
}

struct Config {
    reviewer: String,
    default_audiences: Vec<String>,
    tokens: BTreeMap<String, ServiceAccountToken>,
    reply: Reply,
}

struct State {
    config: Mutex<Config>,
    /// In arrival order; `None` while a call is unanswered.
    calls: Mutex<Vec<Option<ReviewCall>>>,
}

/// A running TokenReview mock; dropping it stops its server.
pub struct TokenReviewMock {
    server: MockServer,
    state: Arc<State>,
}

impl TokenReviewMock {
    /// Plain HTTP; the reviewer authenticates with `reviewer_token`.
    pub fn start(reviewer_token: &str) -> Self {
        Self::spawn(reviewer_token, false)
    }

    /// TLS with the fixture leaf `server_localhost`.
    pub fn start_tls(reviewer_token: &str) -> Self {
        Self::spawn(reviewer_token, true)
    }

    fn spawn(reviewer_token: &str, tls: bool) -> Self {
        let state = Arc::new(State {
            config: Mutex::new(Config {
                reviewer: reviewer_token.to_owned(),
                default_audiences: vec![DEFAULT_AUDIENCE.to_owned()],
                tokens: BTreeMap::new(),
                reply: Reply::Serve,
            }),
            calls: Mutex::new(Vec::new()),
        });
        let handler = Arc::new(Endpoint(state.clone()));
        let server = if tls {
            MockServer::start_tls(handler, tls_server_config())
        } else {
            MockServer::start(handler)
        };
        Self { server, state }
    }

    /// The API server URL, `<scheme>://127.0.0.1:<port>/` with its
    /// trailing slash: the source's `token_review_endpoint` base. The full
    /// review URL is [`TokenReviewMock::review_url`].
    pub fn endpoint(&self) -> String {
        format!("{}/", self.server.base_url())
    }

    /// The full TokenReview URL.
    pub fn review_url(&self) -> String {
        format!("{}{TOKEN_REVIEW_PATH}", self.server.base_url())
    }

    pub fn server(&self) -> &MockServer {
        &self.server
    }

    fn config(&self) -> std::sync::MutexGuard<'_, Config> {
        self.state.config.lock().unwrap()
    }

    /// Authenticates `token` as `account` from now on.
    pub fn issue(&self, token: &str, account: ServiceAccountToken) {
        self.config().tokens.insert(token.to_owned(), account);
    }

    /// Stops authenticating `token` (a deleted Pod or service account, a
    /// token rotated away).
    pub fn revoke(&self, token: &str) {
        self.config().tokens.remove(token);
    }

    /// Accepts `reviewer_token` from the reviewer from now on, and no other.
    pub fn set_reviewer_token(&self, reviewer_token: &str) {
        reviewer_token.clone_into(&mut self.config().reviewer);
    }

    /// The audiences checked when a review names none.
    pub fn set_default_audiences(&self, audiences: &[&str]) {
        self.config().default_audiences = audiences.iter().map(|a| (*a).to_owned()).collect();
    }

    /// What the endpoint does with an authorized request from now on.
    pub fn set_reply(&self, reply: Reply) {
        self.config().reply = reply;
    }

    /// Every answered call so far, in arrival order (a call that is still
    /// held is left out until it is answered, in its place).
    pub fn calls(&self) -> Vec<ReviewCall> {
        self.state
            .calls
            .lock()
            .unwrap()
            .iter()
            .flatten()
            .cloned()
            .collect()
    }

    /// How many calls reviewed `token`.
    pub fn calls_for(&self, token: &str) -> usize {
        self.calls()
            .iter()
            .filter(|c| c.token.as_deref() == Some(token))
            .count()
    }
}

struct Endpoint(Arc<State>);

impl Handler for Endpoint {
    fn handle(&self, request: &Request) -> Response {
        if request.path() != TOKEN_REVIEW_PATH {
            return status_body(
                404,
                "NotFound",
                "the server could not find the requested resource",
            );
        }
        let place = {
            let mut calls = self.0.calls.lock().unwrap();
            calls.push(None);
            calls.len() - 1
        };
        let reviewer = request
            .header("authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::to_owned);
        let body: Option<Value> = serde_json::from_slice(&request.body).ok();
        let spec = body.as_ref().map(|b| &b["spec"]);
        let audiences = spec.map_or(Ok(None), audiences);
        let response = self.answer(request, reviewer.as_deref(), body.as_ref(), &audiences);
        let call = ReviewCall {
            method: request.method.clone(),
            reviewer,
            token: spec.and_then(|s| s["token"].as_str()).map(str::to_owned),
            audiences: audiences.ok().flatten(),
            status: response.status,
            authenticated: authenticates(&response),
        };
        self.0.calls.lock().unwrap()[place] = Some(call);
        response
    }
}

/// `spec.audiences`: `Ok(None)` when absent or `null`, the list when it is
/// an array of strings, `Err` otherwise (a scalar, an object, an array
/// with a member that is not a string).
fn audiences(spec: &Value) -> Result<Option<Vec<String>>, ()> {
    match &spec["audiences"] {
        Value::Null => Ok(None),
        Value::Array(list) => list
            .iter()
            .map(|v| v.as_str().map(str::to_owned).ok_or(()))
            .collect::<Result<_, _>>()
            .map(Some),
        _ => Err(()),
    }
}

/// Whether `response` authenticates its token: a 2xx `TokenReview` body
/// with `status.authenticated` `true`.
fn authenticates(response: &Response) -> bool {
    (200..300).contains(&response.status)
        && serde_json::from_slice::<Value>(&response.body).is_ok_and(|review| {
            review["kind"] == "TokenReview" && review["status"]["authenticated"] == true
        })
}

impl Endpoint {
    fn answer(
        &self,
        request: &Request,
        reviewer: Option<&str>,
        body: Option<&Value>,
        audiences: &Result<Option<Vec<String>>, ()>,
    ) -> Response {
        let reply = {
            let config = self.0.config.lock().unwrap();
            if reviewer != Some(config.reviewer.as_str()) {
                return status_body(401, "Unauthorized", "Unauthorized");
            }
            config.reply.clone()
        };
        if let Some(response) = reply.resolve() {
            return response;
        }
        if request.method != "POST" {
            return status_body(
                405,
                "MethodNotAllowed",
                "the server does not allow this method",
            );
        }
        let Some(body) = body.filter(|b| {
            b["apiVersion"] == "authentication.k8s.io/v1" && b["kind"] == "TokenReview"
        }) else {
            return status_body(
                400,
                "BadRequest",
                "the body is not an authentication.k8s.io/v1 TokenReview",
            );
        };
        let spec = &body["spec"];
        let Some(token) = spec["token"].as_str().filter(|t| !t.is_empty()) else {
            return status_body(400, "BadRequest", "spec.token is required");
        };
        let Ok(audiences) = audiences else {
            return status_body(
                400,
                "BadRequest",
                "spec.audiences must be a list of strings",
            );
        };
        let config = self.0.config.lock().unwrap();
        let requested: Vec<String> = match audiences {
            Some(list) if !list.is_empty() => list.clone(),
            _ => config.default_audiences.clone(),
        };
        let status = match config.tokens.get(token) {
            None => json!({"user": {}, "error": "invalid bearer token"}),
            Some(account) => {
                let met: Vec<&String> = requested
                    .iter()
                    .filter(|a| account.audiences.contains(a))
                    .collect();
                if met.is_empty() {
                    json!({
                        "user": {},
                        "error": format!(
                            "token audiences {:?} is invalid for the target audiences {:?}",
                            account.audiences, requested
                        ),
                    })
                } else {
                    json!({"authenticated": true, "user": account.user(), "audiences": met})
                }
            }
        };
        let review = json!({
            "kind": "TokenReview",
            "apiVersion": "authentication.k8s.io/v1",
            "metadata": {"creationTimestamp": null},
            "spec": spec,
            "status": status,
        });
        Response::json(201, &review)
    }
}

/// A Kubernetes `Status` failure body.
fn status_body(code: u16, reason: &str, message: &str) -> Response {
    Response::json(
        code,
        &json!({
            "kind": "Status",
            "apiVersion": "v1",
            "metadata": {},
            "status": "Failure",
            "message": message,
            "reason": reason,
            "code": code,
        }),
    )
}
