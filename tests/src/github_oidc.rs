//! The GitHub Actions OIDC mock (harness `GH` of
//! docs/testing/conformance-layout.md §2): an in-process issuer that serves
//! a discovery document and a JWKS on a loopback port, counts every fetch
//! of each, and mints RS256 tokens with GitHub's claim set.
//!
//! One mock is one trust source's issuer, so the per-source fetch counter
//! of A03 ("asserting no verifier call and no discovery/JWKS fetch for any
//! non-selected source") is one [`GithubOidc::fetches`] per source: start a
//! mock per source and assert each one's counts. A request counts when it
//! arrives, before any held reply, whatever its method and whatever the
//! answer; a request to another path counts as `other`, and so does one
//! the server's parser refused (400, 413, 431, 501), whatever its path.
//! Contact that never becomes a request (a bare connect, a failed TLS
//! handshake, plain HTTP sent to a TLS mock) is in no fetch count: a "no
//! fetch" negative of a source that was not selected asserts
//! `server().contacts() == 0` as well as `fetches() == Fetches::default()`.
//!
//! A mock that the service's fetcher reads is started with
//! [`GithubOidcBuilder::tls`] (`mock_http`: mocks facing the service are
//! TLS); plain HTTP is for the self-tests.
//!
//! The issuer a mock advertises (`issuer` in its discovery document, `iss`
//! in its tokens) is independent of where it is served. By default it is
//! GitHub's, [`GITHUB_ISSUER`], so a source enrolled with it is a GitHub
//! source under the rule of the M2 decision record ("Bindings (#588;
//! WP21)"); [`GithubOidcBuilder::enterprise`] adds an enterprise slug to it
//! and to the served paths. The discovery document's `jwks_uri` is the
//! served JWKS URL, and the trust source's `discovery_url` is
//! [`GithubOidc::discovery_url`]. Over TLS ([`GithubOidcBuilder::tls`]) the
//! URLs are `https` and the client trusts `mock_http::tls_server_ca`.
//!
//! The documents and claims are modeled on GitHub's OIDC reference
//! (docs.github.com, "OpenID Connect reference"); they are not captured
//! from a real run, and a test that depends on a member GitHub may send
//! or omit sets it. Two known differences: real tokens' headers carry
//! `x5t` and real JWKS keys carry `x5c` and `x5t`, which the mock leaves
//! out by default (a test adds them with [`GithubOidc::mint_with_header`]
//! and [`GithubOidc::set_jwks_document`]); and the default lifetimes
//! (`nbf` = `iat` − 600 s, `exp` = `iat` + 300 s) follow the reference's
//! example token, which may not be what GitHub issues today.
//!
//! The keys are the committed test-only RSA keys of
//! `_oidc/oidc.test-key.json` (`jws::RsaKey::fixture`): by default
//! [`SIGNING_KEY`] as [`DEFAULT_KID`]; [`ROTATION_KEY`] is the next key of
//! a rotation and [`UNRELATED_KEY`] one the issuer never holds.

use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};

use crate::{
    jws::RsaKey,
    mock_http::{Handler, Logged, MockServer, Reply, Request, Response, tls_server_config},
};

/// GitHub's Actions OIDC issuer.
pub const GITHUB_ISSUER: &str = "https://token.actions.githubusercontent.com";
/// The `kid` of the default signing key.
pub const DEFAULT_KID: &str = "gh-mock-rsa-2048";
/// The fixture name of the default signing key, RSA 2048.
pub const SIGNING_KEY: &str = "signing";
/// The fixture name of the key a rotation moves to, RSA 3072.
pub const ROTATION_KEY: &str = "rotation";
/// The fixture name of a key the issuer never holds, RSA 2048.
pub const UNRELATED_KEY: &str = "unrelated";
/// The served discovery path, after the enterprise slug if any.
pub const DISCOVERY_PATH: &str = "/.well-known/openid-configuration";
/// The served JWKS path, after the enterprise slug if any (GitHub's).
pub const JWKS_PATH: &str = "/.well-known/jwks";

/// Fetches counted by one mock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fetches {
    pub discovery: u64,
    pub jwks: u64,
    /// Requests to any other path, and requests the parser refused.
    pub other: u64,
}

impl Fetches {
    pub fn total(&self) -> u64 {
        self.discovery + self.jwks + self.other
    }
}

/// How to start a [`GithubOidc`].
#[derive(Debug)]
pub struct GithubOidcBuilder {
    issuer: String,
    slug: Option<String>,
    tls: bool,
    keys: Vec<RsaKey>,
}

impl Default for GithubOidcBuilder {
    fn default() -> Self {
        Self {
            issuer: GITHUB_ISSUER.to_owned(),
            slug: None,
            tls: false,
            keys: Vec::new(),
        }
    }
}

impl GithubOidcBuilder {
    /// Advertises `issuer` instead of [`GITHUB_ISSUER`] (no slug added).
    pub fn issuer(mut self, issuer: &str) -> Self {
        issuer.clone_into(&mut self.issuer);
        self
    }

    /// An enterprise slug: issuer `<issuer>/<slug>`, served paths
    /// `/<slug>/.well-known/...` (GitHub's issuer for an enterprise with a
    /// customized issuer).
    pub fn enterprise(mut self, slug: &str) -> Self {
        assert!(
            !slug.is_empty() && !slug.contains(['/', '?', '#']),
            "a slug is one path segment"
        );
        self.slug = Some(slug.to_owned());
        self
    }

    /// Serves over TLS with the fixture leaf `server_localhost`.
    pub fn tls(mut self) -> Self {
        self.tls = true;
        self
    }

    /// Publishes `key`; the first key added signs. Without any, the
    /// default key ([`DEFAULT_KID`], [`SIGNING_KEY`]). Its `kid` must
    /// be new.
    pub fn key(mut self, key: RsaKey) -> Self {
        assert_new_kid(&self.keys, &key);
        self.keys.push(key);
        self
    }

    pub fn start(self) -> GithubOidc {
        let prefix = self
            .slug
            .as_ref()
            .map(|s| format!("/{s}"))
            .unwrap_or_default();
        let issuer = format!("{}{prefix}", self.issuer);
        let keys = if self.keys.is_empty() {
            vec![RsaKey::fixture(DEFAULT_KID, SIGNING_KEY)]
        } else {
            self.keys
        };
        let signing = keys[0].kid().to_owned();
        let state = Arc::new(State {
            config: Mutex::new(Config {
                prefix,
                issuer,
                served: String::new(),
                published: keys.iter().map(|k| k.kid().to_owned()).collect(),
                keys,
                signing,
                discovery_reply: Reply::Serve,
                jwks_reply: Reply::Serve,
                discovery_document: None,
                jwks_document: None,
            }),
            fetches: Mutex::new(Fetches::default()),
            jti: Mutex::new(0),
        });
        let handler = Arc::new(Endpoint(state.clone()));
        let server = if self.tls {
            MockServer::start_tls(handler, tls_server_config())
        } else {
            MockServer::start(handler)
        };
        state.config.lock().unwrap().served = server.base_url();
        GithubOidc { server, state }
    }
}

/// Keys are looked up by `kid`, so a second key of one `kid` would never be
/// published or used.
fn assert_new_kid(keys: &[RsaKey], key: &RsaKey) {
    assert!(
        keys.iter().all(|k| k.kid() != key.kid()),
        "the mock already has a key {}",
        key.kid()
    );
}

struct Config {
    /// `""` or `/<slug>`.
    prefix: String,
    issuer: String,
    /// The server's base URL.
    served: String,
    /// Every key the mock can sign with, published or not.
    keys: Vec<RsaKey>,
    /// The `kid`s in the generated JWKS, in order.
    published: Vec<String>,
    signing: String,
    discovery_reply: Reply,
    jwks_reply: Reply,
    discovery_document: Option<Value>,
    jwks_document: Option<Value>,
}

impl Config {
    fn jwks_uri(&self) -> String {
        format!("{}{}{JWKS_PATH}", self.served, self.prefix)
    }

    fn key(&self, kid: &str) -> &RsaKey {
        self.keys
            .iter()
            .find(|k| k.kid() == kid)
            .unwrap_or_else(|| panic!("the mock has no key {kid}"))
    }

    fn discovery_document(&self) -> Value {
        self.discovery_document.clone().unwrap_or_else(|| {
            json!({
                "issuer": self.issuer,
                "jwks_uri": self.jwks_uri(),
                "subject_types_supported": ["public", "pairwise"],
                "response_types_supported": ["id_token"],
                "claims_supported": [
                    "sub", "aud", "exp", "iat", "iss", "jti", "nbf", "ref", "sha",
                    "repository", "repository_id", "repository_owner",
                    "repository_owner_id", "enterprise", "enterprise_id", "run_id",
                    "run_number", "run_attempt", "actor", "actor_id", "workflow",
                    "workflow_ref", "workflow_sha", "head_ref", "base_ref",
                    "event_name", "ref_type", "ref_protected", "environment",
                    "job_workflow_ref", "job_workflow_sha", "repository_visibility",
                    "runner_environment"
                ],
                "id_token_signing_alg_values_supported": ["RS256"],
                "scopes_supported": ["openid"]
            })
        })
    }

    fn jwks_document(&self) -> Value {
        self.jwks_document.clone().unwrap_or_else(|| {
            let keys: Vec<Value> = self
                .published
                .iter()
                .map(|kid| self.key(kid).public_jwk())
                .collect();
            json!({ "keys": keys })
        })
    }
}

struct State {
    config: Mutex<Config>,
    fetches: Mutex<Fetches>,
    jti: Mutex<u64>,
}

struct Endpoint(Arc<State>);

impl Handler for Endpoint {
    fn handle(&self, request: &Request) -> Response {
        let (discovery, jwks) = {
            let config = self.0.config.lock().unwrap();
            (
                format!("{}{DISCOVERY_PATH}", config.prefix),
                format!("{}{JWKS_PATH}", config.prefix),
            )
        };
        let path = request.path();
        let is_discovery = path == discovery;
        let is_jwks = path == jwks;
        {
            let mut fetches = self.0.fetches.lock().unwrap();
            match (is_discovery, is_jwks) {
                (true, _) => fetches.discovery += 1,
                (_, true) => fetches.jwks += 1,
                _ => fetches.other += 1,
            }
        }
        if !is_discovery && !is_jwks {
            return Response::status(404);
        }
        let reply = {
            let config = self.0.config.lock().unwrap();
            if is_discovery {
                config.discovery_reply.clone()
            } else {
                config.jwks_reply.clone()
            }
        };
        if let Some(response) = reply.resolve() {
            return response;
        }
        if request.method != "GET" {
            return Response::status(405).with_header("allow", "GET");
        }
        let config = self.0.config.lock().unwrap();
        let document = if is_discovery {
            config.discovery_document()
        } else {
            config.jwks_document()
        };
        Response::json(200, &document)
    }
}

/// A running GitHub OIDC mock; dropping it stops its server.
pub struct GithubOidc {
    server: MockServer,
    state: Arc<State>,
}

impl GithubOidc {
    pub fn builder() -> GithubOidcBuilder {
        GithubOidcBuilder::default()
    }

    /// Plain HTTP, issuer [`GITHUB_ISSUER`], the default key.
    pub fn start() -> Self {
        Self::builder().start()
    }

    fn config(&self) -> std::sync::MutexGuard<'_, Config> {
        self.state.config.lock().unwrap()
    }

    /// The advertised issuer: `iss` of the tokens.
    pub fn issuer(&self) -> String {
        self.config().issuer.clone()
    }

    /// The served discovery URL: the trust source's `discovery_url`.
    pub fn discovery_url(&self) -> String {
        let config = self.config();
        format!("{}{}{DISCOVERY_PATH}", config.served, config.prefix)
    }

    /// The served JWKS URL: `jwks_uri` of the generated discovery document.
    pub fn jwks_uri(&self) -> String {
        self.config().jwks_uri()
    }

    pub fn server(&self) -> &MockServer {
        &self.server
    }

    /// The fetches counted so far, the parser's refusals in `other`.
    pub fn fetches(&self) -> Fetches {
        let mut fetches = *self.state.fetches.lock().unwrap();
        fetches.other += self.server.refusals();
        fetches
    }

    /// Every request so far, in arrival order.
    pub fn requests(&self) -> Vec<Logged> {
        self.server.requests()
    }

    /// What the discovery endpoint does from now on.
    pub fn set_discovery_reply(&self, reply: Reply) {
        self.config().discovery_reply = reply;
    }

    /// What the JWKS endpoint does from now on.
    pub fn set_jwks_reply(&self, reply: Reply) {
        self.config().jwks_reply = reply;
    }

    /// Serves `document` as the discovery document; `None` restores the
    /// generated one.
    pub fn set_discovery_document(&self, document: Option<Value>) {
        self.config().discovery_document = document;
    }

    /// Serves `document` as the JWKS; `None` restores the generated one.
    pub fn set_jwks_document(&self, document: Option<Value>) {
        self.config().jwks_document = document;
    }

    /// The discovery document served now (unless a reply replaces it).
    pub fn discovery_document(&self) -> Value {
        self.config().discovery_document()
    }

    /// The JWKS served now (unless a reply replaces it).
    pub fn jwks_document(&self) -> Value {
        self.config().jwks_document()
    }

    /// Adds `key`, published (appended to the JWKS) or not; its `kid` must
    /// be new.
    pub fn add_key(&self, key: RsaKey, published: bool) {
        let mut config = self.config();
        assert_new_kid(&config.keys, &key);
        if published {
            config.published.push(key.kid().to_owned());
        }
        config.keys.push(key);
    }

    /// Publishes the known key `kid` (appended to the JWKS) if it is not.
    pub fn publish(&self, kid: &str) {
        let mut config = self.config();
        config.key(kid);
        if !config.published.iter().any(|k| k == kid) {
            config.published.push(kid.to_owned());
        }
    }

    /// Removes `kid` from the JWKS; the mock can still sign with it.
    pub fn unpublish(&self, kid: &str) {
        self.config().published.retain(|k| k != kid);
    }

    /// Signs with the known key `kid` from now on.
    pub fn set_signing_key(&self, kid: &str) {
        let mut config = self.config();
        config.key(kid);
        kid.clone_into(&mut config.signing);
    }

    pub fn signing_kid(&self) -> String {
        self.config().signing.clone()
    }

    /// The known key `kid`.
    pub fn key(&self, kid: &str) -> RsaKey {
        self.config().key(kid).clone()
    }

    /// The next `jti` of this mock: `gh-mock-jti-1`, `-2`, ... in order, so
    /// a run's tokens are the same in every run.
    pub fn next_jti(&self) -> String {
        let mut jti = self.state.jti.lock().unwrap();
        *jti += 1;
        format!("gh-mock-jti-{jti}")
    }

    /// The claims of a `push` to `main` at `iat`, with this mock's issuer
    /// and next `jti` ([`GithubClaims::push`]).
    pub fn push_claims(&self, iat: i64) -> GithubClaims {
        GithubClaims::push(&self.issuer(), iat, &self.next_jti())
    }

    /// The claims of a `pull_request` run at `iat`, with this mock's issuer
    /// and next `jti` ([`GithubClaims::pull_request`]).
    pub fn pull_request_claims(&self, iat: i64) -> GithubClaims {
        GithubClaims::pull_request(&self.issuer(), iat, &self.next_jti())
    }

    /// `claims` signed by the signing key, with its default header.
    pub fn mint(&self, claims: &GithubClaims) -> String {
        let key = self.key(&self.signing_kid());
        key.compact(&key.default_header(), &claims.to_value())
    }

    /// `claims` signed by the signing key under `header` as given.
    pub fn mint_with_header(&self, header: &Value, claims: &Value) -> String {
        self.key(&self.signing_kid()).compact(header, claims)
    }
}

/// A GitHub Actions token's claims, in a map a test edits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GithubClaims(Map<String, Value>);

/// The repository of the default claims: the values of the A02 M1a claim
/// maps (`security::a02`, `PUSH_CLAIMS` and `UNNAMED_CLAIMS`), so a
/// verified mock token yields what those maps hand-wrote.
pub const REPOSITORY: &str = "example/release";
pub const WORKFLOW_REF: &str = "example/release/.github/workflows/deploy.yml@refs/heads/main";

impl GithubClaims {
    /// A `push` to `refs/heads/main` of [`REPOSITORY`] in environment
    /// `production`, by an ordinary job, with `job_workflow_ref` equal to
    /// `workflow_ref`. **Unverified:** whether a real token of an ordinary
    /// job carries `job_workflow_ref`, and byte-equal to `workflow_ref`, is
    /// to be checked on real `push` and `pull_request` tokens before WP4
    /// (M2 decision record, "Bindings (#588; WP21)"); a test that depends on
    /// either sets or removes the claim itself. `aud` is GitHub's default
    /// for the owner; a test sets the audience its source expects.
    pub fn push(issuer: &str, iat: i64, jti: &str) -> Self {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let claims = json!({
            "iss": issuer,
            "aud": "https://github.com/example",
            "sub": "repo:example/release:environment:production",
            "jti": jti,
            "iat": iat,
            "nbf": iat - 600,
            "exp": iat + 300,
            "actor": "octocat",
            "actor_id": "583231",
            "base_ref": "",
            "environment": "production",
            "event_name": "push",
            "head_ref": "",
            "job_workflow_ref": WORKFLOW_REF,
            "job_workflow_sha": sha,
            "ref": "refs/heads/main",
            "ref_protected": "true",
            "ref_type": "branch",
            "repository": REPOSITORY,
            "repository_id": "987654",
            "repository_owner": "example",
            "repository_owner_id": "123456",
            "repository_visibility": "private",
            "run_attempt": "1",
            "run_id": "4711",
            "run_number": "17",
            "runner_environment": "github-hosted",
            "sha": sha,
            "workflow": "deploy",
            "workflow_ref": WORKFLOW_REF,
            "workflow_sha": sha,
        });
        Self(claims.as_object().unwrap().clone())
    }

    /// A `pull_request` run for PR 12 from branch `feature` into `main`:
    /// the push claims with the members that differ together on such a
    /// token (`event_name`, `ref`, `head_ref`, `base_ref`, `sub` with no
    /// environment, `workflow_ref` at the merge ref, no `environment`,
    /// unprotected ref).
    pub fn pull_request(issuer: &str, iat: i64, jti: &str) -> Self {
        let merge_ref = "example/release/.github/workflows/deploy.yml@refs/pull/12/merge";
        Self::push(issuer, iat, jti)
            .set("event_name", "pull_request")
            .set("ref", "refs/pull/12/merge")
            .set("head_ref", "feature")
            .set("base_ref", "main")
            .set("sub", "repo:example/release:pull_request")
            .set("ref_protected", "false")
            .set("workflow_ref", merge_ref)
            .set("job_workflow_ref", merge_ref)
            .remove("environment")
    }

    /// Sets claim `name` to `value` (any JSON value).
    pub fn set(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.0.insert(name.to_owned(), value.into());
        self
    }

    /// Removes claim `name`.
    pub fn remove(mut self, name: &str) -> Self {
        self.0.remove(name);
        self
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(name)
    }

    pub fn to_value(&self) -> Value {
        Value::Object(self.0.clone())
    }
}
