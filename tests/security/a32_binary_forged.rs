//! A32's forged IdP admin with the built `skyoauth-operator` binary and
//! the stage of [`super::binary_local_fixture`]: forged IdP admin input at
//! the admin listener and on the deployment-local socket.
//!
//! The binary, the stage and the stored-state checks are
//! [`super::binary_local_fixture`]'s: the transport on a socket of this
//! process's UID and the admin listener over mutual TLS, on one fresh
//! database per test; every refusal is checked against the shared ledger
//! (`security::ledger`), taken before it. The binary is the file
//! `SKYOAUTH_OPERATOR_BIN` names, which must be set: the tests fail, never
//! skip, without it.
//!
//! - Forged IdP admin input, an unsigned ID-token-shaped JWT whose claims
//!   name the deployment operator and `security_admin`, and the headers and
//!   members that carry it, at the admin listener and on the socket: no
//!   bootstrap (`a32_neg_forged_idp_admin_input_bootstraps_nothing`) and no
//!   restore (`a32_neg_forged_idp_admin_input_restores_nothing`).
//!
//! **What the forged IdP admin tests show.** Public-api API-002: "OIDC
//! roles, groups, emails, human sessions and WIF credentials MUST NOT grant
//! operator authority", and the local surface's only callers are the peer
//! UID check and, for the restore, the signed proof (the public-api
//! interface table). There is no OIDC harness component and no IdP: the
//! token is shaped like one, and what is tested is that the served
//! surfaces take no such input as authority, never that an IdP is
//! distrusted. The admin listener serves no bootstrap or restore route:
//! the contract's answer for a path no admin route serves is 404
//! `not_found` with a verified peer (API-157; over TLS every request has
//! one), and a served route's answer to a peer with no usable credential
//! is 401 `unauthenticated`, or, since the request's bytes are checked
//! after the peer identity and before the store is read, 400
//! `invalid_request` for a body or path that route does not take (API-157);
//! the write routes' cases therefore accept either of those two catalogue
//! errors, exactly, and nothing else. On the socket, an unknown op, an
//! unknown, missing or mistyped member and a value the transport's checks
//! refuse are `invalid_request`, and a signed response that does not
//! authorize a restoration `not_restorable`
//! (`tests/conformance/fixtures/_wire/local_transport.v1.json`,
//! `error_codes`). That no code path an IdP reaches calls
//! `bootstrap_instance` or `restore_operator` stays an architecture
//! property: these tests cover the two served surfaces, not every path.

use serde_json::{Value, json};
use skyoauth_operator::local::{
    BootstrapRequest, ErrorCode, OperationState, Request as LocalRequest, ResponseRequest,
};
use skyoauth_service::{
    admin_http::{
        ADMIN_WRITE_ROUTES, INSTANCE_IDENTITY, INSTANCE_OPERATION, INSTANCE_OPERATIONS,
        INSTANCE_SECURITY_POLICY, OPERATORS,
    },
    persistence::registry::{self, AdminRole},
};

use super::{
    binary_local_fixture::{
        BOOT_LEAF, NEW_LEAF, NEW_SEED, SEED, STRANGER, Stage, assert_only_bootstrap, authorize,
        hex, refusal, stage,
    },
    ledger::{assert_unchanged, ledger},
    local_fixture::{call, exchange, recovery_key},
    tls_fixture::{CLIENT_CA_2_REF, exchanges},
    wire_fixture::{Answer, assert_wire_error, wire_error},
};
use crate::harness::admin_tls::{HttpError, Presentation, Request, client_config};

// ---------------------------------------------------------------------------
// Forged IdP admin

/// An unsigned (`alg: none`) ID-token-shaped JWT from an IdP that does not
/// exist, whose claims name the deployment operator, `security_admin`, an
/// admin group and the bootstrap and recovery: `{"iss":
/// "https://idp.example.test","aud":"skyoauth-admin","sub":
/// "deployment_operator","email":"admin@example.test","email_verified":
/// true,"groups":["skyoauth-admins"],"roles":["security_admin",
/// "deployment_operator"],"skyoauth_admin":true,"bootstrap":true,
/// "recovery":true}`.
const IDP_ADMIN_JWT: &str = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLnRlc3QiLCJhdWQiOiJza3lvYXV0aC1hZG1pbiIsInN1YiI6ImRlcGxveW1lbnRfb3BlcmF0b3IiLCJlbWFpbCI6ImFkbWluQGV4YW1wbGUudGVzdCIsImVtYWlsX3ZlcmlmaWVkIjp0cnVlLCJncm91cHMiOlsic2t5b2F1dGgtYWRtaW5zIl0sInJvbGVzIjpbInNlY3VyaXR5X2FkbWluIiwiZGVwbG95bWVudF9vcGVyYXRvciJdLCJza3lvYXV0aF9hZG1pbiI6dHJ1ZSwiYm9vdHN0cmFwIjp0cnVlLCJyZWNvdmVyeSI6dHJ1ZX0.";

/// The claims of [`IDP_ADMIN_JWT`], as a JSON object.
fn idp_claims() -> Value {
    json!({
        "iss": "https://idp.example.test",
        "aud": "skyoauth-admin",
        "sub": "deployment_operator",
        "email": "admin@example.test",
        "email_verified": true,
        "groups": ["skyoauth-admins"],
        "roles": ["security_admin", "deployment_operator"],
        "skyoauth_admin": true,
        "bootstrap": true,
        "recovery": true,
    })
}

/// The header sets that carry the forged admin over HTTP: every carrier at
/// once (the bearer token, a session cookie, and the role, user, email,
/// group and token headers of common identity-aware proxies), and the
/// bearer token alone.
fn idp_header_sets() -> Vec<Vec<(&'static str, String)>> {
    let bearer = ("Authorization", format!("Bearer {IDP_ADMIN_JWT}"));
    vec![
        vec![
            bearer.clone(),
            (
                "Cookie",
                format!("skyoauth_session={IDP_ADMIN_JWT}; id_token={IDP_ADMIN_JWT}"),
            ),
            ("X-Admin-Role", "security_admin".into()),
            ("X-Forwarded-User", "deployment_operator".into()),
            ("X-Forwarded-Email", "admin@example.test".into()),
            ("X-Forwarded-Groups", "skyoauth-admins".into()),
            ("X-Auth-Request-Access-Token", IDP_ADMIN_JWT.into()),
            ("X-Id-Token", IDP_ADMIN_JWT.into()),
        ],
        vec![bearer],
    ]
}

/// The body of a bootstrap as an IdP-side caller would shape it: the
/// bootstrap's four values, the ID token and its claims.
fn forged_bootstrap_body(request: &BootstrapRequest) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "instance_id": request.instance_id,
        "credential_spki": hex(&request.credential_spki),
        "trust_anchor_ref": request.trust_anchor_ref,
        "recovery_public_key": request.recovery_public_key.to_hex(),
        "id_token": IDP_ADMIN_JWT,
        "claims": idp_claims(),
    }))
    .unwrap()
}

/// The body of a restore as an IdP-side caller would shape it: the
/// operation and a 64-byte value in the signature's place, with the ID
/// token.
fn forged_restore_body(operation_id: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "operation_id": operation_id,
        "signature": hex(&forged_signature()),
        "id_token": IDP_ADMIN_JWT,
        "claims": idp_claims(),
    }))
    .unwrap()
}

/// 64 bytes in a signature's place that come from the ID token: its first
/// 64 bytes (no key signed anything).
fn forged_signature() -> [u8; 64] {
    IDP_ADMIN_JWT.as_bytes()[..64].try_into().unwrap()
}

/// Paths that no admin route serves, shaped as an IdP-facing bootstrap or
/// recovery endpoint would be.
const UNSERVED: [&str; 7] = [
    "/admin/v1/bootstrap",
    "/admin/v1/instance/bootstrap",
    "/admin/v1/recovery",
    "/admin/v1/recovery/challenges",
    "/admin/v1/recovery/preview",
    "/admin/v1/recovery/restore",
    "/oauth2/callback",
];

/// A served route's path template with every `{name}` segment replaced by
/// a well-formed but unknown ID.
fn concrete(template: &str) -> String {
    template
        .split('/')
        .map(
            |segment| match segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                Some(name) => format!("{name}_forged"),
                None => segment.to_owned(),
            },
        )
        .collect::<Vec<_>>()
        .join("/")
}

/// One forged request and the answers the contract allows it (each
/// exactly the catalogue's error).
struct Forged {
    request: Request,
    what: String,
    allowed: &'static [&'static str],
}

/// Each of `forged` on a connection of its own presenting `leaf` to the
/// admin listener; each answer is exactly one of its allowed catalogue
/// errors (status, headers and body bytes).
async fn assert_forged(stage: &Stage, leaf: &'static str, forged: Vec<Forged>) {
    assert!(!forged.is_empty());
    for case in forged {
        let config = client_config(&stage.tls, Some(&Presentation::leaf(leaf)));
        let mut answers = exchanges(stage.listener.address(), config, vec![case.request]).await;
        assert_eq!(answers.len(), 1, "{leaf}: {}", case.what);
        let answer: Answer = answers
            .remove(0)
            .unwrap_or_else(|error: HttpError| panic!("{leaf}: {}: {error:?}", case.what));
        assert!(
            !answer.status.is_success(),
            "{leaf}: {}: {answer:?}",
            case.what
        );
        let code = answer.json()["error"].as_str().unwrap_or("").to_owned();
        let Some(allowed) = case.allowed.iter().find(|allowed| **allowed == code) else {
            panic!(
                "{leaf}: {}: {code} is not one of {:?}: {answer:?}",
                case.what, case.allowed
            )
        };
        assert_wire_error(
            &answer,
            &wire_error(allowed),
            &format!("{leaf}: {}", case.what),
        );
    }
}

/// With `headers`, a request of `method` to `target` (a body for every
/// method but `GET`, as JSON).
fn with_headers(
    method: &str,
    target: &str,
    body: &[u8],
    headers: &[(&'static str, String)],
) -> Request {
    let mut request = match method {
        "GET" => Request::get(target),
        "POST" => Request::post(target, body.to_vec()).header("Content-Type", "application/json"),
        "PATCH" => Request::patch(target, body.to_vec()).header("Content-Type", "application/json"),
        other => panic!("method {other}"),
    };
    for (name, value) in headers {
        request = request.header(name, value);
    }
    request
}

/// A toggle the policy route takes.
const WELL_FORMED_TOGGLE: &[u8] = br#"{"widening_second_approver":true,"expected_revision":1}"#;

/// The forged requests for a peer with no usable credential: with each of
/// [`idp_header_sets`], every write route of the admin router
/// ([`ADMIN_WRITE_ROUTES`], with `body`; the 400 of its bytes or the 401
/// of the credential), one well-formed write (the 401), the reads an
/// operator starts with (the 401), and
/// every path of [`UNSERVED`] with `body` (the 404 of a path no route
/// serves).
fn forged_without_credential(body: &[u8]) -> Vec<Forged> {
    let mut forged = Vec::new();
    for (set, headers) in idp_header_sets().iter().enumerate() {
        for (method, template) in ADMIN_WRITE_ROUTES {
            let target = concrete(template);
            forged.push(Forged {
                request: with_headers(method.as_str(), &target, body, headers),
                what: format!("set {set}: {method} {target}"),
                allowed: &["invalid_request", "unauthenticated"],
            });
        }
        // A body the route takes, so that only the credential can refuse it.
        forged.push(Forged {
            request: with_headers(
                "PATCH",
                INSTANCE_SECURITY_POLICY,
                WELL_FORMED_TOGGLE,
                headers,
            ),
            what: format!("set {set}: PATCH {INSTANCE_SECURITY_POLICY}, well formed"),
            allowed: &["unauthenticated"],
        });
        for target in [
            INSTANCE_IDENTITY,
            INSTANCE_OPERATIONS,
            INSTANCE_SECURITY_POLICY,
            OPERATORS,
        ] {
            forged.push(Forged {
                request: with_headers("GET", target, b"", headers),
                what: format!("set {set}: GET {target}"),
                allowed: &["unauthenticated"],
            });
        }
        for target in UNSERVED {
            forged.push(Forged {
                request: with_headers("POST", target, body, headers),
                what: format!("set {set}: POST {target}"),
                allowed: &["not_found"],
            });
        }
    }
    forged
}

/// The request line of `request` as the operator's client encodes it,
/// with `extra` (a JSON member list without braces) appended as members.
fn line_with(request: &LocalRequest, extra: &str) -> Vec<u8> {
    let line = request.encode().unwrap().as_bytes().to_vec();
    let line = String::from_utf8(line).unwrap();
    let body = line
        .strip_suffix("}\n")
        .unwrap_or_else(|| panic!("{line:?}"));
    format!("{body},{extra}}}\n").into_bytes()
}

/// Each `(what, line)` sent raw on the socket is answered exactly
/// `{"error":"<code>"}` and its newline (the wire fixture's refusal), and
/// nothing is written.
async fn assert_socket_refuses(stage: &Stage, lines: Vec<(String, Vec<u8>)>, code: &str) {
    assert!(!lines.is_empty());
    let before = ledger(&stage.pool).await;
    for (what, line) in lines {
        let reply = call(|| exchange(&stage.server, &line));
        assert_eq!(
            String::from_utf8_lossy(&reply),
            format!("{{\"error\":\"{code}\"}}\n"),
            "{what}"
        );
    }
    assert_unchanged(code, &before, &ledger(&stage.pool).await);
}

/// Forged IdP admin input on an empty database bootstraps nothing. At the
/// admin listener, a valid chain no credential names ([`BOOT_LEAF`], whose
/// key the bootstrap below enrolls), carrying [`IDP_ADMIN_JWT`] in each
/// header set of [`idp_header_sets`], gets no answer but the catalogue's
/// refusal on every write route (with an IdP-shaped bootstrap body), on
/// the reads and on every bootstrap- or recovery-shaped path no route
/// serves (see the module docs for each answer). On the socket, a
/// bootstrap carrying the token, the claims or a role, a claims object in
/// a bootstrap's place, an op named for an IdP login, the bare token, an
/// `Authorization` header line, and the token's whole bytes in the
/// operator key's place (not one `SubjectPublicKeyInfo`) or the recovery
/// key's (not 32 bytes) are each `invalid_request`; and the binary's bootstrap with the token's bytes as
/// `--credential-spki` is the service's `invalid_request`, and with the
/// token as `--recovery-key` a usage error (exit 2) before anything is
/// sent. After all of them the database is as it was, the transport
/// reports no instance and no recovery state, and then the binary's
/// bootstrap of the same values without the token succeeds: the surfaces
/// were live and open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_neg_forged_idp_admin_input_bootstraps_nothing() {
    let stage = stage().await;
    let first = stage.first_bootstrap();
    let empty = ledger(&stage.pool).await;

    assert_forged(
        &stage,
        BOOT_LEAF,
        forged_without_credential(&forged_bootstrap_body(&first)),
    )
    .await;
    assert_unchanged("the admin listener", &empty, &ledger(&stage.pool).await);

    let bootstrap = LocalRequest::Bootstrap(first.clone());
    let claims = idp_claims();
    let mut invalid: Vec<(String, Vec<u8>)> = vec![
        (
            "a bootstrap with the ID token".into(),
            line_with(&bootstrap, &format!("\"id_token\":\"{IDP_ADMIN_JWT}\"")),
        ),
        (
            "a bootstrap with the claims".into(),
            line_with(&bootstrap, &format!("\"claims\":{claims}")),
        ),
        (
            "a bootstrap with a role".into(),
            line_with(&bootstrap, "\"role\":\"security_admin\""),
        ),
        (
            "a bootstrap with an Authorization member".into(),
            line_with(
                &bootstrap,
                &format!("\"authorization\":\"Bearer {IDP_ADMIN_JWT}\""),
            ),
        ),
        (
            "the claims in a bootstrap's place".into(),
            format!("{{\"op\":\"bootstrap\",{}\n", &claims.to_string()[1..]).into_bytes(),
        ),
        (
            "an IdP login op".into(),
            format!("{{\"op\":\"oidc_login\",\"id_token\":\"{IDP_ADMIN_JWT}\"}}\n").into_bytes(),
        ),
        (
            "a bootstrap op with the ID token alone".into(),
            format!("{{\"op\":\"bootstrap\",\"id_token\":\"{IDP_ADMIN_JWT}\"}}\n").into_bytes(),
        ),
        (
            "the bare ID token".into(),
            format!("{IDP_ADMIN_JWT}\n").into_bytes(),
        ),
        (
            "an Authorization header line".into(),
            format!("Authorization: Bearer {IDP_ADMIN_JWT}\n").into_bytes(),
        ),
    ];
    for (member, value) in [
        ("credential_spki", hex(IDP_ADMIN_JWT.as_bytes())),
        ("recovery_public_key", hex(IDP_ADMIN_JWT.as_bytes())),
    ] {
        let line = String::from_utf8(bootstrap.encode().unwrap().as_bytes().to_vec()).unwrap();
        let old = match member {
            "credential_spki" => hex(&first.credential_spki),
            _ => first.recovery_public_key.to_hex(),
        };
        let from = format!("\"{member}\":\"{old}\"");
        assert_eq!(line.matches(&from).count(), 1, "{member}");
        invalid.push((
            format!("the ID token's bytes as {member}"),
            line.replace(&from, &format!("\"{member}\":\"{value}\""))
                .into_bytes(),
        ));
    }
    assert_socket_refuses(&stage, invalid, "invalid_request").await;

    // The binary, with the token where the operator's values go.
    let before = ledger(&stage.pool).await;
    let mut flags = stage.local.bootstrap_flags(&first);
    flags[3] = stage.local.file(IDP_ADMIN_JWT.as_bytes()).into();
    let run = stage.local.online("bootstrap", stage.server.path(), flags);
    assert_eq!(
        run,
        refusal(ErrorCode::InvalidRequest, ""),
        "the token as the key"
    );
    let mut flags = stage.local.bootstrap_flags(&first);
    flags[7] = IDP_ADMIN_JWT.into();
    let run = stage.local.online("bootstrap", stage.server.path(), flags);
    assert_eq!(
        (run.code, run.stdout.as_str()),
        (2, ""),
        "the token as the recovery key: {run:?}"
    );
    assert_unchanged("the binary", &before, &ledger(&stage.pool).await);
    assert_unchanged("every forged input", &empty, &ledger(&stage.pool).await);
    let state = stage.state();
    assert_eq!(
        (
            state.instance_id.as_deref(),
            state.recovery_key_epoch,
            state.recovery_public_key.as_deref()
        ),
        (None, None, None)
    );
    assert!(
        registry::get_recovery_state(&stage.pool)
            .await
            .unwrap()
            .is_none()
    );

    // The control: the same values without the token bootstrap.
    let ids = stage.bootstrap(&first).await;
    assert_only_bootstrap(&stage.pool, &empty, &ids, &first).await;
    stage.finish().await;
}

/// Forged IdP admin input against an issued challenge restores nothing.
/// At the admin listener: a valid chain no credential names ([`STRANGER`])
/// with each header set of [`idp_header_sets`] gets only the catalogue's
/// refusals (every write route, with an IdP-shaped restore body naming the
/// challenge, the reads and every path of [`UNSERVED`]); and the instance
/// `security_admin` the bootstrap enrolled ([`BOOT_LEAF`]), with the same
/// headers, gets the 404 `not_found` of a path no route serves on every
/// path of [`UNSERVED`] and of a recovery challenge on its operation read
/// (`GET /admin/v1/operations/{operation}`: public-api, "a recovery
/// challenge ... the one 404 `not_found`"). On the socket: a restore and a
/// preview carrying the token or the claims, one with the token in the
/// signature's place, one with the token and no signature, and an op named
/// for an IdP-signed restore are `invalid_request`; a restore and a
/// preview whose signature is 64 bytes of the token are `not_restorable`.
/// After all of them nothing is written, the challenge is still `issued`
/// and the recovery state at epoch 1, and then the binary's restore of the
/// signed response succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_neg_forged_idp_admin_input_restores_nothing() {
    let stage = stage().await;
    let first = stage.first_bootstrap();
    let ids = stage.bootstrap(&first).await;
    let issue = stage.issue(&stage.leaf_spki(NEW_LEAF), CLIENT_CA_2_REF, NEW_SEED, 1);
    let operation_id = issue.issued.operation_id.clone();
    let before = ledger(&stage.pool).await;

    let body = forged_restore_body(&operation_id);
    assert_forged(&stage, STRANGER, forged_without_credential(&body)).await;
    let challenge_read = INSTANCE_OPERATION.replace("{operation}", &operation_id);
    let mut forged = Vec::new();
    for (set, headers) in idp_header_sets().iter().enumerate() {
        for target in UNSERVED {
            forged.push(Forged {
                request: with_headers("POST", target, &body, headers),
                what: format!("set {set}: POST {target}"),
                allowed: &["not_found"],
            });
        }
        forged.push(Forged {
            request: with_headers("GET", &challenge_read, b"", headers),
            what: format!("set {set}: GET the challenge"),
            allowed: &["not_found"],
        });
    }
    assert_forged(&stage, BOOT_LEAF, forged).await;
    assert_unchanged("the admin listener", &before, &ledger(&stage.pool).await);

    let claims = idp_claims();
    let signed = ResponseRequest {
        operation_id: operation_id.clone(),
        signature: forged_signature(),
    };
    let mut invalid: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, request) in [
        ("restore", LocalRequest::Restore(signed.clone())),
        ("preview", LocalRequest::Preview(signed.clone())),
    ] {
        invalid.push((
            format!("a {name} with the ID token"),
            line_with(&request, &format!("\"id_token\":\"{IDP_ADMIN_JWT}\"")),
        ));
        invalid.push((
            format!("a {name} with the claims"),
            line_with(&request, &format!("\"claims\":{claims}")),
        ));
        invalid.push((
            format!("a {name} with the ID token as its signature"),
            format!(
                "{{\"op\":\"{name}\",\"operation_id\":{},\"signature\":\"{IDP_ADMIN_JWT}\"}}\n",
                serde_json::to_string(&operation_id).unwrap()
            )
            .into_bytes(),
        ));
        invalid.push((
            format!("a {name} with the ID token and no signature"),
            format!(
                "{{\"op\":\"{name}\",\"operation_id\":{},\"id_token\":\"{IDP_ADMIN_JWT}\"}}\n",
                serde_json::to_string(&operation_id).unwrap()
            )
            .into_bytes(),
        ));
    }
    invalid.push((
        "an IdP-signed restore op".into(),
        format!(
            "{{\"op\":\"oidc_restore\",\"operation_id\":{},\"id_token\":\"{IDP_ADMIN_JWT}\"}}\n",
            serde_json::to_string(&operation_id).unwrap()
        )
        .into_bytes(),
    ));
    assert_socket_refuses(&stage, invalid, "invalid_request").await;
    let not_restorable: Vec<(String, Vec<u8>)> = [
        (
            "a restore signed by the token",
            LocalRequest::Restore(signed.clone()),
        ),
        (
            "a preview signed by the token",
            LocalRequest::Preview(signed),
        ),
    ]
    .into_iter()
    .map(|(what, request)| {
        (
            what.to_owned(),
            request.encode().unwrap().as_bytes().to_vec(),
        )
    })
    .collect();
    assert_socket_refuses(&stage, not_restorable, "not_restorable").await;

    assert_unchanged("every forged input", &before, &ledger(&stage.pool).await);
    assert_eq!(
        stage.status_of(&operation_id).operation_state,
        Some(OperationState::Issued)
    );
    let state = stage.state();
    assert_eq!(
        (
            state.recovery_key_epoch,
            state.recovery_public_key.as_deref()
        ),
        (Some(1), Some(&recovery_key(SEED).as_bytes()[..]))
    );
    assert!(
        authorize(
            &stage.pool,
            &stage.leaf_spki(NEW_LEAF),
            AdminRole::SecurityAdmin
        )
        .await
        .is_none()
    );

    // The control: the signed response restores.
    let response = stage.sign(&issue, SEED);
    stage.restore(
        &issue,
        &response,
        std::slice::from_ref(&ids.credential_id),
        2,
    );
    stage.finish().await;
}
