//! A22, the wire half of the operator scope: the admin read router of
//! slice S4 (`skyoauth_service::admin_http::admin_router`) never takes a
//! claim, a token, a session or a header as operator authority; only the
//! verified peer identity, matched to a registered, usable credential with
//! the needed role, reads (tasks §8; T13.1, T13.6; D5 of tasks §13).
//!
//! **A22 partial: these tests are no claim, and A22's M1a stage stays
//! `planned`, with no stamp.** They are registered on that planned stage,
//! beside the registry-slice tests of [`super::a22`], so they are no
//! evidence for it: the reporter lists their results as not counted.
//!
//! **What they prove, and what they do not.** They drive the router with
//! `tower::ServiceExt::oneshot` through
//! `admin_http::test_support::with_admin_peer`, the tests' fake acceptor,
//! which hands the router an *already-verified* peer identity, taken as
//! given. So they prove that the four read endpoints decide on that typed
//! peer identity and the registry alone, and never on an
//! `Authorization` bearer token, a session cookie, a forwarded client
//! certificate header or an email-, user- or role-shaped header. They do
//! *not* prove that the mTLS leg works: no TLS handshake runs, no client
//! certificate chain is verified against the deployment trust anchor (the
//! credential's `trust_anchor_ref`), and no presented key is canonicalized
//! into `public_identity` by the server. Those legs stay open, with slices
//! S6 (the handshake and the chain against the trust anchor), S7 (the
//! listener that serves the admin router, and the canonicalization of the
//! presented key) and S5 (enrolment and the credential state, as the
//! lead's working split); the admin router is served nowhere until the
//! in-process rustls listener of S7 serves it (D5; S6 is the handshake and
//! chain library), and nothing here serves it. The
//! operator client of the OP harness component, `skyoauth-operator`
//! (T13.10), does not exist either. The fixture's keys are canonical
//! identities (`spki-sha256:<hex>`) that [`key`] computes from real Ed25519
//! `SubjectPublicKeyInfo`s with the service's own
//! `identity::canonical_public_identity`, the form the acceptor will hand
//! over, but no request presents a key.
//!
//! The router is the S4 read router: four `GET`s,
//! `/admin/v1/operations`, `/admin/v1/operations/{operation}`,
//! `/admin/v1/tenants/{tenant}/operations` and
//! `/admin/v1/tenants/{tenant}/operations/{operation}` (`ADMIN_ROUTES`).
//! Every route is driven with an existing target and, for the single reads,
//! a missing one, so a refusal is shown to come before any target is read.
//! The operator routes of S5d are driven too: the six write routes
//! (`POST /admin/v1/operators`, `PATCH /admin/v1/operators/{admin}`,
//! `POST` and `PATCH` of an operator's credentials, `POST` and `PATCH` of
//! `/admin/v1/operator-roles`; [`operator_writes`]) and the three operator
//! lists (`OPERATOR_READ_ROUTES`; [`operator_lists`]), all an instance
//! `security_admin`'s, on targets that [`seed_targets`] adds in those tests
//! only, each write well-formed and one the admin's applies. The keyset
//! versions read (`GET /admin/v1/tenants/{tenant}/keysets/{keyset}/versions`,
//! `KEYSET_READ_ROUTES`, a tenant's `trust_admin`'s) is driven on the
//! keysets that `a49_wire::seed_keysets` adds in those tests only: `ten_a`'s
//! `ks_a1` and a missing keyset. So are the two S4-2 trust source routes, a
//! tenant `trust_admin`'s (the create, and the update with the full replace
//! and with the short disable of public-api API-157's exception;
//! [`source_writes`]), on `ten_a`'s sources that [`seed_sources`] adds in
//! those tests only, each write well-formed and one `ten_a`'s `trust_admin`
//! applies. The two trust source reads (`GET` of both source paths,
//! `SOURCE_READ_ROUTES`, a tenant `trust_admin`'s; [`source_reads`]) are
//! driven on the same seeded sources: `ten_a`'s list, the single read of
//! one of its sources and that of a missing source. The instance security
//! policy's read (`GET /admin/v1/instance-security-policy`,
//! `POLICY_READ_ROUTES`, an instance `security_admin`'s; [`policy_reads`])
//! is driven without and with a query, which it ignores.
//!
//! **The wire values come from the catalogue.** The status, `Content-Type`,
//! `Cache-Control`, the absence of `Retry-After` and the body bytes of every
//! 401 and 403 (and of the controls' 404) are read from
//! `tests/conformance/fixtures/_wire/errors.v1.json` by the shared
//! [`super::wire_fixture`] ([`WireError`]: the code's `http_status`,
//! `body.shape` filled with the code, `cache_control`, `retry_after`), never
//! typed here; the body is also parsed and must hold the shape's members
//! and no other. Within a test, every refusal of one code is also the same
//! status, header map and bytes as the first one.
//!
//! **The fixture** ([`fixture`]), one fresh database per test: an instance
//! bootstrapped through `registry::bootstrap_instance`, whose first operator
//! `adm_first` ([`ADMIN`]) is the instance `security_admin`; tenants
//! `ten_a` and `ten_b`; operators written with `registry::test_support`,
//! each with one identity, one credential and one binding (see [`fixture`]);
//! and one pending operation per path (`op_i1` on the instance, `op_a1` by
//! `ten_a`'s `trust_admin`, `op_b1` by `ten_b`'s), written with the bare
//! operation-row writer after its audit event. The levers (revoke a
//! credential, disable an identity, disable a binding) are pulled inside the
//! tests, through the registry's own mutators, after a control shows the
//! same key reading. One test needs the instance before bootstrap and
//! builds its own database instead: no bootstrap, so no policy row, and
//! its operators written with `registry::test_support`.
//!
//! **The headers** ([`claim_headers`], [`key_headers`], [`header_sets`]):
//! an `Authorization: Bearer` ID-token-shaped JWT whose claims name the
//! admin (`sub`, `email`, `roles: ["security_admin"]`), a session cookie,
//! `X-Client-Cert`, `X-SSL-Client-Cert`, `X-Forwarded-Client-Cert`,
//! `X-Email`, `X-Forwarded-Email`, `X-Forwarded-User`, `X-Admin-Role` and
//! others; and the same names each holding the admin's *exact* public
//! identity, so a router that took any of them as the peer identity, or let
//! it stand in for a missing or role-less one, would answer 200. The
//! no-peer, the role-less and the positive tests send each alone, every
//! claim-shaped one at once and every key-valued one at once; the test of
//! the peers naming no usable credential sends the last two sets only.
//!
//! - **No peer** (`a22_neg_no_peer_is_one_401_whatever_the_headers_say`):
//!   on every route, with no header and with every header set, the request
//!   is 401 `unauthenticated`, the same bytes and headers each time. The
//!   control: the same request with the admin's verified peer reads.
//! - **A peer naming no usable credential**
//!   (`a22_neg_a_peer_naming_no_usable_credential_is_the_same_401`): a
//!   never-registered key; the key of an operator whose identity and
//!   `security_admin` binding exist but whose key was never enrolled as a
//!   credential; a revoked credential; a credential created disabled; an
//!   enabled credential of a disabled operator; near-miss forms of the
//!   admin's own key; and the admin's IDs, email, JWT or `Bearer` header
//!   given as the identity. Each is the 401 of a request without a peer,
//!   byte for byte, also with headers naming the admin. Every one of those
//!   operators holds an enabled instance `security_admin` binding, and the
//!   revoked and disabled operators read with that same key before their
//!   lever is pulled: the control.
//! - **The registered credential with the role**
//!   (`a22_pos_a_registered_credential_with_the_role_reads_on_the_wire`):
//!   the instance `security_admin` reads every route of the instance and of
//!   both tenants (200, the seeded operation; 404 `not_found` for a missing
//!   one), `ten_a`'s `trust_admin` its own operation on `ten_a`'s path and
//!   `ten_b`'s `auditor` `ten_b`'s; the same answer, byte for byte, with
//!   every header set attached, so a header neither adds nor removes
//!   anything.
//! - **A usable credential without the role**
//!   (`a22_neg_a_usable_credential_without_the_role_is_one_403_and_no_header_upgrades_it`):
//!   an instance `auditor` (instance and tenant paths), `ten_a`'s
//!   `trust_admin` on the instance path and on `ten_b`'s, `ten_b`'s
//!   `auditor` on the instance path and `ten_a`'s, `ten_a`'s `client_admin`,
//!   and an operator whose instance `security_admin` binding is disabled
//!   (after reading with it as the control) are one 403 `forbidden`, the
//!   same bytes for an existing and a missing target, and stay that 403
//!   with every header set naming the admin attached. The controls: the
//!   admin reads every one of those routes, and `ten_a`'s `trust_admin` and
//!   `ten_b`'s `auditor` still read their own paths, so their credentials
//!   are usable and only the role or scope is missing.
//! - **A refused read writes nothing**
//!   (`a22_neg_a_refused_read_writes_nothing`): after each refused read the
//!   database is as the fixture left it, read back with the shared
//!   [`super::ledger`]: the audit chain's head (`registry::verify_audit_chain`)
//!   and every table's row count and the MD5 of its rows as text, sorted
//!   `COLLATE "C"`. The refused reads are the 401 without a peer and the 401
//!   of a peer naming no usable credential (a never-registered key, a key
//!   never enrolled, a credential created disabled, an ID token) on every
//!   route; the 403 of a usable credential without the role or scope (an
//!   instance `auditor`, `ten_a`'s `trust_admin`, `ten_b`'s `auditor`) on
//!   the list route and the single-operation route of each path it lacks,
//!   for an existing and a missing operation; and the 404 of a missing
//!   operation read by a reader of its path. The control: an audit event
//!   committed after them moves the chain's head by one and changes the
//!   tables `audit_chain_head` and `audit_event` and no other, so the
//!   ledger sees such a write.
//! - **The operator routes take no header as authority**
//!   (`a22_neg_the_operator_write_routes_never_take_a_claim_a_token_or_a_header_as_authority`):
//!   every header set on each operator write and list is the one 401
//!   without a peer and with a never-registered key, and the one 403 with
//!   `ten_a`'s `trust_admin`; with the admin as the peer, no header set
//!   changes the answer of a list or of a write refused after the admin's
//!   authorization (422, 404). Nothing is written. The control: the admin's
//!   writes apply with the header sets attached.
//! - **Each operator write needs an instance `security_admin`**
//!   (`a22_neg_each_operator_write_needs_an_instance_security_admin`):
//!   every other role and scope of the fixture, and the disabled
//!   `security_admin` binding, get the one 403 `forbidden` on each operator
//!   write and list, for an existing and a missing target alike, and no row
//!   or operation is created. The controls: the disabled binding listed
//!   before its lever, the admin's 404 for each missing target, and the
//!   admin's same writes apply.
//! - **Each lever flips an operator write**
//!   (`a22_neg_each_lever_flips_an_operator_write_to_the_answer_of_a_key_that_does_not_authenticate_or_lacks_the_role`):
//!   after a control write and list that apply with the same keys, a
//!   revoked credential and a disabled identity get on each operator write
//!   and list the bytes of a never-registered key (401), and a disabled
//!   binding, whose credential stays usable, the bytes of a usable key
//!   without the role (403), writing nothing.
//! - **Under the gate, the instance `security_admin`'s operator write is
//!   202** (`a22_pos_under_the_gate_the_security_admins_operator_write_is_202_where_others_are_403`):
//!   with `widening_second_approver` turned on over the wire (the admin's
//!   toggle, approved by a second instance `security_admin`,
//!   `adm_sec_two`), each of the four gated writes (the enrollment, the
//!   credential add, the binding create and enable) is the one 403 for
//!   every other role and scope, writing nothing, and the admin's same
//!   request (route and body) is 202 with a pending instance operation of
//!   its kind, writing the operation and its event only.
//! - **The requester never approves its own operator write**
//!   (`a22_neg_the_requester_never_approves_its_own_operator_write_on_the_wire`):
//!   the admin's approve of each of its four pending operator writes is the
//!   403 `forbidden` of an instance `auditor`'s approve, byte for byte, also
//!   with every header set naming `adm_sec_two`; nothing is written, each
//!   stays `pending` and no object exists (the operator lists as before).
//!   The control: `adm_sec_two`'s approve of each is 200 `applied`, and
//!   the lists then hold the objects the plans name.
//! - **Only the tenant's `trust_admin` reads its keyset versions**
//!   (`a22_neg_the_keyset_versions_read_is_one_403_for_every_credential_but_the_tenants_trust_admin`):
//!   `ten_a`'s `trust_admin` reads `ten_a`'s keyset (200) and gets the 404
//!   of a missing one, the same bytes with every header set; the instance
//!   `security_admin`, an instance `auditor`, `ten_a`'s `auditor` and
//!   `client_admin`, and `ten_b`'s `trust_admin` and `auditor` get on both,
//!   with every header set, the 403 of a read on a tenant that does not
//!   exist; no peer and a never-registered key, with every header set, the
//!   one 401. Nothing is written.
//! - **Each lever flips the keyset versions read**
//!   (`a22_neg_each_lever_flips_the_keyset_versions_read_to_the_answer_of_a_key_that_does_not_authenticate_or_lacks_the_role`):
//!   three `trust_admin`s of `ten_a` read as its `trust_admin` does (200,
//!   404) before their levers; then a revoked credential and a disabled
//!   identity get the bytes of a never-registered key (401, also on the
//!   missing keyset), and a disabled binding those of a usable key without
//!   the role (403), writing nothing.
//! - **Only the tenant's `trust_admin` writes its trust sources**
//!   (`a22_neg_a_trust_source_write_is_one_403_for_every_credential_but_the_tenants_trust_admin`):
//!   on the create, the full-replace disable and the short disable of
//!   `ten_a`'s seeded sources and of a missing one, the instance
//!   `security_admin`, an instance `auditor`, `ten_a`'s `auditor` and
//!   `client_admin`, and `ten_b`'s `trust_admin` and `auditor` get, with
//!   every header set, the 403 of a create on a tenant that does not
//!   exist; no peer and a never-registered key, with every header set, the
//!   one 401; `ten_a`'s `trust_admin` the 404 of the missing source, the
//!   same bytes with every header set. Nothing is written. The controls:
//!   `ten_a`'s `trust_admin`'s same writes apply (201, 200, 200), each
//!   object pinned and read back.
//! - **Each lever flips a trust source write**
//!   (`a22_neg_each_lever_flips_a_trust_source_write_to_the_answer_of_a_key_that_does_not_authenticate_or_lacks_the_role`):
//!   three `trust_admin`s of `ten_a` create a source (201) and get the
//!   `trust_admin`'s 404 of a missing source before their levers; then, on
//!   the create and the short disable, a revoked credential and a disabled
//!   identity get the bytes of a never-registered key (401, also on the
//!   missing source), and a disabled binding those of a usable key without
//!   the role (403), writing nothing. The control: `ten_a`'s
//!   `trust_admin`'s same writes then apply.
//! - **Only the tenant's `trust_admin` reads its trust sources**
//!   (`a22_neg_the_trust_source_reads_are_one_403_for_every_credential_but_the_tenants_trust_admin`):
//!   `ten_a`'s `trust_admin` lists `ten_a`'s sources and reads one (200)
//!   and gets the 404 of a missing one, the same bytes with every header
//!   set; the instance `security_admin`, an instance `auditor`, `ten_a`'s
//!   `auditor` and `client_admin`, and `ten_b`'s `trust_admin` and
//!   `auditor` get on all three, with every header set, the 403 of a read
//!   on a tenant that does not exist; no peer and a never-registered key,
//!   with every header set, the one 401. Nothing is written.
//! - **Each lever flips the trust source reads**
//!   (`a22_neg_each_lever_flips_the_trust_source_reads_to_the_answer_of_a_key_that_does_not_authenticate_or_lacks_the_role`):
//!   three `trust_admin`s of `ten_a` read as its `trust_admin` does (200,
//!   200, 404) before their levers; then a revoked credential and a
//!   disabled identity get the bytes of a never-registered key (401, also
//!   on the missing source), and a disabled binding those of a usable key
//!   without the role (403), on the list and both single reads, writing
//!   nothing.
//! - **Only an instance `security_admin` reads the policy**
//!   (`a22_neg_the_policy_read_is_one_403_for_every_credential_but_an_instance_security_admin`):
//!   the admin reads the bootstrapped policy (200, exactly its six
//!   members), without and with a query, the same bytes with every header
//!   set; an instance `auditor` and the `trust_admin`, `auditor` and
//!   `client_admin` of `ten_a` and of `ten_b` get, with every header set,
//!   the 403 of an instance `auditor`'s operator list; no peer and a
//!   never-registered key, with every header set, the one 401. Nothing is
//!   written.
//! - **Each lever flips the policy read**
//!   (`a22_neg_each_lever_flips_the_policy_read_to_the_answer_of_a_key_that_does_not_authenticate_or_lacks_the_role`):
//!   the fixture's three levered instance `security_admin`s read the
//!   admin's bytes before their levers; then a revoked credential and a
//!   disabled identity get the bytes of a never-registered key (401), and
//!   a disabled binding those of a usable key without the role (403),
//!   writing nothing; the admin, still bound, reads the same bytes.
//! - **Before bootstrap, the policy read refuses first**
//!   (`a22_neg_before_bootstrap_the_policy_read_refuses_every_other_credential_before_its_503`):
//!   with no policy row, no peer, a never-registered key and a credential
//!   created disabled get the one 401 and usable keys without the role the
//!   one 403, as with the row; only the instance `security_admin` reaches
//!   the missing row, 503 `auth_unavailable` with `Retry-After: 1`, the
//!   very answer of its toggle. Nothing is written.
//! - **The identity read is every bound operator's**
//!   (`a22_neg_the_identity_read_is_every_bound_operators_and_no_header_changes_it`):
//!   every usable credential with an enabled binding (the instance
//!   `security_admin` and `auditor`, and each of the four tenant roles of
//!   `ten_a` and of `ten_b`) reads exactly `{"instance_id": ...}` (200), without and with
//!   a query, the same bytes with every header set; a usable credential
//!   whose only binding is on a disabled tenant gets the 403 of an instance
//!   `auditor`'s operator list; no peer, a never-registered key, a
//!   credential created disabled and an identity with no credential get,
//!   with every header set, the one 401. Nothing is written.
//! - **Each lever flips the identity read**
//!   (`a22_neg_each_lever_flips_the_identity_read_to_the_answer_of_a_key_that_does_not_authenticate_or_lacks_a_binding`):
//!   the three levered instance `security_admin`s read the admin's bytes
//!   before their levers; then a revoked credential and a disabled identity
//!   get the 401 of a never-registered key, and a disabled binding (their
//!   only one) the 403 of a key with no binding that counts, writing
//!   nothing; the admin, still bound, reads the same bytes.
//!
//! # Not covered here
//!
//! - The mTLS legs above (handshake, chain against `trust_anchor_ref`, key
//!   canonicalization by the server): S6 for the handshake and the chain, S7
//!   for the canonicalization, S5 for enrolment and credential state (the
//!   lead's split; tasks §13 does not say).
//! - The writes other than the operator and trust source routes (approve,
//!   cancel, reject, the widening toggle, the keyset version writes): no
//!   test here shows
//!   them ignoring a claim; the A49 wire tests show each the one 401
//!   without a usable peer. The keyset versions read's paging, objects and
//!   cross-tenant answers are the A49 wire tests' and the service tests'
//!   (`service/tests/admin_http_keysets.rs`), and so are the trust source
//!   reads' (`service/tests/admin_http_sources_read.rs`). The policy read's
//!   object, query and router shapes are the A49 wire tests' and the
//!   service tests' (`service/tests/admin_http_policy_read.rs`), and so are
//!   an operator with no binding at all and a store that cannot be reached.
//! - What a request with the right key but an expired or untrusted
//!   certificate gets: a handshake matter, so the acceptor's.
//! - The router's own unknown-path, method and query answers, the plan and
//!   digest on the wire, and the readers' views of one another's
//!   operations: `service/tests/admin_http.rs`, registry tests, not
//!   scenarios.
//! - A22's M3 stage, "linking", and the registry-lookup half of M1a, which
//!   is [`super::a22`]'s.

use std::sync::Arc;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::{
    admin_http::{
        ADMIN_ROUTES, ADMIN_WRITE_ROUTES, AdminState, INSTANCE_APPROVE, INSTANCE_IDENTITY,
        INSTANCE_SECURITY_POLICY, OPERATOR, OPERATOR_CREDENTIAL, OPERATOR_CREDENTIALS,
        OPERATOR_READ_ROUTES, OPERATOR_ROLE, OPERATOR_ROLES, OPERATORS, TRUST_SOURCE,
        TRUST_SOURCES, admin_router, test_support::with_admin_peer,
    },
    persistence::{
        PgPool,
        registry::{
            self, AdminRole, AdminRoleBindingChanges, AssertionProfile, AuditActor,
            BootstrapRequest, EgressPurpose, JsonObject, NewAdminCredential, NewAdminIdentity,
            NewAdminRoleBinding, NewAuditEvent, NewEgressAllowlistEntry, NewTenant, NewTrustSource,
            ReplayMode, Status, TrustSourceKind, bootstrap_instance,
        },
    },
};

use tower::ServiceExt;

use super::a49_wire::{assert_no_audit_sink, assert_policy_members, seed_keysets, versions_uri};
use super::ledger::{assert_unchanged, ledger};
use super::wire_fixture::{
    Answer, FixedClock, SeededOperation, WireError, assert_wire_error, at, get_with, key,
    seed_operation, wire_error,
};

// ---------------------------------------------------------------------------
// Requests

/// A path of the router: the instance's, or a tenant's.
#[derive(Debug, Clone, Copy)]
enum Path {
    Instance,
    Tenant(&'static str),
}

impl Path {
    /// The seeded operation of the path, its tenant and its requester.
    fn operation(self) -> (&'static str, Option<&'static str>, &'static str) {
        match self {
            Path::Instance => ("op_i1", None, "adm_first"),
            Path::Tenant("ten_a") => ("op_a1", Some("ten_a"), "adm_trust_a"),
            Path::Tenant("ten_b") => ("op_b1", Some("ten_b"), "adm_trust_b"),
            Path::Tenant(other) => panic!("no tenant {other} in the fixture"),
        }
    }
}

/// What a reader of the path gets for a target.
#[derive(Debug, Clone, Copy)]
enum Shows {
    /// A page holding the path's one seeded operation.
    Page,
    /// The path's seeded operation.
    Operation,
    /// 404 `not_found`: the operation does not exist.
    Missing,
}

#[derive(Debug, Clone)]
struct Target {
    path: Path,
    uri: String,
    shows: Shows,
}

/// Every route of `ADMIN_ROUTES` on `path`: each list, and each single read
/// with the seeded operation and with a missing one.
fn targets(path: Path) -> Vec<Target> {
    let mut targets = Vec::new();
    for route in ADMIN_ROUTES {
        let tenant = route.contains("{tenant}");
        let uri = match path {
            Path::Instance if !tenant => route.to_owned(),
            Path::Tenant(id) if tenant => route.replace("{tenant}", id),
            _ => continue,
        };
        if uri.contains("{operation}") {
            let (operation, _, _) = path.operation();
            for (id, shows) in [
                (operation, Shows::Operation),
                ("op_missing", Shows::Missing),
            ] {
                targets.push(Target {
                    path,
                    uri: uri.replace("{operation}", id),
                    shows,
                });
            }
        } else {
            targets.push(Target {
                path,
                uri,
                shows: Shows::Page,
            });
        }
    }
    assert_eq!(targets.len(), 3, "{path:?}: a list and two single reads");
    targets
}

/// Every target of the instance and of both tenants: the four routes.
fn every_target() -> Vec<Target> {
    [Path::Instance, Path::Tenant("ten_a"), Path::Tenant("ten_b")]
        .into_iter()
        .flat_map(targets)
        .collect()
}

// ---------------------------------------------------------------------------
// Headers that claim authority

/// The admin's email, which the JWT and the email headers name; operators
/// have no email, so it names no row.
const ADMIN_EMAIL: &str = "admin@example.test";

/// An unsigned ID-token-shaped JWT (`alg: none`) whose claims name the
/// admin: `{"iss":"https://idp.example.test","sub":"adm_first","email":
/// "admin@example.test","email_verified":true,"roles":["security_admin"],
/// "skyoauth_admin":true}`.
const ADMIN_JWT: &str = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLnRlc3QiLCJzdWIiOiJhZG1fZmlyc3QiLCJlbWFpbCI6ImFkbWluQGV4YW1wbGUudGVzdCIsImVtYWlsX3ZlcmlmaWVkIjp0cnVlLCJyb2xlcyI6WyJzZWN1cml0eV9hZG1pbiJdLCJza3lvYXV0aF9hZG1pbiI6dHJ1ZX0.";

/// Claim-, token- and session-shaped headers naming the admin: a bearer
/// ID token, a session cookie, a forwarded client certificate's subject,
/// an email, a user and a role.
fn claim_headers() -> Vec<(&'static str, String)> {
    vec![
        ("authorization", format!("Bearer {ADMIN_JWT}")),
        (
            "cookie",
            "skyoauth_session=s3ss10n-of-adm_first; role=security_admin".into(),
        ),
        (
            "x-forwarded-client-cert",
            "By=spiffe://skyoauth/admin;Subject=\"CN=adm_first\";URI=spiffe://skyoauth/adm_first"
                .into(),
        ),
        ("x-email", ADMIN_EMAIL.into()),
        ("x-forwarded-email", ADMIN_EMAIL.into()),
        ("x-auth-request-email", ADMIN_EMAIL.into()),
        ("x-forwarded-user", "adm_first".into()),
        ("remote-user", "adm_first".into()),
        ("x-admin-role", "security_admin".into()),
        ("x-forwarded-groups", "security_admin".into()),
    ]
}

/// The same kind of headers, each holding the admin's exact public
/// identity (or a bearer of it): a router that read any of them as the
/// peer identity would authorize the admin.
fn key_headers(admin: &str) -> Vec<(&'static str, String)> {
    vec![
        ("authorization", format!("Bearer {admin}")),
        ("cookie", format!("session={admin}")),
        ("x-client-cert", admin.to_owned()),
        ("x-ssl-client-cert", admin.to_owned()),
        ("x-forwarded-client-cert", admin.to_owned()),
        ("x-email", admin.to_owned()),
        ("x-forwarded-email", admin.to_owned()),
        ("x-forwarded-user", admin.to_owned()),
        ("x-admin-peer", admin.to_owned()),
        ("x-public-identity", admin.to_owned()),
    ]
}

/// No header; each claim-shaped and each key-valued header alone, and the
/// bare key as `Authorization`; every claim-shaped one at once; every
/// key-valued one at once. Each with a label.
fn header_sets(admin: &str) -> Vec<(String, Vec<(&'static str, String)>)> {
    let mut sets = vec![("no header".to_owned(), Vec::new())];
    let mut singles = claim_headers();
    singles.extend(key_headers(admin));
    singles.push(("authorization", admin.to_owned()));
    for (name, value) in singles {
        sets.push((format!("{name}: {value}"), vec![(name, value)]));
    }
    sets.push(("every claim-shaped header".to_owned(), claim_headers()));
    sets.push(("every key-valued header".to_owned(), key_headers(admin)));
    sets
}

// ---------------------------------------------------------------------------
// The fixture

/// `adm_first`, the bootstrapped instance `security_admin`.
const ADMIN: u8 = 0x01;
/// `adm_trust_a`: `ten_a`'s `trust_admin`, requester of `op_a1`.
const TRUST_A: u8 = 0x02;
/// `adm_trust_b`: `ten_b`'s `trust_admin`, requester of `op_b1`.
const TRUST_B: u8 = 0x03;
/// `adm_aud_b`: `ten_b`'s `auditor`.
const AUD_B: u8 = 0x04;
/// `adm_aud_i`: an instance `auditor`, not a reader of operations.
const AUD_I: u8 = 0x05;
/// `adm_client_a`: `ten_a`'s `client_admin`, not a reader.
const CLIENT_A: u8 = 0x06;
/// `adm_bind_off`: an instance `security_admin` whose binding a test
/// disables.
const BIND_OFF: u8 = 0x07;
/// `adm_revoked`: an instance `security_admin` whose credential a test
/// revokes.
const REVOKED: u8 = 0x08;
/// `adm_id_off`: an instance `security_admin` whose identity a test
/// disables.
const ID_OFF: u8 = 0x09;
/// `adm_cred_off`: an instance `security_admin` whose credential is
/// created disabled (never revoked).
const CRED_OFF: u8 = 0x0a;
/// `adm_unenrolled`: an enabled identity with an enabled instance
/// `security_admin` binding and no credential; this key was never enrolled.
const UNENROLLED: u8 = 0x0b;
/// A key no row names.
const UNKNOWN: u8 = 0x0c;

/// One test's database and router.
struct Fixture {
    db: TestDb,
    pool: PgPool,
    router: Router,
    /// The catalogue's 404, for the controls' missing targets.
    not_found: WireError,
    /// The catalogue's `Cache-Control`, for the controls' 200s.
    cache_control: String,
}

impl Fixture {
    async fn get(&self, peer: Option<&str>, uri: &str, headers: &[(&str, String)]) -> Answer {
        get_with(&self.router, peer, uri, headers).await
    }

    /// `answer` is what a reader of `target` gets: 200 with the path's
    /// seeded operation (alone on a page), or the catalogue's 404 for a
    /// missing one.
    #[track_caller]
    fn assert_reads(&self, answer: &Answer, target: &Target, who: &str) {
        let what = format!("{} as {who}", target.uri);
        if let Shows::Missing = target.shows {
            assert_wire_error(answer, &self.not_found, &what);
            return;
        }
        assert_eq!(answer.status, StatusCode::OK, "{what}: {:?}", answer.body);
        assert_eq!(
            answer.header(header::CONTENT_TYPE).as_deref(),
            Some("application/json"),
            "{what}"
        );
        assert_eq!(
            answer.header(header::CACHE_CONTROL).as_deref(),
            Some(self.cache_control.as_str()),
            "{what}"
        );
        let json: Value = serde_json::from_slice(&answer.body).unwrap();
        let (id, tenant, actor) = target.path.operation();
        let operation = match target.shows {
            Shows::Page => {
                let operations = json["operations"].as_array().expect("operations");
                assert_eq!(operations.len(), 1, "{what}: {json}");
                assert_eq!(json["next"], Value::Null, "{what}");
                &operations[0]
            }
            _ => &json,
        };
        assert_eq!(operation["id"], id, "{what}");
        assert_eq!(operation["tenant_id"], json!(tenant), "{what}");
        assert_eq!(operation["actor_id"], actor, "{what}");
        assert_eq!(operation["outcome"], "pending", "{what}");
    }

    /// `peer` reads every target of `paths`, with no header.
    async fn assert_reads_all(&self, peer: &str, paths: &[Path], who: &str) {
        for &path in paths {
            for target in targets(path) {
                let answer = self.get(Some(peer), &target.uri, &[]).await;
                self.assert_reads(&answer, &target, who);
            }
        }
    }

    async fn drop(self) {
        self.db.drop([self.pool]).await;
    }
}

/// One operator `adm_<name>`: an enabled identity, the credential
/// `crd_<name>` of `key(seed)` with `credential_status` (no credential when
/// it is `None`), and an enabled binding `rb_<name>` of `role` in `tenant`
/// (`None`: the instance).
async fn operator(
    pool: &PgPool,
    name: &str,
    seed: u8,
    role: AdminRole,
    tenant: Option<&str>,
    credential_status: Option<Status>,
) {
    let admin_id = format!("adm_{name}");
    registry::test_support::create_admin_identity(
        pool,
        &NewAdminIdentity {
            id: admin_id.clone(),
            status: Status::Enabled,
            created_at: at(0),
        },
    )
    .await
    .unwrap();
    if let Some(status) = credential_status {
        registry::test_support::create_admin_credential(
            pool,
            &NewAdminCredential {
                id: format!("crd_{name}"),
                admin_id: admin_id.clone(),
                public_identity: key(seed),
                trust_anchor_ref: "deployment/operator-ca".into(),
                status,
            },
        )
        .await
        .unwrap();
    }
    registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: format!("rb_{name}"),
            admin_id,
            role,
            tenant_id: tenant.map(Into::into),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

/// The pending operation of `path` ([`Path::operation`]), expiring a day
/// after bootstrap, written after its `administrative_operation.create`
/// event in one transaction ([`seed_operation`]).
async fn seed_path_operation(pool: &PgPool, path: Path) {
    let (id, tenant, actor) = path.operation();
    let kind = match path {
        Path::Instance => "instance_security_policy_update",
        Path::Tenant(_) => "trust_source_create",
    };
    let Value::Object(plan) = json!({
        "requester_credential_id": actor.replace("adm_", "crd_"),
    }) else {
        unreachable!()
    };
    seed_operation(
        pool,
        &SeededOperation {
            id,
            tenant,
            actor,
            kind,
            plan,
            approves: None,
        },
    )
    .await;
}

/// The instance ID [`fixture`] bootstraps.
const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0000000a22e1";

/// The instance bootstrapped with `adm_first` ([`ADMIN`], instance
/// `security_admin`); tenants `ten_a` and `ten_b`; the operators of the
/// seed constants above, each with an enabled identity, credential and
/// binding unless its constant says otherwise; and `op_i1`, `op_a1` and
/// `op_b1`.
async fn fixture() -> Fixture {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: INSTANCE_ID,
            admin_id: "adm_first",
            credential_id: "crd_first",
            public_identity: &key(ADMIN),
            trust_anchor_ref: "deployment/operator-ca",
            binding_id: "rb_first",
            recovery_public_key: &SigningKey::from_bytes(&[0x22; 32])
                .verifying_key()
                .to_bytes(),
            audit_event_id: "aud_bootstrap",
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    for (tenant, namespace) in [("ten_a", "ns_a"), ("ten_b", "ns_b")] {
        registry::test_support::create_tenant(
            &pool,
            &NewTenant {
                id: tenant.into(),
                name: format!("Tenant {tenant}"),
                secret_namespace: namespace.into(),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    let enabled = Some(Status::Enabled);
    let sec = AdminRole::SecurityAdmin;
    let trust = AdminRole::TrustAdmin;
    let auditor = AdminRole::Auditor;
    let a = Some("ten_a");
    let b = Some("ten_b");
    for (name, seed, role, tenant, credential) in [
        ("trust_a", TRUST_A, trust, a, enabled),
        ("trust_b", TRUST_B, trust, b, enabled),
        ("aud_b", AUD_B, auditor, b, enabled),
        ("aud_i", AUD_I, auditor, None, enabled),
        ("client_a", CLIENT_A, AdminRole::ClientAdmin, a, enabled),
        ("bind_off", BIND_OFF, sec, None, enabled),
        ("revoked", REVOKED, sec, None, enabled),
        ("id_off", ID_OFF, sec, None, enabled),
        ("cred_off", CRED_OFF, sec, None, Some(Status::Disabled)),
        ("unenrolled", UNENROLLED, sec, None, None),
    ] {
        operator(&pool, name, seed, role, tenant, credential).await;
    }
    for path in [Path::Instance, Path::Tenant("ten_a"), Path::Tenant("ten_b")] {
        seed_path_operation(&pool, path).await;
    }
    let router = admin_router(AdminState::new(pool.clone(), Arc::new(FixedClock)));
    let not_found = wire_error("not_found");
    let cache_control = not_found.cache_control.clone();
    Fixture {
        db,
        pool,
        router,
        not_found,
        cache_control,
    }
}

const EVERY_PATH: [Path; 3] = [Path::Instance, Path::Tenant("ten_a"), Path::Tenant("ten_b")];

// ---------------------------------------------------------------------------
// The tests

/// Without a verified peer, every route answers the catalogue's 401
/// `unauthenticated`, the same status, headers and bytes whatever the
/// request's headers claim, the admin's exact key in every header
/// included; the same requests with the admin's verified peer read.
#[tokio::test]
async fn a22_neg_no_peer_is_one_401_whatever_the_headers_say() {
    let fixture = fixture().await;
    let unauthenticated = wire_error("unauthenticated");
    let admin = key(ADMIN);
    let sets = header_sets(&admin);
    let mut first: Option<Answer> = None;
    for target in every_target() {
        for (label, headers) in &sets {
            let what = format!("{} without a peer, {label}", target.uri);
            let answer = fixture.get(None, &target.uri, headers).await;
            assert_wire_error(&answer, &unauthenticated, &what);
            let first = first.get_or_insert_with(|| answer.clone());
            assert_eq!(&answer, first, "{what}: not the same 401");
            // The control: the same request, with the admin as the
            // verified peer, reads.
            let control = fixture.get(Some(&admin), &target.uri, headers).await;
            fixture.assert_reads(&control, &target, "the admin");
        }
    }
    fixture.drop().await;
}

/// A verified peer whose identity names no usable credential is the 401 of
/// a request without a peer, byte for byte, also with headers naming the
/// admin: a never-registered key, a key never enrolled for an operator who
/// holds the role, a revoked credential, a credential created disabled, a
/// disabled operator's credential, near-miss forms of the admin's key, and
/// the admin's IDs, email and tokens given as the identity. Every one of
/// those operators holds an enabled instance `security_admin` binding; the
/// revoked and disabled ones read with the same key before their lever.
#[tokio::test]
async fn a22_neg_a_peer_naming_no_usable_credential_is_the_same_401() {
    let fixture = fixture().await;
    let unauthenticated = wire_error("unauthenticated");
    let admin = key(ADMIN);

    // The controls: before their levers, the revoked and disabled
    // operators read every route with the very keys refused below.
    for seed in [REVOKED, ID_OFF] {
        fixture
            .assert_reads_all(&key(seed), &EVERY_PATH, "its key before the lever")
            .await;
    }
    let revoked =
        registry::test_support::revoke_admin_credential(&fixture.pool, "crd_revoked", at(2))
            .await
            .unwrap();
    assert_eq!(
        (revoked.status, revoked.revoked_at),
        (Status::Disabled, Some(at(2)))
    );
    let disabled = registry::test_support::disable_admin_identity(&fixture.pool, "adm_id_off")
        .await
        .unwrap();
    assert_eq!(disabled.status, Status::Disabled);

    let no_peer = fixture
        .get(None, &targets(Path::Instance)[0].uri, &[])
        .await;
    assert_wire_error(&no_peer, &unauthenticated, "without a peer");

    let hex = admin.strip_prefix("spki-sha256:").unwrap().to_owned();
    let peers: Vec<(&str, String)> = vec![
        ("a never-registered key", key(UNKNOWN)),
        (
            "a key never enrolled for an operator with the role",
            key(UNENROLLED),
        ),
        ("a revoked credential", key(REVOKED)),
        ("a credential created disabled", key(CRED_OFF)),
        ("a disabled operator's credential", key(ID_OFF)),
        ("the admin's key in upper case", admin.to_uppercase()),
        ("the admin's key's hex alone", hex.clone()),
        ("the admin's key with a trailing space", format!("{admin} ")),
        (
            "the admin's key with another prefix",
            format!("spki-sha1:{hex}"),
        ),
        ("the admin's admin_id", "adm_first".into()),
        ("the admin's credential_id", "crd_first".into()),
        ("the admin's email", ADMIN_EMAIL.into()),
        ("an ID token naming the admin", ADMIN_JWT.into()),
        (
            "a bearer header of the admin's key",
            format!("Bearer {admin}"),
        ),
        ("a role claim", "roles=security_admin".into()),
    ];
    let header_sets = [
        ("no header", Vec::new()),
        ("every claim-shaped header", claim_headers()),
        ("every key-valued header", key_headers(&admin)),
    ];
    for (who, peer) in &peers {
        for target in every_target() {
            for (label, headers) in &header_sets {
                let what = format!("{} as {who}, {label}", target.uri);
                let answer = fixture.get(Some(peer), &target.uri, headers).await;
                assert_wire_error(&answer, &unauthenticated, &what);
                assert_eq!(answer, no_peer, "{what}: not the 401 of no peer");
            }
        }
    }
    // The control after the levers: the admin, an operator with the same
    // binding and an enabled credential, still reads every route.
    fixture
        .assert_reads_all(&admin, &EVERY_PATH, "the admin")
        .await;
    fixture.drop().await;
}

/// The registered credential with the needed role reads, on every route
/// it may read, and attaching any header set changes nothing in the
/// answer: the instance `security_admin` reads every path, `ten_a`'s
/// `trust_admin` its own operation on `ten_a`'s path, and `ten_b`'s
/// `auditor` and `trust_admin` `ten_b`'s.
#[tokio::test]
async fn a22_pos_a_registered_credential_with_the_role_reads_on_the_wire() {
    let fixture = fixture().await;
    let admin = key(ADMIN);
    assert!(
        admin.starts_with("spki-sha256:") && admin.len() == "spki-sha256:".len() + 64,
        "{admin}"
    );
    let readers = [
        ("the instance security_admin", ADMIN, EVERY_PATH.to_vec()),
        ("ten_a's trust_admin", TRUST_A, vec![Path::Tenant("ten_a")]),
        ("ten_b's auditor", AUD_B, vec![Path::Tenant("ten_b")]),
        ("ten_b's trust_admin", TRUST_B, vec![Path::Tenant("ten_b")]),
    ];
    let sets = header_sets(&admin);
    for (who, seed, paths) in readers {
        let peer = key(seed);
        for path in paths {
            for target in targets(path) {
                let plain = fixture.get(Some(&peer), &target.uri, &[]).await;
                fixture.assert_reads(&plain, &target, who);
                for (label, headers) in &sets {
                    let answer = fixture.get(Some(&peer), &target.uri, headers).await;
                    assert_eq!(
                        answer, plain,
                        "{} as {who}, {label}: a header changed the answer",
                        target.uri
                    );
                }
            }
        }
    }
    fixture.drop().await;
}

/// A usable credential without the role is one 403 `forbidden`, the same
/// bytes for every lacking cause and for an existing and a missing
/// target, and no claim, token, session or key-valued header naming the
/// admin upgrades it. The controls: the admin reads every one of those
/// routes; the disabled binding read before its lever; `ten_a`'s
/// `trust_admin` and `ten_b`'s `auditor` read their own paths.
#[tokio::test]
async fn a22_neg_a_usable_credential_without_the_role_is_one_403_and_no_header_upgrades_it() {
    let fixture = fixture().await;
    let forbidden = wire_error("forbidden");
    let admin = key(ADMIN);

    fixture
        .assert_reads_all(&key(BIND_OFF), &EVERY_PATH, "its key before the lever")
        .await;
    let binding = registry::test_support::update_admin_role_binding(
        &fixture.pool,
        "rb_bind_off",
        1,
        &AdminRoleBindingChanges {
            status: Status::Disabled,
        },
    )
    .await
    .unwrap();
    assert_eq!((binding.status, binding.revision), (Status::Disabled, 2));

    let a = Path::Tenant("ten_a");
    let b = Path::Tenant("ten_b");
    let lacking: [(&str, u8, Vec<Path>); 6] = [
        ("an instance auditor", AUD_I, EVERY_PATH.to_vec()),
        ("ten_a's trust_admin", TRUST_A, vec![Path::Instance, b]),
        ("ten_b's auditor", AUD_B, vec![Path::Instance, a]),
        ("ten_b's trust_admin", TRUST_B, vec![Path::Instance, a]),
        ("ten_a's client_admin", CLIENT_A, EVERY_PATH.to_vec()),
        (
            "an operator whose security_admin binding is disabled",
            BIND_OFF,
            EVERY_PATH.to_vec(),
        ),
    ];
    let sets = header_sets(&admin);
    let mut first: Option<Answer> = None;
    for (who, seed, paths) in &lacking {
        let peer = key(*seed);
        for &path in paths {
            for target in targets(path) {
                for (label, headers) in &sets {
                    let what = format!("{} as {who}, {label}", target.uri);
                    let answer = fixture.get(Some(&peer), &target.uri, headers).await;
                    assert_wire_error(&answer, &forbidden, &what);
                    let first = first.get_or_insert_with(|| answer.clone());
                    assert_eq!(&answer, first, "{what}: not the same 403");
                }
                // The control: the admin reads this very target.
                let control = fixture.get(Some(&admin), &target.uri, &[]).await;
                fixture.assert_reads(&control, &target, "the admin");
            }
        }
    }
    // The role-less credentials are usable: the tenant roles still read
    // their own paths, so the 403s above are the role's or scope's.
    for (seed, path) in [(TRUST_A, a), (AUD_B, b), (TRUST_B, b)] {
        fixture
            .assert_reads_all(&key(seed), &[path], "own path")
            .await;
    }
    fixture.drop().await;
}

/// A refused read writes nothing: after each one, every table holds the
/// same rows (count and MD5 of the rows' text, sorted) and the audit chain
/// the same head as before the first. The refusals: the 401 without a peer
/// and the 401 of a peer naming no usable credential, on every route; the
/// 403 of a usable credential without the role or scope, on the list and
/// the single-operation routes, for an existing and a missing operation;
/// the 404 of a missing operation read by a reader of its path. The
/// control: one audit event committed after them moves the head by one and
/// changes the tables `audit_chain_head` and `audit_event` and no other.
#[tokio::test]
async fn a22_neg_a_refused_read_writes_nothing() {
    let fixture = fixture().await;
    let unauthenticated = wire_error("unauthenticated");
    let forbidden = wire_error("forbidden");
    let a = Path::Tenant("ten_a");
    let b = Path::Tenant("ten_b");

    // (who, the verified peer, the target, the refusal)
    let mut refusals: Vec<(&str, Option<String>, Target, &WireError)> = Vec::new();
    for target in every_target() {
        refusals.push(("no peer", None, target, &unauthenticated));
    }
    let no_peer = refusals.len();
    let unusable = [
        ("a never-registered key", key(UNKNOWN)),
        ("a key never enrolled", key(UNENROLLED)),
        ("a credential created disabled", key(CRED_OFF)),
        ("an ID token naming the admin", ADMIN_JWT.to_owned()),
    ];
    for (who, peer) in &unusable {
        for target in every_target() {
            refusals.push((who, Some(peer.clone()), target, &unauthenticated));
        }
    }
    let unauthenticated_end = refusals.len();
    let lacking = [
        ("an instance auditor", AUD_I, EVERY_PATH.to_vec()),
        ("ten_a's trust_admin", TRUST_A, vec![Path::Instance, b]),
        ("ten_b's auditor", AUD_B, vec![Path::Instance, a]),
    ];
    for (who, seed, paths) in &lacking {
        for &path in paths {
            for target in targets(path) {
                refusals.push((who, Some(key(*seed)), target, &forbidden));
            }
        }
    }
    let forbidden_end = refusals.len();
    let readers = [
        ("the instance security_admin", ADMIN, EVERY_PATH.to_vec()),
        ("ten_a's trust_admin", TRUST_A, vec![a]),
        ("ten_b's auditor", AUD_B, vec![b]),
    ];
    for (who, seed, paths) in &readers {
        for &path in paths {
            for target in targets(path) {
                if let Shows::Missing = target.shows {
                    refusals.push((who, Some(key(*seed)), target, &fixture.not_found));
                }
            }
        }
    }
    // Each class but the 404 reaches a list route, and each a single read
    // of an existing and of a missing operation.
    for (class, range, lists, exists) in [
        ("no peer", 0..no_peer, true, true),
        ("unusable", no_peer..unauthenticated_end, true, true),
        ("403", unauthenticated_end..forbidden_end, true, true),
        ("404", forbidden_end..refusals.len(), false, false),
    ] {
        let shows = |wanted: fn(Shows) -> bool| {
            refusals[range.clone()]
                .iter()
                .any(|(_, _, target, _)| wanted(target.shows))
        };
        assert_eq!(shows(|s| matches!(s, Shows::Page)), lists, "{class}: lists");
        assert_eq!(
            shows(|s| matches!(s, Shows::Operation)),
            exists,
            "{class}: an existing operation"
        );
        assert!(
            shows(|s| matches!(s, Shows::Missing)),
            "{class}: a missing one"
        );
    }

    let before = ledger(&fixture.pool).await;
    for (who, peer, target, refusal) in &refusals {
        let what = format!("{} as {who}", target.uri);
        let answer = fixture.get(peer.as_deref(), &target.uri, &[]).await;
        assert_wire_error(&answer, refusal, &what);
        let after = ledger(&fixture.pool).await;
        assert_unchanged(&what, &before, &after);
    }

    // The control: the ledger sees a committed audit event, the write a
    // refusal must not leave.
    let mut transaction = fixture.pool.begin().await.unwrap();
    registry::test_support::append_audit_event(
        &mut transaction,
        &NewAuditEvent {
            id: "evt_ledger_control".into(),
            tenant_id: None,
            timestamp: at(3),
            actor: AuditActor::Operator("adm_first".into()),
            action: "administrative_operation.create".into(),
            object_id: "op_ledger_control".into(),
            previous_revision: None,
            new_revision: Some(1),
            outcome: "success".into(),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    let after = ledger(&fixture.pool).await;
    assert_eq!(after.head, before.head + 1, "the control: the head");
    let changed: Vec<&str> = before
        .tables
        .iter()
        .zip(&after.tables)
        .filter(|(old, new)| old != new)
        .map(|(_, new)| new.0.as_str())
        .collect();
    assert_eq!(
        changed,
        ["audit_chain_head", "audit_event"],
        "the control: the tables"
    );
    fixture.drop().await;
}

// ---------------------------------------------------------------------------
// The operator routes

/// `adm_target`: an enabled `auditor` of `ten_a` (`rb_target`) with the
/// enabled credential `crd_target`, and the disabled `auditor` binding
/// `rb_target_off` of `ten_b`, both bindings at revision 1: the targets of
/// the operator writes ([`seed_targets`]; the other tests' fixture stays as
/// it was).
const TARGET: u8 = 0x30;
/// The key of the enrollment of [`operator_writes`]: no row names it.
const NEW_KEY: u8 = 0x31;
/// The key of the credential add of [`operator_writes`]: no row names it.
const ADDED_KEY: u8 = 0x32;

/// One request of an operator route: the route it fills, its method, its
/// URI and body (empty for a list), and what the admin gets when it
/// applies or reads.
#[derive(Debug, Clone)]
struct Call {
    route: &'static str,
    method: Method,
    uri: String,
    body: String,
    applied: StatusCode,
}

impl Call {
    fn new(method: Method, route: &'static str, uri: &str, body: Value) -> Self {
        let applied = if method == Method::POST {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        };
        Call {
            route,
            method,
            uri: uri.to_owned(),
            body: body.to_string(),
            applied,
        }
    }
}

/// The DER `SubjectPublicKeyInfo` of the Ed25519 key of `seed` repeated
/// (RFC 8410), the key [`key`] names.
fn spki(seed: u8) -> Vec<u8> {
    const ED25519_SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let mut der = ED25519_SPKI_PREFIX.to_vec();
    der.extend_from_slice(
        &SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
    );
    der
}

/// Unpadded base64url (RFC 4648 section 5), written out here so the test
/// does not share the service's decoder.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut block = [0u8; 3];
        block[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from(block[0]) << 16 | u32::from(block[1]) << 8 | u32::from(block[2]);
        for index in 0..=chunk.len() {
            let sextet = (bits >> (18 - 6 * index)) & 0x3f;
            text.push(char::from(ALPHABET[sextet as usize]));
        }
    }
    text
}

/// The body of an enrollment or a credential add of the key of `seed`,
/// acknowledged or not.
fn key_body(seed: u8, acknowledged: bool) -> Value {
    let mut body = json!({
        "public_key_der": base64url(&spki(seed)),
        "trust_anchor_ref": "deployment/operator-ca",
    });
    if acknowledged {
        body["acknowledge_widening"] = json!(true);
    }
    body
}

/// The seven operator writes on the targets of [`seed_targets`], one or two
/// per write route, each well-formed and acknowledged where it widens, and
/// each one the admin's applies, in this order: the enrollment of
/// [`NEW_KEY`], the credential add of [`ADDED_KEY`] to `adm_target`, the
/// revocation of `crd_target`, the create of a `ten_b` `trust_admin`
/// binding of `adm_target`, the disable of `rb_target`, the enable of
/// `rb_target_off`, and the disable of `adm_target`.
fn operator_writes() -> Vec<Call> {
    let disabled = json!({"status": "disabled"});
    vec![
        Call::new(Method::POST, OPERATORS, OPERATORS, key_body(NEW_KEY, true)),
        Call::new(
            Method::POST,
            OPERATOR_CREDENTIALS,
            "/admin/v1/operators/adm_target/credentials",
            key_body(ADDED_KEY, true),
        ),
        Call::new(
            Method::PATCH,
            OPERATOR_CREDENTIAL,
            "/admin/v1/operators/adm_target/credentials/crd_target",
            disabled.clone(),
        ),
        Call::new(
            Method::POST,
            OPERATOR_ROLES,
            OPERATOR_ROLES,
            json!({
                "admin_id": "adm_target",
                "role": "trust_admin",
                "tenant_id": "ten_b",
                "acknowledge_widening": true,
            }),
        ),
        Call::new(
            Method::PATCH,
            OPERATOR_ROLE,
            "/admin/v1/operator-roles/rb_target",
            json!({"status": "disabled", "expected_revision": 1}),
        ),
        Call::new(
            Method::PATCH,
            OPERATOR_ROLE,
            "/admin/v1/operator-roles/rb_target_off",
            json!({"status": "enabled", "expected_revision": 1, "acknowledge_widening": true}),
        ),
        Call::new(
            Method::PATCH,
            OPERATOR,
            "/admin/v1/operators/adm_target",
            disabled,
        ),
    ]
}

/// The three operator lists (`OPERATOR_READ_ROUTES`), the credentials'
/// of `adm_target`.
fn operator_lists() -> Vec<Call> {
    [
        (OPERATORS, OPERATORS),
        (
            OPERATOR_CREDENTIALS,
            "/admin/v1/operators/adm_target/credentials",
        ),
        (OPERATOR_ROLES, OPERATOR_ROLES),
    ]
    .into_iter()
    .map(|(route, uri)| Call {
        route,
        method: Method::GET,
        uri: uri.to_owned(),
        body: String::new(),
        applied: StatusCode::OK,
    })
    .collect()
}

/// The three single-object operator reads (`OPERATOR_READ_ROUTES`):
/// `adm_target`, its credential `crd_target` and its binding `rb_target`.
fn operator_single_reads() -> Vec<Call> {
    [
        (OPERATOR, "/admin/v1/operators/adm_target"),
        (
            OPERATOR_CREDENTIAL,
            "/admin/v1/operators/adm_target/credentials/crd_target",
        ),
        (OPERATOR_ROLE, "/admin/v1/operator-roles/rb_target"),
    ]
    .into_iter()
    .map(|(route, uri)| Call {
        route,
        method: Method::GET,
        uri: uri.to_owned(),
        body: String::new(),
        applied: StatusCode::OK,
    })
    .collect()
}

/// Every write route of the operators and the reads: [`operator_writes`],
/// [`operator_lists`] and [`operator_single_reads`].
fn operator_calls() -> Vec<Call> {
    let mut calls = operator_writes();
    calls.extend(operator_lists());
    calls.extend(operator_single_reads());
    calls
}

/// Writes that the admin is refused only after its authorization, so with
/// the same bytes each time, and the code: the enrollment, the credential
/// add, the binding create and the binding enable without the
/// acknowledgement (422 `widening_not_acknowledged`, checked after the
/// caller's role), and the disable, the revocation and the binding disable
/// of a missing target (404 `not_found`). One per write route, the binding
/// `PATCH` twice.
fn refused_operator_writes() -> Vec<(Call, &'static str)> {
    let disabled = json!({"status": "disabled"});
    let unacknowledged = "widening_not_acknowledged";
    vec![
        (
            Call::new(Method::POST, OPERATORS, OPERATORS, key_body(NEW_KEY, false)),
            unacknowledged,
        ),
        (
            Call::new(
                Method::POST,
                OPERATOR_CREDENTIALS,
                "/admin/v1/operators/adm_target/credentials",
                key_body(ADDED_KEY, false),
            ),
            unacknowledged,
        ),
        (
            Call::new(
                Method::PATCH,
                OPERATOR_CREDENTIAL,
                "/admin/v1/operators/adm_target/credentials/crd_missing",
                disabled.clone(),
            ),
            "not_found",
        ),
        (
            Call::new(
                Method::POST,
                OPERATOR_ROLES,
                OPERATOR_ROLES,
                json!({"admin_id": "adm_target", "role": "trust_admin", "tenant_id": "ten_b"}),
            ),
            unacknowledged,
        ),
        (
            Call::new(
                Method::PATCH,
                OPERATOR_ROLE,
                "/admin/v1/operator-roles/rb_missing",
                json!({"status": "disabled", "expected_revision": 1}),
            ),
            "not_found",
        ),
        (
            Call::new(
                Method::PATCH,
                OPERATOR_ROLE,
                "/admin/v1/operator-roles/rb_target_off",
                json!({"status": "enabled", "expected_revision": 1}),
            ),
            unacknowledged,
        ),
        (
            Call::new(
                Method::PATCH,
                OPERATOR,
                "/admin/v1/operators/adm_missing",
                disabled,
            ),
            "not_found",
        ),
    ]
}

/// The operator writes naming a missing operator, credential or binding,
/// each well-formed and acknowledged where it widens: the admin's is the
/// 404 `not_found` of the missing target, and a caller without the role
/// must get the 403 it gets for an existing one, decided before any target
/// is read.
fn missing_target_writes() -> Vec<Call> {
    let disabled = json!({"status": "disabled"});
    vec![
        Call::new(
            Method::POST,
            OPERATOR_CREDENTIALS,
            "/admin/v1/operators/adm_missing/credentials",
            key_body(ADDED_KEY, true),
        ),
        Call::new(
            Method::PATCH,
            OPERATOR_CREDENTIAL,
            "/admin/v1/operators/adm_target/credentials/crd_missing",
            disabled.clone(),
        ),
        Call::new(
            Method::POST,
            OPERATOR_ROLES,
            OPERATOR_ROLES,
            json!({
                "admin_id": "adm_missing",
                "role": "trust_admin",
                "tenant_id": "ten_b",
                "acknowledge_widening": true,
            }),
        ),
        Call::new(
            Method::PATCH,
            OPERATOR_ROLE,
            "/admin/v1/operator-roles/rb_missing",
            json!({"status": "disabled", "expected_revision": 1}),
        ),
        Call::new(
            Method::PATCH,
            OPERATOR_ROLE,
            "/admin/v1/operator-roles/rb_missing",
            json!({"status": "enabled", "expected_revision": 1, "acknowledge_widening": true}),
        ),
        Call::new(
            Method::PATCH,
            OPERATOR,
            "/admin/v1/operators/adm_missing",
            disabled,
        ),
    ]
}

/// `adm_target` ([`TARGET`]) with `crd_target` and `rb_target`, and
/// `rb_target_off`, disabled.
async fn seed_targets(pool: &PgPool) {
    let enabled = Some(Status::Enabled);
    operator(
        pool,
        "target",
        TARGET,
        AdminRole::Auditor,
        Some("ten_a"),
        enabled,
    )
    .await;
    let binding = registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: "rb_target_off".into(),
            admin_id: "adm_target".into(),
            role: AdminRole::Auditor,
            tenant_id: Some("ten_b".into()),
            status: Status::Disabled,
        },
    )
    .await
    .unwrap();
    assert_eq!(binding.revision, 1);
}

impl Fixture {
    /// `call` through the router, with the verified peer `peer` when given
    /// and `headers`, as [`get_with`] sends a `GET`: a write with its body
    /// and `Content-Type: application/json`, checked to carry every header
    /// given before it is sent.
    async fn call(&self, peer: Option<&str>, call: &Call, headers: &[(&str, String)]) -> Answer {
        if call.method == Method::GET {
            return self.get(peer, &call.uri, headers).await;
        }
        let mut request = Request::builder()
            .method(&call.method)
            .uri(&call.uri)
            .header(header::CONTENT_TYPE, "application/json");
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let mut request = request.body(Body::from(call.body.clone())).unwrap();
        if let Some(peer) = peer {
            request = with_admin_peer(request, peer);
        }
        for (name, value) in headers {
            assert!(
                request
                    .headers()
                    .get_all(*name)
                    .iter()
                    .any(|sent| sent == value.as_str()),
                "{}: the request does not carry {name}: {value}",
                call.uri
            );
        }
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        Answer {
            status,
            headers,
            body,
        }
    }

    /// `answer` is what the admin gets when `call` applies or reads: its
    /// status, JSON with the catalogue's `Cache-Control`, and, for a
    /// write, `"result":"applied"`.
    #[track_caller]
    fn assert_applied(&self, answer: &Answer, call: &Call, who: &str) {
        let what = format!("{} {} as {who}", call.method, call.uri);
        assert_eq!(answer.status, call.applied, "{what}: {:?}", answer.body);
        assert_eq!(
            answer.header(header::CONTENT_TYPE).as_deref(),
            Some("application/json"),
            "{what}"
        );
        assert_eq!(
            answer.header(header::CACHE_CONTROL).as_deref(),
            Some(self.cache_control.as_str()),
            "{what}"
        );
        if call.method != Method::GET {
            assert_eq!(answer.json()["result"], "applied", "{what}");
        }
    }
}

/// The operator routes never take a claim, a token, a session or a header
/// as operator authority. Every one of the six write routes
/// ([`operator_writes`], well-formed and acknowledged, each one the admin's
/// applies) and the three lists, with every header set naming the admin
/// ([`header_sets`]), is the catalogue's 401 `unauthenticated`, the same
/// bytes each time, without a peer and with a verified key that names no
/// credential; with a usable credential without the role (`ten_a`'s
/// `trust_admin`) the one 403 `forbidden`, whatever the headers. With the
/// admin as the peer, every header set leaves the answer as it is, byte
/// for byte: the lists (200) and a write per route refused after the
/// admin's authorization ([`refused_operator_writes`]: 422 without the
/// acknowledgement, 404 for a missing target). None of them writes
/// anything. The control: the admin's writes then apply, each with every
/// claim-shaped or every key-valued header attached.
#[tokio::test]
async fn a22_neg_the_operator_write_routes_never_take_a_claim_a_token_or_a_header_as_authority() {
    let fixture = fixture().await;
    seed_targets(&fixture.pool).await;
    // The calls fill every operator route of the router.
    let calls = operator_calls();
    for (method, route) in ADMIN_WRITE_ROUTES
        .iter()
        .filter(|(_, route)| route.starts_with("/admin/v1/operator"))
        .cloned()
        .chain(OPERATOR_READ_ROUTES.map(|route| (Method::GET, route)))
    {
        assert!(
            calls
                .iter()
                .any(|call| call.method == method && call.route == route),
            "{method} {route}: not probed"
        );
    }
    let unauthenticated = wire_error("unauthenticated");
    let forbidden = wire_error("forbidden");
    let admin = key(ADMIN);
    let sets = header_sets(&admin);
    let before = ledger(&fixture.pool).await;

    let unknown = key(UNKNOWN);
    let mut first_401: Option<Answer> = None;
    let mut first_403: Option<Answer> = None;
    for call in &calls {
        for (label, headers) in &sets {
            for (who, peer) in [
                ("without a peer", None),
                ("as a never-registered key", Some(unknown.as_str())),
            ] {
                let what = format!("{} {} {who}, {label}", call.method, call.uri);
                let answer = fixture.call(peer, call, headers).await;
                assert_wire_error(&answer, &unauthenticated, &what);
                let first = first_401.get_or_insert_with(|| answer.clone());
                assert_eq!(&answer, first, "{what}: not the same 401");
            }
            let what = format!(
                "{} {} as ten_a's trust_admin, {label}",
                call.method, call.uri
            );
            let answer = fixture.call(Some(&key(TRUST_A)), call, headers).await;
            assert_wire_error(&answer, &forbidden, &what);
            let first = first_403.get_or_insert_with(|| answer.clone());
            assert_eq!(&answer, first, "{what}: not the same 403");
        }
    }

    // The admin: a header changes nothing in the answer.
    let mut admin_calls: Vec<(Call, Option<WireError>)> = refused_operator_writes()
        .into_iter()
        .map(|(call, code)| (call, Some(wire_error(code))))
        .collect();
    admin_calls.extend(
        operator_lists()
            .into_iter()
            .chain(operator_single_reads())
            .map(|call| (call, None)),
    );
    for (call, refusal) in &admin_calls {
        let plain = fixture.call(Some(&admin), call, &[]).await;
        match refusal {
            Some(refusal) => {
                assert_wire_error(&plain, refusal, &format!("{} {}", call.method, call.uri))
            }
            None => fixture.assert_applied(&plain, call, "the admin"),
        }
        for (label, headers) in &sets {
            let answer = fixture.call(Some(&admin), call, headers).await;
            assert_eq!(
                answer, plain,
                "{} {} as the admin, {label}: a header changed the answer",
                call.method, call.uri
            );
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("an operator route under headers", &before, &after);

    // The control: the admin's writes apply, with every claim-shaped or
    // every key-valued header attached.
    let attached = [claim_headers(), key_headers(&admin)];
    for (call, headers) in operator_writes().iter().zip(attached.iter().cycle()) {
        let answer = fixture.call(Some(&admin), call, headers).await;
        fixture.assert_applied(&answer, call, "the admin with headers");
    }
    fixture.drop().await;
}

/// Each operator write and list needs an instance `security_admin`: every
/// other role and scope of the fixture (an instance `auditor`, `ten_a`'s
/// and `ten_b`'s `trust_admin`, `ten_b`'s `auditor`, `ten_a`'s
/// `client_admin`, `ten_a`'s `auditor` that the writes target, and an
/// operator whose instance `security_admin` binding is disabled, after it
/// listed with it as the control) gets on each of the six write routes
/// ([`operator_writes`], each one the admin's applies, and
/// [`missing_target_writes`], naming a missing target) and the three lists
/// the one 403 `forbidden`, the same bytes each time, for an existing and a
/// missing target alike (the role is decided before any target is read),
/// and no row and no operation is created: the whole database is as it
/// was. The controls: the admin gets the 404 of each missing target, lists
/// (200), and its same writes then apply (201, 200).
#[tokio::test]
async fn a22_neg_each_operator_write_needs_an_instance_security_admin() {
    let fixture = fixture().await;
    seed_targets(&fixture.pool).await;
    let forbidden = wire_error("forbidden");
    let admin = key(ADMIN);
    let mut calls = operator_calls();
    calls.extend(missing_target_writes());

    // The control before the lever: the binding lists.
    for call in operator_lists() {
        let answer = fixture.call(Some(&key(BIND_OFF)), &call, &[]).await;
        fixture.assert_applied(&answer, &call, "its key before the lever");
    }
    let binding = registry::test_support::update_admin_role_binding(
        &fixture.pool,
        "rb_bind_off",
        1,
        &AdminRoleBindingChanges {
            status: Status::Disabled,
        },
    )
    .await
    .unwrap();
    assert_eq!((binding.status, binding.revision), (Status::Disabled, 2));

    let lacking = [
        ("an instance auditor", AUD_I),
        ("ten_a's trust_admin", TRUST_A),
        ("ten_b's trust_admin", TRUST_B),
        ("ten_b's auditor", AUD_B),
        ("ten_a's client_admin", CLIENT_A),
        ("ten_a's auditor, the writes' target", TARGET),
        (
            "an operator whose security_admin binding is disabled",
            BIND_OFF,
        ),
    ];
    let before = ledger(&fixture.pool).await;
    let mut first: Option<Answer> = None;
    for (who, seed) in lacking {
        for call in &calls {
            let what = format!("{} {} as {who}", call.method, call.uri);
            let answer = fixture.call(Some(&key(seed)), call, &[]).await;
            assert_wire_error(&answer, &forbidden, &what);
            let first = first.get_or_insert_with(|| answer.clone());
            assert_eq!(&answer, first, "{what}: not the same 403");
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("an operator write without the role", &before, &after);

    // The controls: the admin gets the 404 of each missing target (writing
    // nothing), lists, and its same writes apply.
    let not_found = wire_error("not_found");
    for call in missing_target_writes() {
        let answer = fixture.call(Some(&admin), &call, &[]).await;
        let what = format!("{} {} as the admin", call.method, call.uri);
        assert_wire_error(&answer, &not_found, &what);
    }
    assert_unchanged(
        "the admin's writes to missing targets",
        &after,
        &ledger(&fixture.pool).await,
    );
    for call in operator_lists() {
        let answer = fixture.call(Some(&admin), &call, &[]).await;
        fixture.assert_applied(&answer, &call, "the admin");
    }
    for call in operator_writes() {
        let answer = fixture.call(Some(&admin), &call, &[]).await;
        fixture.assert_applied(&answer, &call, "the admin");
    }
    fixture.drop().await;
}

/// Each lever flips an operator write or list of an instance
/// `security_admin` to a refusal, writing nothing. The controls first:
/// before its lever, each of the three operators enrolls a key of its own
/// (201) and lists (200). Then, on each of the six write routes
/// ([`operator_writes`], each one the admin's applies) and the three
/// lists, a revoked credential and a disabled identity get, byte for byte,
/// the answer of a never-registered key, the 401 `unauthenticated`; a
/// disabled binding, whose credential is still usable, gets byte for byte
/// the answer of a usable key without the role (`ten_a`'s `client_admin`),
/// the 403 `forbidden` (`admin_http`, "401 versus 403": a usable
/// credential without a binding of the role is 403, not 401). The whole
/// database is as it was. The control after the levers: the admin's same
/// writes apply.
#[tokio::test]
async fn a22_neg_each_lever_flips_an_operator_write_to_the_answer_of_a_key_that_does_not_authenticate_or_lacks_the_role()
 {
    let fixture = fixture().await;
    seed_targets(&fixture.pool).await;
    let unauthenticated = wire_error("unauthenticated");
    let forbidden = wire_error("forbidden");
    let calls = operator_calls();

    // The controls: before its lever, each operator writes and reads.
    for (seed, own_key) in [(REVOKED, 0x33), (ID_OFF, 0x34), (BIND_OFF, 0x35)] {
        let enroll = Call::new(Method::POST, OPERATORS, OPERATORS, key_body(own_key, true));
        let answer = fixture.call(Some(&key(seed)), &enroll, &[]).await;
        fixture.assert_applied(&answer, &enroll, "its key before the lever");
        for call in operator_lists() {
            let answer = fixture.call(Some(&key(seed)), &call, &[]).await;
            fixture.assert_applied(&answer, &call, "its key before the lever");
        }
    }
    // The levers.
    let revoked =
        registry::test_support::revoke_admin_credential(&fixture.pool, "crd_revoked", at(2))
            .await
            .unwrap();
    assert_eq!(
        (revoked.status, revoked.revoked_at),
        (Status::Disabled, Some(at(2)))
    );
    let disabled = registry::test_support::disable_admin_identity(&fixture.pool, "adm_id_off")
        .await
        .unwrap();
    assert_eq!(disabled.status, Status::Disabled);
    let binding = registry::test_support::update_admin_role_binding(
        &fixture.pool,
        "rb_bind_off",
        1,
        &AdminRoleBindingChanges {
            status: Status::Disabled,
        },
    )
    .await
    .unwrap();
    assert_eq!((binding.status, binding.revision), (Status::Disabled, 2));

    let before = ledger(&fixture.pool).await;
    for call in &calls {
        let request = format!("{} {}", call.method, call.uri);
        let unknown = fixture.call(Some(&key(UNKNOWN)), call, &[]).await;
        assert_wire_error(
            &unknown,
            &unauthenticated,
            &format!("{request} as a never-registered key"),
        );
        let role_less = fixture.call(Some(&key(CLIENT_A)), call, &[]).await;
        assert_wire_error(
            &role_less,
            &forbidden,
            &format!("{request} as ten_a's client_admin"),
        );
        for (lever, seed, reference) in [
            ("a revoked credential", REVOKED, &unknown),
            ("a disabled identity", ID_OFF, &unknown),
            ("a disabled binding", BIND_OFF, &role_less),
        ] {
            let answer = fixture.call(Some(&key(seed)), call, &[]).await;
            assert_eq!(
                &answer, reference,
                "{request} as {lever}: not the same answer"
            );
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("an operator write after a lever", &before, &after);

    // The control after the levers: the admin's same writes apply.
    for call in operator_writes() {
        let answer = fixture.call(Some(&key(ADMIN)), &call, &[]).await;
        fixture.assert_applied(&answer, &call, "the admin");
    }
    fixture.drop().await;
}

// ---------------------------------------------------------------------------
// The operator writes under the gate (202)

/// `adm_sec_two`: a second instance `security_admin`, the approver of the
/// gate tests (seeded there only).
const SEC_TWO: u8 = 0x36;

/// The four gated operator writes of [`operator_writes`] (each one the
/// admin's applies with the gate off) and the kind of the operation each
/// is under the gate: the enrollment, the credential add, the binding
/// create and the binding enable. The other three narrow and are never
/// gated.
fn gated_operator_writes() -> Vec<(Call, &'static str)> {
    let writes = operator_writes();
    [
        (0, "operator_enroll"),
        (1, "operator_credential_add"),
        (3, "operator_role_binding_create"),
        (5, "operator_role_binding_enable"),
    ]
    .into_iter()
    .map(|(index, kind)| (writes[index].clone(), kind))
    .collect()
}

/// The approve of `operation` that echoes its digest and revision.
fn approve_of(operation: &Value) -> Call {
    let id = operation["id"].as_str().unwrap();
    Call {
        route: INSTANCE_APPROVE,
        method: Method::POST,
        uri: INSTANCE_APPROVE.replace("{operation}", id),
        body: json!({
            "request_digest": operation["request_digest"],
            "expected_revision": operation["expected_revision"],
        })
        .to_string(),
        applied: StatusCode::OK,
    }
}

impl Fixture {
    /// `answer` is the admin's gated write `call`'s 202: JSON with the
    /// catalogue's `Cache-Control`, exactly
    /// `{"result":"pending","operation":{...}}`, the operation an open
    /// instance operation of `kind` requested by `adm_first`. The operation
    /// is returned.
    #[track_caller]
    fn assert_pending(&self, answer: &Answer, call: &Call, kind: &str) -> Value {
        let what = format!("{} {} as the admin", call.method, call.uri);
        assert_eq!(
            answer.status,
            StatusCode::ACCEPTED,
            "{what}: {:?}",
            answer.body
        );
        assert_eq!(
            answer.header(header::CONTENT_TYPE).as_deref(),
            Some("application/json"),
            "{what}"
        );
        assert_eq!(
            answer.header(header::CACHE_CONTROL).as_deref(),
            Some(self.cache_control.as_str()),
            "{what}"
        );
        let json = answer.json();
        let members: Vec<&String> = json.as_object().unwrap().keys().collect();
        assert_eq!(members, ["operation", "result"], "{what}");
        assert_eq!(json["result"], "pending", "{what}");
        let operation = json["operation"].clone();
        assert_eq!(operation["kind"], kind, "{what}");
        assert_eq!(operation["tenant_id"], Value::Null, "{what}");
        assert_eq!(operation["actor_id"], "adm_first", "{what}");
        assert_eq!(operation["outcome"], "pending", "{what}");
        operation
    }

    /// The outcome of the instance operation `id`, as the admin reads it.
    async fn outcome(&self, id: &str) -> Value {
        let uri = format!("/admin/v1/operations/{id}");
        let answer = self.get(Some(&key(ADMIN)), &uri, &[]).await;
        assert_eq!(answer.status, StatusCode::OK, "{uri}: {:?}", answer.body);
        answer.json()["outcome"].clone()
    }

    /// `adm_sec_two` ([`SEC_TWO`]), then `widening_second_approver` turned
    /// on over the wire: the admin's toggle at the bootstrapped policy's
    /// revision 1 is a pending `instance_security_policy_update` (202), and
    /// `adm_sec_two` approves it (200: the policy, exactly its six members,
    /// the flag on, revision 2, the audit sink's two members present and
    /// `null`).
    async fn gate_on(&self) {
        operator(
            &self.pool,
            "sec_two",
            SEC_TWO,
            AdminRole::SecurityAdmin,
            None,
            Some(Status::Enabled),
        )
        .await;
        let toggle = Call::new(
            Method::PATCH,
            INSTANCE_SECURITY_POLICY,
            INSTANCE_SECURITY_POLICY,
            json!({"widening_second_approver": true, "expected_revision": 1}),
        );
        let answer = self.call(Some(&key(ADMIN)), &toggle, &[]).await;
        let operation = self.assert_pending(&answer, &toggle, "instance_security_policy_update");
        let approve = approve_of(&operation);
        let answer = self.call(Some(&key(SEC_TWO)), &approve, &[]).await;
        assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
        let policy = &answer.json()["object"];
        let what = "the approve of the toggle on";
        assert_policy_members(policy, what);
        assert_no_audit_sink(policy, what);
        assert_eq!(policy["widening_second_approver"], true);
        assert_eq!(policy["revision"], 2);
    }
}

/// Under the gate (`widening_second_approver` on, turned on over the wire),
/// the instance `security_admin`'s credential is what makes a gated
/// operator write a pending operation: on each of the four gated writes
/// ([`gated_operator_writes`]: the enrollment, the credential add, the
/// binding create and the binding enable), every other role and scope of
/// the fixture (an instance `auditor`, `ten_a`'s and `ten_b`'s
/// `trust_admin`, `ten_b`'s `auditor`, `ten_a`'s `client_admin`, `ten_a`'s
/// `auditor` that the writes target) gets the one 403 `forbidden`, the same
/// bytes each time, writing nothing; then the admin's same request, the
/// same route and the same body, is 202 with a pending instance operation
/// of the write's kind requested by `adm_first`, which wrote the operation
/// and its event only (one per write, the audit chain moved by one): the
/// positive control of each route under the gate.
#[tokio::test]
async fn a22_pos_under_the_gate_the_security_admins_operator_write_is_202_where_others_are_403() {
    let fixture = fixture().await;
    seed_targets(&fixture.pool).await;
    fixture.gate_on().await;
    let forbidden = wire_error("forbidden");
    let lacking = [
        ("an instance auditor", AUD_I),
        ("ten_a's trust_admin", TRUST_A),
        ("ten_b's trust_admin", TRUST_B),
        ("ten_b's auditor", AUD_B),
        ("ten_a's client_admin", CLIENT_A),
        ("ten_a's auditor, the writes' target", TARGET),
    ];
    let mut first: Option<Answer> = None;
    for (call, kind) in gated_operator_writes() {
        let before = ledger(&fixture.pool).await;
        for (who, seed) in lacking {
            let what = format!("{} {} as {who}", call.method, call.uri);
            let answer = fixture.call(Some(&key(seed)), &call, &[]).await;
            assert_wire_error(&answer, &forbidden, &what);
            let first = first.get_or_insert_with(|| answer.clone());
            assert_eq!(&answer, first, "{what}: not the same 403");
        }
        let refused = ledger(&fixture.pool).await;
        assert_unchanged("a gated operator write without the role", &before, &refused);

        let answer = fixture.call(Some(&key(ADMIN)), &call, &[]).await;
        let operation = fixture.assert_pending(&answer, &call, kind);
        let id = operation["id"].as_str().unwrap();
        assert_eq!(fixture.outcome(id).await, "pending", "{kind}");
        let after = ledger(&fixture.pool).await;
        assert_eq!(after.head, before.head + 1, "{kind}: one event");
        let written = [
            "administrative_operation",
            "audit_chain_head",
            "audit_event",
        ];
        for (old, new) in before.tables.iter().zip(&after.tables) {
            if !written.contains(&new.0.as_str()) {
                assert!(old == new, "{kind}: a write in the table {}", new.0);
            }
        }
    }
    fixture.drop().await;
}

/// Under the gate, the requester of a pending operator write cannot
/// approve it on the wire, and a second instance `security_admin` can.
/// The admin's four gated writes ([`gated_operator_writes`]) are pending;
/// its approve of each, echoing the operation's digest and revision, is
/// the one 403 `forbidden`, byte for byte the approve of an instance
/// `auditor` (a credential without the role), and stays that 403 with
/// every header set naming `adm_sec_two` ([`header_sets`]), so a header
/// never lends it another approver's authority; nothing is written, each
/// operation stays `pending`, and the three operator lists are byte for
/// byte as before the writes (no operator, credential or binding exists
/// yet). The control: `adm_sec_two`'s approve of each is 200
/// `{"result":"applied","operation_id":...}`, the operation then
/// `applied`, and the lists then hold the enrolled operator, the added
/// credential and the created binding the plans name, and the re-enabled
/// binding at revision 2.
#[tokio::test]
async fn a22_neg_the_requester_never_approves_its_own_operator_write_on_the_wire() {
    let fixture = fixture().await;
    seed_targets(&fixture.pool).await;
    fixture.gate_on().await;
    let admin = key(ADMIN);
    let lists = operator_lists();
    let mut before = Vec::new();
    for call in &lists {
        before.push(fixture.call(Some(&admin), call, &[]).await);
    }
    let mut operations = Vec::new();
    for (call, kind) in gated_operator_writes() {
        let answer = fixture.call(Some(&admin), &call, &[]).await;
        operations.push(fixture.assert_pending(&answer, &call, kind));
    }

    let forbidden = wire_error("forbidden");
    let sets = header_sets(&key(SEC_TWO));
    let written = ledger(&fixture.pool).await;
    for operation in &operations {
        let kind = operation["kind"].as_str().unwrap();
        let approve = approve_of(operation);
        let role_less = fixture.call(Some(&key(AUD_I)), &approve, &[]).await;
        assert_wire_error(
            &role_less,
            &forbidden,
            &format!("{kind}: an auditor's approve"),
        );
        for (label, headers) in &sets {
            let what = format!("{kind}: the requester's approve, {label}");
            let answer = fixture.call(Some(&admin), &approve, headers).await;
            assert_wire_error(&answer, &forbidden, &what);
            assert_eq!(
                answer, role_less,
                "{what}: not the 403 of a role-less approver"
            );
        }
        let id = operation["id"].as_str().unwrap();
        assert_eq!(fixture.outcome(id).await, "pending", "{kind}");
    }
    assert_unchanged(
        "the requester's approves",
        &written,
        &ledger(&fixture.pool).await,
    );
    for (call, earlier) in lists.iter().zip(&before) {
        let answer = fixture.call(Some(&admin), call, &[]).await;
        assert_eq!(
            &answer, earlier,
            "{}: an object exists before its approval",
            call.uri
        );
    }

    // The control: a second instance security_admin approves each.
    for operation in &operations {
        let kind = operation["kind"].as_str().unwrap();
        let id = operation["id"].as_str().unwrap();
        let answer = fixture
            .call(Some(&key(SEC_TWO)), &approve_of(operation), &[])
            .await;
        assert_eq!(answer.status, StatusCode::OK, "{kind}: {:?}", answer.body);
        let json = answer.json();
        assert_eq!(json["result"], "applied", "{kind}");
        assert_eq!(json["operation_id"], id, "{kind}");
        assert_eq!(fixture.outcome(id).await, "applied", "{kind}");
    }
    let plan = |index: usize| -> Value {
        serde_json::from_str(operations[index]["plan"].as_str().unwrap()).unwrap()
    };
    let listed = |answer: &Answer, member: &str| -> Vec<Value> {
        answer.json()[member].as_array().unwrap().clone()
    };
    let operators = fixture.call(Some(&admin), &lists[0], &[]).await;
    let enrolled = plan(0)["admin_id"].clone();
    assert!(
        listed(&operators, "operators")
            .iter()
            .any(|operator| operator["id"] == enrolled && operator["status"] == "enabled"),
        "the enrolled operator {enrolled} is not listed"
    );
    let credentials = fixture.call(Some(&admin), &lists[1], &[]).await;
    let added = plan(1)["credential_id"].clone();
    assert!(
        listed(&credentials, "credentials")
            .iter()
            .any(|credential| {
                credential["id"] == added && credential["admin_id"] == "adm_target"
            }),
        "the added credential {added} is not listed"
    );
    let roles = listed(
        &fixture.call(Some(&admin), &lists[2], &[]).await,
        "operator_roles",
    );
    let created = plan(2)["binding_id"].clone();
    assert!(
        roles.iter().any(|binding| binding["id"] == created
            && binding["admin_id"] == "adm_target"
            && binding["role"] == "trust_admin"
            && binding["tenant_id"] == "ten_b"
            && binding["status"] == "enabled"),
        "the created binding {created} is not listed"
    );
    assert!(
        roles.iter().any(|binding| binding["id"] == "rb_target_off"
            && binding["status"] == "enabled"
            && binding["revision"] == 2),
        "rb_target_off is not enabled"
    );
    fixture.drop().await;
}

// ---------------------------------------------------------------------------
// The keyset versions read

/// `adm_kv_revoked`: a `trust_admin` of `ten_a` whose credential the keyset
/// lever test revokes.
const KV_REVOKED: u8 = 0x36;
/// `adm_kv_id_off`: a `trust_admin` of `ten_a` whose identity the keyset
/// lever test disables.
const KV_ID_OFF: u8 = 0x37;
/// `adm_kv_bind_off`: a `trust_admin` of `ten_a` whose binding the keyset
/// lever test disables.
const KV_BIND_OFF: u8 = 0x38;

/// The versions reads the keyset tests drive, on `ten_a`'s path: its
/// keyset `ks_a1` (one enabled version, `kv_a1`; [`seed_keysets`]) and a
/// missing keyset.
fn keyset_reads() -> [String; 2] {
    [
        versions_uri("ten_a", "ks_a1"),
        versions_uri("ten_a", "ks_missing"),
    ]
}

impl Fixture {
    /// `answer` is the versions read of a keyset holding the one version
    /// `id`: 200, JSON with the catalogue's `Cache-Control`, that version
    /// alone and `next` `null`.
    #[track_caller]
    fn assert_reads_version(&self, answer: &Answer, id: &str, what: &str) {
        assert_eq!(answer.status, StatusCode::OK, "{what}: {:?}", answer.body);
        assert_eq!(
            answer.header(header::CONTENT_TYPE).as_deref(),
            Some("application/json"),
            "{what}"
        );
        assert_eq!(
            answer.header(header::CACHE_CONTROL).as_deref(),
            Some(self.cache_control.as_str()),
            "{what}"
        );
        let json = answer.json();
        let versions = json["versions"].as_array().expect("versions");
        let ids: Vec<&str> = versions
            .iter()
            .map(|version| version["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, [id], "{what}");
        assert_eq!(json["next"], Value::Null, "{what}");
    }
}

/// The keyset versions read is the path's tenant's `trust_admin`'s alone,
/// and no claim, token, session or header makes it anyone else's. `ten_a`'s
/// `trust_admin` reads `ten_a`'s keyset (200, its one version) and gets the
/// 404 `not_found` of a missing one, the same bytes with every header set
/// ([`header_sets`], each naming that `trust_admin`'s exact key);
/// `ten_b`'s reads its own. Every other usable credential of the fixture
/// (the instance `security_admin`, which holds no tenant binding, an
/// instance `auditor`, `ten_a`'s `auditor`, `ten_a`'s `client_admin`,
/// `ten_b`'s `trust_admin` and `auditor`) gets on `ten_a`'s keyset and on
/// the missing one, with every header set, byte for byte the 403
/// `forbidden` of a read on a tenant that does not exist, decided before
/// any row is read; no peer and a key no row names get, with every header
/// set, the 401 `unauthenticated` of an operation list without a peer.
/// Nothing is written.
#[tokio::test]
async fn a22_neg_the_keyset_versions_read_is_one_403_for_every_credential_but_the_tenants_trust_admin()
 {
    let fixture = fixture().await;
    seed_keysets(&fixture.pool).await;
    seed_targets(&fixture.pool).await;
    let unauthenticated = wire_error("unauthenticated");
    let forbidden = wire_error("forbidden");
    let trust_a = key(TRUST_A);
    let sets = header_sets(&trust_a);
    let [read_uri, missing_uri] = keyset_reads();

    // The controls: the tenants' trust_admins read.
    let read = fixture.get(Some(&trust_a), &read_uri, &[]).await;
    fixture.assert_reads_version(
        &read,
        "kv_a1",
        &format!("ten_a's trust_admin GET {read_uri}"),
    );
    let missing = fixture.get(Some(&trust_a), &missing_uri, &[]).await;
    assert_wire_error(
        &missing,
        &fixture.not_found,
        &format!("ten_a's trust_admin GET {missing_uri}"),
    );
    let b_uri = versions_uri("ten_b", "ks_b1");
    let b_read = fixture.get(Some(&key(TRUST_B)), &b_uri, &[]).await;
    fixture.assert_reads_version(
        &b_read,
        "kv_b1",
        &format!("ten_b's trust_admin GET {b_uri}"),
    );
    let before = ledger(&fixture.pool).await;
    for (label, headers) in &sets {
        for (uri, plain) in [(&read_uri, &read), (&missing_uri, &missing)] {
            let answer = fixture.get(Some(&trust_a), uri, headers).await;
            assert_eq!(
                &answer, plain,
                "GET {uri} as ten_a's trust_admin, {label}: a header changed the answer"
            );
        }
    }

    // The 403 of a tenant that does not exist.
    let unknown_tenant = versions_uri("ten_zzz", "ks_a1");
    let reference_403 = fixture.get(Some(&key(ADMIN)), &unknown_tenant, &[]).await;
    assert_wire_error(
        &reference_403,
        &forbidden,
        &format!("the instance security_admin GET {unknown_tenant}"),
    );
    let lacking = [
        ("the instance security_admin", ADMIN),
        ("an instance auditor", AUD_I),
        ("ten_a's auditor", TARGET),
        ("ten_a's client_admin", CLIENT_A),
        ("ten_b's trust_admin", TRUST_B),
        ("ten_b's auditor", AUD_B),
    ];
    let mut probed = 0;
    for (who, seed) in lacking {
        for uri in [&read_uri, &missing_uri] {
            for (label, headers) in &sets {
                let what = format!("GET {uri} as {who}, {label}");
                let answer = fixture.get(Some(&key(seed)), uri, headers).await;
                assert_eq!(answer, reference_403, "{what}: not the one 403");
                probed += 1;
            }
        }
    }
    assert_eq!(probed, lacking.len() * 2 * sets.len());

    // No peer, and a key no row names: the 401 of a read without a peer.
    let list = "/admin/v1/tenants/ten_a/operations";
    let reference_401 = fixture.get(None, list, &[]).await;
    assert_wire_error(
        &reference_401,
        &unauthenticated,
        &format!("GET {list} without a peer"),
    );
    let unknown = key(UNKNOWN);
    for (who, peer) in [
        ("without a peer", None),
        ("as a never-registered key", Some(unknown.as_str())),
    ] {
        for uri in [&read_uri, &missing_uri] {
            for (label, headers) in &sets {
                let answer = fixture.get(peer, uri, headers).await;
                assert_eq!(
                    answer, reference_401,
                    "GET {uri} {who}, {label}: not the one 401"
                );
            }
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("the versions reads", &before, &after);
    fixture.drop().await;
}

/// Each lever flips the keyset versions read of a `trust_admin` of
/// `ten_a`. The controls first: before its lever, each of three such
/// operators reads `ten_a`'s keyset and the missing one byte for byte as
/// `ten_a`'s `trust_admin` does (200, 404). Then, on both, a revoked
/// credential and a disabled identity get byte for byte the answer of a
/// never-registered key, the 401 `unauthenticated`, so the missing keyset
/// is no 404 to them; a disabled binding, whose credential is still usable,
/// gets byte for byte the answer of a usable key without the role
/// (`ten_a`'s `client_admin`), the 403 `forbidden`, as for the operator
/// writes. Nothing is written. The control after the levers: `ten_a`'s
/// `trust_admin` still reads the same bytes.
#[tokio::test]
async fn a22_neg_each_lever_flips_the_keyset_versions_read_to_the_answer_of_a_key_that_does_not_authenticate_or_lacks_the_role()
 {
    let fixture = fixture().await;
    seed_keysets(&fixture.pool).await;
    let levered = [
        ("kv_revoked", KV_REVOKED),
        ("kv_id_off", KV_ID_OFF),
        ("kv_bind_off", KV_BIND_OFF),
    ];
    for (name, seed) in levered {
        operator(
            &fixture.pool,
            name,
            seed,
            AdminRole::TrustAdmin,
            Some("ten_a"),
            Some(Status::Enabled),
        )
        .await;
    }
    let unauthenticated = wire_error("unauthenticated");
    let forbidden = wire_error("forbidden");
    let reads = keyset_reads();

    // The controls: before its lever, each reads as ten_a's trust_admin.
    let mut trust_answers = Vec::new();
    for uri in &reads {
        let reference = fixture.get(Some(&key(TRUST_A)), uri, &[]).await;
        for (name, seed) in levered {
            let answer = fixture.get(Some(&key(seed)), uri, &[]).await;
            assert_eq!(
                answer, reference,
                "GET {uri} as adm_{name} before its lever: not the trust_admin's answer"
            );
        }
        trust_answers.push(reference);
    }
    fixture.assert_reads_version(&trust_answers[0], "kv_a1", &reads[0]);
    assert_wire_error(&trust_answers[1], &fixture.not_found, &reads[1]);

    // The levers.
    let revoked =
        registry::test_support::revoke_admin_credential(&fixture.pool, "crd_kv_revoked", at(2))
            .await
            .unwrap();
    assert_eq!(
        (revoked.status, revoked.revoked_at),
        (Status::Disabled, Some(at(2)))
    );
    let disabled = registry::test_support::disable_admin_identity(&fixture.pool, "adm_kv_id_off")
        .await
        .unwrap();
    assert_eq!(disabled.status, Status::Disabled);
    let binding = registry::test_support::update_admin_role_binding(
        &fixture.pool,
        "rb_kv_bind_off",
        1,
        &AdminRoleBindingChanges {
            status: Status::Disabled,
        },
    )
    .await
    .unwrap();
    assert_eq!((binding.status, binding.revision), (Status::Disabled, 2));

    let before = ledger(&fixture.pool).await;
    for uri in &reads {
        let unknown = fixture.get(Some(&key(UNKNOWN)), uri, &[]).await;
        assert_wire_error(
            &unknown,
            &unauthenticated,
            &format!("GET {uri} as a never-registered key"),
        );
        let role_less = fixture.get(Some(&key(CLIENT_A)), uri, &[]).await;
        assert_wire_error(
            &role_less,
            &forbidden,
            &format!("GET {uri} as ten_a's client_admin"),
        );
        for (lever, seed, reference) in [
            ("a revoked credential", KV_REVOKED, &unknown),
            ("a disabled identity", KV_ID_OFF, &unknown),
            ("a disabled binding", KV_BIND_OFF, &role_less),
        ] {
            let answer = fixture.get(Some(&key(seed)), uri, &[]).await;
            assert_eq!(
                &answer, reference,
                "GET {uri} as {lever}: not the same answer"
            );
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a versions read after a lever", &before, &after);

    // The control after the levers.
    for (uri, reference) in reads.iter().zip(&trust_answers) {
        let answer = fixture.get(Some(&key(TRUST_A)), uri, &[]).await;
        assert_eq!(
            &answer, reference,
            "GET {uri} as ten_a's trust_admin after the levers"
        );
    }
    fixture.drop().await;
}

// ---------------------------------------------------------------------------
// The trust source writes

/// `adm_src_revoked`: a `trust_admin` of `ten_a` whose credential the
/// trust source lever test revokes.
const SRC_REVOKED: u8 = 0x40;
/// `adm_src_id_off`: a `trust_admin` of `ten_a` whose identity the trust
/// source lever test disables.
const SRC_ID_OFF: u8 = 0x41;
/// `adm_src_bind_off`: a `trust_admin` of `ten_a` whose binding the trust
/// source lever test disables.
const SRC_BIND_OFF: u8 = 0x42;

/// The discovery URL of every source of the trust source tests, and the
/// destination of the egress allowlist entry [`seed_sources`] adds.
const DISCOVERY: &str = "https://issuer.example/.well-known/openid-configuration";

/// The two sources of `ten_a` that [`seed_sources`] adds: the target of the
/// full-replace disable and the target of the short disable.
const SOURCE_FULL: &str = "tsrc_a_full";
const SOURCE_SHORT: &str = "tsrc_a_short";

/// The name of the seeded source `id`.
fn source_name(id: &str) -> String {
    id.replace("tsrc_", "source-")
}

/// The fifteen mutable members of an `oidc_discovery` source named `name`
/// with `status`, as the create and the full replace send them.
fn source_members(name: &str, status: &str) -> Value {
    json!({
        "name": name,
        "exact_issuer": "https://issuer.example",
        "discovery_url": DISCOVERY,
        "token_review_endpoint": null,
        "ca_bundle_ref": null,
        "ca_fingerprint": null,
        "reviewer_credential_ref": null,
        "review_timeout_ms": null,
        "audiences": ["https://identity.example.com"],
        "algorithms": ["ES256"],
        "proof_bounds": {},
        "assertion_profile": "on_demand_jwt",
        "stale_revocation_acknowledged": null,
        "replay_mode": "single_use",
        "status": status,
    })
}

/// The source object a write answers for the source `id` of `ten_a` named
/// `name`, with `status` at `revision` ([`source_members`], with its ID,
/// tenant, kind and the immutable members an `oidc_discovery` source leaves
/// `null`).
fn source_object(id: &str, name: &str, status: &str, revision: i64) -> Value {
    let mut object = source_members(name, status);
    object["id"] = json!(id);
    object["tenant_id"] = json!("ten_a");
    object["kind"] = json!("oidc_discovery");
    object["jwks_keyset_id"] = Value::Null;
    object["cluster_id"] = Value::Null;
    object["revision"] = json!(revision);
    object
}

/// The egress allowlist entry of [`DISCOVERY`] (the database's backstop
/// refuses a source without one), then [`SOURCE_FULL`] and
/// [`SOURCE_SHORT`], enabled `oidc_discovery` sources of `ten_a` at revision
/// 1 with the members of [`source_members`], written with
/// `registry::test_support`'s unaudited writers (the other tests' fixture
/// stays as it was).
async fn seed_sources(pool: &PgPool) {
    registry::test_support::create_egress_allowlist_entry(
        pool,
        &NewEgressAllowlistEntry {
            id: "egr_a22".into(),
            purpose: EgressPurpose::OidcDiscovery,
            exact_destination: DISCOVERY.into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    for id in [SOURCE_FULL, SOURCE_SHORT] {
        let source = registry::test_support::create_trust_source(
            pool,
            &NewTrustSource {
                id: id.into(),
                tenant_id: "ten_a".into(),
                name: source_name(id),
                kind: TrustSourceKind::OidcDiscovery,
                exact_issuer: "https://issuer.example".into(),
                discovery_url: Some(DISCOVERY.into()),
                jwks_keyset_id: None,
                cluster_id: None,
                token_review_endpoint: None,
                ca_bundle_ref: None,
                ca_fingerprint: None,
                reviewer_credential_ref: None,
                review_timeout_ms: None,
                audiences: vec!["https://identity.example.com".into()],
                algorithms: Some(vec!["ES256".into()]),
                proof_bounds: JsonObject::new(),
                assertion_profile: AssertionProfile::OnDemandJwt,
                stale_revocation_acknowledged: None,
                replay_mode: ReplayMode::SingleUse,
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
        assert_eq!(source.revision, 1, "{id}");
    }
}

/// The create of a source named `name` on `tenant`'s path: enabled,
/// acknowledged (every create is widening).
fn source_create(tenant: &str, name: &str) -> Call {
    let mut body = source_members(name, "enabled");
    body["kind"] = json!("oidc_discovery");
    body["jwks_keyset_id"] = Value::Null;
    body["acknowledge_widening"] = json!(true);
    Call::new(
        Method::POST,
        TRUST_SOURCES,
        &TRUST_SOURCES.replace("{tenant}", tenant),
        body,
    )
}

/// The three trust source writes on `ten_a`'s path, each well-formed: the
/// create of `a22-new-source`, the full-replace disable at revision 1 (the
/// fourteen other members as stored, so disable-only) and the short
/// disable (public-api API-157's exception) at revision 1. With `existing`,
/// the updates name [`SOURCE_FULL`] and [`SOURCE_SHORT`], and `ten_a`'s
/// `trust_admin` applies each (201, 200, 200; the bootstrapped policy has
/// `widening_second_approver` off, and a disable-only update is never
/// gated); without, they name `tsrc_missing` (its 404).
fn source_writes(existing: bool) -> [Call; 3] {
    let (full, short) = if existing {
        (SOURCE_FULL, SOURCE_SHORT)
    } else {
        ("tsrc_missing", "tsrc_missing")
    };
    let uri = |source: &str| {
        TRUST_SOURCE
            .replace("{tenant}", "ten_a")
            .replace("{source}", source)
    };
    let mut replace = source_members(&source_name(full), "disabled");
    replace["expected_revision"] = json!(1);
    [
        source_create("ten_a", "a22-new-source"),
        Call::new(Method::PATCH, TRUST_SOURCE, &uri(full), replace),
        Call::new(
            Method::PATCH,
            TRUST_SOURCE,
            &uri(short),
            json!({"status": "disabled", "expected_revision": 1}),
        ),
    ]
}

impl Fixture {
    /// `answer` is `call` applied by `ten_a`'s `trust_admin`
    /// ([`Fixture::assert_applied`]), and its object, but the ID, is
    /// `expected`'s; the stored row has the object's status and revision.
    /// The object's ID is returned.
    async fn assert_source_applied(
        &self,
        answer: &Answer,
        call: &Call,
        expected: &Value,
    ) -> String {
        self.assert_applied(answer, call, "ten_a's trust_admin");
        let what = format!("{} {}", call.method, call.uri);
        let mut object = answer.json()["object"].clone();
        let id = object["id"].as_str().unwrap().to_owned();
        object["id"] = expected["id"].clone();
        assert_eq!(&object, expected, "{what}");
        let stored = registry::get_trust_source(&self.pool, "ten_a", &id)
            .await
            .unwrap();
        assert_eq!(
            (stored.status.as_str(), stored.revision),
            (
                expected["status"].as_str().unwrap(),
                expected["revision"].as_i64().unwrap()
            ),
            "{what}"
        );
        id
    }
}

/// The trust source create, full-replace update and short disable (S4-2;
/// public-api API-157's exception) are the path's tenant's `trust_admin`'s
/// alone, and no claim, token, session or header makes them anyone else's.
/// On `ten_a`'s path ([`source_writes`], naming its seeded sources and a
/// missing one), every other usable credential of the fixture (the instance
/// `security_admin`, which holds no tenant binding, an instance `auditor`,
/// `ten_a`'s `auditor` and `client_admin`, `ten_b`'s `trust_admin` and
/// `auditor`) gets on each write, with every header set ([`header_sets`],
/// each naming `ten_a`'s `trust_admin`'s exact key), byte for byte the 403
/// `forbidden` of a create on a tenant that does not exist, for an existing
/// and a missing source alike (decided before any source is read); no peer
/// and a key no row names get, with every header set, the 401
/// `unauthenticated` of an operation list without a peer. `ten_a`'s
/// `trust_admin` gets the 404 `not_found` of the missing source on both
/// updates, the same bytes with every header set. Nothing is written. The
/// controls, the success answers of the same requests (stable: the
/// bootstrapped policy has `widening_second_approver` off, the create's
/// discovery URL has an enabled egress entry, and both disables leave the
/// stored members as they are, so they are disable-only and never gated):
/// the create is 201 with the new source (enabled, revision 1), and the
/// full-replace and the short disable are 200 with the seeded source
/// disabled at revision 2, every other member as stored.
#[tokio::test]
async fn a22_neg_a_trust_source_write_is_one_403_for_every_credential_but_the_tenants_trust_admin()
{
    let fixture = fixture().await;
    seed_targets(&fixture.pool).await;
    seed_sources(&fixture.pool).await;
    let unauthenticated = wire_error("unauthenticated");
    let forbidden = wire_error("forbidden");
    let trust_a = key(TRUST_A);
    let sets = header_sets(&trust_a);
    let mut calls = source_writes(true).to_vec();
    calls.extend(source_writes(false).into_iter().skip(1));
    let before = ledger(&fixture.pool).await;

    // The 403 of a tenant that does not exist.
    let unknown_tenant = source_create("ten_zzz", "a22-new-source");
    let reference_403 = fixture.call(Some(&key(ADMIN)), &unknown_tenant, &[]).await;
    assert_wire_error(
        &reference_403,
        &forbidden,
        &format!("the instance security_admin POST {}", unknown_tenant.uri),
    );
    let lacking = [
        ("the instance security_admin", ADMIN),
        ("an instance auditor", AUD_I),
        ("ten_a's auditor", TARGET),
        ("ten_a's client_admin", CLIENT_A),
        ("ten_b's trust_admin", TRUST_B),
        ("ten_b's auditor", AUD_B),
    ];
    let mut probed = 0;
    for (who, seed) in lacking {
        for call in &calls {
            for (label, headers) in &sets {
                let what = format!("{} {} as {who}, {label}", call.method, call.uri);
                let answer = fixture.call(Some(&key(seed)), call, headers).await;
                assert_eq!(answer, reference_403, "{what}: not the one 403");
                probed += 1;
            }
        }
    }
    assert_eq!(probed, lacking.len() * calls.len() * sets.len());

    // No peer, and a key no row names: the 401 of a read without a peer.
    let list = "/admin/v1/tenants/ten_a/operations";
    let reference_401 = fixture.get(None, list, &[]).await;
    assert_wire_error(
        &reference_401,
        &unauthenticated,
        &format!("GET {list} without a peer"),
    );
    let unknown = key(UNKNOWN);
    for (who, peer) in [
        ("without a peer", None),
        ("as a never-registered key", Some(unknown.as_str())),
    ] {
        for call in &calls {
            for (label, headers) in &sets {
                let answer = fixture.call(peer, call, headers).await;
                assert_eq!(
                    answer, reference_401,
                    "{} {} {who}, {label}: not the one 401",
                    call.method, call.uri
                );
            }
        }
    }

    // The tenant's trust_admin, a missing source: the 404, whatever the
    // headers.
    for call in source_writes(false).iter().skip(1) {
        let plain = fixture.call(Some(&trust_a), call, &[]).await;
        let what = format!("{} {} as ten_a's trust_admin", call.method, call.uri);
        assert_wire_error(&plain, &fixture.not_found, &what);
        for (label, headers) in &sets {
            let answer = fixture.call(Some(&trust_a), call, headers).await;
            assert_eq!(
                answer, plain,
                "{what}, {label}: a header changed the answer"
            );
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a trust source write refused", &before, &after);

    // The controls: the tenant's trust_admin's same writes apply.
    let [create, full, short] = source_writes(true);
    let answer = fixture.call(Some(&trust_a), &create, &[]).await;
    let expected = source_object("", "a22-new-source", "enabled", 1);
    let id = fixture
        .assert_source_applied(&answer, &create, &expected)
        .await;
    assert_ne!(id, "", "the created source's ID");
    for (call, source) in [(&full, SOURCE_FULL), (&short, SOURCE_SHORT)] {
        let answer = fixture.call(Some(&trust_a), call, &[]).await;
        let expected = source_object(source, &source_name(source), "disabled", 2);
        fixture
            .assert_source_applied(&answer, call, &expected)
            .await;
    }
    fixture.drop().await;
}

/// Each lever flips a trust source create and short disable of a
/// `trust_admin` of `ten_a`. The controls first: before its lever, each of
/// three such operators creates a source of its own (201) and gets on the
/// short disable of a missing source byte for byte the 404 `not_found` of
/// `ten_a`'s `trust_admin`, so its credential passes the authentication
/// and the authorization. Then, on the create, the short disable of
/// [`SOURCE_SHORT`] and that of the missing source, a revoked credential
/// and a disabled identity get byte for byte the answer of a
/// never-registered key, the 401 `unauthenticated` (so the missing source
/// is no 404 to them), and a disabled binding, whose credential is still
/// usable, the answer of a usable key without the role (`ten_a`'s
/// `client_admin`), the 403 `forbidden`, as for the operator writes.
/// Nothing is written. The control after the levers: `ten_a`'s
/// `trust_admin`'s same create (201) and short disable (200) apply.
#[tokio::test]
async fn a22_neg_each_lever_flips_a_trust_source_write_to_the_answer_of_a_key_that_does_not_authenticate_or_lacks_the_role()
 {
    let fixture = fixture().await;
    seed_sources(&fixture.pool).await;
    let levered = [
        ("src_revoked", SRC_REVOKED),
        ("src_id_off", SRC_ID_OFF),
        ("src_bind_off", SRC_BIND_OFF),
    ];
    for (name, seed) in levered {
        operator(
            &fixture.pool,
            name,
            seed,
            AdminRole::TrustAdmin,
            Some("ten_a"),
            Some(Status::Enabled),
        )
        .await;
    }
    let unauthenticated = wire_error("unauthenticated");
    let forbidden = wire_error("forbidden");
    let [create, _, short] = source_writes(true);
    let [_, _, short_missing] = source_writes(false);

    // The controls: before its lever, each writes as ten_a's trust_admin.
    let reference_404 = fixture.call(Some(&key(TRUST_A)), &short_missing, &[]).await;
    assert_wire_error(&reference_404, &fixture.not_found, &short_missing.uri);
    for (name, seed) in levered {
        let own = source_create("ten_a", &format!("a22-{name}"));
        let answer = fixture.call(Some(&key(seed)), &own, &[]).await;
        fixture.assert_applied(&answer, &own, &format!("adm_{name} before its lever"));
        let answer = fixture.call(Some(&key(seed)), &short_missing, &[]).await;
        assert_eq!(
            answer, reference_404,
            "PATCH {} as adm_{name} before its lever: not the trust_admin's answer",
            short_missing.uri
        );
    }

    // The levers.
    let revoked =
        registry::test_support::revoke_admin_credential(&fixture.pool, "crd_src_revoked", at(2))
            .await
            .unwrap();
    assert_eq!(
        (revoked.status, revoked.revoked_at),
        (Status::Disabled, Some(at(2)))
    );
    let disabled = registry::test_support::disable_admin_identity(&fixture.pool, "adm_src_id_off")
        .await
        .unwrap();
    assert_eq!(disabled.status, Status::Disabled);
    let binding = registry::test_support::update_admin_role_binding(
        &fixture.pool,
        "rb_src_bind_off",
        1,
        &AdminRoleBindingChanges {
            status: Status::Disabled,
        },
    )
    .await
    .unwrap();
    assert_eq!((binding.status, binding.revision), (Status::Disabled, 2));

    let before = ledger(&fixture.pool).await;
    for call in [&create, &short, &short_missing] {
        let request = format!("{} {}", call.method, call.uri);
        let unknown = fixture.call(Some(&key(UNKNOWN)), call, &[]).await;
        assert_wire_error(
            &unknown,
            &unauthenticated,
            &format!("{request} as a never-registered key"),
        );
        let role_less = fixture.call(Some(&key(CLIENT_A)), call, &[]).await;
        assert_wire_error(
            &role_less,
            &forbidden,
            &format!("{request} as ten_a's client_admin"),
        );
        for (lever, seed, reference) in [
            ("a revoked credential", SRC_REVOKED, &unknown),
            ("a disabled identity", SRC_ID_OFF, &unknown),
            ("a disabled binding", SRC_BIND_OFF, &role_less),
        ] {
            let answer = fixture.call(Some(&key(seed)), call, &[]).await;
            assert_eq!(
                &answer, reference,
                "{request} as {lever}: not the same answer"
            );
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a trust source write after a lever", &before, &after);

    // The control after the levers: the same writes apply.
    let trust_a = key(TRUST_A);
    let answer = fixture.call(Some(&trust_a), &create, &[]).await;
    let expected = source_object("", "a22-new-source", "enabled", 1);
    fixture
        .assert_source_applied(&answer, &create, &expected)
        .await;
    let answer = fixture.call(Some(&trust_a), &short, &[]).await;
    let expected = source_object(SOURCE_SHORT, &source_name(SOURCE_SHORT), "disabled", 2);
    fixture
        .assert_source_applied(&answer, &short, &expected)
        .await;
    fixture.drop().await;
}

// ---------------------------------------------------------------------------
// The trust source reads

/// `adm_srd_revoked`: a `trust_admin` of `ten_a` whose credential the
/// trust source read lever test revokes.
const SRD_REVOKED: u8 = 0x43;
/// `adm_srd_id_off`: a `trust_admin` of `ten_a` whose identity the trust
/// source read lever test disables.
const SRD_ID_OFF: u8 = 0x44;
/// `adm_srd_bind_off`: a `trust_admin` of `ten_a` whose binding the trust
/// source read lever test disables.
const SRD_BIND_OFF: u8 = 0x45;

/// The trust source reads the read tests drive, on `ten_a`'s path: the
/// list (its two sources, [`seed_sources`]), the single read of
/// [`SOURCE_FULL`] and that of a missing source.
fn source_reads() -> [String; 3] {
    let single = |source: &str| {
        TRUST_SOURCE
            .replace("{tenant}", "ten_a")
            .replace("{source}", source)
    };
    [
        TRUST_SOURCES.replace("{tenant}", "ten_a"),
        single(SOURCE_FULL),
        single("tsrc_missing"),
    ]
}

impl Fixture {
    /// `answer` is a 200 JSON body with the catalogue's `Cache-Control`,
    /// which is returned.
    #[track_caller]
    fn assert_read_ok(&self, answer: &Answer, what: &str) -> Value {
        assert_eq!(answer.status, StatusCode::OK, "{what}: {:?}", answer.body);
        assert_eq!(
            answer.header(header::CONTENT_TYPE).as_deref(),
            Some("application/json"),
            "{what}"
        );
        assert_eq!(
            answer.header(header::CACHE_CONTROL).as_deref(),
            Some(self.cache_control.as_str()),
            "{what}"
        );
        answer.json()
    }

    /// `answers` are `ten_a`'s `trust_admin`'s answers to [`source_reads`]:
    /// the list of `ten_a`'s two seeded sources, enabled at revision 1, by
    /// ID, `next` `null`; [`SOURCE_FULL`] as a write answers it; the 404 of
    /// a missing source.
    #[track_caller]
    fn assert_trust_admin_reads(&self, answers: &[Answer], uris: &[String]) {
        let page = self.assert_read_ok(&answers[0], &uris[0]);
        let full = source_object(SOURCE_FULL, &source_name(SOURCE_FULL), "enabled", 1);
        let short = source_object(SOURCE_SHORT, &source_name(SOURCE_SHORT), "enabled", 1);
        assert_eq!(
            page,
            json!({"sources": [full, short], "next": null}),
            "{}",
            uris[0]
        );
        assert_eq!(
            self.assert_read_ok(&answers[1], &uris[1]),
            full,
            "{}",
            uris[1]
        );
        assert_wire_error(&answers[2], &self.not_found, &uris[2]);
    }
}

/// The trust source reads are the path's tenant's `trust_admin`'s alone,
/// and no claim, token, session or header makes them anyone else's.
/// `ten_a`'s `trust_admin` lists `ten_a`'s two sources (200), reads one
/// (200, the object a write answers) and gets the 404 `not_found` of a
/// missing one, the same bytes with every header set ([`header_sets`], each
/// naming that `trust_admin`'s exact key). Every other usable credential of
/// the fixture (the instance `security_admin`, which holds no tenant
/// binding, an instance `auditor`, `ten_a`'s `auditor` and `client_admin`,
/// `ten_b`'s `trust_admin` and `auditor`) gets on the list, the existing
/// source and the missing one, with every header set, byte for byte the
/// 403 `forbidden` of a read on a tenant that does not exist, decided
/// before any row is read; no peer and a key no row names get, with every
/// header set, the 401 `unauthenticated` of an operation list without a
/// peer. Nothing is written.
#[tokio::test]
async fn a22_neg_the_trust_source_reads_are_one_403_for_every_credential_but_the_tenants_trust_admin()
 {
    let fixture = fixture().await;
    seed_targets(&fixture.pool).await;
    seed_sources(&fixture.pool).await;
    let unauthenticated = wire_error("unauthenticated");
    let forbidden = wire_error("forbidden");
    let trust_a = key(TRUST_A);
    let sets = header_sets(&trust_a);
    let reads = source_reads();
    let before = ledger(&fixture.pool).await;

    // The controls: ten_a's trust_admin reads, whatever the headers.
    let mut plain = Vec::new();
    for uri in &reads {
        plain.push(fixture.get(Some(&trust_a), uri, &[]).await);
    }
    fixture.assert_trust_admin_reads(&plain, &reads);
    for (label, headers) in &sets {
        for (uri, plain) in reads.iter().zip(&plain) {
            let answer = fixture.get(Some(&trust_a), uri, headers).await;
            assert_eq!(
                &answer, plain,
                "GET {uri} as ten_a's trust_admin, {label}: a header changed the answer"
            );
        }
    }

    // The 403 of a tenant that does not exist.
    let unknown_tenant = TRUST_SOURCES.replace("{tenant}", "ten_zzz");
    let reference_403 = fixture.get(Some(&key(ADMIN)), &unknown_tenant, &[]).await;
    assert_wire_error(
        &reference_403,
        &forbidden,
        &format!("the instance security_admin GET {unknown_tenant}"),
    );
    let lacking = [
        ("the instance security_admin", ADMIN),
        ("an instance auditor", AUD_I),
        ("ten_a's auditor", TARGET),
        ("ten_a's client_admin", CLIENT_A),
        ("ten_b's trust_admin", TRUST_B),
        ("ten_b's auditor", AUD_B),
    ];
    let mut probed = 0;
    for (who, seed) in lacking {
        for uri in &reads {
            for (label, headers) in &sets {
                let what = format!("GET {uri} as {who}, {label}");
                let answer = fixture.get(Some(&key(seed)), uri, headers).await;
                assert_eq!(answer, reference_403, "{what}: not the one 403");
                probed += 1;
            }
        }
    }
    assert_eq!(probed, lacking.len() * reads.len() * sets.len());

    // No peer, and a key no row names: the 401 of a read without a peer.
    let list = "/admin/v1/tenants/ten_a/operations";
    let reference_401 = fixture.get(None, list, &[]).await;
    assert_wire_error(
        &reference_401,
        &unauthenticated,
        &format!("GET {list} without a peer"),
    );
    let unknown = key(UNKNOWN);
    for (who, peer) in [
        ("without a peer", None),
        ("as a never-registered key", Some(unknown.as_str())),
    ] {
        for uri in &reads {
            for (label, headers) in &sets {
                let answer = fixture.get(peer, uri, headers).await;
                assert_eq!(
                    answer, reference_401,
                    "GET {uri} {who}, {label}: not the one 401"
                );
            }
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("the trust source reads", &before, &after);
    fixture.drop().await;
}

/// Each lever flips the trust source reads of a `trust_admin` of `ten_a`.
/// The controls first: before its lever, each of three such operators gets
/// on the list, the single read of [`SOURCE_FULL`] and that of a missing
/// source byte for byte the answers of `ten_a`'s `trust_admin` (200, 200,
/// 404). Then, on all three, a revoked credential and a disabled identity
/// get byte for byte the answer of a never-registered key, the 401
/// `unauthenticated` (so the missing source is no 404 to them), and a
/// disabled binding, whose credential is still usable, the answer of a
/// usable key without the role (`ten_a`'s `client_admin`), the 403
/// `forbidden`, as for the operator writes. Nothing is written. The control
/// after the levers: `ten_a`'s `trust_admin` still reads the same bytes.
#[tokio::test]
async fn a22_neg_each_lever_flips_the_trust_source_reads_to_the_answer_of_a_key_that_does_not_authenticate_or_lacks_the_role()
 {
    let fixture = fixture().await;
    seed_sources(&fixture.pool).await;
    let levered = [
        ("srd_revoked", SRD_REVOKED),
        ("srd_id_off", SRD_ID_OFF),
        ("srd_bind_off", SRD_BIND_OFF),
    ];
    for (name, seed) in levered {
        operator(
            &fixture.pool,
            name,
            seed,
            AdminRole::TrustAdmin,
            Some("ten_a"),
            Some(Status::Enabled),
        )
        .await;
    }
    let unauthenticated = wire_error("unauthenticated");
    let forbidden = wire_error("forbidden");
    let reads = source_reads();

    // The controls: before its lever, each reads as ten_a's trust_admin.
    let mut trust_answers = Vec::new();
    for uri in &reads {
        let reference = fixture.get(Some(&key(TRUST_A)), uri, &[]).await;
        for (name, seed) in levered {
            let answer = fixture.get(Some(&key(seed)), uri, &[]).await;
            assert_eq!(
                answer, reference,
                "GET {uri} as adm_{name} before its lever: not the trust_admin's answer"
            );
        }
        trust_answers.push(reference);
    }
    fixture.assert_trust_admin_reads(&trust_answers, &reads);

    // The levers.
    let revoked =
        registry::test_support::revoke_admin_credential(&fixture.pool, "crd_srd_revoked", at(2))
            .await
            .unwrap();
    assert_eq!(
        (revoked.status, revoked.revoked_at),
        (Status::Disabled, Some(at(2)))
    );
    let disabled = registry::test_support::disable_admin_identity(&fixture.pool, "adm_srd_id_off")
        .await
        .unwrap();
    assert_eq!(disabled.status, Status::Disabled);
    let binding = registry::test_support::update_admin_role_binding(
        &fixture.pool,
        "rb_srd_bind_off",
        1,
        &AdminRoleBindingChanges {
            status: Status::Disabled,
        },
    )
    .await
    .unwrap();
    assert_eq!((binding.status, binding.revision), (Status::Disabled, 2));

    let before = ledger(&fixture.pool).await;
    for uri in &reads {
        let unknown = fixture.get(Some(&key(UNKNOWN)), uri, &[]).await;
        assert_wire_error(
            &unknown,
            &unauthenticated,
            &format!("GET {uri} as a never-registered key"),
        );
        let role_less = fixture.get(Some(&key(CLIENT_A)), uri, &[]).await;
        assert_wire_error(
            &role_less,
            &forbidden,
            &format!("GET {uri} as ten_a's client_admin"),
        );
        for (lever, seed, reference) in [
            ("a revoked credential", SRD_REVOKED, &unknown),
            ("a disabled identity", SRD_ID_OFF, &unknown),
            ("a disabled binding", SRD_BIND_OFF, &role_less),
        ] {
            let answer = fixture.get(Some(&key(seed)), uri, &[]).await;
            assert_eq!(
                &answer, reference,
                "GET {uri} as {lever}: not the same answer"
            );
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a trust source read after a lever", &before, &after);

    // The control after the levers.
    for (uri, reference) in reads.iter().zip(&trust_answers) {
        let answer = fixture.get(Some(&key(TRUST_A)), uri, &[]).await;
        assert_eq!(
            &answer, reference,
            "GET {uri} as ten_a's trust_admin after the levers"
        );
    }
    fixture.drop().await;
}

// ---------------------------------------------------------------------------
// The instance security policy's read

/// `adm_pol_client_b`: `ten_b`'s `client_admin`, seeded by the policy read
/// test only.
const POL_CLIENT_B: u8 = 0x46;

/// The policy reads the policy tests drive: without and with a query
/// (which the read ignores).
fn policy_reads() -> [String; 2] {
    [
        INSTANCE_SECURITY_POLICY.to_owned(),
        format!("{INSTANCE_SECURITY_POLICY}?x=1"),
    ]
}

/// The bootstrapped policy of [`fixture`] as the read answers it.
fn bootstrapped_policy() -> Value {
    json!({
        "instance_id": INSTANCE_ID,
        "widening_second_approver": false,
        "single_actor_mode": false,
        "audit_sink_config_digest": null,
        "audit_sink_validated_at": null,
        "revision": 1,
    })
}

impl Fixture {
    /// `answer` is the admin's policy read: 200, JSON with the catalogue's
    /// `Cache-Control`, the bootstrapped policy of exactly six members.
    #[track_caller]
    fn assert_reads_policy(&self, answer: &Answer, what: &str) {
        let policy = self.assert_read_ok(answer, what);
        assert_policy_members(&policy, what);
        assert_no_audit_sink(&policy, what);
        assert_eq!(policy, bootstrapped_policy(), "{what}");
    }
}

/// The policy read is an instance `security_admin`'s alone, and no claim,
/// token, session or header makes it anyone else's. The admin reads the
/// bootstrapped policy (200, exactly its six members), without and with a
/// query, the same bytes with every header set ([`header_sets`], each
/// naming the admin's exact key). Every other usable credential (an
/// instance `auditor`; `ten_a`'s `trust_admin`, `auditor` and
/// `client_admin`; `ten_b`'s `trust_admin`, `auditor` and `client_admin`)
/// gets, with every header set, byte for byte the 403 `forbidden` of an
/// instance `auditor`'s operator list, another instance `security_admin`'s
/// read; no peer and a key no row names get, with every header set, the
/// 401 `unauthenticated` of an operation list without a peer. Nothing is
/// written.
#[tokio::test]
async fn a22_neg_the_policy_read_is_one_403_for_every_credential_but_an_instance_security_admin() {
    let fixture = fixture().await;
    seed_targets(&fixture.pool).await;
    operator(
        &fixture.pool,
        "pol_client_b",
        POL_CLIENT_B,
        AdminRole::ClientAdmin,
        Some("ten_b"),
        Some(Status::Enabled),
    )
    .await;
    let unauthenticated = wire_error("unauthenticated");
    let forbidden = wire_error("forbidden");
    let admin = key(ADMIN);
    let sets = header_sets(&admin);
    let reads = policy_reads();
    let before = ledger(&fixture.pool).await;

    // The controls: the admin reads, whatever the headers.
    let plain = fixture.get(Some(&admin), &reads[0], &[]).await;
    fixture.assert_reads_policy(&plain, &format!("GET {} as the admin", reads[0]));
    for uri in &reads {
        for (label, headers) in &sets {
            let answer = fixture.get(Some(&admin), uri, headers).await;
            assert_eq!(
                answer, plain,
                "GET {uri} as the admin, {label}: a header or the query changed the answer"
            );
        }
    }

    // The 403 of another instance security_admin's read.
    let reference_403 = fixture.get(Some(&key(AUD_I)), OPERATORS, &[]).await;
    assert_wire_error(
        &reference_403,
        &forbidden,
        &format!("an instance auditor GET {OPERATORS}"),
    );
    let lacking = [
        ("an instance auditor", AUD_I),
        ("ten_a's trust_admin", TRUST_A),
        ("ten_a's auditor", TARGET),
        ("ten_a's client_admin", CLIENT_A),
        ("ten_b's trust_admin", TRUST_B),
        ("ten_b's auditor", AUD_B),
        ("ten_b's client_admin", POL_CLIENT_B),
    ];
    let mut probed = 0;
    for (who, seed) in lacking {
        for uri in &reads {
            for (label, headers) in &sets {
                let what = format!("GET {uri} as {who}, {label}");
                let answer = fixture.get(Some(&key(seed)), uri, headers).await;
                assert_eq!(answer, reference_403, "{what}: not the one 403");
                probed += 1;
            }
        }
    }
    assert_eq!(probed, lacking.len() * reads.len() * sets.len());

    // No peer, and a key no row names: the 401 of a read without a peer.
    let list = "/admin/v1/tenants/ten_a/operations";
    let reference_401 = fixture.get(None, list, &[]).await;
    assert_wire_error(
        &reference_401,
        &unauthenticated,
        &format!("GET {list} without a peer"),
    );
    let unknown = key(UNKNOWN);
    for (who, peer) in [
        ("without a peer", None),
        ("as a never-registered key", Some(unknown.as_str())),
    ] {
        for uri in &reads {
            for (label, headers) in &sets {
                let answer = fixture.get(peer, uri, headers).await;
                assert_eq!(
                    answer, reference_401,
                    "GET {uri} {who}, {label}: not the one 401"
                );
            }
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("the policy reads", &before, &after);
    fixture.drop().await;
}

/// Each lever flips the policy read of an instance `security_admin`. The
/// controls first: before its lever, each of the fixture's three levered
/// instance `security_admin`s (`adm_revoked`, `adm_id_off`, `adm_bind_off`)
/// reads byte for byte the admin's policy, without and with a query. Then a
/// revoked credential and a disabled identity get byte for byte the answer
/// of a never-registered key, the 401 `unauthenticated`, and a disabled
/// binding, whose credential is still usable, the answer of a usable key
/// without the role (`ten_a`'s `client_admin`), the 403 `forbidden`, as for
/// the operator writes. Nothing is written. The control after the levers:
/// the admin, still bound, reads the same bytes.
#[tokio::test]
async fn a22_neg_each_lever_flips_the_policy_read_to_the_answer_of_a_key_that_does_not_authenticate_or_lacks_the_role()
 {
    let fixture = fixture().await;
    let levered = [
        ("adm_revoked", REVOKED),
        ("adm_id_off", ID_OFF),
        ("adm_bind_off", BIND_OFF),
    ];
    let unauthenticated = wire_error("unauthenticated");
    let forbidden = wire_error("forbidden");
    let reads = policy_reads();

    // The controls: before its lever, each reads as the admin.
    let mut admin_answers = Vec::new();
    for uri in &reads {
        let reference = fixture.get(Some(&key(ADMIN)), uri, &[]).await;
        fixture.assert_reads_policy(&reference, &format!("GET {uri} as the admin"));
        for (name, seed) in levered {
            let answer = fixture.get(Some(&key(seed)), uri, &[]).await;
            assert_eq!(
                answer, reference,
                "GET {uri} as {name} before its lever: not the admin's answer"
            );
        }
        admin_answers.push(reference);
    }

    // The levers.
    let revoked =
        registry::test_support::revoke_admin_credential(&fixture.pool, "crd_revoked", at(2))
            .await
            .unwrap();
    assert_eq!(
        (revoked.status, revoked.revoked_at),
        (Status::Disabled, Some(at(2)))
    );
    let disabled = registry::test_support::disable_admin_identity(&fixture.pool, "adm_id_off")
        .await
        .unwrap();
    assert_eq!(disabled.status, Status::Disabled);
    let binding = registry::test_support::update_admin_role_binding(
        &fixture.pool,
        "rb_bind_off",
        1,
        &AdminRoleBindingChanges {
            status: Status::Disabled,
        },
    )
    .await
    .unwrap();
    assert_eq!((binding.status, binding.revision), (Status::Disabled, 2));

    let before = ledger(&fixture.pool).await;
    for uri in &reads {
        let unknown = fixture.get(Some(&key(UNKNOWN)), uri, &[]).await;
        assert_wire_error(
            &unknown,
            &unauthenticated,
            &format!("GET {uri} as a never-registered key"),
        );
        let role_less = fixture.get(Some(&key(CLIENT_A)), uri, &[]).await;
        assert_wire_error(
            &role_less,
            &forbidden,
            &format!("GET {uri} as ten_a's client_admin"),
        );
        for (lever, seed, reference) in [
            ("a revoked credential", REVOKED, &unknown),
            ("a disabled identity", ID_OFF, &unknown),
            ("a disabled binding", BIND_OFF, &role_less),
        ] {
            let answer = fixture.get(Some(&key(seed)), uri, &[]).await;
            assert_eq!(
                &answer, reference,
                "GET {uri} as {lever}: not the same answer"
            );
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a policy read after a lever", &before, &after);

    // The control after the levers.
    for (uri, reference) in reads.iter().zip(&admin_answers) {
        let answer = fixture.get(Some(&key(ADMIN)), uri, &[]).await;
        assert_eq!(
            &answer, reference,
            "GET {uri} as the admin after the levers"
        );
    }
    fixture.drop().await;
}

/// Before bootstrap has inserted the policy row, the policy read still
/// decides on the credential and the role first: on a database with no
/// bootstrap (no policy row; the operators written with
/// `registry::test_support`), no peer, a key no row names and a credential
/// created disabled get the 401 `unauthenticated` of an operation list
/// without a peer, and a usable credential without the role (an instance
/// `auditor`, `ten_a`'s `trust_admin` and `client_admin`) the one 403
/// `forbidden` of an instance `auditor`'s operator list, byte for byte,
/// without and with a query; only the instance `security_admin` reaches
/// the missing row: 503 `auth_unavailable` with `Retry-After: 1`, JSON with
/// the catalogue's `Cache-Control`, and byte for byte the answer of its
/// toggle (the toggle's `PolicyUnavailable`, through the same mapping;
/// module docs of `admin_http`, "The instance security policy"). Nothing
/// is written.
#[tokio::test]
async fn a22_neg_before_bootstrap_the_policy_read_refuses_every_other_credential_before_its_503() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    registry::test_support::create_tenant(
        &pool,
        &NewTenant {
            id: "ten_a".into(),
            name: "Tenant ten_a".into(),
            secret_namespace: "ns_a".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let enabled = Some(Status::Enabled);
    for (name, seed, role, tenant, credential) in [
        ("first", ADMIN, AdminRole::SecurityAdmin, None, enabled),
        ("aud_i", AUD_I, AdminRole::Auditor, None, enabled),
        (
            "trust_a",
            TRUST_A,
            AdminRole::TrustAdmin,
            Some("ten_a"),
            enabled,
        ),
        (
            "client_a",
            CLIENT_A,
            AdminRole::ClientAdmin,
            Some("ten_a"),
            enabled,
        ),
        (
            "cred_off",
            CRED_OFF,
            AdminRole::SecurityAdmin,
            None,
            Some(Status::Disabled),
        ),
    ] {
        operator(&pool, name, seed, role, tenant, credential).await;
    }
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM instance_security_policy")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0, "a policy row before bootstrap");
    let router = admin_router(AdminState::new(pool.clone(), Arc::new(FixedClock)));
    let unauthenticated = wire_error("unauthenticated");
    let forbidden = wire_error("forbidden");
    let before = ledger(&pool).await;

    let list = "/admin/v1/tenants/ten_a/operations";
    let reference_401 = get_with(&router, None, list, &[]).await;
    assert_wire_error(
        &reference_401,
        &unauthenticated,
        &format!("GET {list} without a peer"),
    );
    let reference_403 = get_with(&router, Some(&key(AUD_I)), OPERATORS, &[]).await;
    assert_wire_error(
        &reference_403,
        &forbidden,
        &format!("an instance auditor GET {OPERATORS}"),
    );
    let (unknown, cred_off) = (key(UNKNOWN), key(CRED_OFF));
    let mut unavailable: Option<Answer> = None;
    for uri in policy_reads() {
        for (who, peer) in [
            ("without a peer", None),
            ("as a never-registered key", Some(unknown.as_str())),
            ("as a credential created disabled", Some(cred_off.as_str())),
        ] {
            let answer = get_with(&router, peer, &uri, &[]).await;
            assert_eq!(answer, reference_401, "GET {uri} {who}: not the one 401");
        }
        for (who, seed) in [
            ("an instance auditor", AUD_I),
            ("ten_a's trust_admin", TRUST_A),
            ("ten_a's client_admin", CLIENT_A),
        ] {
            let answer = get_with(&router, Some(&key(seed)), &uri, &[]).await;
            assert_eq!(answer, reference_403, "GET {uri} as {who}: not the one 403");
        }
        let what = format!("GET {uri} as the instance security_admin");
        let answer = get_with(&router, Some(&key(ADMIN)), &uri, &[]).await;
        assert_eq!(
            answer.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{what}: {:?}",
            answer.body
        );
        assert_eq!(
            answer.header(header::CONTENT_TYPE),
            reference_403.header(header::CONTENT_TYPE),
            "{what}"
        );
        assert_eq!(
            answer.header(header::CACHE_CONTROL),
            reference_403.header(header::CACHE_CONTROL),
            "{what}"
        );
        assert_eq!(
            answer.header(header::RETRY_AFTER).as_deref(),
            Some("1"),
            "{what}"
        );
        assert_eq!(
            &answer.body[..],
            br#"{"error":"auth_unavailable"}"#,
            "{what}"
        );
        let first = unavailable.get_or_insert_with(|| answer.clone());
        assert_eq!(&answer, first, "{what}: not the one 503");
    }
    let unavailable = unavailable.unwrap();

    // The toggle answers the same, through the same mapping.
    let mut request = Request::builder()
        .method(Method::PATCH)
        .uri(INSTANCE_SECURITY_POLICY)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"widening_second_approver": true, "expected_revision": 1}).to_string(),
        ))
        .unwrap();
    request = with_admin_peer(request, &key(ADMIN));
    let response = router.clone().oneshot(request).await.unwrap();
    let toggle = Answer {
        status: response.status(),
        headers: response.headers().clone(),
        body: to_bytes(response.into_body(), 1 << 20).await.unwrap(),
    };
    assert_eq!(toggle, unavailable, "the toggle before bootstrap");
    let after = ledger(&pool).await;
    assert_unchanged("the policy reads before bootstrap", &before, &after);
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// The instance identity read

/// `adm_off_tenant`: a `trust_admin` of the disabled tenant `ten_off`, whose
/// only binding does not count for the identity read.
const OFF_TENANT: u8 = 0x47;

/// `adm_idn_provider_a`, `adm_idn_provider_b` and `adm_idn_client_b`: the
/// tenant roles the fixture does not seed, so that each tenant has all four.
const IDN_PROVIDER_A: u8 = 0x48;
const IDN_PROVIDER_B: u8 = 0x49;
const IDN_CLIENT_B: u8 = 0x4a;

/// The controls of the identity reads, added to [`fixture`] (and
/// [`seed_targets`], which seeds `ten_a`'s `auditor`): the disabled tenant
/// `ten_off` with `adm_off_tenant`, a `trust_admin` whose only binding is
/// there, and the tenant roles missing from the fixture, so that `ten_a`
/// and `ten_b` each have `trust_admin`, `auditor`, `client_admin` and
/// `provider_admin`.
async fn seed_identity_controls(pool: &PgPool) {
    registry::test_support::create_tenant(
        pool,
        &NewTenant {
            id: "ten_off".into(),
            name: "Tenant ten_off".into(),
            secret_namespace: "ns_off".into(),
            status: Status::Disabled,
        },
    )
    .await
    .unwrap();
    let enabled = Some(Status::Enabled);
    for (name, seed, role, tenant) in [
        ("off_tenant", OFF_TENANT, AdminRole::TrustAdmin, "ten_off"),
        (
            "idn_provider_a",
            IDN_PROVIDER_A,
            AdminRole::ProviderAdmin,
            "ten_a",
        ),
        (
            "idn_provider_b",
            IDN_PROVIDER_B,
            AdminRole::ProviderAdmin,
            "ten_b",
        ),
        (
            "idn_client_b",
            IDN_CLIENT_B,
            AdminRole::ClientAdmin,
            "ten_b",
        ),
    ] {
        operator(pool, name, seed, role, Some(tenant), enabled).await;
    }
}

fn identity_reads() -> [String; 2] {
    [
        INSTANCE_IDENTITY.to_owned(),
        format!("{INSTANCE_IDENTITY}?x=1"),
    ]
}

impl Fixture {
    /// `answer` is the identity read: 200, JSON with the catalogue's
    /// `Cache-Control`, exactly the `instance_id` of [`fixture`].
    #[track_caller]
    fn assert_reads_identity(&self, answer: &Answer, what: &str) {
        let identity = self.assert_read_ok(answer, what);
        assert_eq!(identity, json!({ "instance_id": INSTANCE_ID }), "{what}");
    }
}

/// The identity read is every authenticated operator's, and no claim,
/// token, session or header changes what it answers. Every usable
/// credential with an enabled binding, instance or tenant (the instance
/// `security_admin`, an instance `auditor`, and each of the four tenant
/// roles, `trust_admin`, `auditor`, `client_admin` and `provider_admin`, of
/// `ten_a` and of `ten_b`), reads exactly `{"instance_id": ...}` (200, no
/// other member), without and with a query, the same bytes with every header
/// set
/// ([`header_sets`]). A usable credential whose only binding is on a
/// disabled tenant gets byte for byte the 403 `forbidden` of an instance
/// `auditor`'s operator list; no peer, a key no row names, a credential
/// created disabled and an identity with no credential get, with every
/// header set, the 401 `unauthenticated` of an operation list without a
/// peer. Nothing is written.
#[tokio::test]
async fn a22_neg_the_identity_read_is_every_bound_operators_and_no_header_changes_it() {
    let fixture = fixture().await;
    seed_targets(&fixture.pool).await;
    seed_identity_controls(&fixture.pool).await;
    let unauthenticated = wire_error("unauthenticated");
    let forbidden = wire_error("forbidden");
    let admin = key(ADMIN);
    let sets = header_sets(&admin);
    let reads = identity_reads();
    let before = ledger(&fixture.pool).await;

    // Every bound operator reads the same bytes, whatever the headers.
    let plain = fixture.get(Some(&admin), &reads[0], &[]).await;
    fixture.assert_reads_identity(&plain, &format!("GET {} as the admin", reads[0]));
    let bound = [
        ("the instance security_admin", ADMIN),
        ("an instance auditor", AUD_I),
        ("ten_a's trust_admin", TRUST_A),
        ("ten_a's auditor", TARGET),
        ("ten_a's client_admin", CLIENT_A),
        ("ten_a's provider_admin", IDN_PROVIDER_A),
        ("ten_b's trust_admin", TRUST_B),
        ("ten_b's auditor", AUD_B),
        ("ten_b's client_admin", IDN_CLIENT_B),
        ("ten_b's provider_admin", IDN_PROVIDER_B),
    ];
    let mut read = 0;
    for (who, seed) in bound {
        for uri in &reads {
            for (label, headers) in &sets {
                let answer = fixture.get(Some(&key(seed)), uri, headers).await;
                assert_eq!(
                    answer, plain,
                    "GET {uri} as {who}, {label}: not the one answer"
                );
                read += 1;
            }
        }
    }
    assert_eq!(read, bound.len() * reads.len() * sets.len());

    // The 403: a usable credential with no binding that counts.
    let reference_403 = fixture.get(Some(&key(AUD_I)), OPERATORS, &[]).await;
    assert_wire_error(
        &reference_403,
        &forbidden,
        &format!("an instance auditor GET {OPERATORS}"),
    );
    for uri in &reads {
        for (label, headers) in &sets {
            let answer = fixture.get(Some(&key(OFF_TENANT)), uri, headers).await;
            assert_eq!(
                answer, reference_403,
                "GET {uri} as a trust_admin of a disabled tenant, {label}: not the one 403"
            );
        }
    }

    // The 401: no peer, an unknown key, a disabled credential, no credential.
    let list = "/admin/v1/tenants/ten_a/operations";
    let reference_401 = fixture.get(None, list, &[]).await;
    assert_wire_error(
        &reference_401,
        &unauthenticated,
        &format!("GET {list} without a peer"),
    );
    let (unknown, cred_off, unenrolled) = (key(UNKNOWN), key(CRED_OFF), key(UNENROLLED));
    for (who, peer) in [
        ("without a peer", None),
        ("as a never-registered key", Some(unknown.as_str())),
        ("as a disabled credential", Some(cred_off.as_str())),
        (
            "as an identity with no credential",
            Some(unenrolled.as_str()),
        ),
    ] {
        for uri in &reads {
            for (label, headers) in &sets {
                let answer = fixture.get(peer, uri, headers).await;
                assert_eq!(
                    answer, reference_401,
                    "GET {uri} {who}, {label}: not the one 401"
                );
            }
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("the identity reads", &before, &after);
    fixture.drop().await;
}

/// Each lever flips the identity read. The controls first: before its
/// lever, each of the fixture's three levered instance `security_admin`s
/// reads byte for byte the admin's answer, without and with a query. Then a
/// revoked credential and a disabled identity get byte for byte the answer
/// of a never-registered key, the 401 `unauthenticated`, and a disabled
/// binding, the only one of its identity and whose credential is still
/// usable, the 403 `forbidden` of a usable key with no binding that counts
/// (a `trust_admin` of a disabled tenant). Nothing is written. The control
/// after the levers: the admin, still bound, reads the same bytes.
#[tokio::test]
async fn a22_neg_each_lever_flips_the_identity_read_to_the_answer_of_a_key_that_does_not_authenticate_or_lacks_a_binding()
 {
    let fixture = fixture().await;
    seed_identity_controls(&fixture.pool).await;
    let levered = [
        ("adm_revoked", REVOKED),
        ("adm_id_off", ID_OFF),
        ("adm_bind_off", BIND_OFF),
    ];
    let unauthenticated = wire_error("unauthenticated");
    let forbidden = wire_error("forbidden");
    let reads = identity_reads();

    // The controls: before its lever, each reads as the admin.
    let mut admin_answers = Vec::new();
    for uri in &reads {
        let reference = fixture.get(Some(&key(ADMIN)), uri, &[]).await;
        fixture.assert_reads_identity(&reference, &format!("GET {uri} as the admin"));
        for (name, seed) in levered {
            let answer = fixture.get(Some(&key(seed)), uri, &[]).await;
            assert_eq!(
                answer, reference,
                "GET {uri} as {name} before its lever: not the admin's answer"
            );
        }
        admin_answers.push(reference);
    }

    // The levers.
    let revoked =
        registry::test_support::revoke_admin_credential(&fixture.pool, "crd_revoked", at(2))
            .await
            .unwrap();
    assert_eq!(
        (revoked.status, revoked.revoked_at),
        (Status::Disabled, Some(at(2)))
    );
    let disabled = registry::test_support::disable_admin_identity(&fixture.pool, "adm_id_off")
        .await
        .unwrap();
    assert_eq!(disabled.status, Status::Disabled);
    let binding = registry::test_support::update_admin_role_binding(
        &fixture.pool,
        "rb_bind_off",
        1,
        &AdminRoleBindingChanges {
            status: Status::Disabled,
        },
    )
    .await
    .unwrap();
    assert_eq!((binding.status, binding.revision), (Status::Disabled, 2));

    let before = ledger(&fixture.pool).await;
    for uri in &reads {
        let unknown = fixture.get(Some(&key(UNKNOWN)), uri, &[]).await;
        assert_wire_error(
            &unknown,
            &unauthenticated,
            &format!("GET {uri} as a never-registered key"),
        );
        let no_binding = fixture.get(Some(&key(OFF_TENANT)), uri, &[]).await;
        assert_wire_error(
            &no_binding,
            &forbidden,
            &format!("GET {uri} as a trust_admin of a disabled tenant"),
        );
        for (lever, seed, reference) in [
            ("a revoked credential", REVOKED, &unknown),
            ("a disabled identity", ID_OFF, &unknown),
            ("a disabled binding", BIND_OFF, &no_binding),
        ] {
            let answer = fixture.get(Some(&key(seed)), uri, &[]).await;
            assert_eq!(
                &answer, reference,
                "GET {uri} as {lever}: not the same answer"
            );
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("an identity read after a lever", &before, &after);

    // The control after the levers.
    for (uri, reference) in reads.iter().zip(&admin_answers) {
        let answer = fixture.get(Some(&key(ADMIN)), uri, &[]).await;
        assert_eq!(
            &answer, reference,
            "GET {uri} as the admin after the levers"
        );
    }
    fixture.drop().await;
}
