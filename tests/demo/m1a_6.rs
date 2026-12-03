//! Demo journey M1a-6 (docs/proposals/demo-walkthroughs.md §1, M1a): fail
//! closed. The viewer sees a missing role, a token or a claim in place of
//! a registered credential, and a closed bootstrap each refused, with its
//! typed error and the one status of its class, and nothing written. It
//! maps to A22, A32 and A48, partially (§3: "A22 (and `a22_wire`), A32 and
//! A48 negatives"; the admin read router with a verified peer), as
//! `security::a22`, `security::a22_wire`, `security::a32` and
//! `security::a48` test them, with the same call shapes. It is a
//! walk-through, not evidence: these tests are not scenario tests, no name
//! in them matches `a\d\d_` and no stage lists them; those modules' tests
//! stay the proof.
//!
//! Library level, with captioned library calls as `command` records, plus
//! the admin read router of S4 (`admin_http::admin_router`, served nowhere
//! until S6) driven through `admin_http::test_support::with_admin_peer`,
//! the tests' fake acceptor, which hands it an *already-verified* peer
//! identity (`security::wire_fixture::get_with`). Against a fresh test
//! database:
//!
//! 1. the setup: the instance bootstrapped with the committed test
//!    recovery key (its public key; the seed is never shown), a tenant, an
//!    instance `auditor`, the tenant's `trust_admin` and a second instance
//!    `security_admin`; the first `security_admin`'s request to turn
//!    `widening_second_approver` on, the control, goes pending (one
//!    operation for the router to read);
//! 2. a missing role, at library level: the toggle requested by the
//!    tenant's `trust_admin`, an egress allowlist entry and a trust source
//!    created by the instance `auditor`; each its family's typed
//!    `Unauthorized`, each 403 `forbidden` through the admin error mapping
//!    (`admin_http::from_approval`, `from_admin_write`,
//!    `from_source_write`; no write route is served yet);
//! 3. a missing role, on the wire: the instance `auditor` (also with an ID
//!    token and user, email and role headers naming the admin), the
//!    tenant's `trust_admin` on the instance path, and the second
//!    `security_admin` after its binding is disabled (it read with that
//!    key just before) are one 403 `forbidden`, byte for byte, and the
//!    first `security_admin` reads the same targets;
//! 4. a token or a claim in place of a registered credential, on the wire:
//!    no verified peer with an ID token in `Authorization`, with the
//!    admin's own registered key in client-certificate headers, or with
//!    user and role headers; and an ID token or a role claim given as the
//!    verified peer: one 401 `unauthenticated`, byte for byte, the answer
//!    to a request with no peer and no header;
//! 5. the same token and claim at library level: no operator for
//!    `registry::authorize_operator`, as for a never-registered key; and
//!    the toggle requested with the ID token as the credential is the
//!    typed `Unauthorized` (a write's one value for both 401 and 403, a
//!    note says so);
//! 6. a closed bootstrap: a second bootstrap with new IDs, key and
//!    instance ID, and the first request replayed, are each
//!    `AlreadyClosed`; the would-be operator does not exist and its key
//!    authorizes no instance `security_admin` (bootstrap is the
//!    deployment-local socket's, not the router's, so it has no HTTP
//!    status: a note says so).
//!
//! Once per class of refusal, [`unchanged_line`] reads every table of the
//! database back (its rows, as text, and their count; [`fingerprint`]) and
//! the audit chain, against the ledger taken before that class, and fails
//! the journey if anything changed: no write left behind. The library
//! levers' transactions are committed whatever the outcome (as
//! `security::a48` does, so a savepoint's leftovers would show); the
//! bootstrap levers' are rolled back on `Err` by their caller
//! (`Bootstrap::run`, as `bootstrap_instance`'s caller must), so a write
//! inside a refused bootstrap's own transaction cannot be seen here.
//!
//! The journey asserts every outcome as it goes, so it fails, whatever its
//! golden says, if a lever is no longer refused, is refused with another
//! typed error or another status, if two levers of one class answer with
//! different bytes, if a refusal writes anything, or if a control (the
//! admin's read, the second `security_admin`'s read before its lever, the
//! first `security_admin`'s toggle request) is refused.
//!
//! Every ID comes from one `SequentialIds` (seed 0) and every time from
//! the wire fixture's fixed clock ([`at`], [`FixedClock`]), so two runs
//! give the same transcript ([`two_runs_give_byte_identical_transcripts`]);
//! the golden test ([`the_transcript_matches_its_golden`]) compares with
//! `tests/demo/golden/m1a/m1a-6.jsonl` (`runner::finish`). The ID token is
//! shown only through [`redaction::token`], which registers it as a
//! secret, and no key is printed.
//!
//! Not shown, because nothing reaches it yet: the mTLS handshake and the
//! chain against the trust anchor (S6), the canonicalization of a
//! presented key (S7), any write route, an upstream IdP session (A22's M3
//! stage), and the bootstrap's own command on the local socket.

use std::sync::Arc;

use axum::Router;
use serde_json::json;
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::admin::{self, AdminRequest, AdminWriteError, EgressEntryCreate};
use skyoauth_service::admin_http::{
    self, AdminHttpError, AdminState, INSTANCE_OPERATION, INSTANCE_OPERATIONS, admin_router,
};
use skyoauth_service::ids::{IdGenerator, IdKind, test_support::SequentialIds};
use skyoauth_service::operation::{ApprovalError, Gated, Submission, submit_widening_toggle};
use skyoauth_service::persistence::{
    PgPool,
    registry::{
        self, AdminRole, AdminRoleBindingChanges, AssertionProfile, BootstrapError,
        BootstrapRequest, ChainVerdict, EgressPurpose, NewAdminCredential, NewAdminIdentity,
        NewAdminRoleBinding, NewTenant, OperatorRequest, OperatorScope, RegistryError, Status,
        TrustSourceKind, bootstrap_instance, verify_audit_chain,
    },
};
use skyoauth_service::trust::{SourceWriteError, submit_create_source};
use sqlx::AssertSqlSafe;

use super::m1a_9::{on_demand_source, test_recovery_public_key};
use super::redaction::{self, Secrets};
use super::runner::{self, Journey, Transcript, count};
use crate::security::wire_fixture::{
    Answer, FixedClock, WireError, assert_wire_error, at, get_with, key, wire_error,
};

/// The journey's ids and title (§6.1, §6.2).
pub(super) static JOURNEY: Journey = Journey {
    milestone: "M1a",
    id: "M1a-6",
    title: "Fail closed: missing role, token for a credential, closed bootstrap",
};

/// The instance's ID, a UUIDv7 (IR-057); not shown.
const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-000000000006";
/// The instance ID of the second bootstrap; not shown.
const SECOND_INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-000000000066";
/// The seeds of the operators' keys ([`key`]): canonical public
/// identities computed from Ed25519 keys, the form the acceptor will hand
/// over. No key is printed.
const FIRST: u8 = 0x61;
const AUDITOR: u8 = 0x62;
const TRUST: u8 = 0x63;
const SECOND: u8 = 0x64;
/// The key of the second bootstrap: never registered.
const NEWCOMER: u8 = 0x65;
const TRUST_ANCHOR: &str = "deployment/operator-ca";
/// The admin's email and the ID token's issuer and audience.
const ADMIN_EMAIL: &str = "admin@example.test";
const IDP: &str = "https://idp.example.test";
const ADMIN_AUDIENCE: &str = "https://admin.example.test";
/// A role claim, as an upstream IdP or a proxy would carry it.
const ROLE_CLAIM: &str = "roles=security_admin";
/// The egress entry and the trust source the `auditor` tries to create.
const CI_DISCOVERY: &str = "https://ci.example/.well-known/openid-configuration";

fn new_id(ids: &SequentialIds, kind: IdKind) -> String {
    ids.new_id(kind).expect("a sequential ID")
}

/// Unpadded base64url (RFC 4648 §5) of `bytes`.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let group = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &b)| acc | (u32::from(b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(
                ALPHABET[((group >> (18 - 6 * i)) & 0x3f) as usize],
            ));
        }
    }
    out
}

/// An unsigned ID-token-shaped JWT (`alg: none`) whose claims name the
/// admin `admin_id` as a `security_admin`: what an upstream IdP or a
/// forged login could hand a client. Never shown ([`redaction::token`]).
fn id_token(admin_id: &str) -> String {
    let header = json!({"alg": "none", "typ": "JWT"});
    let claims = json!({
        "iss": IDP,
        "aud": ADMIN_AUDIENCE,
        "sub": admin_id,
        "email": ADMIN_EMAIL,
        "email_verified": true,
        "roles": ["security_admin"],
    });
    format!(
        "{}.{}.",
        base64url(header.to_string().as_bytes()),
        base64url(claims.to_string().as_bytes())
    )
}

// ---------------------------------------------------------------------------
// No write left behind

/// Every table of the test database's schema, by name (byte-wise): its row
/// count and the MD5 of its rows' text, sorted. Equal fingerprints mean
/// that no row was inserted, updated or deleted anywhere. Read-only SQL of
/// this module, as `security::a32`'s `counts` and `security::a48`'s
/// `events`: the registry lists neither every table nor audit events. The
/// digests hold `DEFAULT now()` columns, so they are compared, never
/// shown.
type Fingerprint = Vec<(String, i64, String)>;

async fn fingerprint(pool: &PgPool) -> Fingerprint {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_catalog.pg_class c \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = current_schema() AND c.relkind IN ('r', 'p') \
         ORDER BY c.relname::text COLLATE \"C\"",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    for written in [
        "admin_credential",
        "admin_identity",
        "admin_role_binding",
        "administrative_operation",
        "audit_event",
        "egress_allowlist_entry",
        "instance_security_policy",
        "recovery_state",
        "trust_source",
    ] {
        assert!(
            tables.iter().any(|table| table == written),
            "the fingerprint does not see the table {written}"
        );
    }
    let mut fingerprint = Vec::new();
    for table in tables {
        assert!(
            table.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
            "an unexpected table name"
        );
        let (rows, digest): (i64, String) = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT count(*), md5(coalesce(string_agg(t::text, E'\\n' \
             ORDER BY t::text COLLATE \"C\"), '')) FROM \"{table}\" t"
        )))
        .fetch_one(pool)
        .await
        .unwrap();
        fingerprint.push((table, rows, digest));
    }
    fingerprint
}

/// The last sequence of the intact audit chain.
async fn audit_head(pool: &PgPool) -> i64 {
    let mut connection = pool.acquire().await.unwrap();
    match verify_audit_chain(&mut connection).await.unwrap() {
        ChainVerdict::Intact { last_sequence } => last_sequence,
        broken => panic!("the audit chain is broken: {broken:?}"),
    }
}

/// The state a refusal must leave as it was: every table and the audit
/// chain.
#[derive(PartialEq)]
struct Ledger {
    tables: Fingerprint,
    head: i64,
}

async fn ledger(pool: &PgPool) -> Ledger {
    Ledger {
        tables: fingerprint(pool).await,
        head: audit_head(pool).await,
    }
}

/// The line a transcript shows after a refusal, once every table and the
/// audit chain are found as `before` left them. Panics otherwise.
#[track_caller]
fn unchanged(what: &str, before: &Ledger, after: &Ledger) -> String {
    assert!(
        after.head == before.head,
        "{what}: the audit chain moved from {} to {}",
        before.head,
        after.head
    );
    for (old, new) in before.tables.iter().zip(&after.tables) {
        assert!(
            old == new,
            "{what}: a refusal left a write behind in the table {}",
            new.0
        );
    }
    assert!(
        after.tables.len() == before.tables.len(),
        "{what}: the tables changed"
    );
    format!(
        "written: nothing (every table row for row as before; audit chain intact, last sequence {})",
        count(after.head)
    )
}

async fn unchanged_line(pool: &PgPool, what: &str, before: &Ledger) -> String {
    let after = ledger(pool).await;
    unchanged(what, before, &after)
}

// ---------------------------------------------------------------------------
// Typed errors, as a transcript shows them

/// An admin error's status and code: `403 forbidden`.
fn http(error: AdminHttpError) -> String {
    format!(
        "{} {}",
        runner::decimal(u64::from(error.status().as_u16())),
        error.code().as_str()
    )
}

/// The status of the class every library refusal of a missing role
/// belongs to.
const FORBIDDEN: &str = "403 forbidden";

/// A toggle request's outcome: the typed error, and its status through
/// the admin mapping. Panics unless it is `Unauthorized`, 403.
#[track_caller]
fn approval_refusal(what: &str, outcome: &Result<Gated<impl Sized>, ApprovalError>) -> String {
    let (name, status) = match outcome {
        Ok(Gated::Applied(_)) => ("applied", String::new()),
        Ok(Gated::Pending(_)) => ("pending", String::new()),
        Err(err) => (
            match err {
                ApprovalError::Unauthorized => "ApprovalError::Unauthorized",
                _ => "another approval error",
            },
            http(admin_http::from_approval(err)),
        ),
    };
    expect_forbidden(
        what,
        name,
        "ApprovalError::Unauthorized",
        status,
        "from_approval",
    )
}

/// A toggle request's outcome with no status: the typed error only,
/// for a lever whose served write would answer 401, not this library
/// mapping's 403 (`admin_http`'s 401-versus-403 note). Panics unless it
/// is `Unauthorized`.
#[track_caller]
fn approval_typed_refusal(
    what: &str,
    outcome: &Result<Gated<impl Sized>, ApprovalError>,
) -> String {
    let name = match outcome {
        Ok(Gated::Applied(_)) => "applied",
        Ok(Gated::Pending(_)) => "pending",
        Err(ApprovalError::Unauthorized) => "ApprovalError::Unauthorized",
        Err(_) => "another approval error",
    };
    assert!(
        name == "ApprovalError::Unauthorized",
        "{what}: {name}, where ApprovalError::Unauthorized was expected"
    );
    format!("refused: {name}")
}

#[track_caller]
fn admin_write_refusal<T>(what: &str, outcome: &Result<T, AdminWriteError>) -> String {
    let (name, status) = match outcome {
        Ok(_) => ("written", String::new()),
        Err(err) => (
            match err {
                AdminWriteError::Unauthorized => "AdminWriteError::Unauthorized",
                _ => "another admin write error",
            },
            http(admin_http::from_admin_write(err)),
        ),
    };
    expect_forbidden(
        what,
        name,
        "AdminWriteError::Unauthorized",
        status,
        "from_admin_write",
    )
}

#[track_caller]
fn source_write_refusal<T>(what: &str, outcome: &Result<T, SourceWriteError>) -> String {
    let (name, status) = match outcome {
        Ok(_) => ("written", String::new()),
        Err(err) => (
            match err {
                SourceWriteError::Unauthorized => "SourceWriteError::Unauthorized",
                _ => "another source write error",
            },
            http(admin_http::from_source_write(err)),
        ),
    };
    expect_forbidden(
        what,
        name,
        "SourceWriteError::Unauthorized",
        status,
        "from_source_write",
    )
}

/// The shown refusal, after asserting it is `expected`, mapped to
/// [`FORBIDDEN`] by `mapping`.
#[track_caller]
fn expect_forbidden(
    what: &str,
    name: &str,
    expected: &str,
    status: String,
    mapping: &str,
) -> String {
    assert!(
        name == expected && status == FORBIDDEN,
        "{what}: {name} ({status}), where {expected} ({FORBIDDEN}) was expected"
    );
    format!("refused: {name} -> {status} (admin_http::{mapping})")
}

/// A bootstrap's outcome as a transcript shows it. Panics unless it is
/// `AlreadyClosed`.
#[track_caller]
fn bootstrap_refusal<T>(what: &str, outcome: &Result<T, BootstrapError>) -> String {
    let name = match outcome {
        Ok(_) => "bootstrapped",
        Err(BootstrapError::AlreadyClosed) => "BootstrapError::AlreadyClosed",
        Err(_) => "another bootstrap error",
    };
    assert!(
        name == "BootstrapError::AlreadyClosed",
        "{what}: {name}, where AlreadyClosed was expected"
    );
    format!("refused: {name}")
}

// ---------------------------------------------------------------------------
// The wire

/// One request of the journey through the router, as the transcript
/// shows it.
struct Get<'a> {
    /// The verified peer identity the fake acceptor hands over, if any.
    peer: Option<&'a str>,
    uri: &'a str,
    headers: Vec<(&'static str, String)>,
}

impl Get<'_> {
    async fn send(&self, router: &Router) -> Answer {
        get_with(router, self.peer, self.uri, &self.headers).await
    }
}

/// An answer's status and body, as the transcript shows it, after
/// asserting that it is exactly the catalogue's `expected` (status,
/// `Content-Type`, `Cache-Control`, no `Retry-After`, the body bytes) and
/// the same status, headers and bytes as `first`, the class's first
/// answer.
#[track_caller]
fn refusal_line(what: &str, answer: &Answer, expected: &WireError, first: &Answer) -> String {
    assert_wire_error(answer, expected, what);
    assert!(
        answer == first,
        "{what}: not the same answer as the first of its class"
    );
    format!(
        "-> {} {}",
        runner::decimal(u64::from(answer.status.as_u16())),
        std::str::from_utf8(&answer.body).unwrap()
    )
}

/// An answer that reads: 200, and the open operation `operation` alone
/// (a page) or itself, as the admin router serves it.
#[track_caller]
fn read_line(what: &str, answer: &Answer, operation: &str) -> String {
    assert!(
        answer.status.as_u16() == 200,
        "{what}: {} where 200 was expected",
        answer.status
    );
    let body = answer.json();
    let shown = match body.get("operations") {
        Some(page) => {
            let page = page.as_array().expect("a page");
            assert!(page.len() == 1, "{what}: {} operations", page.len());
            &page[0]
        }
        None => &body,
    };
    assert!(shown["id"] == operation, "{what}: another operation");
    assert!(shown["outcome"] == "pending", "{what}: not pending");
    format!(
        "-> 200, {} {} {}",
        if body.get("operations").is_some() {
            "one open operation:"
        } else {
            "the operation:"
        },
        shown["id"].as_str().unwrap(),
        shown["kind"].as_str().unwrap()
    )
}

// ---------------------------------------------------------------------------
// Setup helpers

/// One operator: an enabled identity `admin_id`, its enabled credential
/// `credential_id` of `key(seed)`, and its enabled binding `binding_id` of
/// `role` in `tenant` (`None`: the instance). Written with the bare
/// registry writers, as every scenario fixture does (no operator write is
/// served or audited yet, S5).
async fn operator(
    pool: &PgPool,
    ids: &SequentialIds,
    seed: u8,
    role: AdminRole,
    tenant: Option<&str>,
) -> (String, String) {
    let (admin_id, credential_id, binding_id) = (
        new_id(ids, IdKind::AdminIdentity),
        new_id(ids, IdKind::AdminCredential),
        new_id(ids, IdKind::AdminRoleBinding),
    );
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
    registry::test_support::create_admin_credential(
        pool,
        &NewAdminCredential {
            id: credential_id,
            admin_id: admin_id.clone(),
            public_identity: key(seed),
            trust_anchor_ref: TRUST_ANCHOR.into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: binding_id.clone(),
            admin_id: admin_id.clone(),
            role,
            tenant_id: tenant.map(Into::into),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    (admin_id, binding_id)
}

/// The widening toggle requested by `public_identity`, turning it on, as
/// a new operation and event, at `seconds` after bootstrap, in a
/// transaction committed whatever the call returned.
async fn toggle(
    pool: &PgPool,
    ids: &SequentialIds,
    public_identity: &str,
    seconds: u64,
) -> Result<Gated<registry::InstanceSecurityPolicy>, ApprovalError> {
    let (operation_id, event_id) = (
        new_id(ids, IdKind::AdministrativeOperation),
        new_id(ids, IdKind::AuditEvent),
    );
    let mut transaction = pool.begin().await.unwrap();
    let outcome = submit_widening_toggle(
        &mut transaction,
        &Submission {
            public_identity,
            acknowledge_widening: true,
            operation_id: &operation_id,
            event_id: &event_id,
            now: at(seconds),
        },
        1,
        true,
    )
    .await;
    transaction.commit().await.unwrap();
    outcome
}

/// A bootstrap request with the IDs, key and instance of its own.
struct Bootstrap {
    instance_id: &'static str,
    admin_id: String,
    credential_id: String,
    public_identity: String,
    binding_id: String,
    audit_event_id: String,
    recovery_public_key: Vec<u8>,
}

impl Bootstrap {
    fn new(ids: &SequentialIds, instance_id: &'static str, seed: u8) -> Self {
        Self {
            instance_id,
            admin_id: new_id(ids, IdKind::AdminIdentity),
            credential_id: new_id(ids, IdKind::AdminCredential),
            public_identity: key(seed),
            binding_id: new_id(ids, IdKind::AdminRoleBinding),
            audit_event_id: new_id(ids, IdKind::AuditEvent),
            recovery_public_key: test_recovery_public_key(),
        }
    }

    /// Runs it in a transaction of its own: committed on `Ok`, rolled back
    /// on every `Err`, as the caller of `bootstrap_instance` must.
    async fn run(&self, pool: &PgPool) -> Result<registry::BootstrapOutcome, BootstrapError> {
        let mut transaction = pool.begin().await.unwrap();
        let outcome = bootstrap_instance(
            &mut transaction,
            &BootstrapRequest {
                instance_id: self.instance_id,
                admin_id: &self.admin_id,
                credential_id: &self.credential_id,
                public_identity: &self.public_identity,
                trust_anchor_ref: TRUST_ANCHOR,
                binding_id: &self.binding_id,
                recovery_public_key: &self.recovery_public_key,
                audit_event_id: &self.audit_event_id,
                now: at(0),
            },
        )
        .await;
        match outcome {
            Ok(_) => transaction.commit().await.unwrap(),
            Err(_) => transaction.rollback().await.unwrap(),
        }
        outcome
    }
}

async fn authorizes(pool: &PgPool, public_identity: &str) -> bool {
    registry::authorize_operator(
        pool,
        &OperatorRequest {
            public_identity,
            scope: OperatorScope::Instance,
            role: AdminRole::SecurityAdmin,
        },
    )
    .await
    .unwrap()
    .is_some()
}

// ---------------------------------------------------------------------------
// The journey

/// Runs the journey on `pool` (a fresh test database) and returns its
/// transcript; the ID token is registered in `secrets`. Panics on any
/// outcome the journey does not expect.
async fn journey(pool: &PgPool, secrets: &mut Secrets) -> Transcript {
    let ids = SequentialIds::new();
    let (first_key, auditor_key, trust_key, second_key) =
        (key(FIRST), key(AUDITOR), key(TRUST), key(SECOND));
    let mut t = Transcript::new(&JOURNEY);
    t.caption("Fail closed: each lever refused with its typed error, one status per class, nothing written");
    t.note(
        "Captioned library calls, and the admin read router with an already-verified peer \
         (no TLS acceptor serves it yet, S6)",
    );

    // 1. The setup.
    t.caption("Setup: the bootstrapped instance, a tenant and its operators");
    let first = Bootstrap::new(&ids, INSTANCE_ID, FIRST);
    t.command("registry::bootstrap_instance(first security_admin, the TEST-ONLY recovery key \"recovery\")");
    first.run(pool).await.unwrap();
    t.output(&[
        format!("security_admin: {}", first.admin_id),
        "recovery key: the public key of recovery.test-key.json (its seed is never shown)".into(),
        format!(
            "audit chain intact, last sequence {}",
            count(audit_head(pool).await)
        ),
    ]);

    let tenant = new_id(&ids, IdKind::Tenant);
    t.command("registry::test_support::create_tenant(name: \"example\")");
    registry::test_support::create_tenant(
        pool,
        &NewTenant {
            id: tenant.clone(),
            name: "example".into(),
            secret_namespace: "ns_example".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    t.output(&[format!("tenant: {tenant}")]);

    t.command(
        "registry::test_support::create_admin_identity, _credential, _role_binding (three operators)",
    );
    let (auditor, _) = operator(pool, &ids, AUDITOR, AdminRole::Auditor, None).await;
    let (trust_admin, _) = operator(pool, &ids, TRUST, AdminRole::TrustAdmin, Some(&tenant)).await;
    let (second, second_binding) =
        operator(pool, &ids, SECOND, AdminRole::SecurityAdmin, None).await;
    t.output(&[
        format!("auditor: {auditor}, of the instance"),
        format!("trust_admin: {trust_admin}, of tenant {tenant}"),
        format!("security_admin: {second}, a second one"),
        "each with one enabled credential, a key registered for it".into(),
    ]);

    t.caption(
        "Control: the security_admin's own request to turn widening_second_approver on is taken",
    );
    t.command("operation::submit_widening_toggle(the first security_admin's key, revision 1, on)");
    let operation = match toggle(pool, &ids, &key(FIRST), 1).await {
        Ok(Gated::Pending(pending)) => pending,
        other => panic!("the control toggle: not pending: {other:?}"),
    };
    let policy = registry::get_instance_security_policy(pool).await.unwrap();
    assert!(policy.revision == 1 && !policy.widening_second_approver);
    t.output(&[
        format!(
            "pending: operation {}, {}",
            operation.id,
            operation.kind.as_str()
        ),
        "awaiting a second security_admin; the policy row unchanged, revision 1".into(),
        format!(
            "audit chain intact, last sequence {}",
            count(audit_head(pool).await)
        ),
    ]);

    // 2. A missing role, at library level.
    t.caption("A missing role: the tenant's trust_admin requests the instance toggle");
    let before = ledger(pool).await;
    t.command("operation::submit_widening_toggle(the trust_admin's key, revision 1, on)");
    let shown = approval_refusal(
        "the toggle by the trust_admin",
        &toggle(pool, &ids, &key(TRUST), 2).await,
    );
    t.output(&[
        shown,
        unchanged_line(pool, "the toggle by the trust_admin", &before).await,
    ]);

    t.caption("A missing role: the instance auditor writes an egress allowlist entry");
    t.command(format!(
        "admin::create_egress_entry(the auditor's key, oidc_discovery, {CI_DISCOVERY})"
    ));
    let mut transaction = pool.begin().await.unwrap();
    let outcome = admin::create_egress_entry(
        &mut transaction,
        &AdminRequest {
            public_identity: &key(AUDITOR),
            ids: &ids,
            now: at(3),
        },
        &EgressEntryCreate {
            purpose: EgressPurpose::OidcDiscovery,
            exact_destination: CI_DISCOVERY.into(),
            status: Status::Enabled,
        },
        true,
    )
    .await;
    transaction.commit().await.unwrap();
    let shown = admin_write_refusal("the egress entry by the auditor", &outcome);
    t.output(&[
        shown,
        unchanged_line(pool, "the egress entry by the auditor", &before).await,
    ]);

    t.caption("A missing role: the instance auditor writes a trust source in the tenant");
    t.command("trust::submit_create_source(the auditor's key, oidc_discovery, on_demand_jwt)");
    let source = on_demand_source(&tenant, new_id(&ids, IdKind::TrustSource));
    // The command above names these two fields: they are asserted, not
    // taken on trust from the shared builder.
    assert!(
        matches!(source.kind, TrustSourceKind::OidcDiscovery)
            && matches!(source.assertion_profile, AssertionProfile::OnDemandJwt),
        "the command text names an oidc_discovery, on_demand_jwt source"
    );
    let (operation_id, event_id) = (
        new_id(&ids, IdKind::AdministrativeOperation),
        new_id(&ids, IdKind::AuditEvent),
    );
    let mut transaction = pool.begin().await.unwrap();
    let outcome = submit_create_source(
        &mut transaction,
        &Submission {
            public_identity: &key(AUDITOR),
            acknowledge_widening: true,
            operation_id: &operation_id,
            event_id: &event_id,
            now: at(4),
        },
        &source,
    )
    .await;
    transaction.commit().await.unwrap();
    let shown = source_write_refusal("the trust source by the auditor", &outcome);
    t.output(&[
        shown,
        unchanged_line(pool, "the trust source by the auditor", &before).await,
    ]);

    // 3. A missing role, on the wire.
    let router = admin_router(AdminState::new(pool.clone(), Arc::new(FixedClock)));
    let forbidden = wire_error("forbidden");
    let unauthenticated = wire_error("unauthenticated");
    let single = INSTANCE_OPERATION.replace("{operation}", &operation.id);
    let token = id_token(&first.admin_id);

    t.caption("On the wire: the admin read router, with a verified peer; the security_admin reads");
    for uri in [INSTANCE_OPERATIONS, single.as_str()] {
        t.command(format!(
            "GET {uri}, verified peer: the first security_admin's key"
        ));
        let answer = Get {
            peer: Some(&first_key),
            uri,
            headers: Vec::new(),
        }
        .send(&router)
        .await;
        t.output(&[read_line(uri, &answer, &operation.id)]);
    }

    t.caption("The second security_admin reads too, before its binding is disabled");
    t.command(format!(
        "GET {single}, verified peer: the second security_admin's key"
    ));
    let answer = Get {
        peer: Some(&second_key),
        uri: &single,
        headers: Vec::new(),
    }
    .send(&router)
    .await;
    t.output(&[read_line(
        "the second security_admin",
        &answer,
        &operation.id,
    )]);
    t.command(format!(
        "registry::test_support::update_admin_role_binding({second_binding}, revision 1, disabled)"
    ));
    let binding = registry::test_support::update_admin_role_binding(
        pool,
        &second_binding,
        1,
        &AdminRoleBindingChanges {
            status: Status::Disabled,
        },
    )
    .await
    .unwrap();
    assert!(binding.status == Status::Disabled && binding.revision == 2);
    t.output(&[format!(
        "binding: {second_binding}, status {}, revision {}",
        binding.status.as_str(),
        count(binding.revision)
    )]);

    t.caption("A missing role on the wire: one 403, the same bytes for every lever");
    let before = ledger(pool).await;
    let id_token_line = redaction::token(
        secrets,
        "ID token",
        ADMIN_AUDIENCE,
        "roles security_admin",
        &token,
    );
    let claim_headers = || {
        vec![
            ("authorization", format!("Bearer {token}")),
            ("x-forwarded-user", first.admin_id.clone()),
            ("x-forwarded-email", ADMIN_EMAIL.to_owned()),
            ("x-admin-role", "security_admin".to_owned()),
        ]
    };
    let role_levers: Vec<(String, Get<'_>)> = vec![
        (
            format!("GET {INSTANCE_OPERATIONS}, verified peer: the instance auditor's key"),
            Get {
                peer: Some(&auditor_key),
                uri: INSTANCE_OPERATIONS,
                headers: Vec::new(),
            },
        ),
        (
            format!(
                "GET {INSTANCE_OPERATIONS}, the auditor, with headers naming the first security_admin"
            ),
            Get {
                peer: Some(&auditor_key),
                uri: INSTANCE_OPERATIONS,
                headers: claim_headers(),
            },
        ),
        (
            format!("GET {single}, verified peer: the tenant's trust_admin's key"),
            Get {
                peer: Some(&trust_key),
                uri: &single,
                headers: Vec::new(),
            },
        ),
        (
            format!("GET {single}, verified peer: the second security_admin's key"),
            Get {
                peer: Some(&second_key),
                uri: &single,
                headers: Vec::new(),
            },
        ),
    ];
    let mut shown_headers = false;
    let mut first_403: Option<Answer> = None;
    for (command, get) in &role_levers {
        t.command(command.clone());
        let answer = get.send(&router).await;
        let first_answer = first_403.get_or_insert_with(|| answer.clone()).clone();
        let mut lines = Vec::new();
        if !get.headers.is_empty() && !shown_headers {
            shown_headers = true;
            lines.extend(headers_lines(&first.admin_id, &id_token_line));
        }
        lines.push(refusal_line(command, &answer, &forbidden, &first_answer));
        t.output(&lines);
        // The control: the first security_admin reads this very target.
        let control = Get {
            peer: Some(&first_key),
            uri: get.uri,
            headers: Vec::new(),
        }
        .send(&router)
        .await;
        read_line("the control", &control, &operation.id);
    }
    t.output(&[
        "the first security_admin reads each of those targets: 200".to_owned(),
        unchanged_line(pool, "the 403s", &before).await,
    ]);

    // 4. A token or a claim in place of a registered credential, on the wire.
    t.caption("A token or a claim in place of a registered credential: one 401, the same bytes");
    let no_peer = Get {
        peer: None,
        uri: INSTANCE_OPERATIONS,
        headers: Vec::new(),
    }
    .send(&router)
    .await;
    assert_wire_error(&no_peer, &unauthenticated, "no peer, no header");
    let registered = key(FIRST);
    let token_levers: Vec<(String, Vec<String>, Get<'_>)> = vec![
        (
            format!("GET {INSTANCE_OPERATIONS}, no verified peer, the ID token in Authorization"),
            vec![
                id_token_line.clone(),
                "authorization: Bearer <redacted>".into(),
            ],
            Get {
                peer: None,
                uri: INSTANCE_OPERATIONS,
                headers: vec![("authorization", format!("Bearer {token}"))],
            },
        ),
        (
            format!(
                "GET {INSTANCE_OPERATIONS}, no verified peer, the admin's registered key in headers"
            ),
            vec![
                "x-client-cert, x-ssl-client-cert, x-forwarded-client-cert: the first \
                 security_admin's key"
                    .into(),
            ],
            Get {
                peer: None,
                uri: INSTANCE_OPERATIONS,
                headers: vec![
                    ("x-client-cert", registered.clone()),
                    ("x-ssl-client-cert", registered.clone()),
                    ("x-forwarded-client-cert", registered.clone()),
                ],
            },
        ),
        (
            format!("GET {INSTANCE_OPERATIONS}, no verified peer, user and role headers"),
            vec![
                format!("x-forwarded-user: {}", first.admin_id),
                format!("x-forwarded-email: {ADMIN_EMAIL}"),
                "x-admin-role: security_admin".into(),
            ],
            Get {
                peer: None,
                uri: INSTANCE_OPERATIONS,
                headers: vec![
                    ("x-forwarded-user", first.admin_id.clone()),
                    ("x-forwarded-email", ADMIN_EMAIL.to_owned()),
                    ("x-admin-role", "security_admin".to_owned()),
                ],
            },
        ),
        (
            format!("GET {single}, verified peer: the ID token itself, as the identity"),
            Vec::new(),
            Get {
                peer: Some(&token),
                uri: &single,
                headers: Vec::new(),
            },
        ),
        (
            format!("GET {single}, verified peer: the role claim \"{ROLE_CLAIM}\""),
            Vec::new(),
            Get {
                peer: Some(ROLE_CLAIM),
                uri: &single,
                headers: Vec::new(),
            },
        ),
    ];
    for (command, shown, get) in &token_levers {
        t.command(command.clone());
        let answer = get.send(&router).await;
        let mut lines = shown.clone();
        lines.push(refusal_line(command, &answer, &unauthenticated, &no_peer));
        t.output(&lines);
        // The control: the registered key as the verified peer, with the
        // same headers, reads.
        let control = Get {
            peer: Some(&registered),
            uri: get.uri,
            headers: get.headers.clone(),
        }
        .send(&router)
        .await;
        read_line("the control", &control, &operation.id);
    }
    t.output(&[
        "each is the 401 of a request with no peer and no header, byte for byte".to_owned(),
        "the registered key as the verified peer reads each of those targets: 200".to_owned(),
        unchanged_line(pool, "the 401s", &before).await,
    ]);

    // 5. The same token and claim at library level.
    t.caption("At library level: a token or a claim names no operator, and authorizes no write");
    let before = ledger(pool).await;
    for (what, presented) in [
        ("the ID token", token.as_str()),
        ("the role claim", ROLE_CLAIM),
    ] {
        t.command(format!(
            "registry::authorize_operator({what} as the key, instance, security_admin)"
        ));
        assert!(
            !authorizes(pool, presented).await,
            "{what} authorizes an operator"
        );
        assert!(
            !authorizes(pool, &key(NEWCOMER)).await,
            "a never-registered key authorizes an operator"
        );
        t.output(&["no operator: the same None as a never-registered key"]);
    }
    t.command("operation::submit_widening_toggle(the ID token as the key, revision 1, on)");
    let shown = approval_typed_refusal(
        "the toggle with the ID token",
        &toggle(pool, &ids, &token, 5).await,
    );
    t.output(&[
        shown,
        unchanged_line(pool, "the toggle with the ID token", &before).await,
    ]);
    t.note(
        "A library write answers one Unauthorized for an unknown key and a missing role;\n\
         the slice that serves a write splits it into 401 and 403, as the router does",
    );

    // 6. A closed bootstrap.
    t.caption("A closed bootstrap: a second one is refused, whatever it brings");
    let newcomer = Bootstrap::new(&ids, SECOND_INSTANCE_ID, NEWCOMER);
    for (command, request) in [
        (
            "registry::bootstrap_instance(new IDs, a new key, another instance ID)",
            &newcomer,
        ),
        (
            "registry::bootstrap_instance(the first request, replayed)",
            &first,
        ),
    ] {
        t.command(command);
        let shown = bootstrap_refusal(command, &request.run(pool).await);
        assert!(
            matches!(
                registry::get_admin_identity(pool, &newcomer.admin_id).await,
                Err(RegistryError::NotFound)
            ),
            "{command}: the second bootstrap's operator exists"
        );
        assert!(
            !authorizes(pool, &newcomer.public_identity).await,
            "{command}: the second bootstrap's key authorizes"
        );
        let state = registry::get_recovery_state(pool).await.unwrap().unwrap();
        assert!(
            state.instance_id == INSTANCE_ID
                && state.bootstrap_closed
                && state.recovery_key_epoch == 1,
            "{command}: the recovery state moved"
        );
        t.output(&[
            shown,
            format!(
                "operator {}: not found; its key authorizes no security_admin",
                newcomer.admin_id
            ),
            "recovery state: the first instance's, closed, key epoch 1".into(),
            unchanged_line(pool, command, &before).await,
        ]);
    }
    t.note(
        "Bootstrap has no HTTP status: it is the deployment-local socket's, \
         never the admin router's",
    );

    t.caption(
        "Every lever refused: 403 for a missing role, 401 for a token or claim, bootstrap closed",
    );
    t
}

/// The claim-shaped headers the auditor's request carries, as shown.
fn headers_lines(admin_id: &str, id_token_line: &str) -> Vec<String> {
    vec![
        id_token_line.to_owned(),
        "authorization: Bearer <redacted>".into(),
        format!("x-forwarded-user: {admin_id}"),
        format!("x-forwarded-email: {ADMIN_EMAIL}"),
        "x-admin-role: security_admin".into(),
    ]
}

/// The journey on a fresh test database, with the secrets of that run.
async fn run() -> (Transcript, Secrets) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let mut secrets = Secrets::for_database(&db);
    let transcript = journey(&pool, &mut secrets).await;
    db.drop([pool]).await;
    (transcript, secrets)
}

/// The journey's transcript passes the format and redaction checks, is
/// written to `SKYOAUTH_DEMO_OUT` when that is set, and equals the
/// committed golden `tests/demo/golden/m1a/m1a-6.jsonl` (or is written as
/// it with `SKYOAUTH_DEMO_BLESS=1`).
#[tokio::test]
async fn the_transcript_matches_its_golden() {
    let (transcript, secrets) = run().await;
    runner::finish(&transcript, &secrets);
}

/// Two runs on two fresh databases give byte-identical transcripts (§6.6).
#[tokio::test]
async fn two_runs_give_byte_identical_transcripts() {
    let (first, first_secrets) = run().await;
    let (second, second_secrets) = run().await;
    runner::assert_identical(&first, &second, &[&first_secrets, &second_secrets]);
}
