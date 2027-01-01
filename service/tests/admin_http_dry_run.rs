//! The dry run routes of the admin router (T13.3; public-api API-164) on a
//! real database, driven with `tower::ServiceExt::oneshot` through the
//! tests' fake acceptor (`admin_http::test_support::with_admin_peer`).
//!
//! Each of the 45 writes of `ADMIN_DRY_RUN_ROUTES` runs, some more than
//! once (enables, disable-only updates, a trust source's full replace, the
//! revocation of a disabled credential, the toggle both ways): first its
//! dry run, which must answer an applied preview and leave every row of
//! every table as it was, then the write itself. Every row and column the
//! write changed must be in the preview: a row of an object in its
//! `changes` (values included, a generated ID as `null`), a member of a set
//! (the rows of a grant's bindings and audiences, a service's audiences and
//! a checker's tenants) in its object's `changes`, the one column a
//! request member named in `not_shown` is kept in ([`NOT_SHOWN`]), or an
//! audit row, whose actions and outcomes give `events` and `mode`;
//! [`IGNORED`] lists the few columns no object shows. The preview's
//! `acknowledgement_required` is checked on the write itself. A route of
//! the table that the run does not exercise fails it.
//!
//! The other tests: the refusals of a dry run are the write's (a stale
//! revision, a disabled tenant, a role not held, an unknown credential, a
//! malformed body, a member a body does not take), the acknowledgement is
//! not required of a dry run, a `before` read that is not of the row the
//! write changed is the retryable 503, and gated writes with the gate on
//! answer the pending preview and change nothing.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` (see
//! `common/mod.rs`); each creates and drops its own database. They are
//! registry tests, not conformance scenarios.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    encoding::AsDer as _,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use common::TestDb;
use ed25519_dalek::SigningKey;
use serde_json::{Map, Value, json};
use skyoauth_service::{
    admin_http::{
        self, ADMIN_DRY_RUN_ROUTES, AdminState, admin_router, test_support::with_admin_peer,
    },
    ids::test_support::SequentialIds,
    operation::Clock,
    persistence::{self, PgPool},
};
use sqlx::AssertSqlSafe;
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
/// One hour in microseconds: the server's clock is `T0` plus this.
const HOUR: u64 = 3_600_000_000;

/// Instance `security_admin` and `trust_admin` of `ten_a` and `ten_b`
/// (`adm_root`): every write's role.
const KEY_ROOT: &str = "spki-sha256:root";
/// An instance `auditor` (`adm_aud`).
const KEY_AUD: &str = "spki-sha256:aud";
/// No credential has it.
const KEY_UNKNOWN: &str = "spki-sha256:unknown";

const ANCHOR: &str = "deployment/operator-ca";

/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo` (RFC 8410).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// A P-256 public key (`x`, `y`) for a keyset version.
const A_X: &str = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4";
const A_Y: &str = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM";

/// The tables of the audit chain: a write's events, which the preview's
/// `events` and `mode` give (checked against the rows the write appended).
const AUDIT: [&str; 2] = ["audit_event", "audit_chain_head"];

/// The rows of a set member of an object: `(table, kind of the object, its
/// column naming the object, its column naming the element, the member)`.
const SETS: [(&str, &str, &str, &str, &str); 4] = [
    (
        "service_grant_binding",
        "service_grant",
        "grant_id",
        "binding_id",
        "allowed_binding_ids",
    ),
    (
        "service_grant_resource_server",
        "service_grant",
        "grant_id",
        "resource_server_id",
        "resource_server_ids",
    ),
    (
        "service_identity_resource_server",
        "service_identity",
        "service_id",
        "resource_server_id",
        "resource_server_ids",
    ),
    (
        "resource_server_checker_tenant",
        "resource_server_checker",
        "checker_id",
        "tenant_id",
        "allowed_tenant_ids",
    ),
];

/// The columns that no object shows, `(table, column)`, each with the
/// reason it need not be in a preview.
const IGNORED: [(&str, &str); 4] = [
    // Stamped by the database when a key is retired; no object shows it, and
    // the write's time is not one the dry run can give.
    ("issuer_key_version", "retired_at"),
    // Always `service`: the column only lets the foreign key name the
    // principal's kind; the service's principal row shows it as `kind`.
    ("service_identity", "principal_kind"),
    // Always `workload` (a check): the column only lets the foreign key
    // name the kind of the binding's workload principal.
    ("principal_binding", "workload_principal_kind"),
    // Always `workload` (a check): likewise for the grant's actor.
    ("service_grant", "actor_principal_kind"),
];

/// The request members a write takes that no object shows, as `not_shown`
/// names them, each with the one column it is kept in that no object
/// shows, `(member, table, column)`. The column may differ from the preview
/// only when the write's `not_shown` names its member: a name in
/// `not_shown` excuses no other column.
const NOT_SHOWN: [(&str, &str, &str); 2] = [
    // The key set itself; the version shows its fingerprint.
    ("public_jwks", "trust_keyset_version", "public_jwks"),
    // An operator credential's key: the credential shows its fingerprint
    // (`public_identity`), not the algorithm the key gives the row. A
    // checker's key is kept as its identity and algorithm, both shown.
    ("public_key_der", "admin_credential", "key_algorithm"),
];

/// The columns the database stamps with the time of the writing
/// transaction (`now()`), `(table, column)`: the dry run shows the time of
/// its own, earlier transaction, so the preview's value is a time no later
/// than the write's.
const STAMPED: [(&str, &str); 3] = [
    ("tenant", "created_at"),
    ("principal", "created_at"),
    ("admin_identity", "created_at"),
];

/// The server's clock: one hour after `T0`, and the microseconds a test
/// adds.
#[derive(Default)]
struct FixedClock(Arc<AtomicU64>);

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_micros(T0 + HOUR + self.0.load(Ordering::SeqCst))
    }
}

fn router(pool: &PgPool) -> Router {
    router_at(pool, FixedClock::default())
}

fn router_at(pool: &PgPool, clock: FixedClock) -> Router {
    let state =
        AdminState::new(pool.clone(), Arc::new(clock)).with_ids(Arc::new(SequentialIds::new()));
    admin_router(state)
}

/// The member of the object of `table` that shows its `column`: an issuer
/// key's ID and public key are named differently.
fn member<'a>(table: &str, column: &'a str) -> &'a str {
    match (table, column) {
        ("issuer_key_version", "kid") => "id",
        ("issuer_key_version", "public_key") => "public_key_der",
        _ => column,
    }
}

/// `path`, a write's, as its dry run's.
fn dry(path: &str) -> String {
    let rest = path.strip_prefix("/admin/v1/").unwrap();
    format!("/admin/v1/dry-run/{rest}")
}

/// `route` with its parameters filled in from `values`, in order.
fn fill(route: &str, values: &[&str]) -> String {
    let mut values = values.iter();
    let path = route
        .split('/')
        .map(|segment| {
            if segment.starts_with('{') {
                (*values.next().unwrap()).to_owned()
            } else {
                segment.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    assert!(values.next().is_none(), "{route}");
    path
}

/// The DER `SubjectPublicKeyInfo` of the Ed25519 key of the seed `n`.
fn spki(n: u8) -> Vec<u8> {
    let mut der = ED25519_SPKI_PREFIX.to_vec();
    der.extend_from_slice(&SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes());
    der
}

/// Unpadded base64url (RFC 4648 section 5).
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

fn id(object: &Value) -> String {
    object["id"].as_str().unwrap().to_owned()
}

fn revision(object: &Value) -> i64 {
    object["revision"].as_i64().unwrap()
}

/// Inserts the enabled operator `admin` with the enabled credential
/// `crd_<admin>` of `key` and an enabled binding of each of `roles` (of
/// the tenant, or the instance's).
async fn insert_operator(
    pool: &PgPool,
    (admin, key): (&str, &str),
    roles: &[(&str, Option<&str>)],
) {
    sqlx::query(
        "INSERT INTO admin_identity (id, status, created_at) \
         VALUES ($1, 'enabled', timestamptz 'epoch' + $2 * interval '1 microsecond')",
    )
    .bind(admin)
    .bind(i64::try_from(T0).unwrap())
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO admin_credential \
           (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) \
         VALUES ($1, $2, $3, 'ed25519', $4, 'enabled')",
    )
    .bind(format!("crd_{admin}"))
    .bind(admin)
    .bind(key)
    .bind(ANCHOR)
    .execute(pool)
    .await
    .unwrap();
    for (index, (role, tenant)) in roles.iter().enumerate() {
        sqlx::query(
            "INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
             VALUES ($1, $2, $3, $4, 'enabled')",
        )
        .bind(format!("rb_{admin}_{index}"))
        .bind(admin)
        .bind(role)
        .bind(tenant)
        .execute(pool)
        .await
        .unwrap();
    }
}

/// The seeded database (plain SQL): the policy row (the gate off); the
/// tenants `ten_a` (enabled) and `ten_b` (disabled); in `ten_a` the
/// workload principal `wld_a`, the keyset `ks_a`, its source `tsrc_a` and
/// the bindings `bnd_a1` and `bnd_a2` of `wld_a`; the resource servers
/// `rs_1` and `rs_2`, both assigned to `ten_a`; and the operators of the
/// `KEY_*` constants.
async fn seeded() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO instance_security_policy \
           (instance_id, widening_second_approver, single_actor_mode) VALUES ($1, false, false)",
    )
    .bind(INSTANCE_ID)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::raw_sql(
        "INSERT INTO tenant (id, name, secret_namespace, status) VALUES \
           ('ten_a', 'ten_a', 'ns_a', 'enabled'), ('ten_b', 'ten_b', 'ns_b', 'disabled'); \
         INSERT INTO principal (id, tenant_id, kind, name, status) VALUES \
           ('wld_a', 'ten_a', 'workload', 'wld_a', 'enabled'); \
         INSERT INTO trust_keyset (id, tenant_id, name, status) VALUES \
           ('ks_a', 'ten_a', 'ks_a', 'enabled'); \
         INSERT INTO trust_source (id, tenant_id, name, kind, exact_issuer, jwks_keyset_id, \
           audiences, algorithms, proof_bounds, assertion_profile, replay_mode, status) VALUES \
           ('tsrc_a', 'ten_a', 'tsrc_a', 'uploaded_jwks', 'https://issuer.example', 'ks_a', \
             '[\"a\"]', '[\"ES256\"]', '{}', 'reusable_jwt', 'reusable', 'enabled'); \
         INSERT INTO principal_binding (id, tenant_id, name, trust_source_id, profile, \
           claim_match_policy, workload_principal_id, status) VALUES \
           ('bnd_a1', 'ten_a', 'a1', 'tsrc_a', 'generic_production', '{\"sub\":\"a1\"}', \
             'wld_a', 'enabled'), \
           ('bnd_a2', 'ten_a', 'a2', 'tsrc_a', 'generic_production', '{\"sub\":\"a2\"}', \
             'wld_a', 'enabled'); \
         INSERT INTO resource_server \
           (id, audience, name, allowed_profiles, scopes, constraint_versions, status) VALUES \
           ('rs_1', 'https://api-1.example', 'api-1', '[\"wif\"]', '[\"read\"]', '[]', 'enabled'), \
           ('rs_2', 'https://api-2.example', 'api-2', '[\"wif\"]', '[\"read\"]', '[]', 'enabled'); \
         INSERT INTO audience_tenant_assignment (id, resource_server_id, tenant_id, \
           allowed_profiles, allowed_scopes, constraint_versions, status) VALUES \
           ('ata_1', 'rs_1', 'ten_a', '[\"wif\"]', '[\"read\"]', '[]', 'enabled'), \
           ('ata_2', 'rs_2', 'ten_a', '[\"wif\"]', '[\"read\"]', '[]', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    insert_operator(
        &pool,
        ("adm_root", KEY_ROOT),
        &[
            ("security_admin", None),
            ("trust_admin", Some("ten_a")),
            ("trust_admin", Some("ten_b")),
        ],
    )
    .await;
    insert_operator(&pool, ("adm_aud", KEY_AUD), &[("auditor", None)]).await;
    (db, pool)
}

/// A response: its status, its `Retry-After` and its JSON body.
#[derive(Debug)]
struct Answer {
    status: StatusCode,
    retry_after: Option<String>,
    body: Value,
}

/// `body` sent by `key` (no peer when `None`) to `method uri`.
async fn send(
    router: &Router,
    key: Option<&str>,
    method: &Method,
    uri: &str,
    body: &Value,
) -> Answer {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    if let Some(key) = key {
        request = with_admin_peer(request, key);
    }
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let retry_after = response
        .headers()
        .get(header::RETRY_AFTER)
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), 8 << 20).await.unwrap();
    Answer {
        status,
        retry_after,
        body: serde_json::from_slice(&bytes).unwrap(),
    }
}

/// Every row of every table of the schema: by table, by its primary key
/// (the row itself where the table has none), its columns as JSON, a time
/// as whole microseconds since the epoch and bytes as unpadded base64url
/// (as the objects show them).
type Snapshot = BTreeMap<String, BTreeMap<String, Map<String, Value>>>;

async fn snapshot(pool: &PgPool) -> Snapshot {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE c.relkind IN ('r', 'p') AND n.nspname = current_schema() ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert!(tables.len() > 20, "{tables:?}");
    let mut snapshot = Snapshot::new();
    for table in tables {
        let columns: Vec<(String, String)> = sqlx::query_as(
            "SELECT a.attname::text, format_type(a.atttypid, NULL) FROM pg_attribute a \
             WHERE a.attrelid = $1::regclass AND a.attnum > 0 AND NOT a.attisdropped \
             ORDER BY a.attnum",
        )
        .bind(&table)
        .fetch_all(pool)
        .await
        .unwrap();
        let key: Vec<String> = sqlx::query_scalar(
            "SELECT a.attname::text FROM pg_index i \
             JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey) \
             WHERE i.indrelid = $1::regclass AND i.indisprimary ORDER BY a.attnum",
        )
        .bind(&table)
        .fetch_all(pool)
        .await
        .unwrap();
        let select = columns
            .iter()
            .map(|(name, kind)| {
                let column = format!("\"{name}\"");
                let value = match kind.as_str() {
                    "timestamp with time zone" => {
                        format!("(extract(epoch FROM {column}) * 1000000)::bigint")
                    }
                    "bytea" => format!(
                        "translate(replace(rtrim(encode({column}, 'base64'), '='), \
                         E'\\n', ''), '+/', '-_')"
                    ),
                    _ => column.clone(),
                };
                format!("{value} AS {column}")
            })
            .collect::<Vec<_>>()
            .join(", ");
        let rows: Vec<sqlx::types::Json<Map<String, Value>>> = sqlx::query_scalar(AssertSqlSafe(
            format!("SELECT to_jsonb(r) FROM (SELECT {select} FROM \"{table}\") AS r"),
        ))
        .fetch_all(pool)
        .await
        .unwrap();
        let mut by_key = BTreeMap::new();
        for sqlx::types::Json(row) in rows {
            let name = if key.is_empty() {
                Value::Object(row.clone()).to_string()
            } else {
                Value::Array(key.iter().map(|column| row[column].clone()).collect()).to_string()
            };
            assert!(by_key.insert(name, row).is_none(), "{table}");
        }
        snapshot.insert(table, by_key);
    }
    snapshot
}

/// A row the write changed.
#[derive(Debug)]
enum Row {
    Added(Map<String, Value>),
    Removed(Map<String, Value>),
    Changed {
        before: Map<String, Value>,
        after: Map<String, Value>,
    },
}

/// The rows of `after` that are not in `before` as they were, by table.
fn diff(before: &Snapshot, after: &Snapshot) -> Vec<(String, Row)> {
    assert_eq!(
        before.keys().collect::<Vec<_>>(),
        after.keys().collect::<Vec<_>>()
    );
    let mut rows = Vec::new();
    for (table, old) in before {
        let new = &after[table];
        for (key, row) in old {
            match new.get(key) {
                None => rows.push((table.clone(), Row::Removed(row.clone()))),
                Some(now) if now != row => rows.push((
                    table.clone(),
                    Row::Changed {
                        before: row.clone(),
                        after: now.clone(),
                    },
                )),
                Some(_) => {}
            }
        }
        for (key, row) in new {
            if !old.contains_key(key) {
                rows.push((table.clone(), Row::Added(row.clone())));
            }
        }
    }
    rows
}

/// What a preview says of one write, and what the write did.
struct Preview<'a> {
    what: &'a str,
    changes: &'a [Value],
    generated: BTreeSet<String>,
    not_shown: BTreeSet<String>,
}

impl Preview<'_> {
    /// Whether the preview's `side` (`before` or `after`) of its change
    /// `index` shows `member` as `value`: the same value, or `null` for an
    /// ID the run generated.
    fn shows(&self, index: usize, side: &str, member: &str, value: &Value) -> bool {
        let shown = &self.changes[index][side][member];
        shown == value
            || (shown.is_null()
                && self
                    .generated
                    .contains(&format!("changes.{index}.{side}.{member}")))
    }

    /// The index of the change of a row of `kind`: the one of its ID, or
    /// for a created row (`id` `None`), the one created.
    fn change(&self, kind: &str, id: Option<&Value>) -> usize {
        self.changes
            .iter()
            .position(|change| {
                change["kind"] == kind
                    && match id {
                        Some(id) => change["id"] == *id,
                        None => change["before"].is_null(),
                    }
            })
            .unwrap_or_else(|| {
                panic!(
                    "{}: no change of {kind} {id:?} in {:?}",
                    self.what, self.changes
                )
            })
    }

    /// Whether no object need show `column` of `table`: an [`IGNORED`]
    /// column, or the [`NOT_SHOWN`] column of a member this preview names.
    fn ignored(&self, table: &str, column: &str) -> bool {
        IGNORED.contains(&(table, column))
            || NOT_SHOWN.iter().any(|(member, kept, kept_column)| {
                (*kept, *kept_column) == (table, column) && self.not_shown.contains(*member)
            })
    }

    /// [`Preview::shows`], or for a [`STAMPED`] column of `table`, whether
    /// the preview shows a time no later than `value`.
    fn shows_row(
        &self,
        table: &str,
        index: usize,
        side: &str,
        column: &str,
        value: &Value,
    ) -> bool {
        if STAMPED.contains(&(table, column)) {
            let shown = &self.changes[index][side][column];
            return match (shown.as_i64(), value.as_i64()) {
                (Some(shown), Some(value)) => shown <= value,
                _ => shown == value,
            };
        }
        self.shows(index, side, member(table, column), value)
    }
}

/// The ID of a row: its `id`, the policy row's `instance_id`, an issuer
/// key's `kid`.
fn row_id(row: &Map<String, Value>) -> &Value {
    row.get("id")
        .or_else(|| row.get("instance_id"))
        .or_else(|| row.get("kid"))
        .unwrap()
}

/// Checks the preview `preview` of a write of `body` against the rows the
/// write changed (`before` to `after`) and the object it answered
/// (`object`).
fn check(
    what: &str,
    body: &Value,
    preview: &Value,
    object: &Value,
    (before, after): (&Snapshot, &Snapshot),
) {
    let members: BTreeSet<&str> = preview
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        members,
        BTreeSet::from([
            "dry_run",
            "mode",
            "acknowledgement_required",
            "events",
            "changes",
            "not_shown",
            "generated",
        ]),
        "{what}"
    );
    assert_eq!(preview["dry_run"], true, "{what}");
    let strings = |value: &Value| -> BTreeSet<String> {
        value
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap().to_owned())
            .collect()
    };
    let preview_of = Preview {
        what,
        changes: preview["changes"].as_array().unwrap(),
        generated: strings(&preview["generated"]),
        not_shown: strings(&preview["not_shown"]),
    };
    for path in &preview_of.generated {
        let pointer = format!("/{}", path.replace('.', "/"));
        assert_eq!(
            preview.pointer(&pointer),
            Some(&Value::Null),
            "{what}: {path}"
        );
    }
    assert!(!preview_of.changes.is_empty(), "{what}: no change");
    // `not_shown` names exactly the members of NOT_SHOWN the body gives a
    // value. An issuer key's object shows its public key.
    let issuer_key = preview_of.changes[0]["kind"] == "issuer_key_version";
    let taken: BTreeSet<String> = NOT_SHOWN
        .iter()
        .map(|(member, ..)| *member)
        .filter(|member| !body[*member].is_null() && !issuer_key)
        .map(str::to_owned)
        .collect();
    assert_eq!(preview_of.not_shown, taken, "{what}");
    let rows = diff(before, after);

    // The audit rows the write appended: `events` and `mode`.
    let mut events: Vec<&Map<String, Value>> = rows
        .iter()
        .filter_map(|(table, row)| match (table.as_str(), row) {
            ("audit_event", Row::Added(row)) => Some(row),
            _ => None,
        })
        .collect();
    events.sort_by_key(|row| row["sequence"].as_i64().unwrap());
    let actions: Vec<&Value> = events.iter().map(|row| &row["action"]).collect();
    assert_eq!(preview["events"], json!(actions), "{what}");
    let mode = events
        .iter()
        .map(|row| row["outcome"].as_str().unwrap())
        .find(|outcome| ["success_single_actor", "success_widening"].contains(outcome))
        .unwrap_or("success");
    assert_eq!(preview["mode"], mode, "{what}");

    // Every other row the write changed, in the preview; `seen` holds, by
    // change, the members a row accounts for.
    let mut seen: Vec<BTreeSet<String>> = vec![BTreeSet::new(); preview_of.changes.len()];
    let mut objects: Vec<bool> = vec![false; preview_of.changes.len()];
    for (table, row) in &rows {
        let table = table.as_str();
        if AUDIT.contains(&table) {
            continue;
        }
        if let Some((_, kind, owner, element, member)) = SETS.iter().find(|(set, ..)| *set == table)
        {
            let (row, side, other) = match row {
                Row::Added(row) => (row, "after", "before"),
                Row::Removed(row) => (row, "before", "after"),
                Row::Changed { .. } => panic!("{what}: {table} changed {row:?}"),
            };
            let index = preview_of
                .changes
                .iter()
                .position(|change| {
                    change["kind"] == *kind
                        && (change["id"] == row[*owner]
                            || (change["id"].is_null() && change[other].is_null()))
                })
                .unwrap_or_else(|| panic!("{what}: {table} {row:?} not in the preview"));
            let change = &preview_of.changes[index];
            let contains = |side: &str| {
                change[side][*member]
                    .as_array()
                    .is_some_and(|items| items.contains(&row[*element]))
            };
            assert!(contains(side), "{what}: {table} {row:?} not in {side}");
            assert!(
                !contains(other),
                "{what}: {table} {row:?} already in {other}"
            );
            seen[index].insert((*member).to_owned());
            continue;
        }
        match row {
            Row::Added(row) => {
                let index = preview_of.change(table, None);
                assert!(!objects[index], "{what}: two rows of change {index}");
                objects[index] = true;
                for (column, value) in row {
                    if !preview_of.ignored(table, column) {
                        assert!(
                            preview_of.shows_row(table, index, "after", column, value),
                            "{what}: {table}.{column} is {value}, the preview {}",
                            preview_of.changes[index]["after"][column]
                        );
                    }
                }
            }
            Row::Removed(row) => {
                let index = preview_of.change(table, Some(row_id(row)));
                assert!(preview_of.changes[index]["after"].is_null(), "{what}");
                objects[index] = true;
                for (column, value) in row {
                    if !preview_of.ignored(table, column) {
                        assert!(
                            preview_of.shows_row(table, index, "before", column, value),
                            "{what}: {table}.{column} was {value}, the preview {}",
                            preview_of.changes[index]["before"][column]
                        );
                    }
                }
            }
            Row::Changed { before, after } => {
                let index = preview_of.change(table, Some(row_id(before)));
                objects[index] = true;
                for (column, value) in after {
                    if before[column] == *value || preview_of.ignored(table, column) {
                        continue;
                    }
                    assert!(
                        preview_of.shows_row(table, index, "before", column, &before[column])
                            && preview_of.shows_row(table, index, "after", column, value),
                        "{what}: {table}.{column} {} to {value}, the preview {}",
                        before[column],
                        preview_of.changes[index]
                    );
                    seen[index].insert(member(table, column).to_owned());
                }
            }
        }
    }

    // Every change of the preview is a row the write changed, and an
    // update shows no member that did not change.
    for (index, change) in preview_of.changes.iter().enumerate() {
        assert!(
            objects[index] || !seen[index].is_empty(),
            "{what}: no row changed for {change}"
        );
        if change["before"].is_null() || change["after"].is_null() {
            continue;
        }
        let shown: BTreeSet<String> = change["after"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        assert_eq!(shown, seen[index], "{what}: {change}");
    }

    // The object the write answered, as the preview shows it.
    for (index, change) in preview_of.changes.iter().enumerate() {
        let kind = change["kind"].as_str().unwrap();
        let answered = match kind {
            "admin_identity" if object.get("operator").is_some() => &object["operator"],
            "admin_credential" if object.get("credential").is_some() => &object["credential"],
            "principal" if preview_of.changes.len() == 2 => continue,
            // The key a promotion retires.
            "issuer_key_version"
                if change["before"]["signing_state"] == "active"
                    && change["after"]["signing_state"] == "retired" =>
            {
                continue;
            }
            _ => object,
        };
        let (side, members) = if change["after"].is_null() {
            ("before", change["before"].as_object().unwrap())
        } else {
            ("after", change["after"].as_object().unwrap())
        };
        for (member, _) in members {
            assert!(
                preview_of.shows_row(kind, index, side, member, &answered[member]),
                "{what}: {member} answered {}, the preview {change}",
                answered[member]
            );
        }
    }
}

/// The writes of the run, each first as a dry run.
struct Writes {
    pool: PgPool,
    router: Router,
    /// The dry run routes exercised, `(method, route)`.
    exercised: BTreeSet<(String, String)>,
    /// The modes the previews answered.
    modes: BTreeSet<String>,
}

impl Writes {
    /// The write of `route` (a write route) at `path` with `body`: its dry
    /// run, which must answer 200 and change no row, then the write itself,
    /// whose rows the preview must account for ([`check`]). The preview's
    /// `acknowledgement_required` is checked on the write: when true, the
    /// write without `acknowledge_widening` is refused (422) and writes
    /// nothing; when false, the write is sent without it. Returns the
    /// object the write answered.
    async fn write(&mut self, method: Method, route: &str, path: &str, body: Value) -> Value {
        self.exercised.insert((method.to_string(), dry(route)));
        let what = format!("{method} {path}");
        let before = snapshot(&self.pool).await;
        let preview = send(&self.router, Some(KEY_ROOT), &method, &dry(path), &body).await;
        assert_eq!(preview.status, StatusCode::OK, "{what}: {}", preview.body);
        assert!(
            snapshot(&self.pool).await == before,
            "{what}: the dry run changed a row"
        );
        let mut unacknowledged = body.clone();
        unacknowledged
            .as_object_mut()
            .unwrap()
            .remove("acknowledge_widening");
        let body = if preview.body["acknowledgement_required"] == true {
            let refused = send(&self.router, Some(KEY_ROOT), &method, path, &unacknowledged).await;
            assert_eq!(
                (refused.status, &refused.body),
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &json!({"error": "widening_not_acknowledged"})
                ),
                "{what}"
            );
            assert!(snapshot(&self.pool).await == before, "{what}");
            body
        } else {
            assert_eq!(preview.body["acknowledgement_required"], false, "{what}");
            unacknowledged
        };
        let written = send(&self.router, Some(KEY_ROOT), &method, path, &body).await;
        assert!(
            [StatusCode::OK, StatusCode::CREATED].contains(&written.status),
            "{what}: {} {}",
            written.status,
            written.body
        );
        assert_eq!(written.body["result"], "applied", "{what}");
        let after = snapshot(&self.pool).await;
        check(
            &what,
            &body,
            &preview.body,
            &written.body["object"],
            (&before, &after),
        );
        self.modes
            .insert(preview.body["mode"].as_str().unwrap().to_owned());
        written.body["object"].clone()
    }
}

/// Each of the 45 writes that have a dry run, in an order that gives each
/// what it needs: the dry run changes nothing, and the preview accounts for
/// every row the write changes. Every route of `ADMIN_DRY_RUN_ROUTES` is
/// exercised.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn each_dry_run_previews_its_writes_rows() {
    use admin_http as routes;
    let (db, pool) = seeded().await;
    // Moved on for the issuer keys' publication wait.
    let elapsed = Arc::new(AtomicU64::new(0));
    let mut writes = Writes {
        pool: pool.clone(),
        router: router_at(&pool, FixedClock(elapsed.clone())),
        exercised: BTreeSet::new(),
        modes: BTreeSet::new(),
    };
    let (post, patch, delete) = (Method::POST, Method::PATCH, Method::DELETE);

    // Tenants.
    let tenant = writes
        .write(
            post.clone(),
            routes::TENANTS,
            routes::TENANTS,
            json!({"name": "ten-new", "status": "enabled"}),
        )
        .await;
    let path = fill(routes::TENANT, &[&id(&tenant)]);
    writes
        .write(
            patch.clone(),
            routes::TENANT,
            &path,
            json!({"name": "ten-new-2", "status": "enabled", "expected_revision": revision(&tenant)}),
        )
        .await;

    // Keysets and keyset versions.
    let keysets = fill(routes::KEYSETS, &["ten_a"]);
    let keyset = writes
        .write(
            post.clone(),
            routes::KEYSETS,
            &keysets,
            json!({"name": "keyset-h", "status": "enabled", "acknowledge_widening": true}),
        )
        .await;
    let keyset_id = id(&keyset);
    let keyset = writes
        .write(
            patch.clone(),
            routes::KEYSET,
            &fill(routes::KEYSET, &["ten_a", &keyset_id]),
            json!({"name": "keyset-h2", "status": "enabled",
                   "expected_revision": revision(&keyset), "acknowledge_widening": true}),
        )
        .await;
    assert_eq!(keyset["name"], "keyset-h2");
    let versions = fill(routes::KEYSET_VERSIONS, &["ten_a", &keyset_id]);
    let version = writes
        .write(
            post.clone(),
            routes::KEYSET_VERSIONS,
            &versions,
            json!({
                "public_jwks": {"keys": [{"kty": "EC", "kid": "k1", "crv": "P-256",
                                          "x": A_X, "y": A_Y}]},
                "effective_at": i64::try_from(T0).unwrap(),
                "expires_at": null,
                "status": "enabled",
                "provenance": {"supplied_by": "operator", "via": ["upload"]},
                "acknowledge_widening": true,
            }),
        )
        .await;
    let version_path = fill(
        routes::KEYSET_VERSION,
        &["ten_a", &keyset_id, &id(&version)],
    );
    let version = writes
        .write(
            patch.clone(),
            routes::KEYSET_VERSION,
            &version_path,
            json!({"status": "disabled", "expected_revision": revision(&version)}),
        )
        .await;
    // The enable, widening.
    writes
        .write(
            patch.clone(),
            routes::KEYSET_VERSION,
            &version_path,
            json!({"status": "enabled", "expected_revision": revision(&version),
                   "acknowledge_widening": true}),
        )
        .await;
    // The keyset's disable-only update, then its re-enable, widening.
    let keyset = writes
        .write(
            patch.clone(),
            routes::KEYSET,
            &fill(routes::KEYSET, &["ten_a", &keyset_id]),
            json!({"name": "keyset-h2", "status": "disabled",
                   "expected_revision": revision(&keyset)}),
        )
        .await;
    writes
        .write(
            patch.clone(),
            routes::KEYSET,
            &fill(routes::KEYSET, &["ten_a", &keyset_id]),
            json!({"name": "keyset-h2", "status": "enabled",
                   "expected_revision": revision(&keyset), "acknowledge_widening": true}),
        )
        .await;

    // Trust sources.
    let source = writes
        .write(
            post.clone(),
            routes::TRUST_SOURCES,
            &fill(routes::TRUST_SOURCES, &["ten_a"]),
            json!({
                "name": "src-new", "kind": "uploaded_jwks",
                "exact_issuer": "https://issuer.example", "discovery_url": null,
                "jwks_keyset_id": "ks_a", "token_review_endpoint": null,
                "ca_bundle_ref": null, "ca_fingerprint": null,
                "reviewer_credential_ref": null, "review_timeout_ms": null,
                "audiences": ["https://identity.example.com"], "algorithms": ["ES256"],
                "proof_bounds": {"max_lifetime_seconds": 600},
                "assertion_profile": "reusable_jwt", "stale_revocation_acknowledged": null,
                "replay_mode": "reusable", "status": "enabled", "acknowledge_widening": true,
            }),
        )
        .await;
    let source_path = fill(routes::TRUST_SOURCE, &["ten_a", &id(&source)]);
    let source = writes
        .write(
            patch.clone(),
            routes::TRUST_SOURCE,
            &source_path,
            json!({"status": "disabled", "expected_revision": revision(&source)}),
        )
        .await;
    // The full replace: enabled again, renamed, a wider audience set.
    writes
        .write(
            patch.clone(),
            routes::TRUST_SOURCE,
            &source_path,
            json!({
                "name": "src-new-2", "exact_issuer": "https://issuer.example",
                "discovery_url": null, "token_review_endpoint": null,
                "ca_bundle_ref": null, "ca_fingerprint": null,
                "reviewer_credential_ref": null, "review_timeout_ms": null,
                "audiences": ["https://identity.example.com", "https://other.example.com"],
                "algorithms": ["ES256"], "proof_bounds": {"max_lifetime_seconds": 600},
                "assertion_profile": "reusable_jwt", "stale_revocation_acknowledged": null,
                "replay_mode": "reusable", "status": "enabled",
                "expected_revision": revision(&source), "acknowledge_widening": true,
            }),
        )
        .await;

    // Operators, their credentials and role bindings.
    let key = |n: u8| {
        json!({
            "public_key_der": base64url(&spki(n)), "trust_anchor_ref": ANCHOR,
            "acknowledge_widening": true,
        })
    };
    let enrolled = writes
        .write(post.clone(), routes::OPERATORS, routes::OPERATORS, key(1))
        .await;
    let admin = id(&enrolled["operator"]);
    let credential = writes
        .write(
            post.clone(),
            routes::OPERATOR_CREDENTIALS,
            &fill(routes::OPERATOR_CREDENTIALS, &[&admin]),
            key(2),
        )
        .await;
    writes
        .write(
            patch.clone(),
            routes::OPERATOR_CREDENTIAL,
            &fill(routes::OPERATOR_CREDENTIAL, &[&admin, &id(&credential)]),
            json!({"status": "disabled"}),
        )
        .await;
    // A disabled credential that is not revoked is revoked all the same:
    // the write's compare-and-set is on `revoked_at`, not on the status.
    let credential = writes
        .write(
            post.clone(),
            routes::OPERATOR_CREDENTIALS,
            &fill(routes::OPERATOR_CREDENTIALS, &[&admin]),
            key(5),
        )
        .await;
    sqlx::query("UPDATE admin_credential SET status = 'disabled' WHERE id = $1")
        .bind(id(&credential))
        .execute(&pool)
        .await
        .unwrap();
    writes
        .write(
            patch.clone(),
            routes::OPERATOR_CREDENTIAL,
            &fill(routes::OPERATOR_CREDENTIAL, &[&admin, &id(&credential)]),
            json!({"status": "disabled"}),
        )
        .await;
    let role = writes
        .write(
            post.clone(),
            routes::OPERATOR_ROLES,
            routes::OPERATOR_ROLES,
            json!({"admin_id": admin, "role": "auditor", "tenant_id": null,
                   "acknowledge_widening": true}),
        )
        .await;
    let role_path = fill(routes::OPERATOR_ROLE, &[&id(&role)]);
    let role = writes
        .write(
            patch.clone(),
            routes::OPERATOR_ROLE,
            &role_path,
            json!({"status": "disabled", "expected_revision": revision(&role),
                   "acknowledge_widening": true}),
        )
        .await;
    // The enable, widening.
    writes
        .write(
            patch.clone(),
            routes::OPERATOR_ROLE,
            &role_path,
            json!({"status": "enabled", "expected_revision": revision(&role),
                   "acknowledge_widening": true}),
        )
        .await;
    writes
        .write(
            patch.clone(),
            routes::OPERATOR,
            &fill(routes::OPERATOR, &[&admin]),
            json!({"status": "disabled"}),
        )
        .await;

    // The egress allowlist.
    let entry = writes
        .write(
            post.clone(),
            routes::EGRESS_ALLOWLIST,
            routes::EGRESS_ALLOWLIST,
            json!({"purpose": "jwks", "exact_destination": "https://idp.example/jwks",
                   "status": "enabled", "acknowledge_widening": true}),
        )
        .await;
    let entry_path = fill(routes::EGRESS_ENTRY, &[&id(&entry)]);
    let entry = writes
        .write(
            patch.clone(),
            routes::EGRESS_ENTRY,
            &entry_path,
            json!({"status": "disabled", "expected_revision": revision(&entry),
                   "acknowledge_widening": true}),
        )
        .await;
    // The enable, widening.
    writes
        .write(
            patch.clone(),
            routes::EGRESS_ENTRY,
            &entry_path,
            json!({"status": "enabled", "expected_revision": revision(&entry),
                   "acknowledge_widening": true}),
        )
        .await;

    // A resource server, its assignment, action and checker.
    let profiles = json!(["wif", "human_cli"]);
    // The schema defines the dimensions the action requires; the assignment
    // admits both its versions.
    let versions_of = json!([
        {"version": 1, "dimensions": {"region": {"required": true}, "team": {"required": false}}},
        {"version": 2, "dimensions": {"region": {"required": true}}},
    ]);
    let admitted = json!([1, 2]);
    let server = writes
        .write(
            post.clone(),
            routes::RESOURCE_SERVERS,
            routes::RESOURCE_SERVERS,
            json!({"audience": "https://api-new.example", "name": "new api",
                   "allowed_profiles": profiles, "scopes": ["read", "write"],
                   "constraint_versions": versions_of, "status": "enabled"}),
        )
        .await;
    let rs = id(&server);
    writes
        .write(
            patch.clone(),
            routes::RESOURCE_SERVER,
            &fill(routes::RESOURCE_SERVER, &[&rs]),
            json!({"name": "renamed", "allowed_profiles": profiles,
                   "scopes": ["read", "write"], "constraint_versions": versions_of,
                   "status": "enabled", "expected_revision": revision(&server)}),
        )
        .await;
    let assignment = writes
        .write(
            post.clone(),
            routes::TENANT_ASSIGNMENTS,
            &fill(routes::TENANT_ASSIGNMENTS, &[&rs]),
            json!({"tenant_id": "ten_a", "allowed_profiles": profiles,
                   "allowed_scopes": ["read", "write"], "constraint_versions": admitted,
                   "status": "enabled"}),
        )
        .await;
    writes
        .write(
            patch.clone(),
            routes::TENANT_ASSIGNMENT,
            &fill(routes::TENANT_ASSIGNMENT, &[&rs, &id(&assignment)]),
            json!({"allowed_profiles": ["wif"], "allowed_scopes": ["read"],
                   "constraint_versions": [1], "status": "enabled",
                   "expected_revision": revision(&assignment)}),
        )
        .await;
    let action = writes
        .write(
            post.clone(),
            routes::RESOURCE_ACTIONS,
            &fill(routes::RESOURCE_ACTIONS, &[&rs]),
            json!({"action_name": "deploy", "required_scopes": ["read", "write"],
                   "accepted_profiles": profiles, "required_resource_dimensions": ["region"],
                   "live_check_required": true, "stream_capable": true,
                   "max_stream_duration_seconds": 600, "max_session_lease_seconds": 10,
                   "status": "enabled"}),
        )
        .await;
    writes
        .write(
            patch.clone(),
            routes::RESOURCE_ACTION,
            &fill(routes::RESOURCE_ACTION, &[&rs, &id(&action)]),
            json!({"required_scopes": ["read"], "accepted_profiles": ["wif"],
                   "required_resource_dimensions": ["region", "team"],
                   "live_check_required": true, "stream_capable": false,
                   "max_stream_duration_seconds": null, "max_session_lease_seconds": 15,
                   "status": "enabled", "expected_revision": revision(&action)}),
        )
        .await;
    let checker = writes
        .write(
            post.clone(),
            routes::CHECKER_IDENTITIES,
            &fill(routes::CHECKER_IDENTITIES, &[&rs]),
            json!({"public_key_der": base64url(&spki(3)), "status": "enabled"}),
        )
        .await;
    let checker_id = id(&checker);
    let checker = writes
        .write(
            patch.clone(),
            routes::CHECKER_IDENTITY,
            &fill(routes::CHECKER_IDENTITY, &[&rs, &checker_id]),
            json!({"public_key_der": base64url(&spki(4)), "status": "enabled",
                   "expected_revision": revision(&checker)}),
        )
        .await;
    let checker = writes
        .write(
            post.clone(),
            routes::CHECKER_TENANTS,
            &fill(routes::CHECKER_TENANTS, &[&rs, &checker_id]),
            json!({"tenant_id": "ten_a", "expected_revision": revision(&checker)}),
        )
        .await;
    writes
        .write(
            delete.clone(),
            routes::CHECKER_TENANT,
            &fill(routes::CHECKER_TENANT, &[&rs, &checker_id, "ten_a"]),
            json!({"expected_revision": revision(&checker)}),
        )
        .await;

    // Principals and services.
    let principal = writes
        .write(
            post.clone(),
            routes::PRINCIPALS,
            &fill(routes::PRINCIPALS, &["ten_a"]),
            json!({"name": "wl-new", "status": "enabled"}),
        )
        .await;
    writes
        .write(
            patch.clone(),
            routes::PRINCIPAL,
            &fill(routes::PRINCIPAL, &["ten_a", &id(&principal)]),
            json!({"name": "wl-new-2", "status": "enabled",
                   "expected_revision": revision(&principal)}),
        )
        .await;
    let service = writes
        .write(
            post.clone(),
            routes::SERVICES,
            &fill(routes::SERVICES, &["ten_a"]),
            json!({"name": "svc-new", "max_scopes": ["read"],
                   "max_resource_constraints": {"region": ["eu"]},
                   "resource_server_ids": ["rs_1"], "status": "enabled"}),
        )
        .await;
    let service_id = id(&service);
    let service = writes
        .write(
            patch.clone(),
            routes::SERVICE,
            &fill(routes::SERVICE, &["ten_a", &service_id]),
            json!({"name": "svc-new-2", "max_scopes": ["read"],
                   "max_resource_constraints": {"region": ["us"]}, "status": "enabled",
                   "expected_revision": revision(&service)}),
        )
        .await;
    let service = writes
        .write(
            post.clone(),
            routes::SERVICE_AUDIENCES,
            &fill(routes::SERVICE_AUDIENCES, &["ten_a", &service_id]),
            json!({"resource_server_id": "rs_2", "expected_revision": revision(&service)}),
        )
        .await;
    writes
        .write(
            delete.clone(),
            routes::SERVICE_AUDIENCE,
            &fill(routes::SERVICE_AUDIENCE, &["ten_a", &service_id, "rs_2"]),
            json!({"expected_revision": revision(&service)}),
        )
        .await;

    // A binding and a grant.
    let binding = writes
        .write(
            post.clone(),
            routes::BINDINGS,
            &fill(routes::BINDINGS, &["ten_a"]),
            json!({"name": "bn-new", "trust_source_id": "tsrc_a",
                   "profile": "generic_production", "claim_match_policy": {"sub": "new"},
                   "workload_principal_id": "wld_a", "status": "enabled",
                   "acknowledge_widening": true}),
        )
        .await;
    let binding_id = id(&binding);
    let binding_path = fill(routes::BINDING, &["ten_a", &binding_id]);
    let binding = writes
        .write(
            patch.clone(),
            routes::BINDING,
            &binding_path,
            json!({"name": "bn-new-2", "profile": "generic_production",
                   "claim_match_policy": {"sub": "new-2"}, "status": "enabled",
                   "expected_revision": revision(&binding), "acknowledge_widening": true}),
        )
        .await;
    let grant = writes
        .write(
            post.clone(),
            routes::GRANTS,
            &fill(routes::GRANTS, &["ten_a"]),
            json!({
                "name": "deploy", "actor_principal_id": "wld_a", "target_service_id": null,
                "mode": "direct", "scopes": ["read"], "default_scopes": null,
                "resource_constraints": {}, "max_ttl": 60, "valid_until": null,
                "status": "enabled", "activation_state": "not_required",
                "allowed_binding_ids": ["bnd_a1"], "resource_server_ids": ["rs_1"],
                "acknowledge_widening": true,
            }),
        )
        .await;
    let grant_id = id(&grant);
    let grant_path = fill(routes::GRANT, &["ten_a", &grant_id]);
    let grant = writes
        .write(
            patch.clone(),
            routes::GRANT,
            &grant_path,
            json!({
                "name": "deploy-2", "scopes": ["read"], "default_scopes": null,
                "resource_constraints": {}, "max_ttl": 120, "valid_until": null,
                "status": "enabled", "activation_state": "not_required",
                "expected_revision": revision(&grant), "acknowledge_widening": true,
            }),
        )
        .await;
    let grant = writes
        .write(
            post.clone(),
            routes::GRANT_BINDINGS,
            &fill(routes::GRANT_BINDINGS, &["ten_a", &grant_id]),
            json!({"binding_id": "bnd_a2", "expected_revision": revision(&grant),
                   "acknowledge_widening": true}),
        )
        .await;
    let grant = writes
        .write(
            delete.clone(),
            routes::GRANT_BINDING,
            &fill(routes::GRANT_BINDING, &["ten_a", &grant_id, "bnd_a2"]),
            json!({"expected_revision": revision(&grant)}),
        )
        .await;
    let grant = writes
        .write(
            post.clone(),
            routes::GRANT_AUDIENCES,
            &fill(routes::GRANT_AUDIENCES, &["ten_a", &grant_id]),
            json!({"resource_server_id": "rs_2", "expected_revision": revision(&grant),
                   "acknowledge_widening": true}),
        )
        .await;
    let grant = writes
        .write(
            delete.clone(),
            routes::GRANT_AUDIENCE,
            &fill(routes::GRANT_AUDIENCE, &["ten_a", &grant_id, "rs_2"]),
            json!({"expected_revision": revision(&grant)}),
        )
        .await;
    let grant = writes
        .write(
            patch.clone(),
            routes::GRANT,
            &grant_path,
            json!({"status": "disabled", "expected_revision": revision(&grant)}),
        )
        .await;
    writes
        .write(
            delete.clone(),
            routes::GRANT,
            &grant_path,
            json!({"expected_revision": revision(&grant), "acknowledge_widening": true}),
        )
        .await;
    let binding = writes
        .write(
            patch.clone(),
            routes::BINDING,
            &binding_path,
            json!({"status": "disabled", "expected_revision": revision(&binding)}),
        )
        .await;
    // Enabled again by a full replace, widening, and disabled again.
    let binding = writes
        .write(
            patch.clone(),
            routes::BINDING,
            &binding_path,
            json!({"name": "bn-new-2", "profile": "generic_production",
                   "claim_match_policy": {"sub": "new-2"}, "status": "enabled",
                   "expected_revision": revision(&binding), "acknowledge_widening": true}),
        )
        .await;
    let binding = writes
        .write(
            patch.clone(),
            routes::BINDING,
            &binding_path,
            json!({"status": "disabled", "expected_revision": revision(&binding)}),
        )
        .await;
    writes
        .write(
            delete.clone(),
            routes::BINDING,
            &binding_path,
            json!({"expected_revision": revision(&binding), "acknowledge_widening": true}),
        )
        .await;

    // Issuer keys: two enrollments under a ready sink, then, past the
    // publication wait, a promotion, a second that retires the first, and a
    // disable.
    sqlx::query(
        "UPDATE instance_security_policy SET audit_sink_config_digest = '\\x0102', \
         audit_sink_validated_at = timestamptz '2026-01-01T00:00:00Z'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut keys = Vec::new();
    for reference in ["issuer-1.pem", "issuer-2.pem"] {
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        keys.push(
            writes
                .write(
                    post.clone(),
                    routes::ISSUER_KEYS,
                    routes::ISSUER_KEYS,
                    json!({"algorithm": "ES256",
                           "public_key_der": base64url(pair.public_key().as_der().unwrap().as_ref()),
                           "signing_key_reference": reference}),
                )
                .await,
        );
    }
    elapsed.store(HOUR, Ordering::SeqCst);
    for key in &keys {
        writes
            .write(
                patch.clone(),
                routes::ISSUER_KEY,
                &fill(routes::ISSUER_KEY, &[&id(key)]),
                json!({"signing_state": "active", "expected_revision": revision(key)}),
            )
            .await;
    }
    writes
        .write(
            patch.clone(),
            routes::ISSUER_KEY,
            &fill(routes::ISSUER_KEY, &[&id(&keys[1])]),
            json!({"status": "disabled", "expected_revision": revision(&keys[1]) + 1}),
        )
        .await;

    // The policy, last: it turns the gate on, applied at once only under
    // single actor mode (the mirrored flag, set as the server's start does).
    sqlx::query("UPDATE instance_security_policy SET single_actor_mode = true")
        .execute(&pool)
        .await
        .unwrap();
    writes
        .write(
            patch.clone(),
            routes::INSTANCE_SECURITY_POLICY,
            routes::INSTANCE_SECURITY_POLICY,
            json!({"widening_second_approver": true, "expected_revision": 1}),
        )
        .await;
    // And off again, which needs the acknowledgement.
    writes
        .write(
            patch.clone(),
            routes::INSTANCE_SECURITY_POLICY,
            routes::INSTANCE_SECURITY_POLICY,
            json!({"widening_second_approver": false, "expected_revision": 2,
                   "acknowledge_widening": true}),
        )
        .await;

    let tabled: BTreeSet<(String, String)> = ADMIN_DRY_RUN_ROUTES
        .iter()
        .map(|(method, route)| (method.to_string(), (*route).to_owned()))
        .collect();
    assert_eq!(writes.exercised, tabled, "a dry run route not exercised");
    // The widening writes, acknowledged, and the toggle under single actor
    // mode: each mode met at least once.
    assert_eq!(
        writes.modes,
        BTreeSet::from(["success", "success_single_actor", "success_widening"].map(String::from))
    );
    drop(writes);
    db.drop([pool]).await;
}

/// A dry run refuses as its write refuses, the same status and body, and
/// writes nothing: a stale revision, a disabled tenant, a role not held, an
/// unknown credential, a malformed body and a member the body does not take
/// (`acknowledge_widening` of a principal create). A missing
/// acknowledgement refuses the write but not its dry run, which says it is
/// required.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_dry_run_refuses_as_its_write() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let principals = fill(admin_http::PRINCIPALS, &["ten_a"]);
    let cases = [
        (
            KEY_ROOT,
            Method::PATCH,
            fill(admin_http::TENANT, &["ten_a"]),
            json!({"name": "renamed", "status": "enabled", "expected_revision": 7}),
        ),
        (
            KEY_ROOT,
            Method::POST,
            fill(admin_http::PRINCIPALS, &["ten_b"]),
            json!({"name": "wl", "status": "enabled"}),
        ),
        (
            KEY_AUD,
            Method::POST,
            admin_http::TENANTS.to_owned(),
            json!({"name": "ten-x", "status": "enabled"}),
        ),
        (
            KEY_UNKNOWN,
            Method::POST,
            admin_http::TENANTS.to_owned(),
            json!({"name": "ten-x", "status": "enabled"}),
        ),
        (
            KEY_ROOT,
            Method::POST,
            principals.clone(),
            json!({"name": "wl", "status": "enabled", "unknown": 1}),
        ),
        (
            KEY_ROOT,
            Method::POST,
            principals,
            json!({"name": "wl", "status": "enabled", "acknowledge_widening": true}),
        ),
    ];
    let before = snapshot(&pool).await;
    for (key, method, path, body) in cases {
        let refused = send(&router, Some(key), &method, &path, &body).await;
        assert!(refused.status.is_client_error(), "{path}: {refused:?}");
        let dry_run = send(&router, Some(key), &method, &dry(&path), &body).await;
        assert_eq!(
            (dry_run.status, &dry_run.body),
            (refused.status, &refused.body),
            "{method} {path}"
        );
    }
    assert!(snapshot(&pool).await == before);

    // The acknowledgement: required of the write, not of its dry run.
    let bindings = fill(admin_http::BINDINGS, &["ten_a"]);
    let body = json!({"name": "bn-x", "trust_source_id": "tsrc_a",
                      "profile": "generic_production", "claim_match_policy": {"sub": "x"},
                      "workload_principal_id": "wld_a", "status": "enabled"});
    let refused = send(&router, Some(KEY_ROOT), &Method::POST, &bindings, &body).await;
    assert!(refused.status.is_client_error(), "{refused:?}");
    let preview = send(
        &router,
        Some(KEY_ROOT),
        &Method::POST,
        &dry(&bindings),
        &body,
    )
    .await;
    assert_eq!(preview.status, StatusCode::OK, "{preview:?}");
    assert_eq!(preview.body["acknowledgement_required"], true);
    assert_eq!(preview.body["mode"], "success_widening");
    assert!(snapshot(&pool).await == before);
    db.drop([pool]).await;
}

/// A dry run refuses as its write refuses the constraint checks, the same
/// status and body, and both write nothing: `constraint_versions` not in
/// its form on a resource server create and replace and an assignment
/// replace (400 `invalid_request`), an action requiring a dimension its
/// server's schema does not define, and a resource server replace that
/// leaves out a dimension an enabled action requires (409 `conflict`).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_dry_run_refuses_the_constraint_checks_as_its_write() {
    let (db, pool) = seeded().await;
    // `rs_2`'s schema defines `region`, which its action `act_2` requires;
    // `rs_1` keeps the seeded `[]`, which defines no dimension.
    sqlx::raw_sql(
        "UPDATE resource_server SET constraint_versions = \
           '[{\"version\": 1, \"dimensions\": {\"region\": {\"required\": true}}}]', \
           revision = revision + 1 WHERE id = 'rs_2'; \
         INSERT INTO resource_action (id, resource_server_id, action_name, required_scopes, \
           accepted_profiles, required_resource_dimensions, live_check_required, status) \
         VALUES ('act_2', 'rs_2', 'deploy', '[\"read\"]', '[\"wif\"]', '[\"region\"]', \
           false, 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let router = router(&pool);
    let server_body = |versions: Value, revision: i64| {
        json!({"name": "renamed", "allowed_profiles": ["wif"], "scopes": ["read"],
               "constraint_versions": versions, "status": "enabled",
               "expected_revision": revision})
    };
    let action_body = json!({"action_name": "read", "required_scopes": ["read"],
                             "accepted_profiles": ["wif"],
                             "required_resource_dimensions": ["region"],
                             "live_check_required": false, "stream_capable": false,
                             "max_stream_duration_seconds": null,
                             "max_session_lease_seconds": 15, "status": "enabled"});
    let invalid = (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}));
    let conflict = (StatusCode::CONFLICT, json!({"error": "conflict"}));
    let cases = [
        (
            Method::POST,
            admin_http::RESOURCE_SERVERS.to_owned(),
            json!({"audience": "https://api-new.example", "name": "new api",
                   "allowed_profiles": ["wif"], "scopes": ["read"],
                   "constraint_versions": [], "status": "enabled"}),
            &invalid,
        ),
        (
            Method::PATCH,
            fill(admin_http::RESOURCE_SERVER, &["rs_1"]),
            server_body(json!([{"version": 2, "dimensions": {}}]), 1),
            &invalid,
        ),
        (
            Method::PATCH,
            fill(admin_http::TENANT_ASSIGNMENT, &["rs_1", "ata_1"]),
            json!({"allowed_profiles": ["wif"], "allowed_scopes": ["read"],
                   "constraint_versions": [2], "status": "enabled", "expected_revision": 1}),
            &invalid,
        ),
        (
            Method::POST,
            fill(admin_http::RESOURCE_ACTIONS, &["rs_1"]),
            action_body.clone(),
            &conflict,
        ),
        (
            Method::PATCH,
            fill(admin_http::RESOURCE_SERVER, &["rs_2"]),
            server_body(json!([{"version": 1, "dimensions": {}}]), 2),
            &conflict,
        ),
        (
            Method::POST,
            fill(admin_http::TENANT_ASSIGNMENTS, &["rs_1"]),
            json!({"tenant_id": "ten_a", "allowed_profiles": ["wif"],
                   "allowed_scopes": ["read"], "constraint_versions": [2],
                   "status": "enabled"}),
            &invalid,
        ),
        (
            Method::PATCH,
            fill(admin_http::RESOURCE_ACTION, &["rs_2", "act_2"]),
            json!({"required_scopes": ["read"], "accepted_profiles": ["wif"],
                   "required_resource_dimensions": ["team"],
                   "live_check_required": false, "stream_capable": false,
                   "max_stream_duration_seconds": null,
                   "max_session_lease_seconds": 15, "status": "enabled",
                   "expected_revision": 1}),
            &conflict,
        ),
        // A list holding an empty name is the database's refusal, an
        // undefined name beside it or not.
        (
            Method::POST,
            fill(admin_http::RESOURCE_ACTIONS, &["rs_1"]),
            json!({"action_name": "mixed", "required_scopes": ["read"],
                   "accepted_profiles": ["wif"],
                   "required_resource_dimensions": ["", "team"],
                   "live_check_required": false, "stream_capable": false,
                   "max_stream_duration_seconds": null,
                   "max_session_lease_seconds": 15, "status": "enabled"}),
            &invalid,
        ),
    ];
    let before = snapshot(&pool).await;
    for (method, path, body, expected) in cases {
        let refused = send(&router, Some(KEY_ROOT), &method, &path, &body).await;
        assert_eq!(
            (refused.status, &refused.body),
            (expected.0, &expected.1),
            "{method} {path}"
        );
        let dry_run = send(&router, Some(KEY_ROOT), &method, &dry(&path), &body).await;
        assert_eq!(
            (dry_run.status, &dry_run.body),
            (refused.status, &refused.body),
            "{method} {path}"
        );
    }
    assert!(snapshot(&pool).await == before);
    db.drop([pool]).await;
}

/// Waits until a connection to the database of `pool` waits on a lock: the
/// one `run` sends its request over. Panics if `run` ends first, or after
/// ten seconds.
async fn wait_on_lock<T>(pool: &PgPool, run: &tokio::task::JoinHandle<T>) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if waiting > 0 {
            return;
        }
        assert!(
            !run.is_finished() && std::time::Instant::now() < deadline,
            "the dry run never waited on the row lock"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A dry run whose `before` read is not of the row its write changed
/// answers the retryable 503 `auth_unavailable` and keeps nothing. Another
/// transaction holds an uncommitted update of the keyset `ks_a` (revision 1
/// to 2) and the policy row `FOR UPDATE`. The dry run of a keyset rename
/// expecting revision 2 reads `before` at revision 1, then its write waits
/// on the policy row (a keyset update takes it `FOR SHARE` before the
/// keyset row); once the other commits, the write applies at revision 2,
/// so the preview would show a `before` the write did not change. With the
/// row settled, the same dry run answers its preview.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_dry_run_whose_before_is_stale_answers_503() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let blocker_pool = db.pool().await;
    let mut blocker = blocker_pool.begin().await.unwrap();
    sqlx::raw_sql(
        "UPDATE trust_keyset SET name = 'ks_a2', revision = revision + 1 WHERE id = 'ks_a'; \
         SELECT 1 FROM instance_security_policy FOR UPDATE",
    )
    .execute(&mut *blocker)
    .await
    .unwrap();
    let path = dry(&fill(admin_http::KEYSET, &["ten_a", "ks_a"]));
    let body = json!({"name": "renamed", "status": "enabled", "expected_revision": 2});
    let run = tokio::spawn({
        let (router, path, body) = (router.clone(), path.clone(), body.clone());
        async move { send(&router, Some(KEY_ROOT), &Method::PATCH, &path, &body).await }
    });
    // The dry run's write waits on the policy row's lock.
    wait_on_lock(&pool, &run).await;
    blocker.commit().await.unwrap();
    let settled = snapshot(&pool).await;
    let refused = run.await.unwrap();
    assert_eq!(
        (
            refused.status,
            refused.retry_after.as_deref(),
            &refused.body
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("1"),
            &json!({"error": "auth_unavailable"})
        )
    );
    assert!(snapshot(&pool).await == settled);
    let keyset: (String, i64) =
        sqlx::query_as("SELECT name, revision FROM trust_keyset WHERE id = 'ks_a'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(keyset, ("ks_a2".to_owned(), 2));

    let preview = send(&router, Some(KEY_ROOT), &Method::PATCH, &path, &body).await;
    assert_eq!(preview.status, StatusCode::OK, "{preview:?}");
    assert_eq!(
        preview.body["changes"][0]["before"],
        json!({"name": "ks_a2", "revision": 2})
    );

    // An object whose create commits between the two: `before` finds no
    // row, and the write then applies to it. That is no 404.
    let mut blocker = blocker_pool.begin().await.unwrap();
    sqlx::raw_sql(
        "INSERT INTO trust_keyset (id, tenant_id, name, status) VALUES \
           ('ks_new', 'ten_a', 'ks_new', 'enabled'); \
         SELECT 1 FROM instance_security_policy FOR UPDATE",
    )
    .execute(&mut *blocker)
    .await
    .unwrap();
    let path = dry(&fill(admin_http::KEYSET, &["ten_a", "ks_new"]));
    let body = json!({"name": "renamed_new", "status": "enabled", "expected_revision": 1});
    let run = tokio::spawn({
        let (router, path, body) = (router.clone(), path.clone(), body.clone());
        async move { send(&router, Some(KEY_ROOT), &Method::PATCH, &path, &body).await }
    });
    wait_on_lock(&pool, &run).await;
    blocker.commit().await.unwrap();
    let refused = run.await.unwrap();
    assert_eq!(
        (refused.status, refused.retry_after.as_deref()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("1")),
        "{refused:?}"
    );
    let preview = send(&router, Some(KEY_ROOT), &Method::PATCH, &path, &body).await;
    assert_eq!(preview.status, StatusCode::OK, "{preview:?}");

    blocker_pool.close().await;
    db.drop([pool]).await;
}

/// The pending write of `method path` with `body`: its dry run answers the
/// operation it would store (200), changes nothing, and says whether the
/// write needs `acknowledge_widening`; the write itself, then, refuses
/// without the acknowledgement exactly when the preview says it needs it
/// (422, nothing written), and goes pending (202) with an operation whose
/// tenant, kind, expected revision and plan members the preview's are.
/// Returns the preview's `acknowledgement_required`.
async fn pending(
    pool: &PgPool,
    router: &Router,
    method: &Method,
    path: &str,
    body: &Value,
) -> bool {
    let what = format!("{method} {path}");
    let before = snapshot(pool).await;
    let preview = send(router, Some(KEY_ROOT), method, &dry(path), body).await;
    assert_eq!(preview.status, StatusCode::OK, "{what}: {preview:?}");
    assert!(snapshot(pool).await == before, "{what}");
    let members: BTreeSet<&str> = preview
        .body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        members,
        BTreeSet::from([
            "dry_run",
            "mode",
            "acknowledgement_required",
            "operation",
            "generated"
        ]),
        "{what}"
    );
    assert_eq!(preview.body["dry_run"], true, "{what}");
    assert_eq!(preview.body["mode"], "pending", "{what}");
    let required = preview.body["acknowledgement_required"].as_bool().unwrap();
    let mut unacknowledged = body.clone();
    unacknowledged
        .as_object_mut()
        .unwrap()
        .remove("acknowledge_widening");
    let body = if required {
        let refused = send(router, Some(KEY_ROOT), method, path, &unacknowledged).await;
        assert_eq!(
            (refused.status, &refused.body),
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                &json!({"error": "widening_not_acknowledged"})
            ),
            "{what}"
        );
        assert!(snapshot(pool).await == before, "{what}");
        body
    } else {
        &unacknowledged
    };
    let pending = send(router, Some(KEY_ROOT), method, path, body).await;
    assert_eq!(pending.status, StatusCode::ACCEPTED, "{what}: {pending:?}");
    let (previewed, stored) = (&preview.body["operation"], &pending.body["operation"]);
    for member in ["tenant_id", "kind", "expected_revision"] {
        assert_eq!(previewed[member], stored[member], "{what}: {member}");
    }
    let plan = |operation: &Value| -> BTreeSet<String> {
        let plan: Value = serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap();
        plan.as_object().unwrap().keys().cloned().collect()
    };
    assert_eq!(plan(previewed), plan(stored), "{what}");
    required
}

/// With the gate on, a widening write goes pending, and its dry run answers
/// the operation it would store ([`pending`]): a binding, a grant, a
/// keyset, a keyset version, a trust source, an operator enrollment and an
/// egress entry, each needing the acknowledgement; and the policy toggle,
/// which needs it only to set `false` (its `true` is pending with the gate
/// off, single actor mode off).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_gated_dry_run_answers_the_pending_preview() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let policy = admin_http::INSTANCE_SECURITY_POLICY;
    let on = json!({"widening_second_approver": true, "expected_revision": 1});
    assert!(!pending(&pool, &router, &Method::PATCH, policy, &on).await);
    sqlx::query(
        "UPDATE instance_security_policy \
         SET widening_second_approver = true, revision = revision + 1",
    )
    .execute(&pool)
    .await
    .unwrap();
    let off = json!({"widening_second_approver": false, "expected_revision": 2,
                     "acknowledge_widening": true});
    assert!(pending(&pool, &router, &Method::PATCH, policy, &off).await);

    let tenant = |route: &str| fill(route, &["ten_a"]);
    let writes = [
        (
            tenant(admin_http::BINDINGS),
            json!({"name": "bn-x", "trust_source_id": "tsrc_a",
                   "profile": "generic_production", "claim_match_policy": {"sub": "x"},
                   "workload_principal_id": "wld_a", "status": "enabled",
                   "acknowledge_widening": true}),
        ),
        (
            tenant(admin_http::GRANTS),
            json!({
                "name": "deploy", "actor_principal_id": "wld_a", "target_service_id": null,
                "mode": "direct", "scopes": ["read"], "default_scopes": null,
                "resource_constraints": {}, "max_ttl": 60, "valid_until": null,
                "status": "enabled", "activation_state": "not_required",
                "allowed_binding_ids": ["bnd_a1"], "resource_server_ids": ["rs_1"],
                "acknowledge_widening": true,
            }),
        ),
        (
            tenant(admin_http::KEYSETS),
            json!({"name": "keyset-x", "status": "enabled", "acknowledge_widening": true}),
        ),
        (
            fill(admin_http::KEYSET_VERSIONS, &["ten_a", "ks_a"]),
            json!({
                "public_jwks": {"keys": [{"kty": "EC", "kid": "k1", "crv": "P-256",
                                          "x": A_X, "y": A_Y}]},
                "effective_at": i64::try_from(T0).unwrap(), "expires_at": null,
                "status": "enabled",
                "provenance": {"supplied_by": "operator", "via": ["upload"]},
                "acknowledge_widening": true,
            }),
        ),
        (
            tenant(admin_http::TRUST_SOURCES),
            json!({
                "name": "src-x", "kind": "uploaded_jwks",
                "exact_issuer": "https://issuer.example", "discovery_url": null,
                "jwks_keyset_id": "ks_a", "token_review_endpoint": null,
                "ca_bundle_ref": null, "ca_fingerprint": null,
                "reviewer_credential_ref": null, "review_timeout_ms": null,
                "audiences": ["https://identity.example.com"], "algorithms": ["ES256"],
                "proof_bounds": {"max_lifetime_seconds": 600},
                "assertion_profile": "reusable_jwt", "stale_revocation_acknowledged": null,
                "replay_mode": "reusable", "status": "enabled", "acknowledge_widening": true,
            }),
        ),
        (
            admin_http::OPERATORS.to_owned(),
            json!({"public_key_der": base64url(&spki(9)), "trust_anchor_ref": ANCHOR,
                   "acknowledge_widening": true}),
        ),
        (
            admin_http::EGRESS_ALLOWLIST.to_owned(),
            json!({"purpose": "jwks", "exact_destination": "https://idp.example/jwks",
                   "status": "enabled", "acknowledge_widening": true}),
        ),
    ];
    for (path, body) in writes {
        assert!(
            pending(&pool, &router, &Method::POST, &path, &body).await,
            "{path}"
        );
    }
    db.drop([pool]).await;
}
