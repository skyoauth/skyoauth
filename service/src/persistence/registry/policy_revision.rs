//! The exchange's policy snapshot, resolved or written in its finalize
//! transaction (M2 WP6; tasks section 3, "Policy revisions"; the decision
//! record, "PolicySnapshot"; `0017`): [`resolve_policy_revision`] takes the
//! live `policy_revision` row of a decision's snapshot, or inserts it, and
//! reads it back by its ID as the core's [`PolicySnapshot`], which no
//! writer changes until the transaction ends. Its caller is
//! [`crate::finalize`], which nothing calls yet: the token route is a later
//! change.
//!
//! # The row
//!
//! A `wif` row: the tenant, the resource server, the selected binding and
//! the grant of the decision's [`Dependencies`]; no human access policy;
//! the effective scopes, in their order; and the effective constraints,
//! as the token signs them (`{"version":<v>,"authorization":"allowlist",
//! <dimension>:[<value>, ...], ...}`; identity-registry section 8).
//! `dependency_revisions` is the typed set of tasks section 3, one object
//! `{"role","kind","id","revision"}` per dependency, in the order of
//! [`Dependencies`]' fields (`tenant`, `source`, `grant`, `actor`,
//! `binding`, for delegation `service` and `service_principal`, then
//! `resource_server` and `assignment`), `kind` the table of the row it
//! names: the role tells the actor's principal from the service's.
//!
//! `snapshot_digest` is the SHA-256 of a length-prefixed encoding of all
//! of it under a domain tag, the dimensions sorted by name (the core
//! compares them in any order, their values in theirs), so two decisions
//! with the same snapshot have the same digest and no two snapshots that
//! differ in a value the core compares share one.
//!
//! # Converging
//!
//! The row is resolved in the transaction that read the authority
//! ([`read_authority`](super::read_authority)), under its advisory locks, at
//! `READ COMMITTED`. Each dependency must be the row of that authority at
//! its revision ([`PolicyRevisionError::Moved`] otherwise): a decision made
//! on an earlier read is taken again.
//!
//! 1. `INSERT ... ON CONFLICT (tenant_id, snapshot_digest) WHERE
//!    invalidated_at IS NULL DO NOTHING`, on the partial unique index of
//!    `0017`. A concurrent insert of the same snapshot that has not
//!    committed makes this one wait for its transaction: if it commits,
//!    nothing is inserted; if it rolls back, this row is.
//! 2. With nothing inserted, the live row of the snapshot, in a statement
//!    of its own (so it sees the row that committed while step 1 waited),
//!    if there is none, step 1 runs again, and after three rounds the
//!    resolve is [`PolicyRevisionError::Moved`].
//! 3. The row read back by its ID into the core's [`PolicySnapshot`]. It
//!    must hold what this decision would have written; a row under the
//!    digest that holds anything else is
//!    [`PolicyRevisionError::Unreadable`].
//!
//! So concurrent resolvers of one snapshot converge on one row: one
//! inserts it, the others wait for that insert's commit and take it.
//!
//! # Kept valid through the signing
//!
//! An invalidation (an `UPDATE` of `invalidated_at`) is a write of the
//! tenant's rows: it takes the tenant's key exclusive (`0021` enforces it),
//! which waits for the exchange's commit, after the signing. One that
//! committed first leaves no live row of the snapshot, so the resolve writes
//! a new one under the caller's ID: the steps above match live rows only.
//! The snapshot is read back, never rebuilt from the input: it is the row
//! its ID names, and the finalizer compares it with the decision.
//!
//! # Values
//!
//! A value the row cannot be written with is
//! [`PolicyRevisionError::Unwritable`], before any statement, naming the
//! field: an ID, scope, dimension name or value that is not UTF-8 or holds
//! a NUL, an empty ID, a dimension named `version` or `authorization` or
//! named twice, and a service without its principal or the other way. A
//! row read back that the core cannot hold is
//! [`PolicyRevisionError::Unreadable`], naming the column. The row's ID is
//! the caller's: no ID kind names policy revisions yet.

use std::fmt;

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use skyoauth_core::{
    approval::ObjectKey,
    exchange::{Authority, Dependencies},
    finish::{PolicyProfile, PolicySnapshot},
    issuance::Allowlist,
    opaque::{Opaque, Revision, ScopeToken},
};
use sqlx::{Postgres, Row, Transaction, postgres::PgRow, types::Json};

use super::{
    RegistryError,
    authority::{dimensions, retried},
};

/// The domain tag of the snapshot digest.
const DIGEST_TAG: &[u8] = b"skyoauth policy_revision wif v1";

/// How many times the live row of a snapshot is looked for after an insert
/// that conflicted (see the module docs, "Converging").
const ROUNDS: usize = 3;

/// The roles of `dependency_revisions`, in their order, each with the
/// table of the row it names; the two of a delegation are marked.
const ROLES: [(&str, &str, bool); 9] = [
    ("tenant", "tenant", false),
    ("source", "trust_source", false),
    ("grant", "service_grant", false),
    ("actor", "principal", false),
    ("binding", "principal_binding", false),
    ("service", "service_identity", true),
    ("service_principal", "principal", true),
    ("resource_server", "resource_server", false),
    ("assignment", "audience_tenant_assignment", false),
];

/// `$1` the new ID, `$2` the tenant, `$3` the resource server, `$4` the
/// dependencies, `$5` the binding, `$6` the grant, `$7` the scopes, `$8`
/// the constraints and `$9` the digest. Returns the ID when it inserted.
const INSERT: &str = "INSERT INTO policy_revision (id, tenant_id, profile, resource_server_id, \
         dependency_revisions, selected_binding_id, grant_id, effective_scopes, \
         effective_constraints, snapshot_digest) \
     VALUES ($1, $2, 'wif', $3, $4, $5, $6, $7, $8, $9) \
     ON CONFLICT (tenant_id, snapshot_digest) WHERE invalidated_at IS NULL DO NOTHING \
     RETURNING id";

/// The live row of the tenant `$1` and the digest `$2`.
const LIVE: &str = "SELECT id FROM policy_revision \
     WHERE tenant_id = $1 AND snapshot_digest = $2 AND invalidated_at IS NULL";

/// The row `$1`.
const READ_BACK: &str = "SELECT id, tenant_id, profile, resource_server_id, \
         dependency_revisions, selected_binding_id, grant_id, human_access_policy_id, \
         effective_scopes, effective_constraints, invalidated_at IS NOT NULL AS invalidated \
     FROM policy_revision WHERE id = $1";

/// Why [`resolve_policy_revision`] gave no snapshot. Its `Display` and
/// `Debug` name no value.
#[derive(Debug)]
pub enum PolicyRevisionError {
    /// A value the row cannot be written with, named (see the module docs,
    /// "Values"); no statement ran.
    Unwritable(&'static str),
    /// The decision's dependencies are not the authority's rows, or no live
    /// row was found in three rounds: roll the transaction back and run it
    /// again, as for [`RegistryError::Retry`].
    Moved,
    /// The row read back holds a value the core cannot hold, its column
    /// named.
    Unreadable(&'static str),
    /// A statement failed: [`RegistryError::Retry`] means run the whole
    /// transaction again, anything else is a store failure.
    Store(RegistryError),
}

impl PolicyRevisionError {
    /// Whether the caller runs the whole transaction again.
    pub fn is_retry(&self) -> bool {
        match self {
            Self::Moved => true,
            Self::Store(err) => retried(err),
            _ => false,
        }
    }
}

impl fmt::Display for PolicyRevisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unwritable(field) => {
                write!(f, "the policy snapshot's {field} cannot be stored")
            }
            Self::Moved => f.write_str("the policy snapshot's authority moved"),
            Self::Unreadable(column) => {
                write!(
                    f,
                    "policy_revision.{column} holds a value the finalizer cannot take"
                )
            }
            Self::Store(err) => write!(f, "the policy snapshot could not be resolved: {err}"),
        }
    }
}

impl std::error::Error for PolicyRevisionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(err) => Some(err),
            _ => None,
        }
    }
}

impl From<sqlx::Error> for PolicyRevisionError {
    fn from(err: sqlx::Error) -> Self {
        Self::Store(err.into())
    }
}

/// The row of a snapshot, as it is written.
struct Encoded {
    tenant: String,
    resource_server: String,
    binding: String,
    grant: String,
    dependencies: Value,
    scopes: Vec<String>,
    constraints: Value,
    digest: Vec<u8>,
}

/// Resolves or writes the `wif` policy snapshot of a decision whose
/// dependencies are `dependencies`, its scopes `scopes` and constraints
/// `constraints` (the candidate's), and reads it back, in `transaction`,
/// which read `authority` (see the module docs). `new_id` is the ID of the
/// row if one is inserted.
///
/// # Errors
///
/// [`PolicyRevisionError::Moved`] and [`PolicyRevisionError::Store`] with
/// [`RegistryError::Retry`]: run the transaction again
/// ([`PolicyRevisionError::is_retry`]); the other variants as their docs
/// say. A failed statement aborts the transaction.
pub async fn resolve_policy_revision(
    transaction: &mut Transaction<'_, Postgres>,
    new_id: &str,
    authority: &Authority,
    dependencies: &Dependencies,
    scopes: &[ScopeToken],
    constraints: &Allowlist,
) -> Result<PolicySnapshot, PolicyRevisionError> {
    let new_id = id(new_id.as_bytes(), "id")?;
    let row = encode(dependencies, scopes, constraints)?;
    if !current(dependencies, authority) {
        return Err(PolicyRevisionError::Moved);
    }
    let mut resolved = None;
    for _ in 0..ROUNDS {
        let inserted: Option<String> = sqlx::query_scalar(INSERT)
            .bind(new_id)
            .bind(&row.tenant)
            .bind(&row.resource_server)
            .bind(Json(&row.dependencies))
            .bind(&row.binding)
            .bind(&row.grant)
            .bind(Json(&row.scopes))
            .bind(Json(&row.constraints))
            .bind(&row.digest)
            .fetch_optional(&mut **transaction)
            .await?;
        resolved = match inserted {
            Some(id) => Some(id),
            None => {
                sqlx::query_scalar(LIVE)
                    .bind(&row.tenant)
                    .bind(&row.digest)
                    .fetch_optional(&mut **transaction)
                    .await?
            }
        };
        if resolved.is_some() {
            break;
        }
    }
    let resolved: String = resolved.ok_or(PolicyRevisionError::Moved)?;
    let read = sqlx::query(READ_BACK)
        .bind(&resolved)
        .fetch_one(&mut **transaction)
        .await?;
    let found = snapshot(&read)?;
    if !holds(&read, &row)? {
        return Err(PolicyRevisionError::Unreadable("snapshot_digest"));
    }
    Ok(found)
}

/// Whether every dependency is the row of `authority` at its revision.
fn current(dependencies: &Dependencies, authority: &Authority) -> bool {
    fn is<A, B>(key: &ObjectKey<A>, row: Option<(&Opaque<B>, &Revision)>) -> bool {
        row.is_some_and(|(id, revision)| id.bytes == key.id.bytes && revision.0 == key.revision.0)
    }
    let service = match (&dependencies.service, &dependencies.service_principal) {
        (Some(service), Some(principal)) => {
            is(
                service,
                authority
                    .service
                    .as_ref()
                    .map(|row| (&row.id, &row.revision)),
            ) && is(
                principal,
                authority
                    .service_principal
                    .as_ref()
                    .map(|row| (&row.id, &row.revision)),
            )
        }
        (None, None) => true,
        _ => false,
    };
    service
        && is(
            &dependencies.tenant,
            authority
                .tenant
                .as_ref()
                .map(|row| (&row.id, &row.revision)),
        )
        && is(
            &dependencies.source,
            authority
                .source
                .as_ref()
                .map(|row| (&row.id, &row.revision)),
        )
        && is(
            &dependencies.grant,
            authority.grant.as_ref().map(|row| (&row.id, &row.revision)),
        )
        && is(
            &dependencies.actor,
            authority.actor.as_ref().map(|row| (&row.id, &row.revision)),
        )
        && authority.bindings.iter().any(|row| {
            is(
                &dependencies.binding,
                Some((&row.binding.id, &row.binding.revision)),
            )
        })
        && is(
            &dependencies.resource_server,
            authority
                .resource_server
                .as_ref()
                .map(|row| (&row.id, &row.revision)),
        )
        && is(
            &dependencies.assignment,
            authority
                .assignment
                .as_ref()
                .map(|row| (&row.id, &row.revision)),
        )
}

/// Whether the stored row `read` holds what `row` writes.
fn holds(read: &PgRow, row: &Encoded) -> Result<bool, PolicyRevisionError> {
    let text = |column: &'static str| {
        read.try_get::<Option<String>, _>(column)
            .map_err(|_| PolicyRevisionError::Unreadable(column))
    };
    let jsonb = |column: &'static str| {
        read.try_get::<Json<Value>, _>(column)
            .map(|json| json.0)
            .map_err(|_| PolicyRevisionError::Unreadable(column))
    };
    Ok(text("tenant_id")?.as_deref() == Some(row.tenant.as_str())
        && text("profile")?.as_deref() == Some("wif")
        && text("resource_server_id")?.as_deref() == Some(row.resource_server.as_str())
        && text("selected_binding_id")?.as_deref() == Some(row.binding.as_str())
        && text("grant_id")?.as_deref() == Some(row.grant.as_str())
        && text("human_access_policy_id")?.is_none()
        && jsonb("dependency_revisions")? == row.dependencies
        && jsonb("effective_scopes")? == json!(row.scopes)
        && jsonb("effective_constraints")? == row.constraints)
}

/// `bytes` as text: UTF-8 without a NUL, which `text` and `jsonb` cannot
/// hold.
fn text<'a>(bytes: &'a [u8], field: &'static str) -> Result<&'a str, PolicyRevisionError> {
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.contains('\0') => Ok(text),
        _ => Err(PolicyRevisionError::Unwritable(field)),
    }
}

/// `bytes` as an ID: [`text`], and not empty.
fn id<'a>(bytes: &'a [u8], field: &'static str) -> Result<&'a str, PolicyRevisionError> {
    match text(bytes, field)? {
        "" => Err(PolicyRevisionError::Unwritable(field)),
        id => Ok(id),
    }
}

/// The dependencies with their roles and kinds, in [`ROLES`]' order.
fn entries(
    dependencies: &Dependencies,
) -> Result<Vec<(&'static str, &'static str, &str, i64)>, PolicyRevisionError> {
    let keys: [Option<(&[u8], Revision)>; 9] = [
        Some(key(&dependencies.tenant)),
        Some(key(&dependencies.source)),
        Some(key(&dependencies.grant)),
        Some(key(&dependencies.actor)),
        Some(key(&dependencies.binding)),
        dependencies.service.as_ref().map(key),
        dependencies.service_principal.as_ref().map(key),
        Some(key(&dependencies.resource_server)),
        Some(key(&dependencies.assignment)),
    ];
    if dependencies.service.is_some() != dependencies.service_principal.is_some() {
        return Err(PolicyRevisionError::Unwritable("dependencies"));
    }
    let mut entries = Vec::with_capacity(ROLES.len());
    for ((role, kind, _), key) in ROLES.iter().zip(keys) {
        if let Some((bytes, revision)) = key {
            entries.push((*role, *kind, id(bytes, "dependencies")?, revision.0));
        }
    }
    Ok(entries)
}

fn key<Kind>(key: &ObjectKey<Kind>) -> (&[u8], Revision) {
    (&key.id.bytes, Revision(key.revision.0))
}

/// The row to write for the snapshot, its digest included.
fn encode(
    dependencies: &Dependencies,
    scopes: &[ScopeToken],
    constraints: &Allowlist,
) -> Result<Encoded, PolicyRevisionError> {
    let entries = entries(dependencies)?;
    let scopes = scopes
        .iter()
        .map(|scope| text(&scope.bytes, "scope").map(str::to_owned))
        .collect::<Result<Vec<String>, _>>()?;
    let mut dimensions = Vec::with_capacity(constraints.dimensions.len());
    for dimension in &constraints.dimensions {
        let name = id(&dimension.name.bytes, "dimension")?;
        let values = dimension
            .values
            .iter()
            .map(|value| text(&value.bytes, "dimension value"))
            .collect::<Result<Vec<&str>, _>>()?;
        dimensions.push((name, values));
    }
    dimensions.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
    if dimensions.windows(2).any(|pair| pair[0].0 == pair[1].0)
        || dimensions
            .iter()
            .any(|(name, _)| matches!(*name, "version" | "authorization"))
    {
        return Err(PolicyRevisionError::Unwritable("dimension"));
    }

    let mut digest = Encoder::default();
    digest.field(DIGEST_TAG);
    digest.field(entries[0].2.as_bytes());
    digest.field(id(&dependencies.resource_server.id.bytes, "dependencies")?.as_bytes());
    digest.field(id(&dependencies.binding.id.bytes, "dependencies")?.as_bytes());
    digest.field(id(&dependencies.grant.id.bytes, "dependencies")?.as_bytes());
    digest.count(entries.len());
    for (role, kind, id, revision) in &entries {
        digest.field(role.as_bytes());
        digest.field(kind.as_bytes());
        digest.field(id.as_bytes());
        digest.field(&revision.to_be_bytes());
    }
    digest.count(scopes.len());
    for scope in &scopes {
        digest.field(scope.as_bytes());
    }
    digest.field(&constraints.version.to_be_bytes());
    digest.count(dimensions.len());
    for (name, values) in &dimensions {
        digest.field(name.as_bytes());
        digest.count(values.len());
        for value in values {
            digest.field(value.as_bytes());
        }
    }

    let mut object = Map::new();
    object.insert("version".to_owned(), Value::from(constraints.version));
    object.insert("authorization".to_owned(), Value::from("allowlist"));
    for (name, values) in &dimensions {
        object.insert((*name).to_owned(), json!(values));
    }
    let dependencies_json = Value::Array(
        entries
            .iter()
            .map(|(role, kind, id, revision)| {
                json!({"role": role, "kind": kind, "id": id, "revision": revision})
            })
            .collect(),
    );
    Ok(Encoded {
        tenant: entries[0].2.to_owned(),
        resource_server: id(&dependencies.resource_server.id.bytes, "dependencies")?.to_owned(),
        binding: id(&dependencies.binding.id.bytes, "dependencies")?.to_owned(),
        grant: id(&dependencies.grant.id.bytes, "dependencies")?.to_owned(),
        dependencies: dependencies_json,
        scopes,
        constraints: Value::Object(object),
        digest: digest.finish(),
    })
}

/// The digest's encoding: each field its length, eight bytes big-endian,
/// then its bytes; each list its count, the same way.
#[derive(Default)]
struct Encoder(Sha256);

impl Encoder {
    fn field(&mut self, bytes: &[u8]) {
        self.count(bytes.len());
        self.0.update(bytes);
    }

    fn count(&mut self, count: usize) {
        self.0.update((count as u64).to_be_bytes());
    }

    fn finish(self) -> Vec<u8> {
        self.0.finalize().to_vec()
    }
}

/// The row read back, as the core's snapshot.
fn snapshot(row: &PgRow) -> Result<PolicySnapshot, PolicyRevisionError> {
    let unreadable = PolicyRevisionError::Unreadable;
    let string = |column: &'static str| -> Result<String, PolicyRevisionError> {
        match row.try_get::<String, _>(column) {
            Ok(text) if !text.is_empty() => Ok(text),
            _ => Err(unreadable(column)),
        }
    };
    let optional = |column: &'static str| -> Result<Option<String>, PolicyRevisionError> {
        match row.try_get::<Option<String>, _>(column) {
            Ok(Some(text)) if text.is_empty() => Err(unreadable(column)),
            Ok(text) => Ok(text),
            Err(_) => Err(unreadable(column)),
        }
    };
    let jsonb = |column: &'static str| -> Result<Value, PolicyRevisionError> {
        row.try_get::<Json<Value>, _>(column)
            .map(|json| json.0)
            .map_err(|_| unreadable(column))
    };
    let profile = match string("profile")?.as_str() {
        "wif" => PolicyProfile::Wif,
        "human_cli" => PolicyProfile::HumanCli,
        "human_session" => PolicyProfile::HumanSession,
        _ => return Err(unreadable("profile")),
    };
    let scopes = match jsonb("effective_scopes")? {
        Value::Array(scopes) => scopes
            .iter()
            .map(|scope| scope.as_str().map(opaque))
            .collect::<Option<Vec<_>>>()
            .ok_or(unreadable("effective_scopes"))?,
        _ => return Err(unreadable("effective_scopes")),
    };
    Ok(PolicySnapshot {
        id: opaque(&string("id")?),
        tenant: opaque(&string("tenant_id")?),
        profile,
        resource_server: opaque(&string("resource_server_id")?),
        dependencies: read_dependencies(&jsonb("dependency_revisions")?)
            .ok_or(unreadable("dependency_revisions"))?,
        binding: optional("selected_binding_id")?.as_deref().map(opaque),
        grant: optional("grant_id")?.as_deref().map(opaque),
        human_policy: optional("human_access_policy_id")?.as_deref().map(opaque),
        scopes,
        constraints: read_constraints(&jsonb("effective_constraints")?)
            .ok_or(unreadable("effective_constraints"))?,
        invalidated: row
            .try_get("invalidated")
            .map_err(|_| unreadable("invalidated_at"))?,
    })
}

fn opaque<Kind>(text: &str) -> Opaque<Kind> {
    Opaque::new(text.as_bytes().to_vec())
}

/// `dependency_revisions` as written (see the module docs, "The row"):
/// the roles in [`ROLES`]' order, a delegation's two together or neither,
/// each object exactly its four members with the role's kind and a
/// nonempty ID; anything else is `None`.
fn read_dependencies(value: &Value) -> Option<Dependencies> {
    let elements = value.as_array()?;
    let mut keys: Vec<Option<(String, i64)>> = Vec::with_capacity(ROLES.len());
    let mut elements = elements.iter().peekable();
    for (role, kind, delegation) in ROLES {
        let element = elements
            .peek()
            .and_then(|element| element.as_object())
            .filter(|element| element.get("role").and_then(Value::as_str) == Some(role));
        let Some(element) = element else {
            if delegation {
                keys.push(None);
                continue;
            }
            return None;
        };
        elements.next();
        let id = element.get("id")?.as_str().filter(|id| !id.is_empty())?;
        let revision = element.get("revision")?.as_i64()?;
        if element.len() != 4 || element.get("kind")?.as_str()? != kind {
            return None;
        }
        keys.push(Some((id.to_owned(), revision)));
    }
    if elements.next().is_some() || keys[5].is_some() != keys[6].is_some() {
        return None;
    }
    Some(Dependencies {
        tenant: object_key(&keys[0])?,
        source: object_key(&keys[1])?,
        grant: object_key(&keys[2])?,
        actor: object_key(&keys[3])?,
        binding: object_key(&keys[4])?,
        service: object_key(&keys[5]),
        service_principal: object_key(&keys[6]),
        resource_server: object_key(&keys[7])?,
        assignment: object_key(&keys[8])?,
    })
}

/// A dependency read from the row, as a key of its kind.
fn object_key<Kind>(key: &Option<(String, i64)>) -> Option<ObjectKey<Kind>> {
    key.as_ref().map(|(id, revision)| ObjectKey {
        id: opaque(id),
        revision: Revision(*revision),
    })
}

/// `effective_constraints` as an allowlist: an integer `version`,
/// `authorization` `"allowlist"`, and every other member a dimension of
/// strings; anything else is `None`.
fn read_constraints(value: &Value) -> Option<Allowlist> {
    let mut object = value.as_object()?.clone();
    let version = object.remove("version")?.as_i64()?;
    if object.remove("authorization")?.as_str()? != "allowlist" {
        return None;
    }
    Some(Allowlist {
        version,
        dimensions: dimensions(&Value::Object(object))?,
    })
}

#[cfg(test)]
mod tests {
    use skyoauth_core::issuance::Dimension;

    use super::*;

    fn key<Kind>(id: &str, revision: i64) -> ObjectKey<Kind> {
        ObjectKey {
            id: opaque(id),
            revision: Revision(revision),
        }
    }

    fn dependencies(delegation: bool) -> Dependencies {
        Dependencies {
            tenant: key("ten_a", 1),
            source: key("src_1", 2),
            grant: key("grt_1", 3),
            actor: key("wl_1", 4),
            binding: key("bnd_1", 5),
            service: delegation.then(|| key("svc_1", 6)),
            service_principal: delegation.then(|| key("svc_1", 7)),
            resource_server: key("rs_1", 8),
            assignment: key("ata_1", 9),
        }
    }

    fn allowlist(dimensions: &[(&str, &[&str])]) -> Allowlist {
        Allowlist {
            version: 1,
            dimensions: dimensions
                .iter()
                .map(|(name, values)| Dimension {
                    name: opaque(name),
                    values: values.iter().map(|value| opaque(value)).collect(),
                })
                .collect(),
        }
    }

    fn scopes(scopes: &[&str]) -> Vec<ScopeToken> {
        scopes.iter().map(|scope| opaque(scope)).collect()
    }

    #[test]
    fn the_dependencies_read_back_as_written() {
        for delegation in [false, true] {
            let row = encode(
                &dependencies(delegation),
                &scopes(&["read"]),
                &allowlist(&[]),
            )
            .unwrap();
            let read = read_dependencies(&row.dependencies).unwrap();
            let again = encode(&read, &scopes(&["read"]), &allowlist(&[])).unwrap();
            assert_eq!(again.dependencies, row.dependencies);
            assert_eq!(again.digest, row.digest);
            assert_eq!(read.service.is_some(), delegation);
        }
        let row = encode(&dependencies(true), &[], &allowlist(&[])).unwrap();
        let Value::Array(elements) = &row.dependencies else {
            panic!("an array");
        };
        assert_eq!(elements.len(), 9);
        assert_eq!(
            elements[6],
            json!({"role": "service_principal", "kind": "principal", "id": "svc_1", "revision": 7})
        );
        // A role out of order, a missing one, one more, a half delegation,
        // another kind and an extra member are not dependencies.
        let mut refused = Vec::new();
        let mut swapped = elements.clone();
        swapped.swap(0, 1);
        refused.push(swapped);
        refused.push(elements[1..].to_vec());
        let mut more = elements.clone();
        more.push(elements[0].clone());
        refused.push(more);
        let mut half = elements.clone();
        half.remove(6);
        refused.push(half);
        let mut kind = elements.clone();
        kind[3]["kind"] = json!("service_identity");
        refused.push(kind);
        let mut extra = elements.clone();
        extra[0]["note"] = json!(1);
        refused.push(extra);
        let mut empty = elements.clone();
        empty[0]["id"] = json!("");
        refused.push(empty);
        for elements in refused {
            assert!(read_dependencies(&Value::Array(elements)).is_none());
        }
    }

    #[test]
    fn the_digest_covers_the_snapshot_and_not_the_order_of_dimensions() {
        let base = encode(
            &dependencies(false),
            &scopes(&["read", "write"]),
            &allowlist(&[("projects", &["a", "b"]), ("env", &["prod"])]),
        )
        .unwrap();
        let reordered = encode(
            &dependencies(false),
            &scopes(&["read", "write"]),
            &allowlist(&[("env", &["prod"]), ("projects", &["a", "b"])]),
        )
        .unwrap();
        assert_eq!(base.digest, reordered.digest);
        assert_eq!(base.constraints, reordered.constraints);
        assert_eq!(
            base.constraints,
            json!({"version": 1, "authorization": "allowlist", "env": ["prod"], "projects": ["a", "b"]})
        );
        let mut moved = dependencies(false);
        moved.binding.revision = Revision(6);
        for other in [
            encode(
                &dependencies(false),
                &scopes(&["write", "read"]),
                &allowlist(&[("projects", &["a", "b"]), ("env", &["prod"])]),
            ),
            encode(
                &dependencies(false),
                &scopes(&["read", "write"]),
                &allowlist(&[("projects", &["b", "a"]), ("env", &["prod"])]),
            ),
            encode(
                &dependencies(true),
                &scopes(&["read", "write"]),
                &allowlist(&[("projects", &["a", "b"]), ("env", &["prod"])]),
            ),
            encode(
                &moved,
                &scopes(&["read", "write"]),
                &allowlist(&[("projects", &["a", "b"]), ("env", &["prod"])]),
            ),
            encode(
                &dependencies(false),
                &scopes(&["read", "write"]),
                &allowlist(&[("projects", &["ab"]), ("env", &["prod"])]),
            ),
        ] {
            assert_ne!(other.unwrap().digest, base.digest);
        }
        assert_eq!(base.digest.len(), 32);
    }

    #[test]
    fn values_the_row_cannot_hold_refuse_before_any_statement() {
        let fine = dependencies(false);
        for (constraints, field) in [
            (allowlist(&[("version", &["1"])]), "dimension"),
            (allowlist(&[("authorization", &["x"])]), "dimension"),
            (allowlist(&[("env", &["a"]), ("env", &["b"])]), "dimension"),
            (allowlist(&[("", &["a"])]), "dimension"),
            (allowlist(&[("env", &["a\0"])]), "dimension value"),
        ] {
            let err = encode(&fine, &[], &constraints).err().unwrap();
            assert!(matches!(err, PolicyRevisionError::Unwritable(name) if name == field));
        }
        let mut half = dependencies(false);
        half.service = Some(key("svc_1", 1));
        assert!(matches!(
            encode(&half, &[], &allowlist(&[])),
            Err(PolicyRevisionError::Unwritable("dependencies"))
        ));
        let mut empty = dependencies(false);
        empty.tenant.id = opaque("");
        assert!(encode(&empty, &[], &allowlist(&[])).is_err());
        let not_utf8 = vec![Opaque::new(vec![0xff])];
        assert!(matches!(
            encode(&fine, &not_utf8, &allowlist(&[])),
            Err(PolicyRevisionError::Unwritable("scope"))
        ));
    }

    #[test]
    fn constraints_read_back_as_an_allowlist() {
        let read = read_constraints(
            &json!({"version": 1, "authorization": "allowlist", "env": ["prod", "dev"]}),
        )
        .unwrap();
        assert_eq!(read.version, 1);
        assert_eq!(read.dimensions.len(), 1);
        assert_eq!(read.dimensions[0].values.len(), 2);
        for refused in [
            json!({"version": 1, "authorization": "backend_rbac"}),
            json!({"version": "1", "authorization": "allowlist"}),
            json!({"authorization": "allowlist"}),
            json!({"version": 1}),
            json!({"version": 1, "authorization": "allowlist", "env": "prod"}),
            json!([]),
        ] {
            assert!(read_constraints(&refused).is_none(), "{refused}");
        }
    }
}
