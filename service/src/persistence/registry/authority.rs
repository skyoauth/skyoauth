//! The exchange's authority, read under row locks in the finalize
//! transaction (M2 WP6; the decision record, V2 and V3, "Outside"; T12.6,
//! T21.4): [`read_authority`] reads every row the request and the grant
//! name, and every row of the grant's allowed bindings, of one tenant, into
//! the core's [`Authority`], each locked `FOR SHARE` in one fixed order, so
//! that no admin write can change a row between the read and the signing
//! of the token. The policy snapshot is resolved after it
//! ([`resolve_policy_revision`](super::resolve_policy_revision)). Nothing
//! calls either yet: the token route is a later change.
//!
//! The core's decision and finalizer leave to their callers that the
//! authority was read "completely, by one tenant", and "the locks, their
//! order, and that the authority was read under them" (`exchange` and
//! `finish` module docs of `skyoauth_core`); this module is that part.
//!
//! # What is read
//!
//! By the request's source, grant and audience, and the uploaded key the
//! verifier matched ([`AuthorityKeys`]):
//!
//! - the source, by ID; its tenant is the read's (IR-033: the request
//!   names none), and every other tenant-owned row is read by that tenant
//!   and its ID, so a row of another tenant is absent (`None`);
//! - that tenant's row;
//! - the grant, its actor, and its target service identity and the
//!   identity's principal;
//! - every row of the grant's allowed bindings (`service_grant_binding`),
//!   whatever its source, status or profile: none is left out, a binding
//!   whose profile does not fit the source included (ADR-016 item 4: the
//!   fit is the core's to refuse, from the binding's profile and the
//!   source's facts, not the read's);
//! - the resource server of the audience and its assignment to the tenant;
//! - the keyset and the key version, when the caller names them.
//!
//! A source that does not exist names no tenant, so nothing else is read:
//! every row is `None`, and the decision refuses the source (its rule 2)
//! before it reads another row.
//!
//! # Locks and their order
//!
//! The read runs in the caller's transaction and takes, in this order, one
//! statement each:
//!
//! 1. the `tenant` row `FOR SHARE`;
//! 2. the `0002` to `0004` rows `FOR SHARE`, tables by name ascending
//!    byte-wise and the rows of a table by ID ascending
//!    (`ORDER BY id COLLATE "C"`, the order `FOR SHARE` locks them in):
//!    `audience_tenant_assignment` (the audience's, of the tenant),
//!    `principal` (the grant's actor and target), `principal_binding`
//!    (the grant's allowed bindings), `resource_server` (the audience's),
//!    `service_grant`, `service_identity` (the grant's target),
//!    `trust_keyset`, `trust_keyset_version`, `trust_source`;
//! 3. then, unlocked, the list rows of the grant and of the service
//!    identity (see "How the read is made");
//! 4. and last, by [`resolve_policy_revision`](super::resolve_policy_revision),
//!    the `policy_revision` row: its insert, whose foreign-key checks take
//!    `FOR KEY SHARE` on rows already held `FOR SHARE`, and the row
//!    `FOR SHARE`.
//!
//! This is the order of the gated tenant writes (migrations README, "The
//! order of the gated tenant writes", items 4 and 5): the tenant row first
//! and `FOR SHARE`, never again in a stronger mode, then the domain rows by
//! table name. It cannot deadlock against the registry's writers:
//!
//! - A deadlock is a cycle of waits. The read takes only `FOR SHARE`
//!   (and `FOR KEY SHARE`, which a `FOR SHARE` it holds covers), which
//!   conflicts only with `FOR NO KEY UPDATE` and `FOR UPDATE`: a writer's
//!   `UPDATE`, compare-and-set or `DELETE`, or its explicit lock. So the
//!   read waits only at a row a writer holds in one of those modes, and a
//!   writer waits for the read only to take such a lock on a row the read
//!   holds. A cycle needs a writer that holds one row in such a mode and
//!   then waits for another the read holds, which the read locks before
//!   the first: a writer with two such locks, in the other order.
//! - Every writer of these tables takes at most one such row, after its
//!   own `tenant` row `FOR SHARE`, which does not conflict with the read's:
//!   a grant update, delete or list-set change (the grant), a binding
//!   update or delete (the binding), a source update (the source, then
//!   egress allowlist entries `FOR SHARE`, which the read does not lock),
//!   a resource server or action write (the server), an assignment, a
//!   principal or a service identity write, a keyset write (the keyset).
//!   The one writer with two is a keyset version write (an enable or a
//!   disable, at once or at its approve): `trust_keyset`
//!   `FOR NO KEY UPDATE`, then the `trust_keyset_version` row, the order
//!   the read takes them in.
//! - A tenant status write locks the `tenant` row in such a mode: it waits
//!   for the read's `FOR SHARE`, or the read for it, before the read holds
//!   any other row.
//! - The foreign-key checks of every insert and the audit append take
//!   `FOR KEY SHARE`, and the `0010` assignment guard `FOR SHARE`; neither
//!   conflicts with the read's locks. A grant delete deletes its list rows,
//!   which the read does not lock.
//! - Two reads never wait for each other: `FOR SHARE` does not conflict
//!   with itself. Two exchanges wait for each other only at the insert of
//!   one policy snapshot, where the later waits for the earlier's
//!   transaction, which holds only shared locks.
//! - A future writer that invalidates policy snapshots must lock the
//!   dependency row it changes, or the tenant row, before the
//!   `policy_revision` rows, and no domain row after one, since the read
//!   locks the snapshot last.
//!
//! Every lock is held until the transaction ends, so a writer of any row
//! read waits for the commit or the rollback, after the signing. A writer
//! that committed before a lock is seen: under `READ COMMITTED`, which the
//! transaction must use, each statement reads with a new snapshot, and a
//! row locked after a wait is read as the write committed it. Under
//! `REPEATABLE READ` or `SERIALIZABLE` such a row fails the statement with
//! `40001`, [`RegistryError::Retry`].
//!
//! # How the read is made
//!
//! The rows to lock depend on rows read later in the order (the grant names
//! its actor and bindings), so a first statement finds them without a lock:
//! the source's tenant, the grant of that tenant (its actor, its target and
//! its allowed bindings) and the resource server of the audience. The
//! locks follow, in the order above, and the list rows (the grant's
//! bindings and audiences, the service identity's audiences) are read in a
//! statement after them: a list row changes only with its owner's
//! revision, in the same statement as the owner's `UPDATE`, which the
//! owner's `FOR SHARE` blocks, and a later statement sees every list change
//! committed before the lock. A list is never read in the statement that
//! locks its owner, whose subqueries would read the statement's snapshot,
//! not the row as locked.
//!
//! If the locked rows are not those the first statement named (a grant that
//! appeared or went, another actor, target or set of allowed bindings, a
//! server of another audience), the read is [`AuthorityError::Moved`]: the
//! rows it holds are not the rows to hold, and locking more out of order
//! could deadlock. The caller rolls the transaction back and runs it again
//! from its start, as for [`RegistryError::Retry`].
//!
//! # Values
//!
//! The rows are read into the core's types. A stored value the core cannot
//! hold refuses the read with [`AuthorityError::Unreadable`], naming the
//! table and the column, never the value: an empty ID, issuer, audience or
//! fingerprint, which no stored row has; a text value that is not of its
//! enumeration (a binding's profile included); a time the registry cannot
//! read or before the Unix epoch; a grant's `resource_constraints` or a
//! service identity's `max_resource_constraints` that is not an object of
//! arrays of strings (each member a dimension, sorted by name byte-wise,
//! its values in their stored order); a resource server's
//! `constraint_versions` or an assignment's that is neither empty nor of
//! the form of identity-registry IR-141 (the admin writers' check,
//! `crate::admin::constraint_schema`). A schema of that form always has
//! version 1; an empty list, which the admin writers no longer write, is a
//! server without a schema ([`ResourceServerRow::schema`] `None`) or an
//! assignment that admits no version, which the decision refuses.
//!
//! Not done here: the decision and the finalizer (the core's), the time
//! sample and the signing (the caller's), and the transaction itself, which
//! the caller opens, at `READ COMMITTED`, and commits after the signing.

use std::{collections::BTreeMap, fmt, str::FromStr};

use serde::de::DeserializeOwned;
use serde_json::Value;
use skyoauth_core::{
    approval,
    binding::{Binding, Claim},
    exchange::{
        AssertionProfile as CoreAssertionProfile, AssignmentRow, Authority,
        BindingProfile as CoreBindingProfile, BindingRow, GrantRow, KeyVersionRow, KeysetRow,
        PrincipalRow, PrincipalType, ReplayMode as CoreReplayMode, ResourceServerRow,
        SchemaDimension, ServiceRow, SourceRow, SourceType, TenantRow,
    },
    issuance::Dimension,
    opaque::{Microseconds, Opaque, Revision},
};
use sqlx::{Decode, Postgres, Row, Transaction, Type, postgres::PgRow, types::Json};

use crate::admin::constraint_schema;

use super::{
    ActivationState, AssertionProfile, BindingProfile, GrantMode, PrincipalKind, Profile,
    RegistryError, ReplayMode, Status, TrustSourceKind, UNREADABLE_MICROSECONDS, micros,
};

/// What the request and the verified evidence name, by which
/// [`read_authority`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityKeys<'a> {
    /// The request's source.
    pub source_id: &'a str,
    /// The request's grant.
    pub grant_id: &'a str,
    /// The request's audience.
    pub audience: &'a str,
    /// The keyset and key version that verified an `uploaded_jwks` token,
    /// as the evidence names them; `None` for any other proof.
    pub uploaded_key: Option<UploadedKey<'a>>,
}

/// The keyset and the version of an uploaded key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadedKey<'a> {
    pub keyset_id: &'a str,
    pub version_id: &'a str,
}

/// Why [`read_authority`] read no authority. Its `Display` and `Debug`
/// name no value of a row or of the request.
#[derive(Debug)]
pub enum AuthorityError {
    /// A row moved between the statement that found the rows to lock and
    /// the locks (see the module docs, "How the read is made"): roll the
    /// transaction back and run it again, as for [`RegistryError::Retry`].
    Moved,
    /// A stored value the core cannot hold (see the module docs, "Values").
    Unreadable {
        table: &'static str,
        column: &'static str,
    },
    /// A statement failed: [`RegistryError::Retry`] means run the whole
    /// transaction again, anything else is a store failure.
    Store(RegistryError),
}

impl AuthorityError {
    /// Whether the caller runs the whole transaction again: [`Self::Moved`],
    /// or a statement that failed with [`RegistryError::Retry`].
    pub fn is_retry(&self) -> bool {
        matches!(self, Self::Moved | Self::Store(RegistryError::Retry(_)))
    }
}

impl fmt::Display for AuthorityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Moved => {
                f.write_str("a row of the exchange's authority moved while it was locked")
            }
            Self::Unreadable { table, column } => {
                write!(f, "{table}.{column} holds a value the decision cannot take")
            }
            Self::Store(err) => write!(f, "the exchange's authority could not be read: {err}"),
        }
    }
}

impl std::error::Error for AuthorityError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(err) => Some(err),
            Self::Moved | Self::Unreadable { .. } => None,
        }
    }
}

impl From<sqlx::Error> for AuthorityError {
    fn from(err: sqlx::Error) -> Self {
        Self::Store(err.into())
    }
}

/// The rows to lock, found without a lock. `$1` is the source, `$2` the
/// grant and `$3` the audience. One row when the source exists.
const DISCOVER: &str = "SELECT s.tenant_id, g.id IS NOT NULL AS grant_found, \
         g.actor_principal_id, g.target_service_id, \
         ARRAY(SELECT l.binding_id FROM service_grant_binding l \
             WHERE l.tenant_id = s.tenant_id AND l.grant_id = $2 \
             ORDER BY l.binding_id COLLATE \"C\") AS binding_ids, \
         (SELECT r.id FROM resource_server r WHERE r.audience = $3) AS resource_server_id \
     FROM trust_source s \
     LEFT JOIN service_grant g ON g.tenant_id = s.tenant_id AND g.id = $2 \
     WHERE s.id = $1";

/// `$1` the tenant.
const LOCK_TENANT: &str = "SELECT id, status, revision FROM tenant WHERE id = $1 FOR SHARE";

/// `$1` the tenant, `$2` the resource server.
const LOCK_ASSIGNMENT: &str = "SELECT id, resource_server_id, tenant_id, allowed_profiles, \
         allowed_scopes, constraint_versions, status, revision \
     FROM audience_tenant_assignment WHERE tenant_id = $1 AND resource_server_id = $2 \
     FOR SHARE";

/// `$1` the tenant, `$2` the principals' IDs.
const LOCK_PRINCIPALS: &str = "SELECT id, tenant_id, kind, status, revision FROM principal \
     WHERE tenant_id = $1 AND id = ANY($2) ORDER BY id COLLATE \"C\" FOR SHARE";

/// `$1` the tenant, `$2` the bindings' IDs.
const LOCK_BINDINGS: &str = "SELECT id, tenant_id, trust_source_id, profile, \
         claim_match_policy, workload_principal_id, status, revision \
     FROM principal_binding WHERE tenant_id = $1 AND id = ANY($2) \
     ORDER BY id COLLATE \"C\" FOR SHARE";

/// `$1` the resource server.
const LOCK_SERVER: &str = "SELECT id, audience, allowed_profiles, scopes, constraint_versions, \
         status, revision \
     FROM resource_server WHERE id = $1 FOR SHARE";

/// `$1` the tenant, `$2` the grant. Its lists are read after the locks.
const LOCK_GRANT: &str = concat!(
    "SELECT id, tenant_id, actor_principal_id, target_service_id, mode, scopes, \
         default_scopes, resource_constraints, max_ttl, ",
    micros!("valid_until"),
    ", status, activation_state, revision \
     FROM service_grant WHERE tenant_id = $1 AND id = $2 FOR SHARE"
);

/// `$1` the tenant, `$2` the service identity. Its list is read after the
/// locks.
const LOCK_SERVICE: &str = "SELECT id, tenant_id, max_scopes, max_resource_constraints, \
         status, revision \
     FROM service_identity WHERE tenant_id = $1 AND id = $2 FOR SHARE";

/// `$1` the tenant, `$2` the keyset.
const LOCK_KEYSET: &str = "SELECT id, tenant_id, status, revision FROM trust_keyset \
     WHERE tenant_id = $1 AND id = $2 FOR SHARE";

/// `$1` the tenant, `$2` the key version.
const LOCK_VERSION: &str = concat!(
    "SELECT id, tenant_id, keyset_id, fingerprint, ",
    micros!("effective_at"),
    ", ",
    micros!("expires_at"),
    ", status, revision FROM trust_keyset_version \
     WHERE tenant_id = $1 AND id = $2 FOR SHARE"
);

/// `$1` the tenant, `$2` the source.
const LOCK_SOURCE: &str = "SELECT id, tenant_id, kind, exact_issuer, assertion_profile, \
         replay_mode, status, revision \
     FROM trust_source WHERE tenant_id = $1 AND id = $2 FOR SHARE";

/// The list rows of the grant `$2` and of the service identity `$3`, of
/// the tenant `$1`, after their owners' locks: `list` 0 the grant's
/// bindings, 1 its audiences, 2 the service identity's audiences, each
/// sorted byte-wise (every member column is `COLLATE "C"`).
const READ_LISTS: &str = "SELECT 0 AS list, binding_id AS member FROM service_grant_binding \
         WHERE tenant_id = $1 AND grant_id = $2 \
     UNION ALL SELECT 1, resource_server_id FROM service_grant_resource_server \
         WHERE tenant_id = $1 AND grant_id = $2 \
     UNION ALL SELECT 2, resource_server_id FROM service_identity_resource_server \
         WHERE tenant_id = $1 AND service_id = $3 \
     ORDER BY list, member";

/// Reads and locks the exchange's authority for `keys` in `transaction`
/// (see the module docs for what is read, the locks and their order, and
/// the values).
///
/// # Errors
///
/// [`AuthorityError::Moved`] and [`AuthorityError::Store`] with
/// [`RegistryError::Retry`]: run the transaction again
/// ([`AuthorityError::is_retry`]). [`AuthorityError::Unreadable`]: a stored
/// value the core cannot hold. Any other [`AuthorityError::Store`]: a
/// statement failed. A failed statement aborts the transaction.
pub async fn read_authority(
    transaction: &mut Transaction<'_, Postgres>,
    keys: &AuthorityKeys<'_>,
) -> Result<Authority, AuthorityError> {
    let Some(found) = sqlx::query(DISCOVER)
        .bind(keys.source_id)
        .bind(keys.grant_id)
        .bind(keys.audience)
        .fetch_optional(&mut **transaction)
        .await?
    else {
        return Ok(empty());
    };
    let found = Discovered::from_row(&found)?;
    let tenant_id = found.tenant_id.as_str();

    // 1. The tenant row.
    let tenant = lock_one(transaction, LOCK_TENANT, &[tenant_id])
        .await?
        .map(|row| tenant_row(&row))
        .transpose()?;
    // 2. The domain rows, tables by name.
    let assignment = match &found.resource_server_id {
        Some(server) => lock_one(transaction, LOCK_ASSIGNMENT, &[tenant_id, server.as_str()])
            .await?
            .map(|row| assignment_row(&row))
            .transpose()?,
        None => None,
    };
    let principal_ids: Vec<&str> = found
        .actor_id
        .iter()
        .chain(found.target_id.iter())
        .map(String::as_str)
        .collect();
    let principals = lock_many(transaction, LOCK_PRINCIPALS, tenant_id, &principal_ids).await?;
    let binding_ids: Vec<&str> = found.binding_ids.iter().map(String::as_str).collect();
    let bindings = lock_many(transaction, LOCK_BINDINGS, tenant_id, &binding_ids).await?;
    let resource_server = match &found.resource_server_id {
        Some(server) => lock_one(transaction, LOCK_SERVER, &[server.as_str()])
            .await?
            .map(|row| server_row(&row))
            .transpose()?,
        None => None,
    };
    let grant = lock_one(transaction, LOCK_GRANT, &[tenant_id, keys.grant_id]).await?;
    let service = match &found.target_id {
        Some(target) => lock_one(transaction, LOCK_SERVICE, &[tenant_id, target.as_str()]).await?,
        None => None,
    };
    let (keyset, key_version) = match &keys.uploaded_key {
        Some(key) => (
            lock_one(transaction, LOCK_KEYSET, &[tenant_id, key.keyset_id])
                .await?
                .map(|row| keyset_row(&row))
                .transpose()?,
            lock_one(transaction, LOCK_VERSION, &[tenant_id, key.version_id])
                .await?
                .map(|row| key_version_row(&row))
                .transpose()?,
        ),
        None => (None, None),
    };
    let source = lock_one(transaction, LOCK_SOURCE, &[tenant_id, keys.source_id])
        .await?
        .map(|row| source_row(&row))
        .transpose()?;
    // 3. The list rows, after their owners' locks.
    let lists = Lists::read(
        transaction,
        tenant_id,
        keys.grant_id,
        found.target_id.as_deref().unwrap_or_default(),
    )
    .await?;

    // The rows held are the rows the first statement named.
    if let Some(row) = &grant {
        let fields = Fields::new(row, "service_grant");
        if !found.grant_found
            || Some(fields.get::<String>("actor_principal_id")?) != found.actor_id
            || fields.get::<Option<String>>("target_service_id")? != found.target_id
            || lists.grant_bindings != found.binding_ids
        {
            return Err(AuthorityError::Moved);
        }
    } else if found.grant_found {
        return Err(AuthorityError::Moved);
    }
    if resource_server
        .as_ref()
        .is_some_and(|server| server.audience.bytes != keys.audience.as_bytes())
    {
        return Err(AuthorityError::Moved);
    }

    let grant = grant.map(|row| grant_row(&row, &lists)).transpose()?;
    let service = service.map(|row| service_row(&row, &lists)).transpose()?;
    let principal = |id: &Option<String>| -> Result<Option<PrincipalRow>, AuthorityError> {
        let Some(id) = id else { return Ok(None) };
        for row in &principals {
            if Fields::new(row, "principal").get::<String>("id")? == *id {
                return principal_row(row).map(Some);
            }
        }
        Ok(None)
    };
    let actor = principal(&found.actor_id)?;
    let service_principal = principal(&found.target_id)?;
    let bindings = bindings
        .iter()
        .map(binding_row)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Authority {
        tenant,
        source,
        grant,
        actor,
        service,
        service_principal,
        bindings,
        resource_server,
        assignment,
        keyset,
        key_version,
    })
}

/// The authority of a source that does not exist: nothing.
fn empty() -> Authority {
    Authority {
        tenant: None,
        source: None,
        grant: None,
        actor: None,
        service: None,
        service_principal: None,
        bindings: Vec::new(),
        resource_server: None,
        assignment: None,
        keyset: None,
        key_version: None,
    }
}

/// What [`DISCOVER`] found.
struct Discovered {
    tenant_id: String,
    grant_found: bool,
    actor_id: Option<String>,
    target_id: Option<String>,
    binding_ids: Vec<String>,
    resource_server_id: Option<String>,
}

impl Discovered {
    fn from_row(row: &PgRow) -> Result<Self, AuthorityError> {
        let source = Fields::new(row, "trust_source");
        let grant = Fields::new(row, "service_grant");
        Ok(Self {
            tenant_id: source.get("tenant_id")?,
            grant_found: grant.get("grant_found")?,
            actor_id: grant.get("actor_principal_id")?,
            target_id: grant.get("target_service_id")?,
            binding_ids: Fields::new(row, "service_grant_binding").get("binding_ids")?,
            resource_server_id: Fields::new(row, "resource_server").get("resource_server_id")?,
        })
    }
}

/// The list rows of [`READ_LISTS`].
struct Lists {
    grant_bindings: Vec<String>,
    grant_servers: Vec<String>,
    service_servers: Vec<String>,
}

impl Lists {
    async fn read(
        transaction: &mut Transaction<'_, Postgres>,
        tenant_id: &str,
        grant_id: &str,
        service_id: &str,
    ) -> Result<Self, AuthorityError> {
        let rows = sqlx::query(READ_LISTS)
            .bind(tenant_id)
            .bind(grant_id)
            .bind(service_id)
            .fetch_all(&mut **transaction)
            .await?;
        let mut lists = Self {
            grant_bindings: Vec::new(),
            grant_servers: Vec::new(),
            service_servers: Vec::new(),
        };
        for row in &rows {
            let fields = Fields::new(row, "service_grant_binding");
            let member: String = fields.get("member")?;
            match fields.get::<i32>("list")? {
                0 => lists.grant_bindings.push(member),
                1 => lists.grant_servers.push(member),
                _ => lists.service_servers.push(member),
            }
        }
        Ok(lists)
    }
}

/// The row of `sql`, its parameters `binds`, locked, if any.
async fn lock_one(
    transaction: &mut Transaction<'_, Postgres>,
    sql: &'static str,
    binds: &[&str],
) -> Result<Option<PgRow>, AuthorityError> {
    let mut query = sqlx::query(sql);
    for bind in binds {
        query = query.bind(*bind);
    }
    Ok(query.fetch_optional(&mut **transaction).await?)
}

/// The rows of `sql` of the tenant `tenant_id` and the IDs `ids`, locked;
/// no statement when there is no ID.
async fn lock_many(
    transaction: &mut Transaction<'_, Postgres>,
    sql: &'static str,
    tenant_id: &str,
    ids: &[&str],
) -> Result<Vec<PgRow>, AuthorityError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    Ok(sqlx::query(sql)
        .bind(tenant_id)
        .bind(ids)
        .fetch_all(&mut **transaction)
        .await?)
}

/// The columns of one row of `table`, each read as the core takes it; a
/// value that does not read is [`AuthorityError::Unreadable`].
struct Fields<'r> {
    row: &'r PgRow,
    table: &'static str,
}

impl<'r> Fields<'r> {
    fn new(row: &'r PgRow, table: &'static str) -> Self {
        Self { row, table }
    }

    fn unreadable(&self, column: &'static str) -> AuthorityError {
        AuthorityError::Unreadable {
            table: self.table,
            column,
        }
    }

    fn get<T>(&self, column: &'static str) -> Result<T, AuthorityError>
    where
        T: for<'a> Decode<'a, Postgres> + Type<Postgres>,
    {
        self.row
            .try_get(column)
            .map_err(|_| self.unreadable(column))
    }

    /// An ID, or an issuer, audience or fingerprint: never empty.
    fn id<Kind>(&self, column: &'static str) -> Result<Opaque<Kind>, AuthorityError> {
        let text: String = self.get(column)?;
        if text.is_empty() {
            return Err(self.unreadable(column));
        }
        Ok(opaque(&text))
    }

    fn optional_id<Kind>(
        &self,
        column: &'static str,
    ) -> Result<Option<Opaque<Kind>>, AuthorityError> {
        match self.get::<Option<String>>(column)? {
            Some(text) if text.is_empty() => Err(self.unreadable(column)),
            Some(text) => Ok(Some(opaque(&text))),
            None => Ok(None),
        }
    }

    /// The IDs of a list, read with [`READ_LISTS`], as the column `column`
    /// of the owner's row.
    fn ids<Kind>(
        &self,
        column: &'static str,
        ids: &[String],
    ) -> Result<Vec<Opaque<Kind>>, AuthorityError> {
        if ids.iter().any(String::is_empty) {
            return Err(self.unreadable(column));
        }
        Ok(ids.iter().map(|id| opaque(id)).collect())
    }

    /// A text enumeration column.
    fn parse<T: FromStr>(&self, column: &'static str) -> Result<T, AuthorityError> {
        self.get::<String>(column)?
            .parse()
            .map_err(|_| self.unreadable(column))
    }

    fn status(&self) -> Result<approval::Status, AuthorityError> {
        Ok(match self.parse::<Status>("status")? {
            Status::Enabled => approval::Status::Enabled,
            Status::Disabled => approval::Status::Disabled,
        })
    }

    fn revision(&self) -> Result<Revision, AuthorityError> {
        self.get("revision").map(Revision)
    }

    fn json<T: DeserializeOwned>(&self, column: &'static str) -> Result<T, AuthorityError> {
        self.row
            .try_get::<Json<T>, _>(column)
            .map(|json| json.0)
            .map_err(|_| self.unreadable(column))
    }

    /// A nullable `jsonb` column, SQL null as `None`.
    fn optional_json<T: DeserializeOwned>(
        &self,
        column: &'static str,
    ) -> Result<Option<T>, AuthorityError> {
        self.row
            .try_get::<Option<Json<T>>, _>(column)
            .map(|json| json.map(|json| json.0))
            .map_err(|_| self.unreadable(column))
    }

    /// A `jsonb` list of strings, each as the core's string of its kind.
    fn strings<Kind>(&self, column: &'static str) -> Result<Vec<Opaque<Kind>>, AuthorityError> {
        Ok(self
            .json::<Vec<String>>(column)?
            .iter()
            .map(|text| opaque(text))
            .collect())
    }

    /// A free-form `jsonb` object of dimensions (see the module docs,
    /// "Values").
    fn dimensions(&self, column: &'static str) -> Result<Vec<Dimension>, AuthorityError> {
        dimensions(&self.json::<Value>(column)?).ok_or_else(|| self.unreadable(column))
    }

    /// The time `column`, read by [`micros!`] as `index`: never the marker
    /// of an unreadable time, nor before the Unix epoch.
    fn time(
        &self,
        column: &'static str,
        index: &'static str,
    ) -> Result<Option<Microseconds>, AuthorityError> {
        match self.get::<Option<i64>>(index)? {
            None => Ok(None),
            Some(micros) if micros < 0 || micros == UNREADABLE_MICROSECONDS => {
                Err(self.unreadable(column))
            }
            Some(micros) => Ok(Some(Microseconds(micros))),
        }
    }

    /// The time `column`, read as [`Fields::time`] reads one, but with its
    /// sign: a key version's times may be before the Unix epoch, as the
    /// registry reads them.
    fn signed_time(
        &self,
        column: &'static str,
        index: &'static str,
    ) -> Result<Option<Microseconds>, AuthorityError> {
        match self.get::<Option<i64>>(index)? {
            None => Ok(None),
            Some(UNREADABLE_MICROSECONDS) => Err(self.unreadable(column)),
            Some(micros) => Ok(Some(Microseconds(micros))),
        }
    }
}

/// `text` as the core's string of a kind.
fn opaque<Kind>(text: &str) -> Opaque<Kind> {
    Opaque::new(text.as_bytes().to_vec())
}

/// `value` as dimensions: an object whose every member is a list of
/// strings, each member a dimension sorted by name byte-wise, or `None`.
pub(super) fn dimensions(value: &Value) -> Option<Vec<Dimension>> {
    value
        .as_object()?
        .iter()
        .map(|(name, values)| {
            let values = values
                .as_array()?
                .iter()
                .map(|value| value.as_str().map(opaque))
                .collect::<Option<Vec<_>>>()?;
            Some(Dimension {
                name: opaque(name),
                values,
            })
        })
        .collect()
}

fn tenant_row(row: &PgRow) -> Result<TenantRow, AuthorityError> {
    let fields = Fields::new(row, "tenant");
    Ok(TenantRow {
        id: fields.id("id")?,
        status: fields.status()?,
        revision: fields.revision()?,
    })
}

/// The source as the core takes it: the one place it is made (the
/// source's facts the core reads are added here).
fn source_row(row: &PgRow) -> Result<SourceRow, AuthorityError> {
    let fields = Fields::new(row, "trust_source");
    Ok(SourceRow {
        id: fields.id("id")?,
        tenant: fields.id("tenant_id")?,
        kind: match fields.parse::<TrustSourceKind>("kind")? {
            TrustSourceKind::OidcDiscovery => SourceType::OidcDiscovery,
            TrustSourceKind::UploadedJwks => SourceType::UploadedJwks,
            TrustSourceKind::KubernetesTokenReview => SourceType::KubernetesTokenReview,
        },
        exact_issuer: fields.id("exact_issuer")?,
        assertion_profile: match fields.parse::<AssertionProfile>("assertion_profile")? {
            AssertionProfile::OnDemandJwt => CoreAssertionProfile::OnDemandJwt,
            AssertionProfile::ReusableJwt => CoreAssertionProfile::ReusableJwt,
            AssertionProfile::ProjectedServiceAccount => {
                CoreAssertionProfile::ProjectedServiceAccount
            }
        },
        replay_mode: match fields.parse::<ReplayMode>("replay_mode")? {
            ReplayMode::Reusable => CoreReplayMode::Reusable,
            ReplayMode::SingleUse => CoreReplayMode::SingleUse,
        },
        status: fields.status()?,
        revision: fields.revision()?,
    })
}

fn principal_row(row: &PgRow) -> Result<PrincipalRow, AuthorityError> {
    let fields = Fields::new(row, "principal");
    Ok(PrincipalRow {
        id: fields.id("id")?,
        tenant: fields.id("tenant_id")?,
        kind: match fields.parse::<PrincipalKind>("kind")? {
            PrincipalKind::Human => PrincipalType::Human,
            PrincipalKind::Workload => PrincipalType::Workload,
            PrincipalKind::Service => PrincipalType::Service,
        },
        status: fields.status()?,
        revision: fields.revision()?,
    })
}

/// A binding row, its profile included: the decision refuses a binding
/// whose profile does not fit the source (see the module docs, "What is
/// read").
fn binding_row(row: &PgRow) -> Result<BindingRow, AuthorityError> {
    let fields = Fields::new(row, "principal_binding");
    let profile = match fields.parse::<BindingProfile>("profile")? {
        BindingProfile::GithubProduction => CoreBindingProfile::GithubProduction,
        BindingProfile::KubernetesProduction => CoreBindingProfile::KubernetesProduction,
        BindingProfile::GenericProduction => CoreBindingProfile::GenericProduction,
    };
    let policy = fields
        .json::<BTreeMap<String, String>>("claim_match_policy")?
        .iter()
        .map(|(name, value)| Claim {
            name: opaque(name),
            value: opaque(value),
        })
        .collect();
    Ok(BindingRow {
        binding: Binding {
            id: fields.id("id")?,
            policy,
            revision: fields.revision()?,
        },
        profile,
        tenant: fields.id("tenant_id")?,
        source: fields.id("trust_source_id")?,
        workload: fields.id("workload_principal_id")?,
        status: fields.status()?,
    })
}

fn server_row(row: &PgRow) -> Result<ResourceServerRow, AuthorityError> {
    let fields = Fields::new(row, "resource_server");
    let versions = fields.json::<Vec<Value>>("constraint_versions")?;
    let schema = if versions.is_empty() {
        None
    } else {
        let dimensions = constraint_schema::version_one_dimensions(&versions)
            .ok_or_else(|| fields.unreadable("constraint_versions"))?;
        Some(
            dimensions
                .into_iter()
                .map(|(name, required)| SchemaDimension {
                    name: opaque(name),
                    required,
                })
                .collect(),
        )
    };
    Ok(ResourceServerRow {
        id: fields.id("id")?,
        audience: fields.id("audience")?,
        allows_wif: fields
            .json::<Vec<Profile>>("allowed_profiles")?
            .contains(&Profile::Wif),
        scopes: fields.strings("scopes")?,
        schema,
        status: fields.status()?,
        revision: fields.revision()?,
    })
}

fn assignment_row(row: &PgRow) -> Result<AssignmentRow, AuthorityError> {
    let fields = Fields::new(row, "audience_tenant_assignment");
    let versions = fields.json::<Vec<Value>>("constraint_versions")?;
    if !versions.is_empty() && !constraint_schema::is_assignment_versions(&versions) {
        return Err(fields.unreadable("constraint_versions"));
    }
    Ok(AssignmentRow {
        id: fields.id("id")?,
        resource_server: fields.id("resource_server_id")?,
        tenant: fields.id("tenant_id")?,
        allows_wif: fields
            .json::<Vec<Profile>>("allowed_profiles")?
            .contains(&Profile::Wif),
        allowed_scopes: fields.strings("allowed_scopes")?,
        admits_version_1: versions.iter().any(|version| version.as_u64() == Some(1)),
        status: fields.status()?,
        revision: fields.revision()?,
    })
}

fn grant_row(row: &PgRow, lists: &Lists) -> Result<GrantRow, AuthorityError> {
    let fields = Fields::new(row, "service_grant");
    let default_scopes = fields
        .optional_json::<Vec<String>>("default_scopes")?
        .map(|scopes| scopes.iter().map(|scope| opaque(scope)).collect());
    Ok(GrantRow {
        id: fields.id("id")?,
        tenant: fields.id("tenant_id")?,
        actor: fields.id("actor_principal_id")?,
        target_service: fields.optional_id("target_service_id")?,
        mode: match fields.parse::<GrantMode>("mode")? {
            GrantMode::Direct => approval::GrantMode::Direct,
            GrantMode::Delegation => approval::GrantMode::Delegation,
            GrantMode::Impersonation => approval::GrantMode::Impersonation,
        },
        scopes: fields.strings("scopes")?,
        default_scopes,
        resource_constraints: fields.dimensions("resource_constraints")?,
        max_ttl: i64::from(fields.get::<i32>("max_ttl")?),
        valid_until: fields.time("valid_until", "valid_until_us")?,
        status: fields.status()?,
        activation_state: match fields.parse::<ActivationState>("activation_state")? {
            ActivationState::NotRequired => approval::ActivationState::NotRequired,
            ActivationState::RequiresReapproval => approval::ActivationState::RequiresReapproval,
        },
        allowed_binding_ids: fields.ids("allowed_binding_ids", &lists.grant_bindings)?,
        resource_server_ids: fields.ids("resource_server_ids", &lists.grant_servers)?,
        revision: fields.revision()?,
    })
}

fn service_row(row: &PgRow, lists: &Lists) -> Result<ServiceRow, AuthorityError> {
    let fields = Fields::new(row, "service_identity");
    Ok(ServiceRow {
        id: fields.id("id")?,
        tenant: fields.id("tenant_id")?,
        max_scopes: fields.strings("max_scopes")?,
        max_resource_constraints: fields.dimensions("max_resource_constraints")?,
        resource_server_ids: fields.ids("resource_server_ids", &lists.service_servers)?,
        status: fields.status()?,
        revision: fields.revision()?,
    })
}

fn keyset_row(row: &PgRow) -> Result<KeysetRow, AuthorityError> {
    let fields = Fields::new(row, "trust_keyset");
    Ok(KeysetRow {
        id: fields.id("id")?,
        tenant: fields.id("tenant_id")?,
        status: fields.status()?,
        revision: fields.revision()?,
    })
}

fn key_version_row(row: &PgRow) -> Result<KeyVersionRow, AuthorityError> {
    let fields = Fields::new(row, "trust_keyset_version");
    Ok(KeyVersionRow {
        id: fields.id("id")?,
        tenant: fields.id("tenant_id")?,
        keyset: fields.id("keyset_id")?,
        fingerprint: fields.id("fingerprint")?,
        effective_at: fields
            .signed_time("effective_at", "effective_at_us")?
            .ok_or_else(|| fields.unreadable("effective_at"))?,
        expires_at: fields.signed_time("expires_at", "expires_at_us")?,
        status: fields.status()?,
        revision: fields.revision()?,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn names(dimensions: &[Dimension]) -> Vec<(String, Vec<String>)> {
        dimensions
            .iter()
            .map(|dimension| {
                (
                    String::from_utf8(dimension.name.bytes.clone()).unwrap(),
                    dimension
                        .values
                        .iter()
                        .map(|value| String::from_utf8(value.bytes.clone()).unwrap())
                        .collect(),
                )
            })
            .collect()
    }

    #[test]
    fn dimensions_are_an_object_of_string_lists_only() {
        let read = dimensions(&json!({"projects": ["b", "a"], "env": []})).unwrap();
        assert_eq!(
            names(&read),
            [
                ("env".to_owned(), vec![]),
                ("projects".to_owned(), vec!["b".to_owned(), "a".to_owned()]),
            ]
        );
        assert!(dimensions(&json!({})).unwrap().is_empty());
        for refused in [
            json!([]),
            json!("projects"),
            json!({"region": "eu"}),
            json!({"version": 1, "authorization": "allowlist"}),
            json!({"projects": [1]}),
            json!({"projects": [null]}),
            json!({"projects": [["a"]]}),
        ] {
            assert!(dimensions(&refused).is_none(), "{refused}");
        }
    }

    #[test]
    fn errors_name_no_value_and_say_when_to_retry() {
        let unreadable = AuthorityError::Unreadable {
            table: "service_grant",
            column: "resource_constraints",
        };
        assert_eq!(
            unreadable.to_string(),
            "service_grant.resource_constraints holds a value the decision cannot take"
        );
        assert!(!unreadable.is_retry());
        assert!(AuthorityError::Moved.is_retry());
        assert!(!AuthorityError::from(sqlx::Error::RowNotFound).is_retry());
    }
}
