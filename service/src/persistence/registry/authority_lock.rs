//! The advisory locks of the exchange's authority (the decision record,
//! "Authority locks"): transaction-level, so they end with the
//! transaction, and queued, so a waiting writer is served before a later
//! exchange (row locks are not: overlapping `FOR SHARE` locks can hold a
//! writer off without end).
//!
//! Two kinds of key, each PostgreSQL's two-integer form:
//!
//! - the instance key, `(INSTANCE_CLASS, 0)`;
//! - a tenant's key, `(TENANT_CLASS, hashtext(tenant_id))`. Two tenants
//!   whose IDs hash alike share a key, which adds waiting and nothing else.
//!
//! An exchange takes the instance key and then its tenant's, both shared
//! ([`lock_authority_read`]). A writer of a tenant's rows takes that
//! tenant's key exclusive, and a writer of an instance row (a resource
//! server, a new tenant) the instance key exclusive
//! ([`lock_authority_write`]); a writer that needed both would take the
//! instance key first. A writer takes its key before the first row lock it
//! takes on a table of the authority.
//!
//! The exchange takes no row lock of its own, but the foreign keys of the
//! rows it inserts lock the rows they name `FOR KEY SHARE`. No cycle of
//! waits goes through these keys as long as a writer holds one key and
//! takes neither `FOR UPDATE` nor `DELETE` on such a row before it.
//!
//! The migration `0021` enforces the writers' side with triggers on every
//! table the exchange reads: any role may write a row only while it holds
//! the row's key exclusive. For the owner (manual statements, migrations)
//! that holds no key, a write takes the instance key. The class numbers are
//! the migration's.

use sqlx::PgConnection;

/// The first integer of the instance key.
const INSTANCE_CLASS: i32 = 0x534B_5949;
/// The first integer of a tenant's key.
const TENANT_CLASS: i32 = 0x534B_5954;

/// What a writer writes, and so which key it takes.
#[derive(Debug, Clone, Copy)]
pub(crate) enum AuthorityScope<'a> {
    /// A row of no tenant: a resource server, or a new tenant.
    Instance,
    /// Rows of the tenant of this ID, its own row included.
    Tenant(&'a str),
}

/// Takes `scope`'s key exclusive until `conn`'s transaction ends, waiting
/// for the exchanges that hold it (the transaction's `lock_timeout` bounds
/// the wait).
pub(crate) async fn lock_authority_write(
    conn: &mut PgConnection,
    scope: AuthorityScope<'_>,
) -> Result<(), sqlx::Error> {
    let statement = match scope {
        AuthorityScope::Instance => {
            sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1, 0)").bind(INSTANCE_CLASS)
        }
        AuthorityScope::Tenant(tenant_id) => {
            sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1, pg_catalog.hashtext($2))")
                .bind(TENANT_CLASS)
                .bind(tenant_id)
        }
    };
    statement.execute(conn).await?;
    Ok(())
}

/// Takes the instance key and then the key of `tenant_id`, both shared,
/// until `conn`'s transaction ends.
pub(super) async fn lock_authority_read(
    conn: &mut PgConnection,
    tenant_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock_shared($1, 0)")
        .bind(INSTANCE_CLASS)
        .execute(&mut *conn)
        .await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock_shared($1, pg_catalog.hashtext($2))")
        .bind(TENANT_CLASS)
        .bind(tenant_id)
        .execute(conn)
        .await?;
    Ok(())
}
