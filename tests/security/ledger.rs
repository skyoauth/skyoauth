//! No write left behind: the state of a test database that a refusal must
//! leave as it was, shared by the A22 wire and TLS tests
//! (`security::a22_wire`, `security::a22_tls`), the A49 wire and TLS tests
//! (`security::a49_wire`, `security::a49_tls`, and the workload route
//! probes `security::a49_workload_wire`, `security::a49_workload_refs` and
//! `security::a49_workload_instance`), the A48 and A65 tests
//! (`security::a48`, `security::a65`), the A43 tests of the admin writers
//! (`security::a43_admin`), the demo journeys `demo::m1a_1` to
//! `demo::m1a_6` (and `demo::m1a_9`, which reads the audit head only) with
//! their helpers (`demo::helpers`), the A32 tests over the local socket
//! (`security::a32_local`), and the local client round trip
//! (`harness::local_client_round_trip`); a helper module of the `pg` target,
//! not a scenario (no test, no name matching `a\d\d_`).
//!
//! A [`Ledger`] is every table of the test database's schema, by name
//! (byte-wise), with its row count and the MD5 of its rows' text, sorted
//! ([`fingerprint`]), and the last sequence of the intact audit chain
//! ([`audit_head`], through `registry::verify_audit_chain`). Equal ledgers
//! mean that no row was inserted, updated or deleted anywhere and that no
//! audit event was appended. [`assert_unchanged`] compares two of them and
//! panics on any difference. Read-only SQL of this module, as
//! `security::a32`'s `counts` and `security::a48`'s `events`: the registry
//! lists neither every table nor audit events. The digests hold
//! `DEFAULT now()` columns, so they are compared, never shown.

use skyoauth_service::persistence::{
    PgPool,
    registry::{ChainVerdict, verify_audit_chain},
};
use sqlx::AssertSqlSafe;

/// Every table of the schema, by name (byte-wise): its row count and the
/// MD5 of its rows' text, sorted.
pub(crate) type Fingerprint = Vec<(String, i64, String)>;

/// The [`Fingerprint`] of the database `pool` reaches. Fails if it does not
/// see a table the admin and registry writers write, the workload tables of
/// the S10a write routes included.
pub(crate) async fn fingerprint(pool: &PgPool) -> Fingerprint {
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
        "audience_tenant_assignment",
        "audit_event",
        "egress_allowlist_entry",
        "instance_security_policy",
        "principal",
        "principal_binding",
        "recovery_key_history",
        "recovery_state",
        "resource_action",
        "resource_server",
        "resource_server_checker",
        "resource_server_checker_tenant",
        "service_grant",
        "service_grant_binding",
        "service_grant_resource_server",
        "service_identity",
        "service_identity_resource_server",
        "tenant",
        "trust_keyset",
        "trust_keyset_version",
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

/// The last sequence of the intact audit chain. Panics if it is broken.
pub(crate) async fn audit_head(pool: &PgPool) -> i64 {
    let mut connection = pool.acquire().await.unwrap();
    match verify_audit_chain(&mut connection).await.unwrap() {
        ChainVerdict::Intact { last_sequence } => last_sequence,
        broken => panic!("the audit chain is broken: {broken:?}"),
    }
}

/// The state a refusal must leave as it was: every table and the audit
/// chain.
#[derive(PartialEq)]
pub(crate) struct Ledger {
    pub(crate) tables: Fingerprint,
    pub(crate) head: i64,
}

pub(crate) async fn ledger(pool: &PgPool) -> Ledger {
    Ledger {
        tables: fingerprint(pool).await,
        head: audit_head(pool).await,
    }
}

/// Panics, naming `what`, unless every table and the audit chain are found
/// in `after` as `before` left them.
#[track_caller]
pub(crate) fn assert_unchanged(what: &str, before: &Ledger, after: &Ledger) {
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
}

/// The tables whose rows differ between two ledgers, by name.
pub(crate) fn changed_tables(before: &Ledger, after: &Ledger) -> Vec<String> {
    assert_eq!(
        before
            .tables
            .iter()
            .map(|table| &table.0)
            .collect::<Vec<_>>(),
        after
            .tables
            .iter()
            .map(|table| &table.0)
            .collect::<Vec<_>>(),
        "the schema changed"
    );
    before
        .tables
        .iter()
        .zip(&after.tables)
        .filter(|(before, after)| before != after)
        .map(|(before, _)| before.0.clone())
        .collect()
}
