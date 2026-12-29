//! The drift check of the client's copies of the service's operator rules,
//! part (a) of the tasks row "Operator remote operator, credential and role
//! binding reads: a drift check and a real-listener test": the client's
//! read checks (`operator/src/remote/reads.rs`: `MAX_ID_BYTES` 255, the
//! five role names, `is_scope`, `is_revocation`, `PUBLIC_IDENTITY_PREFIX`
//! and its 64 hex digits) against their sources (`service/migrations/
//! 0005_operator.sql` l.101-189, `AdminRole` in
//! `service/src/persistence/registry/model.rs`, `PUBLIC_IDENTITY_PREFIX`
//! and `canonical_public_identity` in `service/src/identity.rs`).
//!
//! **Why here.** The operator crate cannot import the service (its
//! manifest keeps no edge to it), and the read checks are private to
//! `remote::reads`. This package depends on both, as
//! `harness::public_identity_fixture` and `harness::admin_tls` (the
//! operator's `public_identity_of_spki` against the service's derivation)
//! do: the precedent. What is public is compared directly
//! ([`the_client_copies_of_the_role_names_and_the_identity_prefix_are_the_services`]);
//! what is private is compared by its effect, through the built binary
//! against the real listener: each rule's source is read from the migrated
//! test database (`pg_get_constraintdef`, or the store's own refusal of a
//! row), rows on both sides of it are stored (the constraint dropped in the
//! test's own database copy to store a row the column refuses), and the
//! binary must take exactly the rows the store takes: exit 0 for each, and
//! exit 6 (a response not of the route's shape, the proposal's PR 5a: "a
//! body the store cannot hold is exit 6") for each other, while the
//! listener serves every one of them (200). A client copy that differs (a
//! bound, a role, a scope or revocation rule, the prefix or its digits) and
//! a source that moves (a migration's bound or check, a role added to
//! `AdminRole`, which fails to compile here) each fail.
//!
//! These are not scenario tests (no name matches `a\d\d_`): a drift check
//! claims nothing for A22.

use serde_json::Value;
use skyoauth_operator::{identity as client, remote::config::OperatorRole};
use skyoauth_service::{
    admin_http::{OPERATOR_ROLES, OPERATORS},
    identity as service,
    persistence::{PgPool, registry::AdminRole},
};

use super::{
    a22_binary::{Run, UNCHANGED_NEXT},
    a22_binary_operators::{
        Admins, admins, binding_uri, credential, credential_uri, operator, tenant, with_result,
    },
};
use crate::harness::admin_tls::{Fixture, credential_identity, spki};

/// The names of `AdminRole`, in its order. The match is exhaustive, so a
/// variant added to the service's enumeration fails to compile here.
fn service_roles() -> Vec<&'static str> {
    let all = [
        AdminRole::SecurityAdmin,
        AdminRole::TrustAdmin,
        AdminRole::ClientAdmin,
        AdminRole::ProviderAdmin,
        AdminRole::Auditor,
    ];
    for role in all {
        match role {
            AdminRole::SecurityAdmin
            | AdminRole::TrustAdmin
            | AdminRole::ClientAdmin
            | AdminRole::ProviderAdmin
            | AdminRole::Auditor => {}
        }
    }
    all.into_iter().map(AdminRole::as_str).collect()
}

/// The text of the check constraint `name` of `table`, as the migrated
/// database holds it.
async fn definition(pool: &PgPool, table: &str, name: &str) -> String {
    sqlx::query_scalar(
        "SELECT pg_get_constraintdef(c.oid) FROM pg_catalog.pg_constraint c \
         WHERE c.conrelid = $1::regclass AND c.conname = $2 AND c.contype = 'c'",
    )
    .bind(table)
    .bind(name)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|err| panic!("{table}.{name}: {err}"))
}

/// Drops the constraint `name` of `table` from the test's own database.
async fn drop_constraint(pool: &PgPool, table: &str, name: &str) {
    let statement = format!("ALTER TABLE {table} DROP CONSTRAINT {name}");
    sqlx::query(sqlx::AssertSqlSafe(statement))
        .execute(pool)
        .await
        .unwrap();
}

/// Whether `result` is a row taken (`true`) or the store's refusal by the
/// check `name` (`false`); any other error fails.
fn taken<T>(result: Result<T, sqlx::Error>, name: &str) -> bool {
    match result {
        Ok(_) => true,
        Err(sqlx::Error::Database(error)) if error.constraint() == Some(name) => false,
        Err(error) => panic!("not the check {name}: {error}"),
    }
}

/// The exit 6 of `remote COMMAND`: the response is not of the route's
/// shape, nothing on standard output.
fn shape_failure(command: &str) -> Run {
    Run {
        code: 6,
        stdout: String::new(),
        stderr: format!(
            "skyoauth-operator: remote {command}: the request was sent, but its response is \
             not of the route's shape\n{UNCHANGED_NEXT}"
        ),
    }
}

/// `run` is what the client must answer for a row the store takes
/// (`taken`: the read printed, `--json`, as the listener's `body`) or
/// refuses (exit 6).
#[track_caller]
fn agrees(run: &Run, taken: bool, command: &str, body: &str, what: &str) {
    let expected = if taken {
        Run {
            code: 0,
            stdout: with_result(body, "ok"),
            stderr: String::new(),
        }
    } else {
        shape_failure(command)
    };
    assert_eq!(*run, expected, "{what}: the store's answer was {taken}");
}

/// The public copies, compared directly: the client's role names
/// (`OperatorRole::NAMES`, which `remote::reads` checks a binding's `role`
/// against) are `AdminRole`'s, in its order, each parsing to the role of
/// that name; the client's `PUBLIC_IDENTITY_PREFIX` is the service's; and
/// the service's derivation of a key's identity is that prefix and 64
/// lowercase hexadecimal digits, the form the client's read takes, the
/// client's own derivation of the same key giving the same text.
#[test]
fn the_client_copies_of_the_role_names_and_the_identity_prefix_are_the_services() {
    assert_eq!(OperatorRole::NAMES.to_vec(), service_roles());
    for name in OperatorRole::NAMES {
        assert_eq!(name.parse::<AdminRole>().map(AdminRole::as_str), Ok(name));
    }
    assert_eq!(
        client::PUBLIC_IDENTITY_PREFIX,
        service::PUBLIC_IDENTITY_PREFIX
    );
    let fixture = Fixture::load();
    for leaf in ["client_ed25519", "client_p256"] {
        let derived = credential_identity(&fixture, leaf);
        let digits = derived
            .strip_prefix(service::PUBLIC_IDENTITY_PREFIX)
            .unwrap_or_else(|| panic!("{derived}"));
        assert_eq!(digits.len(), 64, "{derived}");
        assert!(
            digits
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
            "{derived}"
        );
        let own = client::public_identity_of_spki(spki(&fixture, leaf).as_ref()).unwrap();
        assert_eq!(own, derived, "{leaf}");
    }
}

/// The six ID bounds of the operator tables (`0005_operator.sql`: the
/// `*_octet_length_check` of an operator's `id`, a credential's `id` and
/// `admin_id`, a binding's `id`, `admin_id` and `tenant_id`) are one number
/// `N` as migrated, and the client's bound is `N`: an operator whose ID is
/// `N` bytes is listed (exit 0, the page as served), and once the store
/// holds one of `N + 1` bytes in `N` characters (its check dropped) the same
/// list is exit 6, though the listener serves it.
#[tokio::test(flavor = "multi_thread")]
async fn the_binary_takes_operator_ids_up_to_the_stores_bound_and_no_longer() {
    let admins = admins().await;
    let pool = &admins.stage.pool;
    let mut bounds = Vec::new();
    for (table, column) in [
        ("admin_identity", "id"),
        ("admin_credential", "id"),
        ("admin_credential", "admin_id"),
        ("admin_role_binding", "id"),
        ("admin_role_binding", "admin_id"),
        ("admin_role_binding", "tenant_id"),
    ] {
        let name = format!("{table}_{column}_octet_length_check");
        let text = definition(pool, table, &name).await;
        let bound: usize = text
            .strip_prefix(&format!("CHECK ((octet_length({column}) <= "))
            .and_then(|rest| rest.strip_suffix("))"))
            .and_then(|number| number.parse().ok())
            .unwrap_or_else(|| panic!("{name}: {text}"));
        bounds.push(bound);
    }
    let bound = bounds[0];
    assert!(bounds.iter().all(|each| *each == bound), "{bounds:?}");

    let longest = format!("adm_{}", "x".repeat(bound - 4));
    operator(&admins.stage, &longest, 1).await;
    let run = list(&admins, ["operators", "list"]);
    let body = admins.raw(OPERATORS).await;
    agrees(&run, true, "operators list", &body, "an ID of N bytes");
    assert!(body.contains(&longest));

    drop_constraint(
        pool,
        "admin_identity",
        "admin_identity_id_octet_length_check",
    )
    .await;
    // N characters in N + 1 bytes: the bound counts bytes, as the column does.
    let over = format!("adm_{}\u{e9}", "y".repeat(bound - 5));
    assert_eq!((over.len(), over.chars().count()), (bound + 1, bound));
    operator(&admins.stage, &over, 2).await;
    let run = list(&admins, ["operators", "list"]);
    let body = admins.raw(OPERATORS).await;
    assert!(body.contains(&over));
    agrees(&run, false, "operators list", &body, "an ID of N + 1 bytes");
    admins.finish().await;
}

/// `FIRST`'s `--json` list of `words`.
fn list(admins: &Admins, words: [&str; 2]) -> Run {
    admins.first.run(&words, &["--json"])
}

/// The role names and the scope rule. The names the store's role check
/// allows (`admin_role_binding_role_check`, as migrated) are `AdminRole`'s
/// and the client's, in that order. Then a binding of each role in each
/// scope (the instance's, `ten_a`'s) is offered to the store, which takes
/// some and refuses the others by `admin_role_binding_scope_check`; with
/// that check dropped the refused ones are stored too, and each binding's
/// `get` through the binary is exit 0 (printed as served) for exactly the
/// ones the store took, exit 6 for the others; the list that holds them is
/// exit 6. Both outcomes occur.
#[tokio::test(flavor = "multi_thread")]
async fn the_binary_takes_the_role_names_and_scopes_the_store_takes_and_no_other() {
    let admins = admins().await;
    let stage = &admins.stage;
    let pool = &stage.pool;
    let text = definition(pool, "admin_role_binding", "admin_role_binding_role_check").await;
    let names: Vec<&str> = text.split('\'').skip(1).step_by(2).collect();
    assert_eq!(names, service_roles(), "{text}");
    assert_eq!(names, OperatorRole::NAMES, "{text}");

    tenant(
        stage,
        "ten_a",
        skyoauth_service::persistence::registry::Status::Enabled,
    )
    .await;
    operator(stage, "adm_scope", 1).await;
    let insert = |id: String, role: &str, tenant: Option<&str>| {
        sqlx::query(
            "INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
             VALUES ($1, 'adm_scope', $2, $3, 'enabled')",
        )
        .bind(id)
        .bind(role.to_owned())
        .bind(tenant.map(str::to_owned))
        .execute(pool)
    };
    let mut rows = Vec::new();
    for role in &names {
        for (scope, tenant) in [("i", None), ("t", Some("ten_a"))] {
            let id = format!("rb_{role}_{scope}");
            let result = insert(id.clone(), role, tenant).await;
            rows.push((
                id,
                *role,
                tenant,
                taken(result, "admin_role_binding_scope_check"),
            ));
        }
    }
    assert!(rows.iter().any(|row| row.3) && rows.iter().any(|row| !row.3));
    drop_constraint(pool, "admin_role_binding", "admin_role_binding_scope_check").await;
    for (id, role, tenant, taken) in &rows {
        if !taken {
            insert(id.clone(), role, *tenant).await.unwrap();
        }
    }
    for (id, role, tenant, taken) in &rows {
        let run = admins
            .first
            .run(&["operator-roles", "get"], &["--binding", id, "--json"]);
        let body = admins.raw(&binding_uri(id)).await;
        agrees(
            &run,
            *taken,
            "operator-roles get",
            &body,
            &format!("{role} on {tenant:?}"),
        );
    }
    let run = list(&admins, ["operator-roles", "list"]);
    let body = admins.raw(OPERATOR_ROLES).await;
    agrees(
        &run,
        false,
        "operator-roles list",
        &body,
        "a page holding them",
    );
    admins.finish().await;
}

/// The revocation rule and the identity's form. A credential in each
/// combination of `status` and `revoked_at` is offered to the store, which
/// refuses an enabled one with a revocation time by
/// `admin_credential_revoked_disabled_check`; with that check dropped it is
/// stored too, and each one's `get` through the binary is exit 0 (printed
/// as served) for exactly the ones the store took. Then credentials whose
/// `public_identity` is the service's derivation of a fixture key, or a
/// near miss of it (its digits upper case, one fewer, one more, another
/// prefix, no prefix), all of which the column takes (it checks the
/// length only): the binary takes the service's form alone.
#[tokio::test(flavor = "multi_thread")]
async fn the_binary_takes_the_credentials_the_store_and_the_service_write_and_no_other() {
    let admins = admins().await;
    let stage = &admins.stage;
    let pool = &stage.pool;
    operator(stage, "adm_cred", 1).await;
    let insert = |id: String, n: u64, status: &str, revoked: bool| {
        sqlx::query(
            "INSERT INTO admin_credential \
             (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status, revoked_at) \
             VALUES ($1, 'adm_cred', $2, 'ed25519', 'deployment/operator-ca', $3, \
             CASE WHEN $4 THEN now() END)",
        )
        .bind(id)
        .bind(super::a22_binary_operators::identity_of(n))
        .bind(status.to_owned())
        .bind(revoked)
        .execute(pool)
    };
    let mut rows = Vec::new();
    for (n, (status, revoked)) in [
        ("enabled", false),
        ("enabled", true),
        ("disabled", false),
        ("disabled", true),
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("crd_{status}_{revoked}");
        let n = u64::try_from(n).unwrap();
        let result = insert(id.clone(), n, status, revoked).await;
        let check = "admin_credential_revoked_disabled_check";
        rows.push((id, n, status, revoked, taken(result, check)));
    }
    assert!(rows.iter().any(|row| row.4) && rows.iter().any(|row| !row.4));
    drop_constraint(
        pool,
        "admin_credential",
        "admin_credential_revoked_disabled_check",
    )
    .await;
    for (id, n, status, revoked, taken) in &rows {
        if !taken {
            insert(id.clone(), *n, status, *revoked).await.unwrap();
        }
    }
    for (id, _, status, revoked, taken) in &rows {
        let run = get_credential(&admins, id);
        let body = admins.raw(&credential_uri("adm_cred", id)).await;
        let what = format!("{status}, revoked {revoked}");
        agrees(&run, *taken, "credentials get", &body, &what);
    }

    let derived = credential_identity(&stage.tls, "client_rsa_ca_ed25519");
    let digits = derived
        .strip_prefix(service::PUBLIC_IDENTITY_PREFIX)
        .unwrap();
    let upper = digits.to_ascii_uppercase();
    assert_ne!(upper, digits, "the digest has a letter");
    let forms = [
        (derived.clone(), true),
        (format!("{}{upper}", service::PUBLIC_IDENTITY_PREFIX), false),
        (derived[..derived.len() - 1].to_owned(), false),
        (format!("{derived}0"), false),
        (format!("spki-sha384:{digits}"), false),
        (digits.to_owned(), false),
    ];
    for (at, (public, takes)) in forms.iter().enumerate() {
        let id = format!("crd_form_{at}");
        credential(stage, &id, "adm_cred", public, "deployment/operator-ca").await;
        let run = get_credential(&admins, &id);
        let body = admins.raw(&credential_uri("adm_cred", &id)).await;
        let stored: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(stored["public_identity"], *public);
        agrees(&run, *takes, "credentials get", &body, public);
    }
    admins.finish().await;
}

/// `FIRST`'s `--json` get of the credential `id` of `adm_cred`.
fn get_credential(admins: &Admins, id: &str) -> Run {
    admins.first.run(
        &["credentials", "get"],
        &["--operator", "adm_cred", "--credential", id, "--json"],
    )
}
