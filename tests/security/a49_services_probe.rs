//! A49, continued from [`super::a49_services`]: the cross-tenant probe of
//! service principals (with their service identities), principal bindings
//! and service grants, on [`super::a49_services`]'s stage. Expected: tenant
//! A's `trust_admin` naming tenant B's object under tenant A gets the
//! answer to an ID that never existed, naming tenant B is the one
//! `Unauthorized`, and nothing is written (tasks §8; T10.2;
//! identity-registry IR-020 to IR-024).
//!
//! **A49 partial, as [`super::a49`] is: registered on A49's planned M1a
//! stage, no evidence for it and no claim.**
//!
//! - **Negative, cross-tenant probe.** The ten update, disable and delete
//!   writes of B's service principal, service identity, binding and grant
//!   rows themselves (not the membership writes: a service identity's
//!   resource servers, a grant's bindings and its resource servers),
//!   by A's `trust_admin` under tenant A, at B's revision 1 and at 2, is the
//!   `NotFound` of an ID that never existed (from a generator of another
//!   seed), the same text throughout and never `StaleRevision`. Naming
//!   tenant B, or a tenant that does not exist, is the one `Unauthorized`,
//!   for B's objects, missing ones and the three creates. Nothing is
//!   written and no ID is generated. A create in A that names B's trust
//!   source, workload principal, service or binding is the very refusal
//!   (`Debug` and `Display`) of one naming an ID that never existed: the
//!   `0004` foreign key of the reference (`principal_binding_trust_source_id_fkey`,
//!   `principal_binding_workload_principal_id_fkey`,
//!   `service_grant_actor_principal_id_fkey`,
//!   `service_grant_target_service_id_fkey`,
//!   `service_grant_binding_binding_id_fkey`), and nothing written. The
//!   same create with A's own service as target is applied as a delegation.
//!   B's own
//!   `trust_admin` applies the same writes at each object's revision, the
//!   control; A's objects are untouched
//!   (`a49_neg_other_tenants_service_binding_or_grant_id_is_not_found_as_a_missing_one`).
//!
//! Not covered: as [`super::a49_services`] says.

use skyoauth_service::{
    admin,
    ids::{IdGenerator, IdKind, test_support::SequentialIds},
    persistence::registry::{
        self, ActivationState, BindingProfile, GrantMode, JsonObject, PrincipalBindingChanges,
        PrincipalPatch, ServiceGrantChanges, ServiceIdentityChanges, Status,
    },
};

use super::a49::{LABEL, SEED, TRUST_A_KEY, TRUST_B_KEY, committed, not_found, refused};
use super::a49_services::{
    Made, OTHER_NAME, SCOPE, Stage, applied, binding_input, foreign_key, policy, snapshot, stage,
    strings,
};

/// The IDs a probe names: a service principal (and its identity), a
/// binding and a grant.
struct Targets {
    service: String,
    binding: String,
    grant: String,
}

impl Targets {
    fn of(m: &Made) -> Self {
        Self {
            service: m.service.principal.row.id.clone(),
            binding: m.binding.row.id.clone(),
            grant: m.grant.row.id.clone(),
        }
    }
}

/// The ten update, disable and delete writes of `targets`' rows (no
/// membership write) under `tenant` at `revision` by `key`, each refused with `expected`; their texts.
async fn probe(
    s: &Stage,
    key: &str,
    (tenant, revision): (&str, i64),
    targets: &Targets,
    expected: &str,
) -> Vec<String> {
    let request = s.f.request(key);
    let pool = &s.f.pool;
    let (service, binding, grant) = (
        targets.service.as_str(),
        targets.binding.as_str(),
        targets.grant.as_str(),
    );
    let patch = PrincipalPatch {
        name: Some("renamed".into()),
        status: None,
    };
    let identity = ServiceIdentityChanges {
        name: "renamed".into(),
        max_scopes: strings(&[SCOPE]),
        max_resource_constraints: JsonObject::new(),
        status: Status::Enabled,
    };
    let binding_changes = PrincipalBindingChanges {
        name: "renamed".into(),
        profile: BindingProfile::GenericProduction,
        claim_match_policy: policy(Some("repo:example/other")),
        status: Status::Enabled,
    };
    let grant_changes = grant_changes("renamed");
    let target = |id| (tenant, id, revision);
    let mut texts = Vec::new();
    let mut check = |what: &str, text: String| {
        assert!(!text.is_empty(), "{what}");
        texts.push(text);
    };
    let r = committed(pool, async |tx| {
        admin::update_principal(tx, &request, tenant, service, revision, &patch).await
    });
    check("principal update", refused(r.await, expected));
    let r = committed(pool, async |tx| {
        admin::disable_principal(tx, &request, tenant, service, revision).await
    });
    check("principal disable", refused(r.await, expected));
    let r = committed(pool, async |tx| {
        admin::update_service_identity(tx, &request, tenant, service, revision, &identity).await
    });
    check("identity update", refused(r.await, expected));
    let r = committed(pool, async |tx| {
        admin::disable_service_identity(tx, &request, tenant, service, revision).await
    });
    check("identity disable", refused(r.await, expected));
    let r = committed(pool, async |tx| {
        admin::update_principal_binding(tx, &request, target(binding), &binding_changes, true).await
    });
    check("binding update", refused(r.await, expected));
    let r = committed(pool, async |tx| {
        admin::disable_principal_binding(tx, &request, tenant, binding, revision).await
    });
    check("binding disable", refused(r.await, expected));
    let r = committed(pool, async |tx| {
        admin::delete_principal_binding(tx, &request, target(binding), true).await
    });
    check("binding delete", refused(r.await, expected));
    let r = committed(pool, async |tx| {
        admin::update_service_grant(tx, &request, target(grant), &grant_changes, true).await
    });
    check("grant update", refused(r.await, expected));
    let r = committed(pool, async |tx| {
        admin::disable_service_grant(tx, &request, tenant, grant, revision).await
    });
    check("grant disable", refused(r.await, expected));
    let r = committed(pool, async |tx| {
        admin::delete_service_grant(tx, &request, target(grant), true).await
    });
    check("grant delete", refused(r.await, expected));
    texts
}

/// The mutable columns of the grants of [`Stage::grant_input`], renamed to
/// `name`.
fn grant_changes(name: &str) -> ServiceGrantChanges {
    ServiceGrantChanges {
        name: name.into(),
        scopes: strings(&[SCOPE]),
        default_scopes: None,
        resource_constraints: JsonObject::new(),
        max_ttl: 300,
        valid_until: None,
        status: Status::Enabled,
        activation_state: ActivationState::NotRequired,
    }
}

#[track_caller]
fn all_equal(texts: &[String]) {
    assert!(texts.windows(2).all(|w| w[0] == w[1]), "{texts:?}");
}

/// Tenant A's `trust_admin` learns nothing about tenant B's service
/// principals, identities, bindings and grants: under A they are
/// `NotFound` as missing IDs are; naming B is the one `Unauthorized`; a
/// create naming one of B's objects is refused as one naming a missing ID.
#[tokio::test]
async fn a49_neg_other_tenants_service_binding_or_grant_id_is_not_found_as_a_missing_one() {
    let s = stage().await;
    let f = &s.f;
    let [a_side, b_side] = &s.sides;
    let a = s.make(a_side, LABEL).await;
    let b = s.make(b_side, LABEL).await;
    // IDs that never existed, from a generator of another seed, and a
    // tenant that does not exist.
    let other = SequentialIds::with_seed(SEED + 1);
    let missing = Targets {
        service: other.new_id(IdKind::ServicePrincipal).unwrap(),
        binding: other.new_id(IdKind::PrincipalBinding).unwrap(),
        grant: other.new_id(IdKind::ServiceGrant).unwrap(),
    };
    let missing_source = other.new_id(IdKind::TrustSource).unwrap();
    let missing_workload = other.new_id(IdKind::WorkloadPrincipal).unwrap();
    let no_tenant = other.new_id(IdKind::Tenant).unwrap();
    for tenant in [f.a(), f.b()] {
        let pool = &f.pool;
        not_found(
            registry::get_service_identity(pool, tenant, &missing.service).await,
            "service",
        );
        not_found(
            registry::get_principal_binding(pool, tenant, &missing.binding).await,
            "binding",
        );
        not_found(
            registry::get_service_grant(pool, tenant, &missing.grant).await,
            "grant",
        );
    }
    not_found(registry::get_tenant(&f.pool, &no_tenant).await, "tenant");
    let theirs = Targets::of(&b);
    let before = snapshot(f).await;
    let given = f.ids.given();

    // Under A's own tenant: B's objects, at their revision 1 and at 2, are
    // the `NotFound` of the missing IDs; never `StaleRevision`.
    let mut texts = Vec::new();
    for targets in [&theirs, &missing] {
        for revision in [1, 2] {
            let at = (f.a(), revision);
            let expected = "Registry(NotFound)";
            texts.extend(probe(&s, TRUST_A_KEY, at, targets, expected).await);
        }
    }
    assert_eq!(texts.len(), 40);
    all_equal(&texts);

    // Naming B, or a tenant that does not exist, is the one `Unauthorized`,
    // for B's objects, missing ones and the three creates.
    let mut texts = Vec::new();
    for tenant in [f.b(), no_tenant.as_str()] {
        for targets in [&theirs, &missing] {
            let at = (tenant, 1);
            texts.extend(probe(&s, TRUST_A_KEY, at, targets, "Unauthorized").await);
        }
        let create = s.service(TRUST_A_KEY, tenant, OTHER_NAME).await;
        texts.push(refused(create, "Unauthorized"));
        let new = binding_input(OTHER_NAME, &b_side.source, &b_side.workload);
        let create = s.binding(TRUST_A_KEY, tenant, &new, true).await;
        texts.push(refused(create, "Unauthorized"));
        let bindings = [theirs.binding.as_str()];
        let new = s.grant_input(OTHER_NAME, &b_side.workload, None, &bindings);
        let create = s.grant(TRUST_A_KEY, tenant, &new, true).await;
        texts.push(refused(create, "Unauthorized"));
    }
    assert_eq!(texts.len(), 46);
    all_equal(&texts);

    // Nothing written, no ID generated.
    assert_eq!(snapshot(f).await, before);
    assert_eq!(f.ids.given(), given);

    // A create in A naming one of B's objects is the refusal of one naming
    // an ID that never existed: the reference's `0004` foreign key.
    let (a_key, a_tenant) = (TRUST_A_KEY, f.a());
    let a_binding = a.binding.row.id.as_str();
    let workload = a_side.workload.as_str();
    let bindings = (
        [
            binding_input(OTHER_NAME, &b_side.source, workload),
            binding_input(OTHER_NAME, &missing_source, workload),
        ],
        [
            binding_input(OTHER_NAME, &a_side.source, &b_side.workload),
            binding_input(OTHER_NAME, &a_side.source, &missing_workload),
        ],
    );
    for (pair, constraint) in [
        (&bindings.0, "principal_binding_trust_source_id_fkey"),
        (&bindings.1, "principal_binding_workload_principal_id_fkey"),
    ] {
        let mut texts = Vec::new();
        for new in pair {
            let create = s.binding(a_key, a_tenant, new, true).await;
            texts.push(refused(create, &foreign_key(constraint)));
        }
        all_equal(&texts);
    }
    let grants = [
        (
            [
                s.grant_input(OTHER_NAME, &b_side.workload, None, &[a_binding]),
                s.grant_input(OTHER_NAME, &missing_workload, None, &[a_binding]),
            ],
            "service_grant_actor_principal_id_fkey",
        ),
        (
            [
                s.grant_input(OTHER_NAME, workload, Some(&theirs.service), &[a_binding]),
                s.grant_input(OTHER_NAME, workload, Some(&missing.service), &[a_binding]),
            ],
            "service_grant_target_service_id_fkey",
        ),
        (
            [
                s.grant_input(OTHER_NAME, workload, None, &[&theirs.binding]),
                s.grant_input(OTHER_NAME, workload, None, &[&missing.binding]),
            ],
            "service_grant_binding_binding_id_fkey",
        ),
    ];
    for (pair, constraint) in &grants {
        let mut texts = Vec::new();
        for new in pair {
            let create = s.grant(a_key, a_tenant, new, true).await;
            texts.push(refused(create, &foreign_key(constraint)));
        }
        all_equal(&texts);
    }
    assert_eq!(snapshot(f).await, before);
    assert_eq!(
        registry::get_service_grant(&f.pool, f.b(), &theirs.grant)
            .await
            .unwrap(),
        b.grant.row
    );
    // The same create with A's own service as its target is applied, as a
    // delegation to it: the target alone was what the two refusals above
    // turned on.
    let mine = a.service.principal.row.id.as_str();
    let new = s.grant_input(OTHER_NAME, workload, Some(mine), &[a_binding]);
    let grant = applied(s.grant(a_key, a_tenant, &new, true).await);
    let read = registry::get_service_grant(&f.pool, a_tenant, &grant.row.id).await;
    let read = read.unwrap();
    assert_eq!(read, grant.row);
    assert_eq!(read.target_service_id.as_deref(), Some(mine));
    assert_eq!(read.mode, GrantMode::Delegation);

    // The control: B's own trust_admin applies the writes A was refused,
    // each at the object's revision.
    let request = f.request(TRUST_B_KEY);
    let (tenant, pool) = (f.b(), &f.pool);
    let patch = PrincipalPatch {
        name: Some("renamed".into()),
        status: None,
    };
    let row = committed(pool, async |tx| {
        admin::update_principal(tx, &request, tenant, &theirs.service, 1, &patch).await
    });
    assert_eq!(row.await.unwrap().row.revision, 2);
    let row = committed(pool, async |tx| {
        admin::disable_principal(tx, &request, tenant, &theirs.service, 2).await
    });
    assert_eq!(row.await.unwrap().row.status, Status::Disabled);
    let identity = ServiceIdentityChanges {
        name: "renamed".into(),
        max_scopes: strings(&[SCOPE]),
        max_resource_constraints: JsonObject::new(),
        status: Status::Enabled,
    };
    let row = committed(pool, async |tx| {
        admin::update_service_identity(tx, &request, tenant, &theirs.service, 1, &identity).await
    });
    assert_eq!(row.await.unwrap().row.name, "renamed");
    let row = committed(pool, async |tx| {
        admin::disable_service_identity(tx, &request, tenant, &theirs.service, 2).await
    });
    assert_eq!(row.await.unwrap().row.row.status, Status::Disabled);
    let changes = PrincipalBindingChanges {
        name: "renamed".into(),
        profile: BindingProfile::GenericProduction,
        claim_match_policy: policy(Some("repo:example/other")),
        status: Status::Enabled,
    };
    let target = |id: &str, revision| (tenant, id.to_owned(), revision);
    let (t, id, r) = target(&theirs.binding, 1);
    let row = committed(pool, async |tx| {
        admin::update_principal_binding(tx, &request, (t, &id, r), &changes, true).await
    });
    assert_eq!(applied(row.await).row.name, "renamed");
    let row = committed(pool, async |tx| {
        admin::disable_principal_binding(tx, &request, tenant, &theirs.binding, 2).await
    });
    assert_eq!(row.await.unwrap().row.status, Status::Disabled);
    let changes = grant_changes("renamed");
    let (t, id, r) = target(&theirs.grant, 1);
    let row = committed(pool, async |tx| {
        admin::update_service_grant(tx, &request, (t, &id, r), &changes, true).await
    });
    assert_eq!(applied(row.await).row.name, "renamed");
    let row = committed(pool, async |tx| {
        admin::disable_service_grant(tx, &request, tenant, &theirs.grant, 2).await
    });
    assert_eq!(row.await.unwrap().row.row.status, Status::Disabled);
    let row = committed(pool, async |tx| {
        admin::delete_service_grant(tx, &request, (tenant, &theirs.grant, 3), true).await
    });
    assert_eq!(applied(row.await).event.object_id, theirs.grant);
    let row = committed(pool, async |tx| {
        admin::delete_principal_binding(tx, &request, (tenant, &theirs.binding, 3), true).await
    });
    assert_eq!(applied(row.await).event.object_id, theirs.binding);
    let read = registry::get_service_grant(&f.pool, f.b(), &theirs.grant).await;
    not_found(read, "B's deleted grant");
    let read = registry::get_principal_binding(&f.pool, f.b(), &theirs.binding).await;
    not_found(read, "B's deleted binding");
    // A's objects are untouched by all of it.
    let service = &a.service.principal.row.id;
    let read = registry::get_principal(&f.pool, f.a(), service).await;
    assert_eq!(read.unwrap(), a.service.principal.row);
    let read = registry::get_service_identity(&f.pool, f.a(), service).await;
    assert_eq!(read.unwrap(), a.service.identity.row);
    let read = registry::get_principal_binding(&f.pool, f.a(), a_binding).await;
    assert_eq!(read.unwrap(), a.binding.row);
    let read = registry::get_service_grant(&f.pool, f.a(), &a.grant.row.id).await;
    assert_eq!(read.unwrap(), a.grant.row);
    s.drop().await;
}
