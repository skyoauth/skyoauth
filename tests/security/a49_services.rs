//! A49, continued from [`super::a49`]: the generated IDs of service
//! principals (with their service identities), principal bindings and
//! service grants. Expected, as for the workload principals there: distinct
//! generated IDs for identical labels in two tenants, each object found only
//! under its own tenant and ID, tenant-local name uniqueness, no
//! cross-tenant probe, and no ID consumed by a refused create (tasks §8;
//! T10.2; identity-registry IR-020 to IR-024, section 5.1).
//!
//! **Evidence for A49's `implemented` M1a stage, as [`super::a49`] is.**
//! The writes are the audited
//! ones of `skyoauth_service::admin` (`create_service_principal`, which
//! gives the principal and its service identity one generated ID of kind
//! `ServicePrincipal`, tasks section 3 "Ownership";
//! `create_principal_binding` and `create_service_grant`, each with
//! `acknowledge_widening`; and their update, disable and delete writes),
//! taking every ID from [`super::a49`]'s [`LoggedIds`] (seed [`SEED`]), on
//! its [`fixture`]. The bootstrapped policy has `widening_second_approver`
//! off, so an acknowledged binding or grant create applies at once (D3).
//! [`stage`] adds, through the audited writes, a resource server assigned
//! to both tenants and a workload principal named [`LABEL`] in each; and,
//! through `registry::test_support` (the setup the scenarios crate may use,
//! IDs from the same generator), a trust source in each, its destination
//! allowed by `super::egress_fixture`.
//!
//! - **Positive, identical labels.** A service principal, a binding and a
//!   grant named [`LABEL`] in each tenant: the service principal and its
//!   service identity share one ID the generator gave for
//!   `ServicePrincipal` (the generator gave no other for the pair), each
//!   binding and grant has an ID the generator gave for its kind, every
//!   audit event names its row, and no ID repeats across the tenants or
//!   kinds or equals a label. Each object reads back under its own tenant
//!   and ID only (`NotFound` under the other tenant, and for the label, a
//!   case variant or a padded copy of the ID). The workload and the service
//!   principal named [`LABEL`] coexist in each tenant (IR-021: unique per
//!   kind). A second service principal, binding or grant named [`LABEL`] in
//!   either tenant is `AlreadyExists` naming
//!   `principal_tenant_id_kind_name_key`, `principal_binding_tenant_id_name_key`
//!   or `service_grant_tenant_id_name_key` (`0004`'s `UNIQUE (tenant_id,
//!   name)`) and writes nothing; another name is the control
//!   (`a49_pos_identical_service_binding_and_grant_labels_in_two_tenants_get_distinct_generated_ids`).
//! - **Negative, cross-tenant probe.** In [`super::a49_services_probe`],
//!   on this module's stage.
//! - **Negative, refused creates.** A create refused before an ID is
//!   generated (the doc of each write names the order): `Unauthorized` for
//!   an instance `security_admin`, the other tenant's `trust_admin` and an
//!   unknown key; `WideningNotAcknowledged`; a grant's empty binding set
//!   (`Guard`); a binding without its profile's required `sub`, or with it
//!   empty (`RequiredPredicate`); and `TenantDisabled` once the tenant is
//!   disabled. The generator's record is unchanged, nothing is written, and
//!   the next creates get the IDs a twin generator gives next
//!   (`a49_neg_a_refused_service_binding_or_grant_create_consumes_no_id`).
//!
//! # Not covered / tracked
//!
//! - Export and reapply (T10.5, T14.8) and the exchange naming objects
//!   instead of IDs (A49's M2 stage), as [`super::a49`] says: not built.
//! - A refused create that reaches the insert (a duplicate name, a foreign
//!   key) uses up the ID it generated (`skyoauth_service::admin`, "Errors
//!   and rollback"); no test asserts either way about that, as in
//!   [`super::a49`].
//! - The pending path of a binding or grant create (the gate on) generates
//!   the row's ID at the request; its IDs are not checked here.
//! - Trust-source IDs: the sources here are set up through the bare writer;
//!   the audited trust-source writes are A22's and A54's.
//! - The request layer: these are typed errors of the library writes, not
//!   wire responses; the routes that serve these writes are probed across
//!   tenants over the wire in [`super::a49_workload_wire`] and
//!   [`super::a49_workload_refs`].

use std::{
    collections::{BTreeMap, HashSet},
    fmt::Debug,
};

use skyoauth_service::{
    admin::{
        self, AdminWriteError, AssignmentCreate, Audited, BindingCreate, GrantCreate,
        ResourceServerCreate, ServiceCreate, ServiceCreated,
    },
    ids::{IdGenerator, IdKind, test_support::SequentialIds},
    operation::Gated,
    persistence::registry::{
        self, ActivationState, AssertionProfile, BindingProfile, GrantMode, JsonObject,
        MAX_PAGE_SIZE, NewTrustSource, Page, PrincipalBinding, PrincipalKind, Profile, ReplayMode,
        ServiceGrant, Status, TrustSourceKind,
    },
};

use super::a49::{
    self, Fixture, LABEL, SEC_KEY, SEED, TRUST_A_KEY, TRUST_B_KEY, UNKNOWN_KEY, committed, fixture,
    not_found, refused,
};
use super::egress_fixture::Egress;
use super::logged_ids::LoggedIds;

/// The audience of the one resource server, assigned to both tenants.
const AUDIENCE: &str = "https://api.a49-services.example";
/// The one scope of the server, the assignments, the services and grants.
pub(super) const SCOPE: &str = "projects:read";
/// The issuer of each tenant's trust source.
const ISSUER: &str = "https://token.actions.githubusercontent.com";
/// Another name, for the controls.
pub(super) const OTHER_NAME: &str = "deploy-bot-2";

pub(super) fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

/// A binding policy of `generic_production`, whose one required predicate
/// is `sub` (`0008`), with `sub` set to `value` or absent.
pub(super) fn policy(sub: Option<&str>) -> BTreeMap<String, String> {
    sub.map(|value| ("sub".to_owned(), value.to_owned()))
        .into_iter()
        .collect()
}

/// The `generic_production` binding `name` of `workload` on `source`.
pub(super) fn binding_input(name: &str, source: &str, workload: &str) -> BindingCreate {
    BindingCreate {
        name: name.into(),
        trust_source_id: source.into(),
        profile: BindingProfile::GenericProduction,
        claim_match_policy: policy(Some("repo:example/ci:ref:refs/heads/main")),
        workload_principal_id: workload.into(),
        status: Status::Enabled,
    }
}

/// The expected `Debug` of a refusal by the `0004` constraint `constraint`.
pub(super) fn foreign_key(constraint: &str) -> String {
    format!("Registry(Invariant {{ kind: ForeignKey, constraint: Some({constraint:?}) }})")
}

/// The expected `Debug` of a same-tenant duplicate by `constraint`.
fn duplicate(constraint: &str) -> String {
    format!("Registry(AlreadyExists {{ constraint: {constraint:?} }})")
}

#[track_caller]
pub(super) fn applied<T: Debug>(result: Result<Gated<T>, AdminWriteError>) -> T {
    match result {
        Ok(Gated::Applied(row)) => row,
        other => panic!("expected an applied write, got {other:?}"),
    }
}

/// One tenant of the stage: its ID, its `trust_admin`'s key, its workload
/// principal named [`LABEL`] and its trust source.
pub(super) struct Side {
    pub(super) tenant: String,
    pub(super) key: &'static str,
    pub(super) workload: String,
    pub(super) source: String,
}

/// The objects one tenant's creates wrote.
pub(super) struct Made {
    pub(super) service: ServiceCreated,
    pub(super) binding: Audited<PrincipalBinding>,
    pub(super) grant: Audited<ServiceGrant>,
}

/// [`super::a49`]'s fixture with a resource server assigned to both
/// tenants, and in each tenant a workload principal and a trust source.
pub(super) struct Stage {
    pub(super) f: Fixture,
    pub(super) server: String,
    pub(super) sides: [Side; 2],
}

pub(super) async fn stage() -> Stage {
    let f = fixture().await;
    let sec = f.request(SEC_KEY);
    let server = committed(&f.pool, async |tx| {
        let new = ResourceServerCreate {
            audience: AUDIENCE.into(),
            name: "A49 services API".into(),
            allowed_profiles: vec![Profile::Wif],
            scopes: strings(&[SCOPE]),
            constraint_versions: vec![serde_json::json!({"version": 1, "dimensions": {}})],
            status: Status::Enabled,
        };
        admin::create_resource_server(tx, &sec, &new).await
    })
    .await
    .unwrap()
    .row
    .id;
    let egress = Egress::adopt(SEC_KEY);
    let mut sides = Vec::new();
    for (key, tenant) in [(TRUST_A_KEY, f.a()), (TRUST_B_KEY, f.b())] {
        let new = AssignmentCreate {
            resource_server_id: server.clone(),
            tenant_id: tenant.into(),
            allowed_profiles: vec![Profile::Wif],
            allowed_scopes: strings(&[SCOPE]),
            constraint_versions: vec![serde_json::json!(1)],
            status: Status::Enabled,
        };
        committed(&f.pool, async |tx| {
            admin::create_audience_tenant_assignment(tx, &sec, &new).await
        })
        .await
        .unwrap();
        let workload = f.create_principal(key, tenant, LABEL).await.unwrap().row.id;
        let source = NewTrustSource {
            id: f.ids.new_id(IdKind::TrustSource).unwrap(),
            tenant_id: tenant.into(),
            name: LABEL.into(),
            kind: TrustSourceKind::OidcDiscovery,
            exact_issuer: ISSUER.into(),
            discovery_url: Some(format!("{ISSUER}/.well-known/openid-configuration")),
            jwks_keyset_id: None,
            cluster_id: None,
            token_review_endpoint: None,
            ca_bundle_ref: None,
            ca_fingerprint: None,
            reviewer_credential_ref: None,
            review_timeout_ms: None,
            audiences: strings(&["https://skyoauth.example"]),
            algorithms: Some(strings(&["RS256"])),
            proof_bounds: JsonObject::new(),
            assertion_profile: AssertionProfile::ReusableJwt,
            stale_revocation_acknowledged: None,
            replay_mode: ReplayMode::Reusable,
            status: Status::Enabled,
        };
        egress.allow_destinations(&f.pool, &source).await;
        registry::test_support::create_trust_source(&f.pool, &source)
            .await
            .unwrap();
        sides.push(Side {
            tenant: tenant.into(),
            key,
            workload,
            source: source.id,
        });
    }
    let [a, b]: [Side; 2] = sides.try_into().ok().unwrap();
    Stage {
        f,
        server,
        sides: [a, b],
    }
}

impl Stage {
    /// The service principal `name` of `tenant` on the stage's server, by
    /// `key`.
    pub(super) async fn service(
        &self,
        key: &str,
        tenant: &str,
        name: &str,
    ) -> Result<ServiceCreated, AdminWriteError> {
        let request = self.f.request(key);
        let new = ServiceCreate {
            name: name.into(),
            max_scopes: strings(&[SCOPE]),
            max_resource_constraints: JsonObject::new(),
            resource_server_ids: vec![self.server.clone()],
            status: Status::Enabled,
        };
        committed(&self.f.pool, async |tx| {
            admin::create_service_principal(tx, &request, tenant, &new).await
        })
        .await
    }

    pub(super) async fn binding(
        &self,
        key: &str,
        tenant: &str,
        new: &BindingCreate,
        acknowledged: bool,
    ) -> Result<Gated<Audited<PrincipalBinding>>, AdminWriteError> {
        let request = self.f.request(key);
        committed(&self.f.pool, async |tx| {
            admin::create_principal_binding(tx, &request, tenant, new, acknowledged).await
        })
        .await
    }

    pub(super) async fn grant(
        &self,
        key: &str,
        tenant: &str,
        new: &GrantCreate,
        acknowledged: bool,
    ) -> Result<Gated<Audited<ServiceGrant>>, AdminWriteError> {
        let request = self.f.request(key);
        committed(&self.f.pool, async |tx| {
            admin::create_service_grant(tx, &request, tenant, new, acknowledged).await
        })
        .await
    }

    /// The grant `name` of `actor` with `bindings` on the stage's server: a
    /// delegation to `target`, or direct without one.
    pub(super) fn grant_input(
        &self,
        name: &str,
        actor: &str,
        target: Option<&str>,
        bindings: &[&str],
    ) -> GrantCreate {
        GrantCreate {
            name: name.into(),
            actor_principal_id: actor.into(),
            target_service_id: target.map(str::to_owned),
            mode: match target {
                Some(_) => GrantMode::Delegation,
                None => GrantMode::Direct,
            },
            scopes: strings(&[SCOPE]),
            default_scopes: None,
            resource_constraints: JsonObject::new(),
            max_ttl: 300,
            valid_until: None,
            status: Status::Enabled,
            activation_state: ActivationState::NotRequired,
            allowed_binding_ids: strings(bindings),
            resource_server_ids: vec![self.server.clone()],
        }
    }

    /// A service principal, a binding and a grant named `name` in `side`'s
    /// tenant, by its `trust_admin`, each applied.
    pub(super) async fn make(&self, side: &Side, name: &str) -> Made {
        let (key, tenant) = (side.key, side.tenant.as_str());
        let service = self.service(key, tenant, name).await.unwrap();
        let new = binding_input(name, &side.source, &side.workload);
        let binding = applied(self.binding(key, tenant, &new, true).await);
        let new = self.grant_input(name, &side.workload, None, &[&binding.row.id]);
        let grant = applied(self.grant(key, tenant, &new, true).await);
        Made {
            service,
            binding,
            grant,
        }
    }

    pub(super) async fn drop(self) {
        self.f.drop().await;
    }
}

/// [`super::a49`]'s snapshot, with each tenant's service identities,
/// bindings, grants and trust sources.
pub(super) async fn snapshot(f: &Fixture) -> Vec<String> {
    let all = || Page::first(MAX_PAGE_SIZE);
    let pool = &f.pool;
    let mut rows = a49::snapshot(pool).await;
    for tenant in [f.a(), f.b()] {
        let identities = registry::list_service_identities(pool, tenant, all()).await;
        rows.push(format!("{:?}", identities.unwrap()));
        let bindings = registry::list_principal_bindings(pool, tenant, all()).await;
        rows.push(format!("{:?}", bindings.unwrap()));
        let grants = registry::list_service_grants(pool, tenant, all()).await;
        rows.push(format!("{:?}", grants.unwrap()));
        let sources = registry::list_trust_sources(pool, tenant, all()).await;
        rows.push(format!("{:?}", sources.unwrap()));
    }
    rows
}

/// A generator with [`SEED`] advanced past every ID `ids` gave of the
/// kinds the creates here take, so its next IDs are the ones `ids` gives
/// next (`SequentialIds` counts each kind on its own).
fn twin(ids: &LoggedIds) -> SequentialIds {
    let twin = SequentialIds::with_seed(SEED);
    for kind in [
        IdKind::ServicePrincipal,
        IdKind::PrincipalBinding,
        IdKind::ServiceGrant,
        IdKind::AuditEvent,
    ] {
        for _ in 0..ids.count(kind) {
            twin.new_id(kind).unwrap();
        }
    }
    twin
}

/// The same label in two tenants: distinct generated IDs for each kind,
/// each found only under its own tenant and ID; a same-tenant duplicate is
/// refused and writes nothing.
#[tokio::test]
async fn a49_pos_identical_service_binding_and_grant_labels_in_two_tenants_get_distinct_generated_ids()
 {
    let s = stage().await;
    let f = &s.f;
    let mut made = Vec::new();
    for side in &s.sides {
        let m = s.make(side, LABEL).await;
        let (principal, identity) = (&m.service.principal, &m.service.identity);
        // One ID for the service principal and its identity, the
        // generator's.
        assert_eq!(identity.row.id, principal.row.id);
        assert!(f.ids.gave(IdKind::ServicePrincipal, &principal.row.id));
        assert_eq!(principal.row.kind, PrincipalKind::Service);
        assert!(f.ids.gave(IdKind::PrincipalBinding, &m.binding.row.id));
        assert!(f.ids.gave(IdKind::ServiceGrant, &m.grant.row.id));
        assert_eq!(
            m.grant.row.allowed_binding_ids,
            std::slice::from_ref(&m.binding.row.id)
        );
        assert_eq!(m.grant.row.actor_principal_id, side.workload);
        let rows = [
            (&principal.row.id, &principal.event),
            (&identity.row.id, &identity.event),
            (&m.binding.row.id, &m.binding.event),
            (&m.grant.row.id, &m.grant.event),
        ];
        for (id, event) in rows {
            assert_eq!(event.object_id, *id);
            assert_eq!(event.tenant_id.as_deref(), Some(side.tenant.as_str()));
            assert!(f.ids.gave(IdKind::AuditEvent, &event.id), "{event:?}");
        }
        for (name, tenant) in [
            (&principal.row.name, &principal.row.tenant_id),
            (&identity.row.name, &identity.row.tenant_id),
            (&m.binding.row.name, &m.binding.row.tenant_id),
            (&m.grant.row.name, &m.grant.row.tenant_id),
        ] {
            assert_eq!((name.as_str(), tenant), (LABEL, &side.tenant));
        }
        made.push(m);
    }
    // The generator gave one service-principal ID per pair, and no other
    // ID of the three kinds.
    for kind in [
        IdKind::ServicePrincipal,
        IdKind::PrincipalBinding,
        IdKind::ServiceGrant,
    ] {
        assert_eq!(f.ids.count(kind), 2, "{kind:?}");
    }
    // No ID repeats across the tenants and kinds, none equals or contains a
    // label, none equals a tenant ID.
    let mut ids: Vec<&str> = Vec::new();
    for (side, m) in s.sides.iter().zip(&made) {
        ids.extend([
            side.workload.as_str(),
            side.source.as_str(),
            &m.service.principal.row.id,
            &m.binding.row.id,
            &m.grant.row.id,
        ]);
    }
    assert_eq!(ids.iter().collect::<HashSet<_>>().len(), ids.len());
    for id in &ids {
        for label in [LABEL, "Tenant A", "Tenant B"] {
            assert!(!id.contains(label), "{id} contains {label}");
        }
        assert!(*id != f.a() && *id != f.b(), "{id}");
    }

    // Each object is found under its own tenant and ID, and nowhere else.
    let pool = &f.pool;
    for (own, other, m) in [(f.a(), f.b(), &made[0]), (f.b(), f.a(), &made[1])] {
        let service = &m.service.principal.row.id;
        let read = registry::get_principal(pool, own, service).await;
        assert_eq!(read.unwrap(), m.service.principal.row);
        let read = registry::get_service_identity(pool, own, service).await;
        assert_eq!(read.unwrap(), m.service.identity.row);
        let read = registry::get_principal_binding(pool, own, &m.binding.row.id).await;
        assert_eq!(read.unwrap(), m.binding.row);
        let read = registry::get_service_grant(pool, own, &m.grant.row.id).await;
        assert_eq!(read.unwrap(), m.grant.row);
        for (tenant, id) in [(other, service), (own, &LABEL.to_owned())]
            .into_iter()
            .chain(
                [
                    service.to_ascii_uppercase(),
                    format!("{service} "),
                    format!(" {service}"),
                ]
                .iter()
                .map(|variant| (own, variant)),
            )
        {
            not_found(registry::get_principal(pool, tenant, id).await, id);
            not_found(registry::get_service_identity(pool, tenant, id).await, id);
        }
        for id in [&m.binding.row.id, &m.grant.row.id] {
            let variants = [
                id.to_ascii_uppercase(),
                format!("{id} "),
                format!(" {id}"),
                LABEL.to_owned(),
            ];
            assert_ne!(variants[0], *id);
            for (tenant, id) in [(other, id)]
                .into_iter()
                .chain(variants.iter().map(|variant| (own, variant)))
            {
                not_found(registry::get_principal_binding(pool, tenant, id).await, id);
                not_found(registry::get_service_grant(pool, tenant, id).await, id);
            }
        }
        // The workload and the service principal named LABEL coexist
        // (IR-021: unique per kind), and nothing else is a principal here.
        let principals = registry::list_principals(pool, own, Page::first(MAX_PAGE_SIZE));
        let mut kinds: Vec<(String, PrincipalKind)> = principals
            .await
            .unwrap()
            .into_iter()
            .map(|p| (p.name, p.kind))
            .collect();
        kinds.sort_by_key(|(_, kind)| *kind == PrincipalKind::Service);
        assert_eq!(
            kinds,
            [
                (LABEL.to_owned(), PrincipalKind::Workload),
                (LABEL.to_owned(), PrincipalKind::Service)
            ]
        );
    }

    // A second service principal, binding or grant named LABEL in either
    // tenant is refused and writes nothing.
    let before = snapshot(f).await;
    for (side, m) in s.sides.iter().zip(&made) {
        let (key, tenant) = (side.key, side.tenant.as_str());
        let expected = duplicate("principal_tenant_id_kind_name_key");
        refused(s.service(key, tenant, LABEL).await, &expected);
        let new = binding_input(LABEL, &side.source, &side.workload);
        let expected = duplicate("principal_binding_tenant_id_name_key");
        refused(s.binding(key, tenant, &new, true).await, &expected);
        let new = s.grant_input(LABEL, &side.workload, None, &[&m.binding.row.id]);
        let expected = duplicate("service_grant_tenant_id_name_key");
        refused(s.grant(key, tenant, &new, true).await, &expected);
    }
    assert_eq!(snapshot(f).await, before);

    // The control: another name in each tenant is created, with new IDs.
    let mut seen: HashSet<String> = ids.iter().map(|id| id.to_string()).collect();
    for side in &s.sides {
        let m = s.make(side, OTHER_NAME).await;
        let id = &m.service.principal.row.id;
        assert!(f.ids.gave(IdKind::ServicePrincipal, id));
        assert_eq!(m.service.identity.row.id, *id);
        assert!(f.ids.gave(IdKind::PrincipalBinding, &m.binding.row.id));
        assert!(f.ids.gave(IdKind::ServiceGrant, &m.grant.row.id));
        for id in [id, &m.binding.row.id, &m.grant.row.id] {
            assert!(seen.insert(id.clone()), "{id} repeats");
        }
    }
    s.drop().await;
}

/// A service principal, binding or grant create refused before an ID is
/// generated consumes none: the next creates get the IDs a twin generator
/// gives next.
#[tokio::test]
async fn a49_neg_a_refused_service_binding_or_grant_create_consumes_no_id() {
    let s = stage().await;
    let f = &s.f;
    let [a, b] = &s.sides;
    let tenant = a.tenant.as_str();
    // The grant's binding is never read before these refusals: an ID that
    // never existed.
    let no_binding = SequentialIds::with_seed(SEED + 1)
        .new_id(IdKind::PrincipalBinding)
        .unwrap();
    let binding = binding_input(LABEL, &a.source, &a.workload);
    let grant = s.grant_input(LABEL, &a.workload, None, &[&no_binding]);
    let before = snapshot(f).await;
    let given = f.ids.given();

    // An instance security_admin, the other tenant's trust_admin and an
    // unknown key.
    for key in [SEC_KEY, TRUST_B_KEY, UNKNOWN_KEY] {
        refused(s.service(key, tenant, LABEL).await, "Unauthorized");
        refused(s.binding(key, tenant, &binding, true).await, "Unauthorized");
        refused(s.grant(key, tenant, &grant, true).await, "Unauthorized");
    }
    // Not acknowledged as widening.
    let refusal = "WideningNotAcknowledged";
    refused(
        s.binding(TRUST_A_KEY, tenant, &binding, false).await,
        refusal,
    );
    refused(s.grant(TRUST_A_KEY, tenant, &grant, false).await, refusal);
    // An empty binding set.
    let empty = s.grant_input(LABEL, &a.workload, None, &[]);
    let refusal = "Registry(Guard)";
    refused(s.grant(TRUST_A_KEY, tenant, &empty, true).await, refusal);
    // The profile's required `sub` missing, or empty.
    for (sub, problem) in [(None, "Missing"), (Some(""), "Empty")] {
        let new = BindingCreate {
            claim_match_policy: policy(sub),
            ..binding.clone()
        };
        let refusal =
            format!("Registry(RequiredPredicate {{ claim: \"sub\", problem: {problem} }})");
        refused(s.binding(TRUST_A_KEY, tenant, &new, true).await, &refusal);
    }
    assert_eq!(f.ids.given(), given);
    assert_eq!(snapshot(f).await, before);

    // The next creates get the IDs a twin generator, advanced past the IDs
    // given so far, gives next.
    let next = twin(&f.ids);
    let m = s.make(a, LABEL).await;
    let (principal, identity) = (&m.service.principal, &m.service.identity);
    let id = next.new_id(IdKind::ServicePrincipal).unwrap();
    assert_eq!((&principal.row.id, &identity.row.id), (&id, &id));
    assert_eq!(principal.event.id, next.new_id(IdKind::AuditEvent).unwrap());
    assert_eq!(identity.event.id, next.new_id(IdKind::AuditEvent).unwrap());
    let id = next.new_id(IdKind::PrincipalBinding).unwrap();
    assert_eq!(m.binding.row.id, id);
    assert_eq!(m.binding.event.id, next.new_id(IdKind::AuditEvent).unwrap());
    assert_eq!(m.grant.row.id, next.new_id(IdKind::ServiceGrant).unwrap());
    assert_eq!(m.grant.event.id, next.new_id(IdKind::AuditEvent).unwrap());

    // Tenant A disabled: each create is `TenantDisabled`, and generates no
    // ID either.
    let sec = f.request(SEC_KEY);
    let revision = f.ten_a.row.revision;
    let disabled = committed(&f.pool, async |tx| {
        admin::disable_tenant(tx, &sec, tenant, revision).await
    });
    assert_eq!(disabled.await.unwrap().row.status, Status::Disabled);
    let before = snapshot(f).await;
    let given = f.ids.given();
    let binding = binding_input(OTHER_NAME, &a.source, &a.workload);
    let grant = s.grant_input(OTHER_NAME, &a.workload, None, &[&m.binding.row.id]);
    let refusal = "TenantDisabled";
    refused(s.service(TRUST_A_KEY, tenant, OTHER_NAME).await, refusal);
    refused(
        s.binding(TRUST_A_KEY, tenant, &binding, true).await,
        refusal,
    );
    refused(s.grant(TRUST_A_KEY, tenant, &grant, true).await, refusal);
    assert_eq!(f.ids.given(), given);
    assert_eq!(snapshot(f).await, before);

    // The control: tenant B, enabled, creates with the twin's next IDs.
    let next = twin(&f.ids);
    let m = s.make(b, LABEL).await;
    let id = next.new_id(IdKind::ServicePrincipal).unwrap();
    assert_eq!(m.service.principal.row.id, id);
    assert_eq!(m.service.identity.row.id, id);
    assert_eq!(
        m.binding.row.id,
        next.new_id(IdKind::PrincipalBinding).unwrap()
    );
    assert_eq!(m.grant.row.id, next.new_id(IdKind::ServiceGrant).unwrap());
    s.drop().await;
}
