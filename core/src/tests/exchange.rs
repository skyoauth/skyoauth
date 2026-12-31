//! `decide_exchange`: an exchange that passes, and one broken at a time, in
//! the order of the refusals; and the GitHub source rule.

use crate::approval::{ActivationState, GrantMode, Status};
use crate::binding::{Binding, Claim, is_github_issuer};
use crate::exchange::{
    AssertionProfile, AssignmentRow, Authority, BindingProfile, BindingRow, Candidate, Decision,
    ExchangeRequest, GrantRefusal, GrantRow, KeyVersion, KeyVersionRow, KeysetRow, PrincipalRow,
    PrincipalType, Proof, Refusal, ReplayFacts, ReplayMode, ResourceServerRow, ReviewResult,
    SchemaDimension, ServiceRow, SourceRow, SourceType, TenantRow, VerifiedEvidence, VerifiedToken,
    decide_exchange,
};
use crate::issuance::{Dimension, ExchangeMode};
use crate::opaque::{Microseconds, Opaque, Revision, Seconds};
use crate::scope::ScopeRequest;

const GITHUB: &str = "https://token.actions.githubusercontent.com";

pub(super) fn text<Kind>(text: &str) -> Opaque<Kind> {
    Opaque::new(text.as_bytes().to_vec())
}

pub(super) fn texts<Kind>(texts: &[&str]) -> Vec<Opaque<Kind>> {
    texts.iter().map(|item| text(item)).collect()
}

fn claim(name: &str, value: &str) -> Claim {
    Claim {
        name: text(name),
        value: text(value),
    }
}

pub(super) fn dimension(name: &str, values: &[&str]) -> Dimension {
    Dimension {
        name: text(name),
        values: texts(values),
    }
}

pub(super) fn binding_row(id: &str, policy: Vec<Claim>, revision: i64) -> BindingRow {
    BindingRow {
        binding: Binding {
            id: text(id),
            policy,
            revision: Revision(revision),
        },
        // Fits a GitHub source and a generic one.
        profile: BindingProfile::GithubProduction,
        tenant: text("ten_1"),
        source: text("src_1"),
        workload: text("wl_1"),
        status: Status::Enabled,
    }
}

/// Makes the case's source one of Kubernetes service accounts, its bindings
/// with it.
pub(super) fn kubernetes_profiles(case: &mut Case) {
    for row in &mut case.authority.bindings {
        row.profile = BindingProfile::KubernetesProduction;
    }
}

/// The inputs of one decision.
pub(super) struct Case {
    pub(super) request: ExchangeRequest,
    pub(super) evidence: VerifiedEvidence,
    pub(super) authority: Authority,
    pub(super) now: Microseconds,
    pub(super) output_jti: Opaque<crate::opaque::JtiKind>,
    pub(super) replay: ReplayFacts,
}

impl Case {
    fn decide(self) -> Decision {
        decide_exchange(
            &self.request,
            &self.evidence,
            &self.authority,
            self.now,
            self.output_jti,
            &self.replay,
        )
    }
}

/// A direct exchange that holds every rule, at a reusable OIDC source.
pub(super) fn direct() -> Case {
    Case {
        request: ExchangeRequest {
            mode: ExchangeMode::Direct,
            source: text("src_1"),
            grant: text("grant_1"),
            audience: text("api://backend"),
            scope: ScopeRequest::Omitted,
        },
        evidence: VerifiedEvidence {
            source: text("src_1"),
            tenant: text("ten_1"),
            source_revision: Revision(2),
            claims: vec![claim("sub", "repo:x"), claim("ref", "main")],
            proof: Proof::Token(VerifiedToken {
                exp: Seconds(2_000),
                jti: Some(text("tok_1")),
                key_version: None,
            }),
        },
        authority: Authority {
            tenant: Some(TenantRow {
                id: text("ten_1"),
                status: Status::Enabled,
                revision: Revision(1),
            }),
            source: Some(SourceRow {
                id: text("src_1"),
                tenant: text("ten_1"),
                kind: SourceType::OidcDiscovery,
                exact_issuer: text("https://issuer.example"),
                assertion_profile: AssertionProfile::ReusableJwt,
                replay_mode: ReplayMode::Reusable,
                status: Status::Enabled,
                revision: Revision(2),
            }),
            grant: Some(GrantRow {
                id: text("grant_1"),
                tenant: text("ten_1"),
                actor: text("wl_1"),
                target_service: None,
                mode: GrantMode::Direct,
                scopes: texts(&["read", "write"]),
                default_scopes: Some(texts(&["read"])),
                resource_constraints: vec![dimension("projects", &["a", "b"])],
                max_ttl: 300,
                valid_until: None,
                status: Status::Enabled,
                activation_state: ActivationState::NotRequired,
                allowed_binding_ids: texts(&["bind_2", "bind_1"]),
                resource_server_ids: texts(&["rs_1"]),
                revision: Revision(3),
            }),
            actor: Some(PrincipalRow {
                id: text("wl_1"),
                tenant: text("ten_1"),
                kind: PrincipalType::Workload,
                status: Status::Enabled,
                revision: Revision(4),
            }),
            service: None,
            service_principal: None,
            bindings: vec![
                binding_row("bind_2", vec![claim("sub", "repo:x")], 7),
                binding_row(
                    "bind_1",
                    vec![claim("ref", "main"), claim("sub", "repo:x")],
                    8,
                ),
            ],
            resource_server: Some(ResourceServerRow {
                id: text("rs_1"),
                audience: text("api://backend"),
                allows_wif: true,
                scopes: texts(&["admin", "read", "write"]),
                schema: Some(vec![
                    SchemaDimension {
                        name: text("projects"),
                        required: true,
                    },
                    SchemaDimension {
                        name: text("region"),
                        required: false,
                    },
                ]),
                status: Status::Enabled,
                revision: Revision(5),
            }),
            assignment: Some(AssignmentRow {
                id: text("asg_1"),
                resource_server: text("rs_1"),
                tenant: text("ten_1"),
                allows_wif: true,
                allowed_scopes: texts(&["read", "write"]),
                admits_version_1: true,
                status: Status::Enabled,
                revision: Revision(6),
            }),
            keyset: None,
            key_version: None,
        },
        now: Microseconds(1_000_500_000),
        output_jti: text("jti_out"),
        replay: ReplayFacts { skew: 60 },
    }
}

/// A delegation to `svc_1` that holds every rule.
pub(super) fn delegation() -> Case {
    let mut case = direct();
    case.request.mode = ExchangeMode::Delegation;
    if let Some(grant) = case.authority.grant.as_mut() {
        grant.mode = GrantMode::Delegation;
        grant.target_service = Some(text("svc_1"));
    }
    case.authority.service = Some(ServiceRow {
        id: text("svc_1"),
        tenant: text("ten_1"),
        max_scopes: texts(&["read", "write"]),
        max_resource_constraints: vec![
            dimension("projects", &["b", "c"]),
            dimension("region", &["eu"]),
        ],
        resource_server_ids: texts(&["rs_1"]),
        status: Status::Enabled,
        revision: Revision(9),
    });
    case.authority.service_principal = Some(PrincipalRow {
        id: text("svc_1"),
        tenant: text("ten_1"),
        kind: PrincipalType::Service,
        status: Status::Enabled,
        revision: Revision(10),
    });
    case
}

/// A reusable decision's candidate.
pub(super) fn reusable(case: Case) -> Option<Candidate> {
    match case.decide() {
        Decision::Reusable(candidate) => Some(candidate),
        _ => None,
    }
}

fn refusal(case: Case) -> Option<Refusal> {
    match case.decide() {
        Decision::Refused(refusal) => Some(refusal),
        _ => None,
    }
}

pub(super) fn grant(case: &mut Case) -> &mut GrantRow {
    case.authority.grant.as_mut().expect("the case has a grant")
}

pub(super) fn source(case: &mut Case) -> &mut SourceRow {
    case.authority
        .source
        .as_mut()
        .expect("the case has a source")
}

pub(super) fn server(case: &mut Case) -> &mut ResourceServerRow {
    case.authority
        .resource_server
        .as_mut()
        .expect("the case has a resource server")
}

pub(super) fn assignment(case: &mut Case) -> &mut AssignmentRow {
    case.authority
        .assignment
        .as_mut()
        .expect("the case has an assignment")
}

fn names(refusal: &Refusal) -> String {
    match refusal {
        Refusal::Grant(reason) => format!(
            "grant {}",
            match reason {
                GrantRefusal::Source => "source",
                GrantRefusal::Grant => "grant",
                GrantRefusal::Tenant => "tenant",
                GrantRefusal::Expired => "expired",
                GrantRefusal::Actor => "actor",
                GrantRefusal::Service => "service",
                GrantRefusal::Proof => "proof",
                GrantRefusal::Replay => "replay",
                GrantRefusal::Binding => "binding",
            }
        ),
        Refusal::Target => "target".to_owned(),
        Refusal::Scope => "scope".to_owned(),
        Refusal::Constraints => "constraints".to_owned(),
        Refusal::Malformed => "malformed".to_owned(),
    }
}

/// Each change of `from`, alone, is refused as `expected`.
fn refused(from: fn() -> Case, expected: &str, changes: &[fn(&mut Case)]) {
    for (at, change) in changes.iter().enumerate() {
        let mut case = from();
        change(&mut case);
        let refusal = refusal(case).map(|refusal| names(&refusal));
        assert_eq!(refusal.as_deref(), Some(expected), "change {at}");
    }
}

fn strings<Kind>(list: &[Opaque<Kind>]) -> Vec<String> {
    list.iter()
        .map(|item| String::from_utf8(item.bytes.clone()).expect("the test's strings are UTF-8"))
        .collect()
}

fn dimensions(list: &[Dimension]) -> Vec<(String, Vec<String>)> {
    list.iter()
        .map(|dimension| {
            (
                strings(std::slice::from_ref(&dimension.name)).concat(),
                strings(&dimension.values),
            )
        })
        .collect()
}

#[test]
fn a_direct_exchange_that_holds_every_rule_is_reusable() {
    let candidate = reusable(direct()).expect("the exchange is reusable");
    let proposed = candidate.proposed();
    assert_eq!(proposed.tenant.bytes, b"ten_1");
    assert_eq!(proposed.grant.bytes, b"grant_1");
    assert!(matches!(proposed.mode, ExchangeMode::Direct));
    assert_eq!(proposed.workload.bytes, b"wl_1");
    assert!(proposed.service.is_none());
    assert_eq!(proposed.sub.bytes, b"wl_1");
    assert_eq!(proposed.aud.bytes, b"api://backend");
    assert_eq!(
        (proposed.iat.0, proposed.nbf.0, proposed.exp.0),
        (1_000, 1_000, 1_300)
    );
    assert_eq!(proposed.jti.bytes, b"jti_out");
    assert_eq!(strings(&proposed.scope), ["read"]);
    assert_eq!(proposed.constraints.version, 1);
    assert_eq!(
        dimensions(&proposed.constraints.dimensions),
        [("projects".to_owned(), vec!["a".to_owned(), "b".to_owned()])]
    );
    let dependencies = candidate.dependencies();
    let keys = [
        (
            &dependencies.tenant.id.bytes,
            dependencies.tenant.revision.0,
        ),
        (
            &dependencies.source.id.bytes,
            dependencies.source.revision.0,
        ),
        (&dependencies.grant.id.bytes, dependencies.grant.revision.0),
        (&dependencies.actor.id.bytes, dependencies.actor.revision.0),
        (
            &dependencies.binding.id.bytes,
            dependencies.binding.revision.0,
        ),
        (
            &dependencies.resource_server.id.bytes,
            dependencies.resource_server.revision.0,
        ),
        (
            &dependencies.assignment.id.bytes,
            dependencies.assignment.revision.0,
        ),
    ];
    let keys: Vec<(&[u8], i64)> = keys
        .iter()
        .map(|(id, revision)| (id.as_slice(), *revision))
        .collect();
    assert_eq!(
        keys,
        [
            (&b"ten_1"[..], 1),
            (b"src_1", 2),
            (b"grant_1", 3),
            (b"wl_1", 4),
            (b"bind_1", 8),
            (b"rs_1", 5),
            (b"asg_1", 6),
        ]
    );
    assert!(dependencies.service.is_none() && dependencies.service_principal.is_none());
    let facts = candidate.facts();
    assert_eq!(facts.exp.as_ref().map(|exp| exp.0), Some(2_000));
    assert!(facts.reviewed_at.is_none() && facts.key_version.is_none());
}

#[test]
fn a_delegation_is_issued_to_the_service_with_the_constraints_intersected() {
    let candidate = reusable(delegation()).expect("the exchange is reusable");
    let proposed = candidate.proposed();
    assert!(matches!(proposed.mode, ExchangeMode::Delegation));
    assert_eq!(proposed.sub.bytes, b"svc_1");
    assert_eq!(proposed.workload.bytes, b"wl_1");
    assert_eq!(
        proposed.service.as_ref().map(|service| &service.bytes[..]),
        Some(&b"svc_1"[..])
    );
    assert_eq!(
        dimensions(&proposed.constraints.dimensions),
        [
            ("projects".to_owned(), vec!["b".to_owned()]),
            ("region".to_owned(), vec!["eu".to_owned()]),
        ]
    );
    let dependencies = candidate.dependencies();
    assert_eq!(
        dependencies
            .service
            .as_ref()
            .map(|key| (&key.id.bytes[..], key.revision.0)),
        Some((&b"svc_1"[..], 9))
    );
    assert_eq!(
        dependencies
            .service_principal
            .as_ref()
            .map(|key| (&key.id.bytes[..], key.revision.0)),
        Some((&b"svc_1"[..], 10))
    );
}

#[test]
fn the_lifetime_is_the_least_of_300_seconds_the_maximum_ttl_and_valid_until() {
    let mut case = direct();
    grant(&mut case).max_ttl = 120;
    let exp = reusable(case).map(|candidate| candidate.proposed().exp.0);
    assert_eq!(exp, Some(1_120));
    let mut case = direct();
    grant(&mut case).valid_until = Some(Microseconds(1_100_999_999));
    let exp = reusable(case).map(|candidate| candidate.proposed().exp.0);
    assert_eq!(exp, Some(1_100));
}

#[test]
fn explicit_scopes_are_sorted_without_repeats() {
    let mut case = direct();
    case.request.scope = ScopeRequest::Explicit(texts(&["write", "read", "write"]));
    let scope = reusable(case).map(|candidate| strings(&candidate.proposed().scope));
    assert_eq!(scope, Some(vec!["read".to_owned(), "write".to_owned()]));
}

#[test]
fn a_single_use_source_needs_the_proof_consumed() {
    let mut case = direct();
    source(&mut case).replay_mode = ReplayMode::SingleUse;
    source(&mut case).assertion_profile = AssertionProfile::OnDemandJwt;
    match case.decide() {
        Decision::NeedsConsumption(pending) => {
            assert_eq!(pending.jti().bytes, b"tok_1");
            assert_eq!(pending.skew(), 60);
            assert_eq!(pending.candidate().proposed().jti.bytes, b"jti_out");
        }
        _ => panic!("the exchange needs consumption"),
    }
}

#[test]
fn a_token_review_source_takes_a_fresh_review() {
    let mut case = direct();
    kubernetes_profiles(&mut case);
    source(&mut case).kind = SourceType::KubernetesTokenReview;
    source(&mut case).assertion_profile = AssertionProfile::ProjectedServiceAccount;
    case.evidence.proof = Proof::Review(ReviewResult {
        reviewed_at: Microseconds(990_500_000),
    });
    let facts = reusable(case).map(|candidate| {
        let facts = candidate.facts();
        (
            facts.exp.is_none(),
            facts.reviewed_at.as_ref().map(|at| at.0),
        )
    });
    assert_eq!(facts, Some((true, Some(990_500_000))));
}

/// Key version `kv_1` of keyset `ks_1`, effective from second 900 and
/// expiring at second 1100, as the verifier read it.
pub(super) fn key_version() -> KeyVersion {
    KeyVersion {
        keyset: text("ks_1"),
        keyset_revision: Revision(11),
        id: text("kv_1"),
        revision: Revision(12),
        fingerprint: text("fp_1"),
        effective_at: Microseconds(900_000_000),
        expires_at: Some(Microseconds(1_100_000_000)),
    }
}

/// The direct case for an uploaded JWKS, verified with [`key_version`]
/// and `exp` 2000, its keyset and version rows read as verified.
pub(super) fn uploaded() -> Case {
    let mut case = direct();
    source(&mut case).kind = SourceType::UploadedJwks;
    case.evidence.proof = Proof::Token(VerifiedToken {
        exp: Seconds(2_000),
        jti: Some(text("tok_1")),
        key_version: Some(key_version()),
    });
    case.authority.keyset = Some(KeysetRow {
        id: text("ks_1"),
        tenant: text("ten_1"),
        status: Status::Enabled,
        revision: Revision(11),
    });
    case.authority.key_version = Some(KeyVersionRow {
        id: text("kv_1"),
        tenant: text("ten_1"),
        keyset: text("ks_1"),
        fingerprint: text("fp_1"),
        effective_at: Microseconds(900_000_000),
        expires_at: Some(Microseconds(1_100_000_000)),
        status: Status::Enabled,
        revision: Revision(12),
    });
    case
}

/// The members of a key version.
type KeyMembers = (Vec<u8>, i64, Vec<u8>, i64, Vec<u8>, i64, Option<i64>);

/// A candidate's proof facts: `exp`, whether `reviewed_at` is absent, and
/// the key version's members.
fn token_facts(candidate: &Candidate) -> (Option<i64>, bool, Option<KeyMembers>) {
    let facts = candidate.facts();
    (
        facts.exp.as_ref().map(|exp| exp.0),
        facts.reviewed_at.is_none(),
        facts.key_version.as_ref().map(|version| {
            (
                version.keyset.bytes.clone(),
                version.keyset_revision.0,
                version.id.bytes.clone(),
                version.revision.0,
                version.fingerprint.bytes.clone(),
                version.effective_at.0,
                version.expires_at.as_ref().map(|end| end.0),
            )
        }),
    )
}

/// [`key_version`]'s members.
fn key_members() -> KeyMembers {
    (
        b"ks_1".to_vec(),
        11,
        b"kv_1".to_vec(),
        12,
        b"fp_1".to_vec(),
        900_000_000,
        Some(1_100_000_000),
    )
}

#[test]
fn an_uploaded_jwks_candidate_keeps_the_key_version_and_exp() {
    let candidate = reusable(uploaded()).expect("the exchange is reusable");
    assert_eq!(
        token_facts(&candidate),
        (Some(2_000), true, Some(key_members()))
    );
    // A version that never expires.
    let mut case = uploaded();
    if let Proof::Token(token) = &mut case.evidence.proof
        && let Some(version) = token.key_version.as_mut()
    {
        version.expires_at = None;
    }
    let expires = reusable(case).map(|candidate| token_facts(&candidate).2.map(|key| key.6));
    assert_eq!(expires, Some(Some(None)));
}

#[test]
fn a_single_use_uploaded_jwks_candidate_keeps_the_key_version_and_exp() {
    let mut case = uploaded();
    source(&mut case).replay_mode = ReplayMode::SingleUse;
    source(&mut case).assertion_profile = AssertionProfile::OnDemandJwt;
    match case.decide() {
        Decision::NeedsConsumption(pending) => {
            assert_eq!(pending.jti().bytes, b"tok_1");
            assert_eq!(
                token_facts(pending.candidate()),
                (Some(2_000), true, Some(key_members()))
            );
        }
        _ => panic!("the exchange needs consumption"),
    }
}

#[test]
fn a_single_use_token_review_source_is_refused() {
    refused(
        || {
            let mut case = direct();
            kubernetes_profiles(&mut case);
            source(&mut case).kind = SourceType::KubernetesTokenReview;
            source(&mut case).assertion_profile = AssertionProfile::ProjectedServiceAccount;
            source(&mut case).replay_mode = ReplayMode::SingleUse;
            case.evidence.proof = Proof::Review(ReviewResult {
                reviewed_at: Microseconds(990_500_000),
            });
            case
        },
        "grant replay",
        &[
            |_| {},
            |case| source(case).assertion_profile = AssertionProfile::OnDemandJwt,
        ],
    );
}

#[test]
fn malformed_input_is_refused_first() {
    refused(
        direct,
        "malformed",
        &[
            |case| case.now = Microseconds(-1),
            |case| case.output_jti = text(""),
            |case| case.replay.skew = -1,
            |case| case.replay.skew = 121,
            // Before every other rule.
            |case| {
                case.output_jti = text("");
                case.authority.source = None;
            },
        ],
    );
}

#[test]
fn the_source_must_be_the_requests_and_enabled() {
    refused(
        direct,
        "grant source",
        &[
            |case| case.authority.source = None,
            |case| source(case).id = text("src_2"),
            |case| source(case).status = Status::Disabled,
            // Before the grant.
            |case| {
                source(case).status = Status::Disabled;
                case.authority.grant = None;
            },
        ],
    );
}

#[test]
fn the_grant_must_be_the_requests_enabled_and_of_its_mode() {
    refused(
        direct,
        "grant grant",
        &[
            |case| case.authority.grant = None,
            |case| grant(case).id = text("grant_2"),
            |case| grant(case).status = Status::Disabled,
            |case| grant(case).activation_state = ActivationState::RequiresReapproval,
            |case| grant(case).max_ttl = 0,
            |case| grant(case).max_ttl = 301,
            |case| grant(case).mode = GrantMode::Delegation,
            |case| grant(case).mode = GrantMode::Impersonation,
            |case| grant(case).target_service = Some(text("svc_1")),
            |case| case.request.mode = ExchangeMode::Delegation,
            // Before the tenant.
            |case| {
                grant(case).status = Status::Disabled;
                case.authority.tenant = None;
            },
        ],
    );
    refused(
        delegation,
        "grant grant",
        &[
            |case| grant(case).target_service = None,
            |case| grant(case).mode = GrantMode::Direct,
            |case| case.request.mode = ExchangeMode::Direct,
        ],
    );
}

#[test]
fn the_tenant_is_the_sources_and_enabled() {
    refused(
        direct,
        "grant tenant",
        &[
            |case| case.authority.tenant = None,
            |case| {
                if let Some(tenant) = case.authority.tenant.as_mut() {
                    tenant.status = Status::Disabled;
                }
            },
            |case| {
                if let Some(tenant) = case.authority.tenant.as_mut() {
                    tenant.id = text("ten_2");
                }
            },
            |case| grant(case).tenant = text("ten_2"),
            |case| source(case).tenant = text("ten_2"),
        ],
    );
}

#[test]
fn an_expired_grant_is_refused_from_its_second() {
    refused(
        direct,
        "grant expired",
        &[
            |case| grant(case).valid_until = Some(Microseconds(1_000_999_999)),
            |case| grant(case).valid_until = Some(Microseconds(999_000_000)),
            |case| grant(case).valid_until = Some(Microseconds(-1)),
        ],
    );
}

#[test]
fn the_actor_is_an_enabled_workload_of_the_tenant() {
    refused(
        direct,
        "grant actor",
        &[
            |case| case.authority.actor = None,
            |case| {
                if let Some(actor) = case.authority.actor.as_mut() {
                    actor.id = text("wl_2");
                }
            },
            |case| {
                if let Some(actor) = case.authority.actor.as_mut() {
                    actor.tenant = text("ten_2");
                }
            },
            |case| {
                if let Some(actor) = case.authority.actor.as_mut() {
                    actor.kind = PrincipalType::Human;
                }
            },
            |case| {
                if let Some(actor) = case.authority.actor.as_mut() {
                    actor.status = Status::Disabled;
                }
            },
        ],
    );
}

#[test]
fn a_delegations_service_is_an_enabled_service_of_the_tenant() {
    refused(
        delegation,
        "grant service",
        &[
            |case| case.authority.service = None,
            |case| case.authority.service_principal = None,
            |case| {
                if let Some(service) = case.authority.service.as_mut() {
                    service.status = Status::Disabled;
                }
            },
            |case| {
                if let Some(service) = case.authority.service.as_mut() {
                    service.id = text("svc_2");
                }
            },
            |case| {
                if let Some(service) = case.authority.service.as_mut() {
                    service.tenant = text("ten_2");
                }
            },
            |case| {
                if let Some(principal) = case.authority.service_principal.as_mut() {
                    principal.kind = PrincipalType::Workload;
                }
            },
            |case| {
                if let Some(principal) = case.authority.service_principal.as_mut() {
                    principal.status = Status::Disabled;
                }
            },
        ],
    );
}

#[test]
fn the_proof_is_the_source_kinds_and_current() {
    refused(
        direct,
        "grant proof",
        &[
            |case| case.evidence.source = text("src_2"),
            |case| case.evidence.source_revision = Revision(1),
            |case| {
                case.evidence.proof = Proof::Token(VerifiedToken {
                    exp: Seconds(1_000),
                    jti: None,
                    key_version: None,
                })
            },
            |case| {
                case.evidence.proof = Proof::Token(VerifiedToken {
                    exp: Seconds(2_000),
                    jti: None,
                    key_version: Some(key_version()),
                })
            },
            |case| source(case).kind = SourceType::UploadedJwks,
            |case| source(case).kind = SourceType::KubernetesTokenReview,
            |case| {
                case.evidence.proof = Proof::Review(ReviewResult {
                    reviewed_at: Microseconds(1_000_000_000),
                })
            },
        ],
    );
    refused(
        || {
            let mut case = direct();
            source(&mut case).kind = SourceType::KubernetesTokenReview;
            case.evidence.proof = Proof::Review(ReviewResult {
                reviewed_at: Microseconds(990_500_000),
            });
            case
        },
        "grant proof",
        &[
            |case| {
                case.evidence.proof = Proof::Review(ReviewResult {
                    reviewed_at: Microseconds(990_499_999),
                })
            },
            |case| {
                case.evidence.proof = Proof::Review(ReviewResult {
                    reviewed_at: Microseconds(1_000_500_001),
                })
            },
        ],
    );
}

/// Evidence whose tenant is not the source row's, byte for byte, is
/// refused as a proof refusal on every path: reusable and single-use, a
/// token, an uploaded key's token and a TokenReview result. It comes after
/// the source, grant, tenant, actor and service rules and before the
/// replay, binding and audience ones.
#[test]
fn evidence_of_another_tenant_is_refused_before_either_path() {
    fn single_use(mut case: Case) -> Case {
        source(&mut case).replay_mode = ReplayMode::SingleUse;
        source(&mut case).assertion_profile = AssertionProfile::OnDemandJwt;
        case
    }
    fn review() -> Case {
        let mut case = direct();
        kubernetes_profiles(&mut case);
        source(&mut case).kind = SourceType::KubernetesTokenReview;
        source(&mut case).assertion_profile = AssertionProfile::ProjectedServiceAccount;
        case.evidence.proof = Proof::Review(ReviewResult {
            reviewed_at: Microseconds(990_500_000),
        });
        case
    }
    fn other(mut case: Case) -> Case {
        case.evidence.tenant = text("ten_2");
        case
    }
    let tenants: [fn(&mut Case); 4] = [
        |case| case.evidence.tenant = text("ten_2"),
        |case| case.evidence.tenant = text("TEN_1"),
        |case| case.evidence.tenant = text("ten_1 "),
        |case| case.evidence.tenant = text(""),
    ];
    let paths: [fn() -> Case; 6] = [
        direct,
        delegation,
        || single_use(direct()),
        uploaded,
        || single_use(uploaded()),
        review,
    ];
    for (at, path) in paths.into_iter().enumerate() {
        // The path is taken with the source's tenant.
        assert!(
            !matches!(path().decide(), Decision::Refused(_)),
            "path {at}"
        );
        refused(path, "grant proof", &tenants);
    }
    // The evidence's tenant is the source's even when the grant's and
    // the tenant row's are the same other tenant: the tenant rule refuses
    // first.
    refused(
        || {
            let mut case = direct();
            case.evidence.tenant = text("ten_2");
            case
        },
        "grant tenant",
        &[|case| {
            grant(case).tenant = text("ten_2");
            if let Some(tenant) = case.authority.tenant.as_mut() {
                tenant.id = text("ten_2");
            }
        }],
    );
    // Earlier rules refuse first; the replay, binding and audience rules
    // only after it.
    refused(
        || other(direct()),
        "grant actor",
        &[|case| {
            if let Some(actor) = case.authority.actor.as_mut() {
                actor.status = Status::Disabled;
            }
        }],
    );
    refused(
        || other(single_use(direct())),
        "grant proof",
        &[
            |case| source(case).assertion_profile = AssertionProfile::ReusableJwt,
            |case| case.evidence.claims = vec![claim("sub", "repo:other")],
            |case| case.request.audience = text("api://other"),
        ],
    );
}

#[test]
fn a_single_use_source_never_falls_back_to_reuse() {
    refused(
        || {
            let mut case = direct();
            source(&mut case).replay_mode = ReplayMode::SingleUse;
            source(&mut case).assertion_profile = AssertionProfile::OnDemandJwt;
            case
        },
        "grant replay",
        &[
            |case| source(case).assertion_profile = AssertionProfile::ReusableJwt,
            |case| {
                case.evidence.proof = Proof::Token(VerifiedToken {
                    exp: Seconds(2_000),
                    jti: None,
                    key_version: None,
                })
            },
            |case| {
                case.evidence.proof = Proof::Token(VerifiedToken {
                    exp: Seconds(2_000),
                    jti: Some(text("")),
                    key_version: None,
                })
            },
        ],
    );
}

#[test]
fn bindings_that_repeat_or_are_not_allowed_are_malformed() {
    refused(
        direct,
        "malformed",
        &[
            |case| grant(case).allowed_binding_ids = texts(&["bind_1", "bind_1", "bind_2"]),
            |case| grant(case).allowed_binding_ids = texts(&["bind_1"]),
            |case| {
                let row = binding_row("bind_1", vec![claim("sub", "repo:x")], 1);
                case.authority.bindings.push(row);
            },
            |case| case.evidence.claims.push(claim("sub", "repo:y")),
            |case| {
                case.authority.bindings[0]
                    .binding
                    .policy
                    .push(claim("sub", "repo:y"))
            },
        ],
    );
}

#[test]
fn the_selected_binding_is_the_usable_one_with_the_least_id() {
    let selected = |case: Case| {
        reusable(case).map(|candidate| candidate.dependencies().binding.id.bytes.clone())
    };
    assert_eq!(selected(direct()), Some(b"bind_1".to_vec()));
    // A row that is not usable is not selected.
    for change in [
        |row: &mut BindingRow| row.status = Status::Disabled,
        |row: &mut BindingRow| row.tenant = text("ten_2"),
        |row: &mut BindingRow| row.source = text("src_2"),
        |row: &mut BindingRow| row.workload = text("wl_2"),
        |row: &mut BindingRow| row.binding.policy = vec![claim("ref", "dev")],
        |row: &mut BindingRow| row.binding.policy = Vec::new(),
    ] {
        let mut case = direct();
        change(&mut case.authority.bindings[1]);
        assert_eq!(selected(case), Some(b"bind_2".to_vec()));
    }
    refused(
        direct,
        "grant binding",
        &[
            |case| case.authority.bindings = Vec::new(),
            |case| case.evidence.claims = vec![claim("sub", "repo:y")],
            // Before the audience.
            |case| {
                case.authority.bindings = Vec::new();
                case.request.audience = text("api://other");
            },
        ],
    );
}

#[test]
fn a_binding_whose_template_does_not_fit_the_source_is_not_selected() {
    let selected = |case: Case| {
        reusable(case).map(|candidate| candidate.dependencies().binding.id.bytes.clone())
    };
    // A token review source, and a source of projected tokens.
    let sources: [fn(&mut Case); 2] = [
        |case| {
            source(case).kind = SourceType::KubernetesTokenReview;
            case.evidence.proof = Proof::Review(ReviewResult {
                reviewed_at: Microseconds(990_500_000),
            });
        },
        |case| source(case).assertion_profile = AssertionProfile::ProjectedServiceAccount,
    ];
    for (at, change) in sources.into_iter().enumerate() {
        // Neither binding of a template that fits: none is selected.
        let mut case = direct();
        change(&mut case);
        assert_eq!(
            refusal(case).map(|refusal| names(&refusal)),
            Some("grant binding".to_owned()),
            "source {at}"
        );
        // `bind_2` fits and `bind_1`, the lower ID, does not.
        let mut case = direct();
        change(&mut case);
        case.authority.bindings[0].profile = BindingProfile::KubernetesProduction;
        assert_eq!(selected(case), Some(b"bind_2".to_vec()), "source {at}");
    }
    // On a GitHub source, as a whole decision.
    let mut case = github();
    case.authority
        .bindings
        .push(binding_row("bind_0", vec![claim("repository", "o/r")], 1));
    grant(&mut case).allowed_binding_ids = texts(&["bind_0", "bind_1"]);
    case.authority.bindings[1].profile = BindingProfile::GenericProduction;
    assert_eq!(selected(case), Some(b"bind_1".to_vec()));
    let mut case = github();
    case.authority.bindings[0].profile = BindingProfile::KubernetesProduction;
    assert!(reusable(case).is_none());
}

/// A GitHub source whose evidence is an ordinary job's.
fn github() -> Case {
    let mut case = direct();
    source(&mut case).exact_issuer = text(GITHUB);
    case.evidence.claims = vec![
        claim(
            "job_workflow_ref",
            "o/r/.github/workflows/w.yml@refs/heads/main",
        ),
        claim("repository", "o/r"),
        claim(
            "workflow_ref",
            "o/r/.github/workflows/w.yml@refs/heads/main",
        ),
    ];
    case.authority.bindings = vec![binding_row("bind_1", vec![claim("repository", "o/r")], 8)];
    case
}

#[test]
fn a_github_binding_matches_an_ordinary_jobs_evidence() {
    assert!(reusable(github()).is_some());
    // A binding that pins the reusable workflow matches its job.
    let mut case = github();
    case.evidence.claims[0] = claim("job_workflow_ref", "o/shared/.github/workflows/s.yml@v1");
    case.authority.bindings[0].binding.policy = vec![
        claim("job_workflow_ref", "o/shared/.github/workflows/s.yml@v1"),
        claim("repository", "o/r"),
    ];
    assert!(reusable(case).is_some());
}

#[test]
fn a_github_binding_needs_job_workflow_ref_and_a_pin_when_it_differs() {
    refused(
        github,
        "grant binding",
        &[
            |case| {
                case.evidence.claims.remove(0);
            },
            |case| case.evidence.claims[0] = claim("job_workflow_ref", ""),
            |case| {
                case.evidence.claims[0] =
                    claim("job_workflow_ref", "o/shared/.github/workflows/s.yml@v1")
            },
            |case| {
                case.evidence.claims.remove(2);
            },
        ],
    );
    // An empty `job_workflow_ref` is none, though `workflow_ref` equals it
    // or the binding pins it.
    refused(
        github,
        "grant binding",
        &[
            |case| {
                case.evidence.claims[0] = claim("job_workflow_ref", "");
                case.evidence.claims[2] = claim("workflow_ref", "");
            },
            |case| {
                case.evidence.claims[0] = claim("job_workflow_ref", "");
                case.authority.bindings[0].binding.policy =
                    vec![claim("job_workflow_ref", ""), claim("repository", "o/r")];
            },
        ],
    );
    // The rule is per binding: the other row is selected.
    let mut case = github();
    case.evidence.claims[0] = claim("job_workflow_ref", "o/shared/.github/workflows/s.yml@v1");
    case.authority
        .bindings
        .push(binding_row("bind_0", vec![claim("repository", "o/r")], 1));
    case.authority.bindings.push(binding_row(
        "bind_2",
        vec![
            claim("job_workflow_ref", "o/shared/.github/workflows/s.yml@v1"),
            claim("repository", "o/r"),
        ],
        2,
    ));
    grant(&mut case).allowed_binding_ids = texts(&["bind_0", "bind_1", "bind_2"]);
    let selected =
        reusable(case).map(|candidate| candidate.dependencies().binding.id.bytes.clone());
    assert_eq!(selected, Some(b"bind_2".to_vec()));
    // Another source's evidence needs no `job_workflow_ref`.
    let mut case = github();
    source(&mut case).exact_issuer = text("https://issuer.example");
    case.evidence.claims.remove(0);
    assert!(reusable(case).is_some());
}

#[test]
fn github_issuers_are_exactly_the_records() {
    for issuer in [
        GITHUB,
        "https://token.actions.githubusercontent.com/octo-enterprise",
        "https://token.actions.octo.ghe.com",
        "https://token.actions.octo.ghe.com/slug",
        "https://ghes.example/_services/token",
        "https://ghes.example/prefix/_services/token",
    ] {
        assert!(is_github_issuer(issuer.as_bytes()), "{issuer}");
    }
    for issuer in [
        "",
        "https://token.actions.githubusercontent.co",
        "https://token.actions.githubusercontent.com.evil.example",
        "http://token.actions.githubusercontent.com",
        "https://TOKEN.actions.githubusercontent.com",
        "https://token.actions..ghe.com",
        "https://token.actions.ghe.com",
        "https://token.actions.octo.ghe.com.evil.example",
        "https://token.actions.octo.ghe.co",
        "https://evil.example/token.actions.octo.ghe.com",
        "https://ghes.example/_services/token/",
        "https://ghes.example/_services/tokens",
        "https://issuer.example",
    ] {
        assert!(!is_github_issuer(issuer.as_bytes()), "{issuer}");
    }
}

#[test]
fn the_audience_must_be_an_enabled_wif_server_of_the_grant_and_tenant() {
    refused(
        direct,
        "target",
        &[
            |case| case.authority.resource_server = None,
            |case| case.request.audience = text("api://other"),
            |case| server(case).status = Status::Disabled,
            |case| server(case).allows_wif = false,
            |case| grant(case).resource_server_ids = texts(&["rs_2"]),
            |case| case.authority.assignment = None,
            |case| assignment(case).resource_server = text("rs_2"),
            |case| assignment(case).tenant = text("ten_2"),
            |case| assignment(case).status = Status::Disabled,
            |case| assignment(case).allows_wif = false,
            // Before the scope.
            |case| {
                server(case).allows_wif = false;
                grant(case).default_scopes = None;
            },
        ],
    );
    refused(
        delegation,
        "target",
        &[|case| {
            if let Some(service) = case.authority.service.as_mut() {
                service.resource_server_ids = texts(&["rs_2"]);
            }
        }],
    );
}

#[test]
fn the_scopes_must_resolve_within_every_ceiling() {
    refused(
        direct,
        "scope",
        &[
            |case| grant(case).default_scopes = None,
            |case| grant(case).default_scopes = Some(Vec::new()),
            |case| case.request.scope = ScopeRequest::Explicit(Vec::new()),
            |case| case.request.scope = ScopeRequest::Explicit(texts(&["admin"])),
            |case| case.request.scope = ScopeRequest::Explicit(texts(&["read", "other"])),
            |case| case.request.scope = ScopeRequest::Explicit(texts(&["re ad"])),
            |case| assignment(case).allowed_scopes = texts(&["write"]),
            |case| server(case).scopes = texts(&["write"]),
            // Outside the grant's ceiling alone.
            |case| {
                assignment(case).allowed_scopes = texts(&["admin", "read", "write"]);
                case.request.scope = ScopeRequest::Explicit(texts(&["admin"]));
            },
            // Before the constraints.
            |case| {
                grant(case).default_scopes = None;
                server(case).schema = None;
            },
        ],
    );
    refused(
        delegation,
        "scope",
        &[|case| {
            if let Some(service) = case.authority.service.as_mut() {
                service.max_scopes = texts(&["write"]);
            }
        }],
    );
}

#[test]
fn the_constraints_must_fit_the_schema_and_intersect() {
    refused(
        direct,
        "constraints",
        &[
            |case| server(case).schema = None,
            |case| assignment(case).admits_version_1 = false,
            |case| grant(case).resource_constraints = Vec::new(),
            |case| grant(case).resource_constraints = vec![dimension("teams", &["a"])],
            |case| grant(case).resource_constraints = vec![dimension("projects", &[])],
            |case| grant(case).resource_constraints = vec![dimension("projects", &["a", "a"])],
            |case| {
                grant(case).resource_constraints =
                    vec![dimension("projects", &["a"]), dimension("projects", &["b"])]
            },
        ],
    );
    refused(
        delegation,
        "constraints",
        &[
            |case| {
                if let Some(service) = case.authority.service.as_mut() {
                    service.max_resource_constraints = vec![dimension("projects", &["c"])];
                }
            },
            |case| {
                if let Some(service) = case.authority.service.as_mut() {
                    service.max_resource_constraints = vec![dimension("teams", &["c"])];
                }
            },
            |case| {
                if let Some(service) = case.authority.service.as_mut() {
                    service.max_resource_constraints = vec![dimension("region", &[])];
                }
            },
        ],
    );
    // A required dimension the service alone names is issued from it.
    let mut case = delegation();
    grant(&mut case).resource_constraints = Vec::new();
    let issued =
        reusable(case).map(|candidate| dimensions(&candidate.proposed().constraints.dimensions));
    assert_eq!(
        issued,
        Some(vec![
            ("projects".to_owned(), vec!["b".to_owned(), "c".to_owned()]),
            ("region".to_owned(), vec!["eu".to_owned()]),
        ])
    );
}
