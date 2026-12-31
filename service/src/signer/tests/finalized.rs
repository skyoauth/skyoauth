//! The public path, both algorithms and both modes: the core's decision, the
//! digest previewed before finalization, [`finish_reusable`],
//! [`check_signable`], [`SigningKey::encode`] and the signature, which
//! `sign` makes only against that preview.

use skyoauth_core::approval::{ActivationState, GrantMode, ObjectKey, Status};
use skyoauth_core::binding::{Binding, Claim};
use skyoauth_core::exchange::{
    AssertionProfile, AssignmentRow, Authority, BindingProfile, BindingRow, Candidate, Decision,
    ExchangeRequest, GrantRow, PrincipalRow, PrincipalType, Proof, ReplayFacts, ReplayMode,
    ResourceServerRow, ServiceRow, SourceRow, SourceType, TenantRow, VerifiedEvidence,
    VerifiedToken, decide_exchange,
};
use skyoauth_core::finish::{PolicyProfile, PolicySnapshot, finish_reusable};
use skyoauth_core::issuance::{SigningAlgorithm, SigningRules, check_signable};
use skyoauth_core::opaque::{Microseconds, Revision};
use skyoauth_core::scope::ScopeRequest;

use super::*;

/// Second 1000 and a half: the decision's time.
const DECIDED: Microseconds = Microseconds(1_000_500_000);
/// The finalizer's, later.
const FINAL: Microseconds = Microseconds(1_010_000_000);

fn claim() -> Claim {
    Claim {
        name: text("sub"),
        value: text("repo:x"),
    }
}

fn principal(id: &str, kind: PrincipalType) -> PrincipalRow {
    PrincipalRow {
        id: text(id),
        tenant: text("ten_1"),
        kind,
        status: Status::Enabled,
        revision: Revision(4),
    }
}

/// The rows of an exchange that holds every rule, direct or for `svc_1`.
fn authority(mode: &ExchangeMode) -> Authority {
    let delegation = matches!(mode, ExchangeMode::Delegation);
    Authority {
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
            actor: text("wld_1"),
            target_service: delegation.then(|| text("svc_1")),
            mode: if delegation {
                GrantMode::Delegation
            } else {
                GrantMode::Direct
            },
            scopes: vec![text("read")],
            default_scopes: Some(vec![text("read")]),
            resource_constraints: Vec::new(),
            max_ttl: 300,
            valid_until: None,
            status: Status::Enabled,
            activation_state: ActivationState::NotRequired,
            allowed_binding_ids: vec![text("bind_1")],
            resource_server_ids: vec![text("rs_1")],
            revision: Revision(3),
        }),
        actor: Some(principal("wld_1", PrincipalType::Workload)),
        service: delegation.then(|| ServiceRow {
            id: text("svc_1"),
            tenant: text("ten_1"),
            max_scopes: vec![text("read")],
            max_resource_constraints: Vec::new(),
            resource_server_ids: vec![text("rs_1")],
            status: Status::Enabled,
            revision: Revision(10),
        }),
        service_principal: delegation.then(|| principal("svc_1", PrincipalType::Service)),
        bindings: vec![BindingRow {
            binding: Binding {
                id: text("bind_1"),
                policy: vec![claim()],
                revision: Revision(7),
            },
            profile: BindingProfile::GenericProduction,
            tenant: text("ten_1"),
            source: text("src_1"),
            workload: text("wld_1"),
            status: Status::Enabled,
        }],
        resource_server: Some(ResourceServerRow {
            id: text("rs_1"),
            audience: text("api://backend"),
            allows_wif: true,
            scopes: vec![text("read")],
            schema: Some(Vec::new()),
            status: Status::Enabled,
            revision: Revision(5),
        }),
        assignment: Some(AssignmentRow {
            id: text("asg_1"),
            resource_server: text("rs_1"),
            tenant: text("ten_1"),
            allows_wif: true,
            allowed_scopes: vec![text("read")],
            admits_version_1: true,
            status: Status::Enabled,
            revision: Revision(6),
        }),
        keyset: None,
        key_version: None,
    }
}

fn candidate(mode: ExchangeMode) -> Candidate {
    let authority = authority(&mode);
    let request = ExchangeRequest {
        mode,
        source: text("src_1"),
        grant: text("grant_1"),
        audience: text("api://backend"),
        scope: ScopeRequest::Omitted,
    };
    let evidence = VerifiedEvidence {
        source: text("src_1"),
        tenant: text("ten_1"),
        source_revision: Revision(2),
        claims: vec![claim()],
        proof: Proof::Token(VerifiedToken {
            exp: Seconds(2_000),
            jti: Some(text("tok_1")),
            key_version: None,
        }),
    };
    let decision = decide_exchange(
        &request,
        &evidence,
        &authority,
        DECIDED,
        text("jti_1"),
        &ReplayFacts { skew: 60 },
    );
    match decision {
        Decision::Reusable(candidate) => candidate,
        _ => panic!("the exchange is reusable"),
    }
}

fn key_of<Kind>(key: &ObjectKey<Kind>) -> ObjectKey<Kind> {
    ObjectKey {
        id: Opaque::new(key.id.bytes.clone()),
        revision: Revision(key.revision.0),
    }
}

/// The snapshot `polrev_1` of what `candidate` was decided on: no
/// constraints, as its rows have none.
fn snapshot_of(candidate: &Candidate) -> PolicySnapshot {
    let proposed = candidate.proposed();
    let decided = candidate.dependencies();
    PolicySnapshot {
        id: text("polrev_1"),
        tenant: text("ten_1"),
        profile: PolicyProfile::Wif,
        resource_server: text("rs_1"),
        dependencies: skyoauth_core::exchange::Dependencies {
            tenant: key_of(&decided.tenant),
            source: key_of(&decided.source),
            grant: key_of(&decided.grant),
            actor: key_of(&decided.actor),
            binding: key_of(&decided.binding),
            service: decided.service.as_ref().map(key_of),
            service_principal: decided.service_principal.as_ref().map(key_of),
            resource_server: key_of(&decided.resource_server),
            assignment: key_of(&decided.assignment),
        },
        binding: Some(text("bind_1")),
        grant: Some(text("grant_1")),
        human_policy: None,
        scopes: vec![text("read")],
        constraints: Allowlist {
            version: proposed.constraints.version,
            dimensions: Vec::new(),
        },
        invalidated: false,
    }
}

// Mutants: the preview and the finalizer building the claims differently,
// and a policy revision other than the recorded one signing.
#[test]
fn a_finalized_exchange_signs_against_its_preview() {
    for (curve, alg) in [(Curve::P256, "ES256"), (Curve::P384, "ES384")] {
        let test = generate(curve);
        let key = load(&test, alg).unwrap();
        for mode in [|| ExchangeMode::Direct, || ExchangeMode::Delegation] {
            let algorithm = || match curve {
                Curve::P256 => SigningAlgorithm::Es256,
                Curve::P384 => SigningAlgorithm::Es384,
            };
            let rules = SigningRules {
                issuer: text(ISSUER),
                audiences: vec![text("api://backend")],
                algorithm: algorithm(),
            };
            // Finalized twice: each signing input is consumed.
            let signable = || {
                let candidate = candidate(mode());
                let snapshot = snapshot_of(&candidate);
                let Ok(permit) = finish_reusable(
                    candidate,
                    &authority(&mode()),
                    &snapshot,
                    FINAL,
                    &rules.issuer,
                    &algorithm(),
                ) else {
                    panic!("the candidate finishes");
                };
                let Ok(signable) = check_signable(permit, &rules) else {
                    panic!("the permit is signable");
                };
                signable
            };
            // Before finalization, as the issuance record is written.
            let proposal = candidate(mode());
            let preview = |snapshot: &str| {
                key.preview_sha256(proposal.proposed(), &rules.issuer, &text(snapshot))
                    .unwrap()
            };

            let input = key.encode(signable()).unwrap();
            assert_eq!(input.sha256(), &preview("polrev_1"));
            let token = input.sign(&preview("polrev_1")).unwrap();
            let (signing_input, signature) = token.as_str().rsplit_once('.').unwrap();
            let signature = base64url::decode(signature).unwrap();
            verify_signature(&test.jwk, signing_input.as_bytes(), &signature).unwrap();

            let input = key.encode(signable()).unwrap();
            assert_eq!(
                input.sign(&preview("polrev_2")).unwrap_err(),
                SignError::Digest
            );
        }
    }
}
