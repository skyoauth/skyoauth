//! `finish_reusable`: a candidate that finishes, and one rule broken at a
//! time, in the order of the refusals; and the permit's claims, which
//! `check_signable` then takes.

use super::exchange::{
    Case, binding_row, delegation, dimension, direct, grant, kubernetes_profiles, reusable, source,
    text, texts, uploaded,
};
use crate::approval::{ActivationState, ObjectKey, Status};
use crate::exchange::{
    Authority, BindingProfile, Candidate, Dependencies, GrantRefusal, Proof, ReplayMode,
    ReviewResult, SourceType, VerifiedToken,
};
use crate::finish::{FinishRefusal, PolicyProfile, PolicySnapshot, finish_reusable};
use crate::issuance::{
    Allowlist, Dimension, ExchangeMode, IssuancePermit, SigningAlgorithm, SigningRules, Unsignable,
    check_signable,
};
use crate::opaque::{Microseconds, Opaque, Revision, Seconds};

const ISSUER: &str = "https://skyoauth.example";

/// The decision's time, second 1000, plus 9.5 seconds.
const LATER: i64 = 1_010_000_000;

fn same<Kind>(item: &Opaque<Kind>) -> Opaque<Kind> {
    Opaque::new(item.bytes.clone())
}

fn key<Kind>(key: &ObjectKey<Kind>) -> ObjectKey<Kind> {
    ObjectKey {
        id: same(&key.id),
        revision: Revision(key.revision.0),
    }
}

/// The dependencies `decided` names.
fn dependencies(decided: &Dependencies) -> Dependencies {
    Dependencies {
        tenant: key(&decided.tenant),
        source: key(&decided.source),
        grant: key(&decided.grant),
        actor: key(&decided.actor),
        binding: key(&decided.binding),
        service: decided.service.as_ref().map(key),
        service_principal: decided.service_principal.as_ref().map(key),
        resource_server: key(&decided.resource_server),
        assignment: key(&decided.assignment),
    }
}

fn copy_dimension(dimension: &Dimension) -> Dimension {
    Dimension {
        name: same(&dimension.name),
        values: dimension.values.iter().map(same).collect(),
    }
}

/// The snapshot `polrev_1` of what `candidate` was decided on.
fn snapshot_of(candidate: &Candidate) -> PolicySnapshot {
    let proposed = candidate.proposed();
    let decided = candidate.dependencies();
    PolicySnapshot {
        id: text("polrev_1"),
        tenant: same(&proposed.tenant),
        profile: PolicyProfile::Wif,
        resource_server: same(&decided.resource_server.id),
        dependencies: dependencies(decided),
        binding: Some(same(&decided.binding.id)),
        grant: Some(same(&decided.grant.id)),
        human_policy: None,
        scopes: proposed.scope.iter().map(same).collect(),
        constraints: Allowlist {
            version: proposed.constraints.version,
            dimensions: proposed
                .constraints
                .dimensions
                .iter()
                .map(copy_dimension)
                .collect(),
        },
        invalidated: false,
    }
}

/// What a finalize transaction gives the finalizer: the candidate, the
/// authority read again, the snapshot, the time and the algorithm.
struct Finish {
    candidate: Candidate,
    current: Authority,
    snapshot: PolicySnapshot,
    now: Microseconds,
    algorithm: SigningAlgorithm,
}

impl Finish {
    fn run(self) -> Result<IssuancePermit, FinishRefusal> {
        finish_reusable(
            self.candidate,
            &self.current,
            &self.snapshot,
            self.now,
            &text(ISSUER),
            &self.algorithm,
        )
    }

    fn grant(&mut self) -> &mut crate::exchange::GrantRow {
        self.current.grant.as_mut().expect("the case has a grant")
    }

    fn source(&mut self) -> &mut crate::exchange::SourceRow {
        self.current.source.as_mut().expect("the case has a source")
    }
}

/// `from`'s candidate, with the authority read again unchanged, its
/// snapshot and a time 9.5 seconds after the decision's.
fn finish(from: fn() -> Case) -> Finish {
    let candidate = reusable(from()).expect("the exchange is reusable");
    let snapshot = snapshot_of(&candidate);
    Finish {
        candidate,
        current: from().authority,
        snapshot,
        now: Microseconds(LATER),
        algorithm: SigningAlgorithm::Es256,
    }
}

fn rules(algorithm: SigningAlgorithm) -> SigningRules {
    SigningRules {
        issuer: text(ISSUER),
        audiences: vec![text("api://backend")],
        algorithm,
    }
}

fn names(refusal: &FinishRefusal) -> String {
    match refusal {
        FinishRefusal::Grant(reason) => format!(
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
        FinishRefusal::Malformed => "malformed".to_owned(),
        FinishRefusal::Moved => "moved".to_owned(),
        FinishRefusal::Key => "key".to_owned(),
        FinishRefusal::Target => "target".to_owned(),
        FinishRefusal::Expired => "expired".to_owned(),
        FinishRefusal::Snapshot => "snapshot".to_owned(),
    }
}

fn refusal(finish: Finish) -> Option<String> {
    finish.run().err().map(|refusal| names(&refusal))
}

/// The permit `finish` makes.
fn permit(finish: Finish) -> IssuancePermit {
    match finish.run() {
        Ok(permit) => permit,
        Err(refusal) => panic!("refused: {}", names(&refusal)),
    }
}

/// Each change of `from`, alone, is refused as `expected`.
fn refused(from: fn() -> Finish, expected: &str, changes: &[fn(&mut Finish)]) {
    for (at, change) in changes.iter().enumerate() {
        let mut finish = from();
        change(&mut finish);
        assert_eq!(refusal(finish).as_deref(), Some(expected), "change {at}");
    }
}

/// Each change of `from`, alone, still finishes.
fn finishes(from: fn() -> Finish, changes: &[fn(&mut Finish)]) {
    for (at, change) in changes.iter().enumerate() {
        let mut finish = from();
        change(&mut finish);
        assert_eq!(refusal(finish), None, "change {at}");
    }
}

fn strings<Kind>(list: &[Opaque<Kind>]) -> Vec<&[u8]> {
    list.iter().map(|item| item.bytes.as_slice()).collect()
}

#[test]
fn a_direct_candidate_finishes_with_its_claims_and_is_signable() {
    let permit = permit(finish(direct));
    let claims = permit.claims();
    assert_eq!(claims.typ, b"skyoauth-access+jwt");
    assert_eq!(claims.alg, b"ES256");
    assert_eq!(claims.iss.bytes, ISSUER.as_bytes());
    assert_eq!(claims.sub.bytes, b"wl_1");
    assert_eq!(claims.aud.bytes, b"api://backend");
    assert!(claims.act.is_none());
    assert_eq!(
        (claims.iat.0, claims.nbf.0, claims.exp.0),
        (1_000, 1_000, 1_300)
    );
    assert_eq!(claims.jti.bytes, b"jti_out");
    assert_eq!(strings(&claims.scope), [b"read"]);
    assert_eq!(claims.tenant.bytes, b"ten_1");
    assert_eq!(claims.grant.bytes, b"grant_1");
    assert!(matches!(claims.mode, ExchangeMode::Direct));
    assert_eq!(claims.policy_revision.bytes, b"polrev_1");
    assert_eq!(claims.constraints.version, 1);
    assert_eq!(claims.constraints.dimensions.len(), 1);
    assert_eq!(
        strings(&claims.constraints.dimensions[0].values),
        [b"a", b"b"]
    );
    let signable = check_signable(permit, &rules(SigningAlgorithm::Es256)).ok();
    assert_eq!(
        signable.map(|signable| signable.claims().policy_revision.bytes.clone()),
        Some(b"polrev_1".to_vec())
    );
}

#[test]
fn a_delegation_finishes_for_the_service_with_the_workload_as_actor() {
    let permit = permit(finish(delegation));
    let claims = permit.claims();
    assert_eq!(claims.sub.bytes, b"svc_1");
    let act = claims.act.as_ref().expect("a delegation has an actor");
    assert_eq!(act.iss.bytes, ISSUER.as_bytes());
    assert_eq!(act.sub.bytes, b"wl_1");
    assert!(matches!(claims.mode, ExchangeMode::Delegation));
    assert!(check_signable(permit, &rules(SigningAlgorithm::Es256)).is_ok());
}

#[test]
fn the_algorithm_is_the_callers_and_the_signer_checks_it_again() {
    let es384 = || {
        let mut es384 = finish(direct);
        es384.algorithm = SigningAlgorithm::Es384;
        permit(es384)
    };
    assert_eq!(es384().claims().alg, b"ES384");
    assert!(matches!(
        check_signable(es384(), &rules(SigningAlgorithm::Es256)),
        Err(Unsignable::Header)
    ));
    assert!(check_signable(es384(), &rules(SigningAlgorithm::Es384)).is_ok());
}

#[test]
fn an_uploaded_key_finishes_in_its_window() {
    let permit = permit(finish(uploaded));
    assert!(check_signable(permit, &rules(SigningAlgorithm::Es256)).is_ok());
    // The window's last microsecond.
    finishes(
        || finish(uploaded),
        &[|f| f.now = Microseconds(1_099_999_999)],
    );
    // Its first, for a version that takes effect in the decision's second.
    fn opens() -> Case {
        let mut case = uploaded();
        let from = Microseconds(1_000_000_001);
        if let Proof::Token(token) = &mut case.evidence.proof
            && let Some(version) = token.key_version.as_mut()
        {
            version.effective_at = Microseconds(from.0);
        }
        if let Some(version) = case.authority.key_version.as_mut() {
            version.effective_at = from;
        }
        case
    }
    fn at_opening() -> Finish {
        let mut finish = finish(opens);
        finish.current = opens().authority;
        finish
    }
    finishes(at_opening, &[|f| f.now = Microseconds(1_000_000_001)]);
    refused(
        at_opening,
        "key",
        &[|f| f.now = Microseconds(1_000_000_000)],
    );
    // A version that was read with no end: unchanged it finishes past the
    // other version's end; given one since, even a later one, it does not.
    fn open_ended() -> Case {
        let mut case = uploaded();
        if let Proof::Token(token) = &mut case.evidence.proof
            && let Some(version) = token.key_version.as_mut()
        {
            version.expires_at = None;
        }
        if let Some(version) = case.authority.key_version.as_mut() {
            version.expires_at = None;
        }
        case
    }
    fn unended() -> Finish {
        let mut finish = finish(open_ended);
        finish.current = open_ended().authority;
        finish
    }
    finishes(unended, &[|f| f.now = Microseconds(1_100_000_000)]);
    refused(
        unended,
        "key",
        &[|f| {
            if let Some(version) = f.current.key_version.as_mut() {
                version.expires_at = Some(Microseconds(2_000_000_000));
            }
        }],
    );
}

#[test]
fn a_token_review_finishes_while_at_most_10_seconds_old() {
    fn review() -> Case {
        let mut case = direct();
        kubernetes_profiles(&mut case);
        source(&mut case).kind = SourceType::KubernetesTokenReview;
        source(&mut case).assertion_profile =
            crate::exchange::AssertionProfile::ProjectedServiceAccount;
        case.evidence.proof = Proof::Review(ReviewResult {
            reviewed_at: Microseconds(1_000_500_000),
        });
        case
    }
    fn at_review() -> Finish {
        finish(review)
    }
    finishes(
        at_review,
        &[
            |f| f.now = Microseconds(1_000_500_000),
            |f| f.now = Microseconds(1_010_500_000),
        ],
    );
    // The selected binding's template no longer fits the source.
    refused(
        at_review,
        "grant binding",
        &[|f| f.current.bindings[1].profile = BindingProfile::GenericProduction],
    );
    refused(
        at_review,
        "grant proof",
        &[
            |f| f.now = Microseconds(1_010_500_001),
            |f| f.now = Microseconds(1_000_499_999),
        ],
    );
}

#[test]
fn a_time_before_the_epoch_is_malformed_first() {
    refused(
        || finish(direct),
        "malformed",
        &[
            |f| f.now = Microseconds(-1),
            |f| {
                f.now = Microseconds(-1);
                f.current.source = None;
            },
        ],
    );
}

#[test]
fn each_dependency_must_be_present_at_its_id_and_revision() {
    refused(
        || finish(direct),
        "moved",
        &[
            |f| f.current.tenant = None,
            |f| {
                if let Some(tenant) = f.current.tenant.as_mut() {
                    tenant.revision = Revision(2);
                }
            },
            |f| {
                if let Some(tenant) = f.current.tenant.as_mut() {
                    tenant.id = text("ten_2");
                }
            },
            |f| f.current.source = None,
            |f| f.source().revision = Revision(3),
            |f| f.source().id = text("src_2"),
            |f| f.current.grant = None,
            |f| f.grant().revision = Revision(4),
            |f| f.current.actor = None,
            |f| {
                if let Some(actor) = f.current.actor.as_mut() {
                    actor.revision = Revision(5);
                }
            },
            // The selected binding `bind_1`, the second row.
            |f| {
                f.current.bindings.remove(1);
            },
            |f| f.current.bindings[1].binding.revision = Revision(9),
            |f| f.current.bindings[1].binding.id = text("bind_3"),
            // Another row of its ID at another revision.
            |f| {
                f.current
                    .bindings
                    .push(binding_row("bind_1", Vec::new(), 1))
            },
            |f| f.current.resource_server = None,
            |f| {
                if let Some(server) = f.current.resource_server.as_mut() {
                    server.revision = Revision(6);
                }
            },
            |f| f.current.assignment = None,
            |f| {
                if let Some(assignment) = f.current.assignment.as_mut() {
                    assignment.revision = Revision(7);
                }
            },
            // Before every rule but the time's.
            |f| {
                f.grant().revision = Revision(4);
                f.grant().status = Status::Disabled;
                f.snapshot.invalidated = true;
            },
        ],
    );
    refused(
        || finish(delegation),
        "moved",
        &[
            |f| f.current.service = None,
            |f| {
                if let Some(service) = f.current.service.as_mut() {
                    service.revision = Revision(10);
                }
            },
            |f| f.current.service_principal = None,
            |f| {
                if let Some(principal) = f.current.service_principal.as_mut() {
                    principal.revision = Revision(11);
                }
            },
        ],
    );
    // A row of another binding changes nothing, and the selected binding is
    // not selected again.
    finishes(
        || finish(direct),
        &[
            |f| {
                f.current.bindings.remove(0);
            },
            |f| f.current.bindings[0].status = Status::Disabled,
            |f| {
                f.current
                    .bindings
                    .push(binding_row("bind_0", Vec::new(), 1))
            },
        ],
    );
}

#[test]
fn the_grant_must_still_allow_the_selected_binding() {
    refused(
        || finish(direct),
        "grant binding",
        &[
            |f| f.grant().allowed_binding_ids.clear(),
            |f| {
                f.grant().allowed_binding_ids.retain(|id| {
                    let kept: &[u8] = b"bind_1";
                    id.bytes != kept
                })
            },
        ],
    );
}

#[test]
fn a_time_before_the_tokens_iat_is_malformed() {
    refused(
        || finish(direct),
        "malformed",
        &[|f| f.now = Microseconds(0)],
    );
}

#[test]
fn the_decisions_rules_hold_again_at_the_time() {
    let from = || finish(direct);
    refused(
        from,
        "grant source",
        &[|f| f.source().status = Status::Disabled],
    );
    refused(
        from,
        "grant grant",
        &[
            |f| f.grant().status = Status::Disabled,
            |f| f.grant().activation_state = ActivationState::RequiresReapproval,
            |f| f.grant().max_ttl = 0,
            |f| f.grant().target_service = Some(text("svc_1")),
        ],
    );
    refused(
        from,
        "grant tenant",
        &[
            |f| {
                if let Some(tenant) = f.current.tenant.as_mut() {
                    tenant.status = Status::Disabled;
                }
            },
            |f| f.grant().tenant = text("ten_2"),
        ],
    );
    refused(
        from,
        "grant actor",
        &[|f| {
            if let Some(actor) = f.current.actor.as_mut() {
                actor.status = Status::Disabled;
            }
        }],
    );
    refused(
        || finish(delegation),
        "grant service",
        &[
            |f| {
                if let Some(service) = f.current.service.as_mut() {
                    service.status = Status::Disabled;
                }
            },
            |f| {
                if let Some(principal) = f.current.service_principal.as_mut() {
                    principal.status = Status::Disabled;
                }
            },
        ],
    );
    refused(
        from,
        "grant replay",
        &[|f| f.source().replay_mode = ReplayMode::SingleUse],
    );
    refused(
        from,
        "grant binding",
        &[
            |f| f.current.bindings[1].status = Status::Disabled,
            |f| f.current.bindings[1].tenant = text("ten_2"),
            |f| f.current.bindings[1].source = text("src_2"),
            |f| f.current.bindings[1].workload = text("wl_2"),
            // Another row of its ID, at its revision, that is not eligible.
            |f| {
                let mut row = binding_row("bind_1", Vec::new(), 8);
                row.status = Status::Disabled;
                f.current.bindings.push(row);
            },
        ],
    );
    refused(
        from,
        "target",
        &[
            |f| {
                if let Some(server) = f.current.resource_server.as_mut() {
                    server.status = Status::Disabled;
                }
            },
            |f| {
                if let Some(server) = f.current.resource_server.as_mut() {
                    server.audience = text("api://other");
                }
            },
            |f| f.grant().resource_server_ids = texts(&["rs_2"]),
            |f| {
                if let Some(assignment) = f.current.assignment.as_mut() {
                    assignment.allows_wif = false;
                }
            },
        ],
    );
}

/// The direct case whose grant's `valid_until` is second 1005, so its
/// candidate expires then.
fn ending() -> Case {
    let mut case = direct();
    grant(&mut case).valid_until = Some(Microseconds(1_005_000_000));
    case
}

/// The direct case whose proof expires at second 1005.
fn short_proof() -> Case {
    let mut case = direct();
    case.evidence.proof = Proof::Token(VerifiedToken {
        exp: Seconds(1_005),
        jti: None,
        key_version: None,
    });
    case
}

/// The direct case whose grant issues for 5 seconds.
fn short_token() -> Case {
    let mut case = direct();
    grant(&mut case).max_ttl = 5;
    case
}

#[test]
fn nothing_expired_during_the_wait() {
    // The grant, before the token it bounds.
    refused(
        || finish(ending),
        "grant expired",
        &[
            |f| f.now = Microseconds(1_005_000_000),
            |f| f.now = Microseconds(LATER),
        ],
    );
    finishes(
        || finish(ending),
        &[|f| f.now = Microseconds(1_004_999_999)],
    );
    refused(
        || finish(short_proof),
        "grant proof",
        &[|f| f.now = Microseconds(1_005_000_000)],
    );
    finishes(
        || finish(short_proof),
        &[|f| f.now = Microseconds(1_004_999_999)],
    );
    refused(
        || finish(short_token),
        "expired",
        &[|f| f.now = Microseconds(1_005_000_000)],
    );
    finishes(
        || finish(short_token),
        &[|f| f.now = Microseconds(1_004_999_999)],
    );
    // The source kind's proof, again.
    refused(
        || finish(direct),
        "grant proof",
        &[|f| f.source().kind = SourceType::UploadedJwks],
    );
    refused(
        || finish(uploaded),
        "grant proof",
        &[|f| f.source().kind = SourceType::OidcDiscovery],
    );
}

#[test]
fn an_uploaded_keys_keyset_and_version_are_unchanged_and_in_their_window() {
    refused(
        || finish(uploaded),
        "key",
        &[
            |f| f.current.keyset = None,
            |f| {
                if let Some(keyset) = f.current.keyset.as_mut() {
                    keyset.id = text("ks_2");
                }
            },
            |f| {
                if let Some(keyset) = f.current.keyset.as_mut() {
                    keyset.tenant = text("ten_2");
                }
            },
            |f| {
                if let Some(keyset) = f.current.keyset.as_mut() {
                    keyset.status = Status::Disabled;
                }
            },
            |f| {
                if let Some(keyset) = f.current.keyset.as_mut() {
                    keyset.revision = Revision(12);
                }
            },
            |f| f.current.key_version = None,
            |f| {
                if let Some(version) = f.current.key_version.as_mut() {
                    version.id = text("kv_2");
                }
            },
            |f| {
                if let Some(version) = f.current.key_version.as_mut() {
                    version.tenant = text("ten_2");
                }
            },
            |f| {
                if let Some(version) = f.current.key_version.as_mut() {
                    version.keyset = text("ks_2");
                }
            },
            |f| {
                if let Some(version) = f.current.key_version.as_mut() {
                    version.status = Status::Disabled;
                }
            },
            |f| {
                if let Some(version) = f.current.key_version.as_mut() {
                    version.revision = Revision(13);
                }
            },
            |f| {
                if let Some(version) = f.current.key_version.as_mut() {
                    version.fingerprint = text("fp_2");
                }
            },
            |f| {
                if let Some(version) = f.current.key_version.as_mut() {
                    version.effective_at = Microseconds(899_999_999);
                }
            },
            |f| {
                if let Some(version) = f.current.key_version.as_mut() {
                    version.expires_at = Some(Microseconds(1_200_000_000));
                }
            },
            |f| {
                if let Some(version) = f.current.key_version.as_mut() {
                    version.expires_at = None;
                }
            },
            // Past the window.
            |f| f.now = Microseconds(1_100_000_000),
        ],
    );
    // A source without an uploaded key reads no keyset.
    finishes(
        || finish(direct),
        &[|f| {
            f.current.keyset = None;
            f.current.key_version = None;
        }],
    );
}

#[test]
fn the_snapshot_must_match_the_decision() {
    refused(
        || finish(direct),
        "snapshot",
        &[
            |f| f.snapshot.id = text(""),
            |f| f.snapshot.invalidated = true,
            |f| f.snapshot.profile = PolicyProfile::HumanCli,
            |f| f.snapshot.profile = PolicyProfile::HumanSession,
            |f| f.snapshot.tenant = text("ten_2"),
            |f| f.snapshot.resource_server = text("rs_2"),
            |f| f.snapshot.dependencies.tenant.revision = Revision(2),
            |f| f.snapshot.dependencies.source.id = text("src_2"),
            |f| f.snapshot.dependencies.grant.revision = Revision(4),
            |f| f.snapshot.dependencies.actor.revision = Revision(5),
            |f| f.snapshot.dependencies.binding.id = text("bind_2"),
            |f| f.snapshot.dependencies.resource_server.revision = Revision(6),
            |f| f.snapshot.dependencies.assignment.revision = Revision(7),
            |f| {
                f.snapshot.dependencies.service = Some(ObjectKey {
                    id: text("svc_1"),
                    revision: Revision(9),
                })
            },
            |f| f.snapshot.binding = None,
            |f| f.snapshot.binding = Some(text("bind_2")),
            |f| f.snapshot.grant = None,
            |f| f.snapshot.grant = Some(text("grant_2")),
            |f| f.snapshot.human_policy = Some(text("hap_1")),
            |f| f.snapshot.scopes = Vec::new(),
            |f| f.snapshot.scopes = texts(&["read", "write"]),
            |f| f.snapshot.scopes = texts(&["write"]),
            |f| f.snapshot.constraints.version = 2,
            |f| f.snapshot.constraints.dimensions = Vec::new(),
            |f| f.snapshot.constraints.dimensions = vec![dimension("projects", &["a"])],
            |f| f.snapshot.constraints.dimensions = vec![dimension("projects", &["b", "a"])],
            |f| f.snapshot.constraints.dimensions = vec![dimension("teams", &["a", "b"])],
            |f| {
                f.snapshot
                    .constraints
                    .dimensions
                    .push(dimension("region", &["eu"]))
            },
            // The same dimension twice, for one.
            |f| {
                f.snapshot
                    .constraints
                    .dimensions
                    .push(dimension("projects", &["a", "b"]))
            },
        ],
    );
    refused(
        || finish(delegation),
        "snapshot",
        &[
            |f| f.snapshot.dependencies.service = None,
            |f| {
                if let Some(principal) = f.snapshot.dependencies.service_principal.as_mut() {
                    principal.revision = Revision(1);
                }
            },
            |f| {
                f.snapshot.constraints.dimensions =
                    vec![dimension("projects", &["b"]), dimension("projects", &["b"])]
            },
        ],
    );
    // A JSON object's members have no order.
    finishes(
        || finish(delegation),
        &[|f| f.snapshot.constraints.dimensions.reverse()],
    );
}

/// A break of one rule and the refusal it gets.
type Break = (fn(&mut Finish), &'static str);

#[test]
fn the_first_broken_rule_is_the_refusal() {
    // One per rule, in the order of the refusals (the service's is apart:
    // it needs a delegation); no two change one member but the time.
    let breaks: [Break; 14] = [
        (|f| f.now = Microseconds(-1), "malformed"),
        (
            |f| {
                if let Some(tenant) = f.current.tenant.as_mut() {
                    tenant.revision = Revision(2);
                }
            },
            "moved",
        ),
        (|f| f.source().status = Status::Disabled, "grant source"),
        (|f| f.grant().status = Status::Disabled, "grant grant"),
        (
            |f| {
                if let Some(tenant) = f.current.tenant.as_mut() {
                    tenant.status = Status::Disabled;
                }
            },
            "grant tenant",
        ),
        (
            |f| f.grant().valid_until = Some(Microseconds(0)),
            "grant expired",
        ),
        (
            |f| {
                if let Some(actor) = f.current.actor.as_mut() {
                    actor.status = Status::Disabled;
                }
            },
            "grant actor",
        ),
        (
            |f| f.source().kind = SourceType::OidcDiscovery,
            "grant proof",
        ),
        (
            |f| {
                if let Some(keyset) = f.current.keyset.as_mut() {
                    keyset.status = Status::Disabled;
                }
            },
            "key",
        ),
        (
            |f| f.source().replay_mode = ReplayMode::SingleUse,
            "grant replay",
        ),
        (
            |f| f.current.bindings[1].status = Status::Disabled,
            "grant binding",
        ),
        (
            |f| {
                if let Some(server) = f.current.resource_server.as_mut() {
                    server.allows_wif = false;
                }
            },
            "target",
        ),
        (|f| f.now = Microseconds(1_099_999_999), "expired"),
        (|f| f.snapshot.invalidated = true, "snapshot"),
    ];
    // The uploaded key's window holds second 1099, after the token's `exp`.
    fn from() -> Finish {
        let mut case = uploaded();
        grant(&mut case).max_ttl = 60;
        let candidate = reusable(case).expect("the exchange is reusable");
        let snapshot = snapshot_of(&candidate);
        let mut current = uploaded().authority;
        if let Some(grant) = current.grant.as_mut() {
            grant.max_ttl = 60;
        }
        Finish {
            candidate,
            current,
            snapshot,
            now: Microseconds(LATER),
            algorithm: SigningAlgorithm::Es256,
        }
    }
    assert_eq!(refusal(from()), None);
    for (first, (break_first, expected)) in breaks.iter().enumerate() {
        let mut alone = from();
        break_first(&mut alone);
        assert_eq!(refusal(alone).as_deref(), Some(*expected), "rule {first}");
        for (later, (break_later, _)) in breaks.iter().enumerate().skip(first + 1) {
            let mut both = from();
            break_later(&mut both);
            break_first(&mut both);
            assert_eq!(
                refusal(both).as_deref(),
                Some(*expected),
                "rules {first} and {later}"
            );
        }
    }
    // The service, after the actor and before the proof.
    let mut broken = finish(delegation);
    if let Some(service) = broken.current.service.as_mut() {
        service.status = Status::Disabled;
    }
    broken.source().kind = SourceType::UploadedJwks;
    assert_eq!(refusal(broken).as_deref(), Some("grant service"));
    let mut broken = finish(delegation);
    if let Some(service) = broken.current.service.as_mut() {
        service.status = Status::Disabled;
    }
    if let Some(actor) = broken.current.actor.as_mut() {
        actor.status = Status::Disabled;
    }
    assert_eq!(refusal(broken).as_deref(), Some("grant actor"));
}

#[test]
fn a_candidate_of_a_reusable_source_only_is_finished() {
    // The source became single-use at the same revision: never a permit.
    let mut broken = finish(uploaded);
    broken.source().replay_mode = ReplayMode::SingleUse;
    broken.source().assertion_profile = crate::exchange::AssertionProfile::OnDemandJwt;
    assert_eq!(refusal(broken).as_deref(), Some("grant replay"));
}

#[test]
fn the_permits_principals_and_expiry_are_the_candidates() {
    for from in [direct, delegation, uploaded, ending] {
        let candidate = reusable(from()).expect("the exchange is reusable");
        let proposed = candidate.proposed();
        let expected = (
            proposed.sub.bytes.clone(),
            proposed.workload.bytes.clone(),
            proposed.jti.bytes.clone(),
            proposed.exp.0,
        );
        let snapshot = snapshot_of(&candidate);
        let permit = permit(Finish {
            candidate,
            current: from().authority,
            snapshot,
            now: Microseconds(1_001_000_000),
            algorithm: SigningAlgorithm::Es256,
        });
        let claims = permit.claims();
        let actor = match &claims.act {
            Some(act) => act.sub.bytes.clone(),
            None => claims.sub.bytes.clone(),
        };
        assert_eq!(
            (
                claims.sub.bytes.clone(),
                actor,
                claims.jti.bytes.clone(),
                claims.exp.0
            ),
            expected
        );
    }
}
