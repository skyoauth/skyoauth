//! A50, stage M2 "exchange": binding matching at `POST /oauth/token` of the
//! built server (`token_fixture`). The grant actor's eligible binding
//! issues despite another actor's overlap; several same-actor matches give
//! the byte-wise lowest ID, recorded with the grant in the policy revision
//! and issuance record; the scopes are the selected grant's alone; without
//! an eligible match the answer is `invalid_grant`. The audit record of an
//! issuance is its issuance record (docs/proposals/issuance-log.md).

use serde_json::{Value, json};
use skyoauth_service::persistence::registry::{self, PrincipalBindingChanges, Status};

use super::{
    selection_fixture::{DIRECTIONS, Side},
    token_fixture::{Exchange, JOB_A, Request, create_binding, create_grant, proof, selector},
};

/// Subjects no binding of the fixture names.
const OTHERS_ONLY: &str = "job:others-only";
const INELIGIBLE_ONLY: &str = "job:ineligible-only";

/// In `side`, on the fixture's source: `wld_b`'s `bnd_0_other` for
/// [`JOB_A`], sorting first; `wld_a`'s `bnd_m1` and `bnd_m2` for it;
/// `bnd_0_free` (listed by no grant) and `bnd_0_off` (disabled) for it;
/// `wld_b`'s `bnd_0_solo` for [`OTHERS_ONLY`] and `wld_a`'s disabled
/// `bnd_0_off2` for [`INELIGIBLE_ONLY`]. The grants `grt_match` (listing
/// `bnd_a`) and `grt_multi` (listing `bnd_m2` and `bnd_m1`, and the
/// ineligible ones) of `wld_a` hold `read` alone.
async fn add_matching(exchange: &Exchange, side: Side) {
    for (base, actor, sub, status) in [
        ("bnd_0_other", "wld_b", JOB_A, Status::Enabled),
        ("bnd_m2", "wld_a", JOB_A, Status::Enabled),
        ("bnd_m1", "wld_a", JOB_A, Status::Enabled),
        ("bnd_0_free", "wld_a", JOB_A, Status::Enabled),
        ("bnd_0_off", "wld_a", JOB_A, Status::Disabled),
        ("bnd_0_solo", "wld_b", OTHERS_ONLY, Status::Enabled),
        ("bnd_0_off2", "wld_a", INELIGIBLE_ONLY, Status::Disabled),
    ] {
        create_binding(&exchange.pool, side, base, actor, sub, status).await;
    }
    for (grant, bindings) in [
        ("grt_match", &["bnd_a"][..]),
        (
            "grt_multi",
            &["bnd_m2", "bnd_m1", "bnd_0_off", "bnd_0_off2"],
        ),
    ] {
        create_grant(
            &exchange.pool,
            side,
            grant,
            ("wld_a", None),
            bindings,
            (&["read"], Some(&["read"])),
        )
        .await;
    }
}

/// Renames `side`'s `bnd_m1`, which moves its revision and changes nothing
/// it matches: the new revision.
async fn rename_selected(exchange: &Exchange, side: Side) -> i64 {
    let (pool, id) = (&exchange.pool, side.id("bnd_m1"));
    let current = registry::get_principal_binding(pool, side.tenant, &id)
        .await
        .unwrap();
    let updated = registry::test_support::update_principal_binding(
        pool,
        side.tenant,
        &id,
        current.revision,
        &PrincipalBindingChanges {
            name: format!("{}-renamed", current.name),
            profile: current.profile,
            claim_match_policy: current.claim_match_policy,
            status: current.status,
        },
    )
    .await
    .unwrap();
    assert!(updated.revision > current.revision);
    updated.revision
}

/// The `binding` dependencies of the policy revision of the token with
/// `claims`, as (ID, revision).
async fn bindings_recorded(exchange: &Exchange, claims: &Value) -> Vec<(Value, Value)> {
    let dependencies: Value =
        sqlx::query_scalar("SELECT dependency_revisions FROM policy_revision WHERE id = $1")
            .bind(claims["skyoauth_policy_revision"].as_str().unwrap())
            .fetch_one(&exchange.pool)
            .await
            .unwrap();
    let entries = dependencies.as_array().unwrap().iter();
    entries
        .filter(|entry| entry["role"] == "binding")
        .map(|entry| (entry["id"].clone(), entry["revision"].clone()))
        .collect()
}

#[tokio::test]
async fn a50_pos_the_grant_actors_binding_issues_despite_anothers_overlap() {
    let exchange = Exchange::start().await;
    for (side, _) in DIRECTIONS {
        add_matching(&exchange, side).await;
        let request = Request::direct(&proof(JOB_A), side, "grt_match");
        let claims = exchange.post(&request).await.claims(side.tenant);
        assert_eq!(claims["sub"], side.id("wld_a"));
        let record = exchange.record(&claims).await;
        assert_eq!(record.selected_binding_id, side.id("bnd_a"));
        assert_eq!(record.revision_grant_id, selector(side, "grt_match"));
        assert_eq!(record.grant_id, selector(side, "grt_match"));
    }
    exchange.finish().await;
}

#[tokio::test]
async fn a50_neg_several_matches_record_the_lowest_id_and_join_no_permissions() {
    let exchange = Exchange::start().await;
    for (side, _) in DIRECTIONS {
        add_matching(&exchange, side).await;
        let revision = rename_selected(&exchange, side).await;
        let request = || Request::direct(&proof(JOB_A), side, "grt_multi");
        // Listed as bnd_m2, bnd_m1; the ineligible ones sort before both.
        let claims = exchange.post(&request()).await.claims(side.tenant);
        assert_eq!(claims["scope"], "read");
        let record = exchange.record(&claims).await;
        assert_eq!(record.selected_binding_id, side.id("bnd_m1"));
        assert_eq!(
            bindings_recorded(&exchange, &claims).await,
            [(json!(side.id("bnd_m1")), json!(revision))]
        );
        assert_eq!(record.revision_grant_id, selector(side, "grt_multi"));
        assert_eq!(record.effective_scopes, ["read"]);
        // grt_direct of the same actor allows write through bnd_a, which
        // the same proof matches: its scope does not carry over.
        let reply = exchange.post(&request().with("scope", "write")).await;
        reply.assert_refused("invalid_scope", side.tenant);
        let reply = exchange.post(&request().with("scope", "read write")).await;
        reply.assert_refused("invalid_scope", side.tenant);
    }
    assert_eq!(exchange.issued().await, 2);
    exchange.finish().await;
}

#[tokio::test]
async fn a50_neg_no_eligible_match_is_invalid_grant() {
    let exchange = Exchange::start().await;
    for (side, _) in DIRECTIONS {
        add_matching(&exchange, side).await;
        for (case, sub) in [
            ("only another actor's binding fits", OTHERS_ONLY),
            ("only a disabled binding fits", INELIGIBLE_ONLY),
            ("no binding names the subject", "job:nobody"),
            ("the subject differs only in case", "JOB:a"),
        ] {
            let case = format!("{}: {case}", side.tenant);
            let request = Request::direct(&proof(sub), side, "grt_multi");
            let reply = exchange.post(&request).await;
            reply.assert_refused("invalid_grant", &case);
        }
    }
    assert_eq!(exchange.issued().await, 0);
    exchange.finish().await;
}
