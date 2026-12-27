//! A04 over the served keyset version routes: the refusals of a rotation
//! that the routes can show, with the built `skyoauth-operator` binary on
//! the stage of [`super::a04_binary`] ([`rotation`]). The expected codes
//! are `docs/contracts/public-api.md`'s (the rows
//! `/admin/v1/tenants/{tenant}/keysets/{keyset}/versions` and
//! `.../versions/{version}`, and the tenant approve row); the hints after
//! them are the binary's (`docs/proposals/operator-cli-remote.md`, "S9b PR
//! 2b", Messages: the conflict hint after a create's `conflict`, the stale
//! hint after an enable's or a disable's `stale_revision`, nothing after
//! any other code).
//!
//! **What is asserted.** Each refusal is the binary's exit 1 with the
//! server's code on standard error and nothing on standard output, and
//! leaves every table and the audit chain as they were (`super::ledger`):
//! no version, no operation, no event. Each kind of refusal has a positive
//! control on the same stage, and the lineage of [`super::a04_binary`] is
//! unchanged at the end.
//!
//! - **The overlap** ([`refuses_conflicts`], gate off and on): an enabled
//!   version whose window intersects the enabled old version's (`T0` to
//!   `T2`) is 409 `conflict` for the old `kid` with another key, for the
//!   old key under another `kid`, for a conflicting key behind a good one
//!   in an open-ended window, for a window that shares only the
//!   microsecond before the old expiry, and for a one-microsecond window
//!   inside the old one; with the gate on, at the request, so nothing goes
//!   pending. The same conflicting key uploaded disabled is accepted (a
//!   disabled create runs no overlap check), and its enable is 409
//!   `conflict`. Controls: the old `kid` with another key in a window
//!   disjoint from the old one, and the old `kid` with its own key
//!   overlapping it, are accepted.
//! - **The approve** (gate on): two enabled creates of the old `kid` with
//!   different keys and overlapping windows, both pending (a pending create
//!   writes no version, so neither conflicts at its request); the first is
//!   approved, and the approve of the second is 409 `not_approvable`
//!   ("the approver cannot fix them"), the operation still pending. Once
//!   the first version is disabled, a new approve of the same operation
//!   applies (`docs/proposals/second-approver-gated-writes.md`, the
//!   overlap row).
//! - **The cap**: with 8 enabled versions in the keyset, a ninth enabled
//!   create whose window intersects none of theirs is 409 `conflict`; a ninth created disabled is accepted, its
//!   enable is 409 `conflict`, and after one of the 8 is disabled its
//!   enable applies.
//! - **Stale and foreign steps** (gate off): an enable or a disable at a
//!   revision the version has left, or not yet reached, is 409
//!   `stale_revision`; a version that the path's keyset does not hold
//!   (`ten_a`'s other keyset's, `ten_b`'s, or `ks_a1`'s under the other
//!   keyset's path) is 404 `not_found`, also at the revision its own path
//!   would apply; a create under a keyset the tenant does not hold
//!   (`ten_b`'s, a missing one) is 404 `not_found`; another tenant's path
//!   and a tenant that does not exist are 403 `forbidden`. Control: the
//!   retired version re-enabled at its current revision.
//! - **Windows** (gate off and on): an empty window (the expiry equal to
//!   the start) and an inverted one (one microsecond, and 30 days, before
//!   it) are 400 `invalid_request`, enabled or disabled, acknowledged or
//!   not, whatever the gate. Control: a one-microsecond window is written.
//!
//! **Not here.** The unacknowledged create and enable (422
//! `widening_not_acknowledged`), the 128 KiB cap, and the approve's other
//! refusals are A22's (`security::a22_binary_writes_direct`,
//! `security::a22_binary_writes_tenant_keysets`,
//! `security::a22_binary_writes_tenant`); a disabled tenant
//! (`tenant_disabled`) and the signature algorithm policy's refusals
//! (A65) are not here.
//!
//! **Evidence for A04's M1a stage**, as [`super::a04_binary`].

use serde_json::Value;

use super::{
    a04_binary::{
        FOREIGN_KEYSET, FOREIGN_TENANT, FOREIGN_VERSION, Gate, OTHER_KEYSET, OTHER_VERSION,
        Rotation, T0, T1, T2, T3, T4, Upload, page, rotation,
    },
    a22_binary::{Run, refused},
    a22_binary_operators::refused_with,
    a22_binary_writes::{approve, refusal, review},
    binary_tenant_fixture::{KEYSET, REQUESTER, TENANT, plan, version_uri},
    ledger::{assert_unchanged, ledger},
};

/// The binary's hint after a create's `conflict`.
const CONFLICT_HINT: &str = "if an earlier create may have committed, find it by its window (its \
                             effective_at and expires_at, in remote keyset-versions list \
                             --tenant --keyset)";
/// The binary's hint after an enable's or a disable's `stale_revision`.
const STALE_HINT: &str = "if an earlier attempt of this write may have committed, read the \
                          object and compare its revision and values before writing again \
                          (remote keyset-versions get)";
const ACK: &str = "--acknowledge-widening";
const DAY: i64 = 86_400_000_000;

impl Rotation {
    /// `run()` is `expected`, and every table and the audit chain are as
    /// they were before it.
    async fn refuses(&self, what: &str, expected: &Run, run: impl FnOnce() -> Run) {
        let before = ledger(self.pool()).await;
        let actual = run();
        assert_eq!(&actual, expected, "{what}");
        assert_unchanged(what, &before, &ledger(self.pool()).await);
    }

    /// The acknowledged create of `upload` under `ks_a1` is 409 `conflict`
    /// and writes nothing.
    async fn conflicts(&self, what: &str, upload: &Upload) {
        let expected = refused_with("keyset-versions create", "conflict", CONFLICT_HINT);
        self.refuses(what, &expected, || {
            self.create_in(TENANT, KEYSET, upload, &[ACK])
        })
        .await;
    }
}

fn id(version: &Value) -> String {
    version["id"].as_str().unwrap().to_owned()
}

// ---------------------------------------------------------------------------
// The overlap

/// The overlap refusals of the module docs, with the gate `gate`.
async fn refuses_conflicts(gate: Gate) {
    let rotation = rotation(gate).await;
    let lineage = rotation.lineage().await;
    let old = Upload::new(
        &[(1, "a04-old")],
        (T0, Some(T2)),
        "enabled",
        "old.jwks.json",
    );
    let old_version = rotation.created(&old).await;

    let other_key = |window| Upload::new(&[(2, "a04-old")], window, "enabled", "new.jwks.json");
    rotation
        .conflicts("the old kid with another key", &other_key((T1, Some(T3))))
        .await;
    let renamed = Upload::new(
        &[(1, "a04-new")],
        (T1, Some(T3)),
        "enabled",
        "new.jwks.json",
    );
    rotation
        .conflicts("the old key under another kid", &renamed)
        .await;
    let behind = Upload::new(
        &[(3, "a04-good"), (2, "a04-old")],
        (T1, None),
        "enabled",
        "new.jwks.json",
    );
    rotation
        .conflicts("a conflicting key behind a good one, open-ended", &behind)
        .await;
    rotation
        .conflicts(
            "a window sharing the microsecond before the old expiry",
            &other_key((T2 - 1, Some(T3))),
        )
        .await;
    rotation
        .conflicts(
            "a one-microsecond window inside the old one",
            &other_key((T0 + 1, Some(T0 + 2))),
        )
        .await;

    // Disabled, the same key is accepted; its enable is refused.
    let staged_upload = Upload {
        status: "disabled",
        ..other_key((T1, Some(T3)))
    };
    let staged = rotation.created(&staged_upload).await;
    let expected = refused("keyset-versions enable", "conflict");
    rotation
        .refuses("the enable of a conflicting version", &expected, || {
            rotation.patch_in((TENANT, KEYSET), "enable", &id(&staged), 1, &[ACK])
        })
        .await;

    // Controls: from the old window's end on (its expiry is exclusive), and
    // the old kid's own key inside it.
    let disjoint = rotation.created(&other_key((T2, Some(T3)))).await;
    let same = Upload::new(
        &[(1, "a04-old")],
        (T1, Some(T2)),
        "enabled",
        "same.jwks.json",
    );
    let same_version = rotation.created(&same).await;
    assert_eq!(
        rotation.listed().await,
        page(&[&old_version, &staged, &disjoint, &same_version])
    );
    assert_eq!(rotation.lineage().await, lineage);
    rotation.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a04_neg_a_conflicting_key_in_the_overlap_is_refused_over_the_served_routes() {
    refuses_conflicts(Gate::Off).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a04_neg_a_conflicting_key_in_the_overlap_is_refused_before_it_goes_pending() {
    refuses_conflicts(Gate::On).await;
}

/// The approve of the module docs: the first of two conflicting pending
/// creates approved, the second's approve 409 `not_approvable`, exit 1 with
/// the review, the refusal and the binary's hint, the ledger unchanged and
/// the operation still pending; then, the first version disabled, the same
/// operation approved.
#[tokio::test(flavor = "multi_thread")]
async fn a04_neg_the_approve_of_a_version_that_now_conflicts_is_not_approvable() {
    let rotation = rotation(Gate::On).await;
    let lineage = rotation.lineage().await;
    let tenancy = &rotation.tenancy;
    let first = Upload::new(
        &[(1, "a04-old")],
        (T0, Some(T2)),
        "enabled",
        "old.jwks.json",
    );
    let second = Upload::new(
        &[(2, "a04-old")],
        (T1, Some(T3)),
        "enabled",
        "new.jwks.json",
    );
    let mut operations = Vec::new();
    for upload in [&first, &second] {
        let run = rotation.create_in(TENANT, KEYSET, upload, &[ACK]);
        let kind = (REQUESTER, "trust_keyset_version_create", 0);
        operations.push(tenancy.pending(&run, Some(TENANT), kind).await);
    }
    let version_of = |operation: &Value| plan(operation)["version_id"].as_str().unwrap().to_owned();
    let approved = tenancy
        .approved(
            &operations[0],
            Some(TENANT),
            &version_uri(&version_of(&operations[0])),
        )
        .await;
    assert_eq!(approved["status"], "enabled", "{approved}");

    let pending = &operations[1];
    let before = ledger(rotation.pool()).await;
    let run = approve(&tenancy.approver, pending, &["--tenant", TENANT]);
    assert_eq!(
        run,
        Run {
            code: 1,
            stdout: String::new(),
            stderr: format!(
                "{}{}if an earlier approve of this operation may have committed, read the \
                 operation's outcome (remote operations get)\n",
                review(pending),
                refusal("operations approve", "not_approvable")
            ),
        }
    );
    assert_unchanged(
        "the conflicting approve",
        &before,
        &ledger(rotation.pool()).await,
    );
    let id = pending["id"].as_str().unwrap();
    assert_eq!(&tenancy.operation(Some(TENANT), id).await, pending);
    assert_eq!(rotation.listed().await, page(&[&approved]));

    let disabled = rotation.disabled(approved["id"].as_str().unwrap(), 1).await;
    let second_id = version_of(pending);
    let applied = rotation
        .approve(pending, "trust_keyset_version.create", &second_id)
        .await;
    rotation
        .assert_stored(&second_id, &second, second.status.parse().unwrap(), 1)
        .await;
    assert_eq!(rotation.listed().await, page(&[&disabled, &applied]));
    assert_eq!(rotation.lineage().await, lineage);
    rotation.finish().await;
}

/// The cap of the module docs, the gate off: 8 enabled versions of one key,
/// overlapping, then a ninth that starts after all of them have expired.
#[tokio::test(flavor = "multi_thread")]
async fn a04_neg_a_ninth_enabled_version_is_refused_at_the_cap() {
    let rotation = rotation(Gate::Off).await;
    let lineage = rotation.lineage().await;
    let mut versions = Vec::new();
    for n in 0..8 {
        let upload = Upload::new(
            &[(1, "a04-old")],
            (T0 + n, Some(T3)),
            "enabled",
            "old.jwks.json",
        );
        versions.push(rotation.created(&upload).await);
    }
    let ninth = Upload::new(
        &[(1, "a04-old")],
        (T3 + 1, Some(T4)),
        "enabled",
        "ninth.jwks.json",
    );
    rotation.conflicts("a ninth enabled create", &ninth).await;
    let staged = rotation
        .created(&Upload {
            status: "disabled",
            ..ninth
        })
        .await;
    let expected = refused("keyset-versions enable", "conflict");
    rotation
        .refuses("the enable of a ninth version", &expected, || {
            rotation.patch_in((TENANT, KEYSET), "enable", &id(&staged), 1, &[ACK])
        })
        .await;
    rotation.disabled(&id(&versions[0]), 1).await;
    rotation.enabled(&id(&staged), 1).await;
    assert_eq!(rotation.lineage().await, lineage);
    rotation.finish().await;
}

/// The stale and foreign steps of the module docs, the gate off.
#[tokio::test(flavor = "multi_thread")]
async fn a04_neg_stale_or_foreign_rotation_steps_over_the_served_routes_change_nothing() {
    let rotation = rotation(Gate::Off).await;
    let lineage = rotation.lineage().await;
    let old = Upload::new(
        &[(1, "a04-old")],
        (T0, Some(T2)),
        "enabled",
        "old.jwks.json",
    );
    let old_id = id(&rotation.created(&old).await);
    rotation.disabled(&old_id, 1).await;

    let stale = |verb: &str| {
        refused_with(
            &format!("keyset-versions {verb}"),
            "stale_revision",
            STALE_HINT,
        )
    };
    let home = (TENANT, KEYSET);
    for (verb, revision, more) in [
        ("disable", 1, &[][..]),
        ("enable", 1, &[ACK][..]),
        ("disable", 3, &[][..]),
        ("enable", 3, &[ACK][..]),
    ] {
        let what = format!("the {verb} at revision {revision}");
        rotation
            .refuses(&what, &stale(verb), || {
                rotation.patch_in(home, verb, &old_id, revision, more)
            })
            .await;
    }

    let not_found = |verb: &str| refused(&format!("keyset-versions {verb}"), "not_found");
    let forbidden = |verb: &str| refused(&format!("keyset-versions {verb}"), "forbidden");
    let other = (TENANT, OTHER_KEYSET);
    let foreign = (FOREIGN_TENANT, FOREIGN_KEYSET);
    let missing = ("ten_missing", KEYSET);
    for (what, path, verb, version, revision, expected) in [
        (
            "the other keyset's version, disable",
            home,
            "disable",
            OTHER_VERSION,
            1,
            not_found("disable"),
        ),
        (
            "the other keyset's version, enable",
            home,
            "enable",
            OTHER_VERSION,
            1,
            not_found("enable"),
        ),
        (
            "the other tenant's version",
            home,
            "disable",
            FOREIGN_VERSION,
            1,
            not_found("disable"),
        ),
        (
            "ks_a1's version under ks_a2",
            other,
            "disable",
            old_id.as_str(),
            2,
            not_found("disable"),
        ),
        (
            "ks_a1's version under ks_a2, enable",
            other,
            "enable",
            old_id.as_str(),
            2,
            not_found("enable"),
        ),
        (
            "the other tenant's path",
            foreign,
            "disable",
            FOREIGN_VERSION,
            1,
            forbidden("disable"),
        ),
        (
            "the other tenant's path, enable",
            foreign,
            "enable",
            FOREIGN_VERSION,
            1,
            forbidden("enable"),
        ),
        (
            "a missing tenant",
            missing,
            "disable",
            old_id.as_str(),
            2,
            forbidden("disable"),
        ),
    ] {
        let more: &[&str] = if verb == "enable" { &[ACK] } else { &[] };
        rotation
            .refuses(what, &expected, || {
                rotation.patch_in(path, verb, version, revision, more)
            })
            .await;
    }

    let new = Upload::new(
        &[(2, "a04-new")],
        (T1, Some(T3)),
        "enabled",
        "new.jwks.json",
    );
    for (what, (tenant, keyset), code) in [
        (
            "a create under the other tenant's keyset",
            (TENANT, FOREIGN_KEYSET),
            "not_found",
        ),
        (
            "a create under a missing keyset",
            (TENANT, "ks_missing"),
            "not_found",
        ),
        ("a create on the other tenant's path", foreign, "forbidden"),
        ("a create in a missing tenant", missing, "forbidden"),
    ] {
        let expected = refused("keyset-versions create", code);
        rotation
            .refuses(what, &expected, || {
                rotation.create_in(tenant, keyset, &new, &[ACK])
            })
            .await;
    }

    // Control: the retired version re-enabled at its current revision.
    rotation.enabled(&old_id, 2).await;
    assert_eq!(rotation.lineage().await, lineage);
    rotation.finish().await;
}

/// The window refusals of the module docs, with the gate `gate`.
async fn refuses_windows(gate: Gate) {
    let rotation = rotation(gate).await;
    let lineage = rotation.lineage().await;
    let expected = refused("keyset-versions create", "invalid_request");
    for (what, window) in [
        ("an empty window", (T1, Some(T1))),
        ("a window inverted by one microsecond", (T1, Some(T1 - 1))),
        ("a window inverted by 30 days", (T1, Some(T1 - 30 * DAY))),
    ] {
        for status in ["enabled", "disabled"] {
            for more in [&[ACK][..], &[][..]] {
                let upload = Upload::new(&[(2, "a04-new")], window, status, "new.jwks.json");
                let what = format!("{what}, {status}, flags {more:?}");
                rotation
                    .refuses(&what, &expected, || {
                        rotation.create_in(TENANT, KEYSET, &upload, more)
                    })
                    .await;
            }
        }
    }
    let shortest = Upload::new(
        &[(2, "a04-new")],
        (T1, Some(T1 + 1)),
        "disabled",
        "new.jwks.json",
    );
    let version = rotation.created(&shortest).await;
    assert_eq!(rotation.listed().await, page(&[&version]));
    assert_eq!(rotation.lineage().await, lineage);
    rotation.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a04_neg_an_empty_or_inverted_window_is_refused_over_the_served_routes() {
    refuses_windows(Gate::Off).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a04_neg_an_empty_or_inverted_window_is_refused_whatever_the_gate() {
    refuses_windows(Gate::On).await;
}
