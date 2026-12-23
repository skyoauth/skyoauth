//! A22 with the built `skyoauth-operator` binary against the real admin
//! listener: the create conflicts of a tenant's trust source and keyset
//! version writes (`docs/proposals/operator-cli-remote.md`, "S9b PR 1b-b,
//! the trust-source writes, as built" and "S9b PR 2b, the keyset-version
//! writes, as built"), applied at once with the gate off ([`untoggled`])
//! and at the approve of a pending create with the gate on ([`tenancy`]),
//! on the stage of [`super::binary_tenant_fixture`]. The tasks' rows
//! "Operator remote trust-source writes: a real-router test" and "Operator
//! remote keyset-version writes: a real-router test" left a create's
//! conflict open; [`super::a22_binary_writes_direct`] and
//! [`super::a22_binary_writes_tenant`] have the writes that apply.
//!
//! **What is asserted**, from `docs/contracts/public-api.md`:
//!
//! - The trust source create (the row `/admin/v1/tenants/{tenant}/trust-sources`):
//!   "a destination with no enabled egress allowlist entry of its purpose
//!   409 `conflict`", checked at the request, pending or not; "a name
//!   already used in the tenant and a `jwks_keyset_id` the tenant does not
//!   hold are 409 `conflict`" when the create applies; "a pending create
//!   checks none of them, and its approve answers 409 `not_approvable` for
//!   all of them (a name taken since the request included ...); the egress
//!   allowlist refusals at the approve stay 409 `conflict`, an
//!   instance-level entry change fixes them".
//! - The keyset version create (the row `.../keysets/{keyset}/versions`):
//!   an enabled create whose window intersects another enabled version's
//!   is compared with it, "a `kid` with a different key, a key under a
//!   different `kid` ... is 409 `conflict`, as is a create that would leave
//!   more than 8 enabled versions in the keyset (at the approve of a
//!   pending create, both are 409 `not_approvable` ...); a disabled create
//!   runs neither check (its later enable does)".
//! - The approve (the row `.../operations/{operation}/approve`): nothing is
//!   applied and the operation stays pending; "after a `not_approvable`
//!   refusal it never is [approvable], so cancel or reject it".
//!
//! The binary's side is the proposal's "Hints": `conflict` after a create
//! adds "if an earlier create may have committed, find it by its natural
//! key" (a trust source's: its name, in `remote trust-sources list
//! --tenant`; a keyset version's: its window, in `remote keyset-versions
//! list --tenant --keyset`, PR 2b's "Messages"), `not_approvable` after an
//! approve adds "if an earlier approve of this operation may have
//! committed, read the operation's outcome", and nothing else adds a
//! sentence (the full texts are the binary's, `cmd_remote_status.rs`). An
//! approve's refusal follows its ten review lines. Every refusal is exit 1,
//! nothing on standard output, the tables and the audit chain as they were
//! (`super::ledger`), each after a positive control.
//!
//! **What is not claimed.** A `kid` with a different algorithm (the
//! stage's keys are Ed25519 only), the kind-specific `invalid_request` and
//! a `cluster_id` taken (a `kubernetes_token_review` source) are the
//! service's own tests'; the 128 KiB cap is
//! [`super::a22_binary_writes_direct`]'s.
//!
//! **A22 M1a.** Registered on A22's M1a stage (scope `operator`).

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::TRUST_SOURCES,
    jwk::{KNOWN_ALGORITHMS, validate_keyset},
    persistence::registry::{self, NewTrustKeyset, NewTrustKeysetVersion, Status},
};

use super::{
    a22_binary::{Run, refused},
    a22_binary_operators::refused_with,
    a22_binary_writes::{approve, base64url, outcome, refusal, review},
    a22_tls_writes::Stage,
    binary_tenant_fixture::{
        KEYSET, REQUESTER, TENANT, Tenancy, plan, source_text, source_uri, tenancy, untoggled,
        version_uri,
    },
    ledger::{assert_unchanged, ledger},
    wire_fixture::at,
};

/// The hint of a trust source create refused `conflict`.
const SOURCE_CONFLICT: &str = "if an earlier create may have committed, find it by its natural \
                               key (its name, in remote trust-sources list --tenant)";
/// The hint of a keyset version create refused `conflict`.
const VERSION_CONFLICT: &str = "if an earlier create may have committed, find it by its window \
                                (its effective_at and expires_at, in remote keyset-versions \
                                list --tenant --keyset)";
/// The hint of an approve refused `not_approvable`.
const NOT_APPROVABLE: &str = "if an earlier approve of this operation may have committed, read \
                              the operation's outcome (remote operations get)";

/// A destination no egress allowlist entry names.
const UNLISTED: &str = "https://unlisted.example/.well-known/openid-configuration";

const DAY: u64 = 86_400;

/// `at(seconds)` in microseconds since the epoch.
fn micros(seconds: u64) -> i64 {
    let since = at(seconds).duration_since(std::time::UNIX_EPOCH).unwrap();
    i64::try_from(since.as_micros()).unwrap()
}

/// The `x` of the Ed25519 key of the seed `[seed; 32]`.
fn ed25519_x(seed: u8) -> String {
    base64url(
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .as_bytes(),
    )
}

/// The JWK set of the one Ed25519 key of `seed` as `kid`.
fn jwks(kid: &str, seed: u8) -> Value {
    json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": ed25519_x(seed)}]})
}

/// A keyset version create body: [`jwks`] `kid`, `seed`, valid from day
/// `from` to day `to` after the bootstrap, `status`.
fn version_text(kid: &str, seed: u8, (from, to): (u64, u64), status: &str) -> String {
    json!({
        "public_jwks": jwks(kid, seed),
        "effective_at": micros(from * DAY),
        "expires_at": micros(to * DAY),
        "status": status,
        "provenance": {"supplied_by": "a22", "kid": kid},
    })
    .to_string()
}

/// [`source_text`] `name` with the discovery URL `discovery`.
fn source_at(name: &str, discovery: &str) -> String {
    let mut body: Value = serde_json::from_str(&source_text(name)).unwrap();
    body["discovery_url"] = json!(discovery);
    body.to_string()
}

/// An enabled `uploaded_jwks` source `name` on the keyset `keyset` (no
/// destination, so no egress entry is needed).
fn uploaded_text(name: &str, keyset: &str) -> String {
    let mut body: Value = serde_json::from_str(&source_text(name)).unwrap();
    body["kind"] = json!("uploaded_jwks");
    body["discovery_url"] = Value::Null;
    body["jwks_keyset_id"] = json!(keyset);
    body["assertion_profile"] = json!("reusable_jwt");
    body["replay_mode"] = json!("reusable");
    body.to_string()
}

/// The requester's acknowledged `trust-sources create` of `text`, with
/// `--json` (the applied object) or without (the pending lines).
fn create_source(tenancy: &Tenancy, text: &str, json: bool) -> Run {
    let body = tenancy.body(text);
    let mut flags = vec![
        "--tenant",
        TENANT,
        "--body",
        &body,
        "--acknowledge-widening",
    ];
    if json {
        flags.push("--json");
    }
    tenancy.requester.run(&["trust-sources", "create"], &flags)
}

/// The requester's acknowledged `keyset-versions create` of `text` in
/// `ks_a1`, with `--json` or without, as [`create_source`].
fn create_version(tenancy: &Tenancy, text: &str, json: bool) -> Run {
    let body = tenancy.body(text);
    let mut flags = vec![
        "--tenant",
        TENANT,
        "--keyset",
        KEYSET,
        "--body",
        &body,
        "--acknowledge-widening",
    ];
    if json {
        flags.push("--json");
    }
    tenancy
        .requester
        .run(&["keyset-versions", "create"], &flags)
}

/// `run` applied a create at once: exit 0, nothing on standard error, the
/// object of `--json`, at revision 1. Its ID.
fn applied(run: &Run) -> String {
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let object: Value = serde_json::from_str(&run.stdout).unwrap_or_else(|_| panic!("{run:?}"));
    assert_eq!(
        (&object["result"], &object["revision"]),
        (&json!("applied"), &json!(1)),
        "{run:?}"
    );
    object["id"].as_str().unwrap().to_owned()
}

/// `run` is the requester's pending create of `kind`: the operation.
async fn pending(tenancy: &Tenancy, run: &Run, kind: &str) -> Value {
    tenancy
        .pending(run, Some(TENANT), (REQUESTER, kind, 0))
        .await
}

/// `SECOND`'s approve of `operation` is exit 1 with its review, the
/// refusal `code` and then `hint` (if any), nothing on standard output;
/// the ledger unchanged and the operation still pending, as it was.
async fn assert_approve_refused(
    tenancy: &Tenancy,
    operation: &Value,
    code: &str,
    hint: Option<&str>,
) {
    let stage = &tenancy.stage;
    let before = ledger(&stage.pool).await;
    let run = approve(&tenancy.approver, operation, &["--tenant", TENANT]);
    let mut stderr = format!(
        "{}{}",
        review(operation),
        refusal("operations approve", code)
    );
    if let Some(hint) = hint {
        stderr.push_str(&format!("{hint}\n"));
    }
    assert_eq!(
        run,
        Run {
            code: 1,
            stdout: String::new(),
            stderr
        },
        "{operation}"
    );
    assert_unchanged("the refused approve", &before, &ledger(&stage.pool).await);
    let id = operation["id"].as_str().unwrap();
    assert_eq!(&tenancy.operation(Some(TENANT), id).await, operation);
    assert_eq!(outcome(stage, id).await, "pending");
}

/// Writes the keyset `keyset` of `tenant`, enabled.
async fn keyset(stage: &Stage, tenant: &str, keyset: &str) {
    registry::test_support::create_trust_keyset(
        &stage.pool,
        &NewTrustKeyset {
            id: keyset.into(),
            tenant_id: tenant.into(),
            name: format!("keyset-{keyset}"),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

/// Writes, with the registry's bare writer and no check of the service's,
/// the enabled version `id` of `ks_a1`: [`jwks`] `kid`, `seed`, valid from
/// the bootstrap for 30 days.
async fn seeded(stage: &Stage, id: &str, kid: &str, seed: u8) {
    let keys = validate_keyset(&jwks(kid, seed), &KNOWN_ALGORITHMS).unwrap();
    let Value::Object(provenance) = json!({"supplied_by": "a22-seeded"}) else {
        unreachable!()
    };
    registry::test_support::create_trust_keyset_version(
        &stage.pool,
        &NewTrustKeysetVersion {
            id: id.into(),
            tenant_id: TENANT.into(),
            keyset_id: KEYSET.into(),
            public_jwks: serde_json::from_str(keys.public_json()).unwrap(),
            fingerprint: keys.fingerprint().as_str().into(),
            effective_at: at(0),
            expires_at: Some(at(30 * DAY)),
            status: Status::Enabled,
            provenance,
        },
    )
    .await
    .unwrap();
}

/// The number of enabled versions of `ks_a1`.
async fn enabled_versions(stage: &Stage) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM trust_keyset_version WHERE keyset_id = $1 AND status = 'enabled'",
    )
    .bind(KEYSET)
    .fetch_one(&stage.pool)
    .await
    .unwrap()
}

// ---------------------------------------------------------------------------
// The tests

/// With the gate off, a trust source create that cannot apply is refused
/// at the request. The controls: the requester's acknowledged creates of
/// an `oidc_discovery` source `a22-taken` (its destination on the enabled
/// entry) and of an `uploaded_jwks` source on `ks_a1` apply at once (exit
/// 0, revision 1). Then each is exit 1 `conflict` with the trust source
/// create's hint, nothing on standard output, the ledger unchanged: the
/// name `a22-taken` again (and again as an `uploaded_jwks` source: the
/// name is the tenant's, whatever the kind), a destination no egress entry
/// names, and a `jwks_keyset_id` the tenant does not hold (`ks_b1`, which
/// `ten_b` holds, and `ks_zzz`, which no tenant does). The list of
/// `ten_a`'s sources is as the controls left it.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_trust_source_create_that_cannot_apply_is_a_conflict() {
    let tenancy = untoggled().await;
    let stage = &tenancy.stage;
    keyset(stage, "ten_b", "ks_b1").await;
    let taken = applied(&create_source(&tenancy, &source_text("a22-taken"), true));
    let uploaded = applied(&create_source(
        &tenancy,
        &uploaded_text("a22-uploaded", KEYSET),
        true,
    ));
    let list = TRUST_SOURCES.replace("{tenant}", TENANT);
    let listed = tenancy.raw(REQUESTER, &list).await;
    let sources: Value = serde_json::from_str(&listed).unwrap();
    let ids: Vec<&Value> = sources["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|source| &source["id"])
        .collect();
    let mut expected = [json!(taken), json!(uploaded)];
    expected.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    assert_eq!(ids, expected.iter().collect::<Vec<_>>(), "{listed}");

    let before = ledger(&stage.pool).await;
    for (what, text) in [
        ("a name taken", source_text("a22-taken")),
        (
            "a name taken, another kind",
            uploaded_text("a22-taken", KEYSET),
        ),
        ("no egress entry", source_at("a22-unlisted", UNLISTED)),
        ("another tenant's keyset", uploaded_text("a22-b1", "ks_b1")),
        ("no such keyset", uploaded_text("a22-zzz", "ks_zzz")),
    ] {
        let run = create_source(&tenancy, &text, true);
        assert_eq!(
            run,
            refused_with("trust-sources create", "conflict", SOURCE_CONFLICT),
            "{what}"
        );
        assert_unchanged(what, &before, &ledger(&stage.pool).await);
    }
    assert_eq!(tenancy.raw(REQUESTER, &list).await, listed);
    tenancy.finish().await;
}

/// With the gate on, the request of a trust source create checks its
/// destination but not its name or its keyset, and the approve checks
/// them. A destination no egress entry names is exit 1 `conflict` with the
/// create's hint at the request, the ledger unchanged. Pending (exit 0,
/// `expected_revision` 0): two creates named `a22-race`, one on a keyset
/// `ten_a` does not hold (`ks_zzz`), and one of `a22-egress` on the
/// enabled entry. `SECOND` approves the first `a22-race` (applied). Then
/// its approve of the second `a22-race` and of the `ks_zzz` create is exit
/// 1 `not_approvable` with the review and the approve's hint. With the
/// egress entry disabled since the request, the approve of `a22-egress` is
/// exit 1 `conflict` with the review and no hint; each refusal leaves the
/// ledger unchanged and the operation pending as it was. Once the entry
/// is enabled again (an instance-level entry change fixes it) the same
/// approve applies the source.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_approve_of_a_trust_source_create_that_cannot_apply_is_refused() {
    let tenancy = tenancy().await;
    let stage = &tenancy.stage;
    let before = ledger(&stage.pool).await;
    let run = create_source(&tenancy, &source_at("a22-unlisted", UNLISTED), false);
    assert_eq!(
        run,
        refused_with("trust-sources create", "conflict", SOURCE_CONFLICT)
    );
    assert_unchanged(
        "the pending create of no egress entry",
        &before,
        &ledger(&stage.pool).await,
    );

    let kind = "trust_source_create";
    let first = pending(
        &tenancy,
        &create_source(&tenancy, &source_text("a22-race"), false),
        kind,
    )
    .await;
    let second = pending(
        &tenancy,
        &create_source(&tenancy, &source_text("a22-race"), false),
        kind,
    )
    .await;
    let unheld = pending(
        &tenancy,
        &create_source(&tenancy, &uploaded_text("a22-zzz", "ks_zzz"), false),
        kind,
    )
    .await;
    let egress = pending(
        &tenancy,
        &create_source(&tenancy, &source_text("a22-egress"), false),
        kind,
    )
    .await;
    let uri = |operation: &Value| source_uri(plan(operation)["id"].as_str().unwrap());
    let source = tenancy.approved(&first, Some(TENANT), &uri(&first)).await;
    assert_eq!(source["name"], "a22-race", "{source}");

    assert_approve_refused(&tenancy, &second, "not_approvable", Some(NOT_APPROVABLE)).await;
    assert_approve_refused(&tenancy, &unheld, "not_approvable", Some(NOT_APPROVABLE)).await;

    registry::test_support::update_egress_allowlist_entry(
        &stage.pool,
        "egr_a22_tenant",
        1,
        Status::Disabled,
    )
    .await
    .unwrap();
    assert_approve_refused(&tenancy, &egress, "conflict", None).await;
    registry::test_support::update_egress_allowlist_entry(
        &stage.pool,
        "egr_a22_tenant",
        2,
        Status::Enabled,
    )
    .await
    .unwrap();
    let source = tenancy.approved(&egress, Some(TENANT), &uri(&egress)).await;
    assert_eq!(source["name"], "a22-egress", "{source}");
    tenancy.finish().await;
}

/// With the gate off, an enabled keyset version create is compared with
/// the enabled versions whose windows intersect its own. The control: the
/// requester's enabled create of the `kid` `a22-k` (key 1, days 0 to 30)
/// applies. Then, each exit 1 `conflict` with the keyset version create's
/// hint and the ledger unchanged: `a22-k` with key 2 (days 10 to 40), and
/// key 1 under the `kid` `a22-other` (days 10 to 40). Each compatible
/// create applies: `a22-k` with key 1 again (days 10 to 40), `a22-k` with
/// key 2 in a window no enabled version's intersects (days 41 to 70), and
/// a disabled create of `a22-k` with key 2 in days 0 to 30 (a disabled
/// create runs neither check). That version's acknowledged enable is then
/// exit 1 `conflict` (its enable does run the check) with no hint, the
/// ledger unchanged.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_keyset_version_create_of_an_incompatible_key_is_a_conflict() {
    let tenancy = untoggled().await;
    let stage = &tenancy.stage;
    applied(&create_version(
        &tenancy,
        &version_text("a22-k", 1, (0, 30), "enabled"),
        true,
    ));
    let before = ledger(&stage.pool).await;
    for (what, text) in [
        (
            "a kid with another key",
            version_text("a22-k", 2, (10, 40), "enabled"),
        ),
        (
            "a key under another kid",
            version_text("a22-other", 1, (10, 40), "enabled"),
        ),
    ] {
        let run = create_version(&tenancy, &text, true);
        assert_eq!(
            run,
            refused_with("keyset-versions create", "conflict", VERSION_CONFLICT),
            "{what}"
        );
        assert_unchanged(what, &before, &ledger(&stage.pool).await);
    }
    for text in [
        version_text("a22-k", 1, (10, 40), "enabled"),
        version_text("a22-k", 2, (41, 70), "enabled"),
    ] {
        applied(&create_version(&tenancy, &text, true));
    }
    let disabled = applied(&create_version(
        &tenancy,
        &version_text("a22-k", 2, (0, 30), "disabled"),
        true,
    ));
    let before = ledger(&stage.pool).await;
    let run = tenancy.requester.run(
        &["keyset-versions", "enable"],
        &[
            "--tenant",
            TENANT,
            "--keyset",
            KEYSET,
            "--version",
            &disabled,
            "--expected-revision",
            "1",
            "--acknowledge-widening",
        ],
    );
    assert_eq!(run, refused("keyset-versions enable", "conflict"));
    assert_unchanged(
        "the incompatible enable",
        &before,
        &ledger(&stage.pool).await,
    );
    let read: Value =
        serde_json::from_str(&tenancy.raw(REQUESTER, &version_uri(&disabled)).await).unwrap();
    assert_eq!(
        (&read["status"], &read["revision"]),
        (&json!("disabled"), &json!(1))
    );
    tenancy.finish().await;
}

/// With the gate off, the ninth enabled version of a keyset is refused.
/// The controls: eight enabled creates of distinct `kid`s and keys apply,
/// each exit 0. The ninth enabled create is exit 1 `conflict` with the
/// keyset version create's hint, the ledger unchanged and eight versions
/// enabled; the same body disabled applies (a disabled create runs no
/// check).
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_keyset_version_create_past_eight_enabled_is_a_conflict() {
    let tenancy = untoggled().await;
    let stage = &tenancy.stage;
    for n in 0..8 {
        let kid = format!("a22-cap-{n}");
        applied(&create_version(
            &tenancy,
            &version_text(&kid, 10 + n, (0, 30), "enabled"),
            true,
        ));
    }
    assert_eq!(enabled_versions(stage).await, 8);
    let before = ledger(&stage.pool).await;
    let run = create_version(
        &tenancy,
        &version_text("a22-cap-8", 18, (0, 30), "enabled"),
        true,
    );
    assert_eq!(
        run,
        refused_with("keyset-versions create", "conflict", VERSION_CONFLICT)
    );
    assert_unchanged("the ninth enabled", &before, &ledger(&stage.pool).await);
    assert_eq!(enabled_versions(stage).await, 8);
    applied(&create_version(
        &tenancy,
        &version_text("a22-cap-8", 18, (0, 30), "disabled"),
        true,
    ));
    assert_eq!(enabled_versions(stage).await, 8);
    tenancy.finish().await;
}

/// With the gate on, the approve of a pending enabled keyset version
/// create checks the keyset as it then is. Pending (exit 0): an enabled
/// create of the `kid` `a22-k` with key 2, an enabled create of `a22-cap`
/// (key 30) and a disabled create of `a22-k` with key 2. Then an enabled
/// `a22-k` with key 1 is written beside the requests (the registry's bare
/// writer), and `SECOND`'s approve of the `a22-k` create (a `kid` with
/// another key, one version enabled) is exit 1 `not_approvable` with the
/// review and the approve's hint. Seven more enabled versions of their own
/// `kid`s and keys are written, eight enabled in all, and the approve of
/// the compatible `a22-cap` create (a ninth enabled version) is the same
/// refusal. Each leaves the ledger unchanged and the operation pending.
/// The approve of the disabled create applies it, disabled at revision 1.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_approve_of_an_incompatible_keyset_version_create_is_not_approvable() {
    let tenancy = tenancy().await;
    let stage = &tenancy.stage;
    let kind = "trust_keyset_version_create";
    let other_key = pending(
        &tenancy,
        &create_version(
            &tenancy,
            &version_text("a22-k", 2, (0, 30), "enabled"),
            false,
        ),
        kind,
    )
    .await;
    let ninth = pending(
        &tenancy,
        &create_version(
            &tenancy,
            &version_text("a22-cap", 30, (0, 30), "enabled"),
            false,
        ),
        kind,
    )
    .await;
    let disabled = pending(
        &tenancy,
        &create_version(
            &tenancy,
            &version_text("a22-k", 2, (0, 30), "disabled"),
            false,
        ),
        kind,
    )
    .await;
    seeded(stage, "kv_seeded_k", "a22-k", 1).await;
    assert_eq!(enabled_versions(stage).await, 1);
    assert_approve_refused(&tenancy, &other_key, "not_approvable", Some(NOT_APPROVABLE)).await;
    for n in 0..7 {
        seeded(
            stage,
            &format!("kv_seeded_{n}"),
            &format!("a22-s-{n}"),
            40 + n,
        )
        .await;
    }
    assert_eq!(enabled_versions(stage).await, 8);
    assert_approve_refused(&tenancy, &ninth, "not_approvable", Some(NOT_APPROVABLE)).await;
    let id = plan(&disabled)["version_id"].as_str().unwrap().to_owned();
    let version = tenancy
        .approved(&disabled, Some(TENANT), &version_uri(&id))
        .await;
    assert_eq!(
        (&version["status"], &version["revision"]),
        (&json!("disabled"), &json!(1))
    );
    assert_eq!(enabled_versions(stage).await, 8);
    tenancy.finish().await;
}
