//! M1a-4's two gated writes of a tenant ([`super::m1a_4`], steps 4 and 5):
//! a keyset version and a trust source. A helper module with no tests of
//! its own.

use std::time::UNIX_EPOCH;

use serde_json::{Value, json};
use skyoauth_service::persistence::registry;

use super::helpers::unchanged_line;
use super::installation::{Installation, assert_written, text};
use super::m1a_4_wire::{
    Operator, PENDING_TABLES, decide, delta, events, operation, operation_lines, pending, plan,
    refused,
};
use super::runner::{Transcript, count};
use crate::security::ledger::ledger;
use crate::security::wire_fixture::at;

/// The two partner CIs: their issuers and discovery documents, each with
/// an egress allowlist entry.
const PARTNER_ISSUER: &str = "https://ci.partner.example";
pub(super) const PARTNER_DISCOVERY: &str =
    "https://ci.partner.example/.well-known/openid-configuration";
const RELEASE_ISSUER: &str = "https://ci.release.example";
pub(super) const RELEASE_DISCOVERY: &str =
    "https://ci.release.example/.well-known/openid-configuration";
/// The audience the sources accept for their proofs.
const PROOF_AUDIENCE: &str = "https://skyoauth.example";

/// The keys of the two versions: the RFC 7517 appendix A.1 P-256 public
/// key and the P-256 point 2G (as `security::a05` and `security::a04`
/// use them). Never printed.
const SIGNING_A: (&str, &str) = (
    "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
    "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
);
const SIGNING_B: (&str, &str) = (
    "fPJ7GI0DT36KUjgDBLUaw8CJaeJ38hs1pgtI_EdmmXg",
    "B3dVENuO0EApPZrGn3Qw27p9reY86YIpngS3nSJ4c9E",
);
/// The value of the private `d` the refused upload carries: a placeholder,
/// not a key. A JWK is refused on the presence of a private member,
/// whatever its value (`skyoauth_service::jwk`), so no real vector is
/// needed. Registered as a secret all the same, so a transcript that
/// echoes the refused upload fails; never printed.
pub(super) const PRIVATE_D: &str = "placeholder-not-a-private-scalar";

const DAY: u64 = 86_400;

/// `days` after bootstrap, in microseconds since the epoch.
fn micros(days: u64) -> i64 {
    let since = at(days * DAY).duration_since(UNIX_EPOCH).unwrap();
    i64::try_from(since.as_micros()).unwrap()
}

/// A time of the wire as a transcript shows it: whole days after bootstrap.
fn day(time: &Value) -> String {
    let after = time.as_i64().expect("a time") - micros(0);
    let per_day = micros(1) - micros(0);
    assert!(after % per_day == 0, "not a whole day: {time}");
    format!("day {}", count(after / per_day))
}

/// The one-key set of `kid` on the P-256 point `(x, y)`.
fn key_set(kid: &str, (x, y): (&str, &str)) -> Value {
    json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": kid, "x": x, "y": y}]})
}

/// The body of a keyset version create of `keys`, from day `from` to day
/// `until` or with no end.
fn version_body(keys: Value, from: u64, until: Option<u64>) -> Value {
    json!({
        "public_jwks": keys, "effective_at": micros(from), "expires_at": until.map(micros),
        "status": "enabled",
        "provenance": {"uploaded_by": "trust_admin", "file": "signing.jwks.json"},
    })
}

/// A version of the wire, uploaded as `kid`, as a transcript shows it. The
/// served version holds no key, so the `kid` is the upload's, not read back.
fn version_line(kid: &str, version: &Value) -> String {
    assert!(version["public_jwks"].is_null(), "a served key: {version}");
    let from = day(&version["effective_at"]);
    let window = if version["expires_at"].is_null() {
        format!("from {from}")
    } else {
        format!("{from} to {}", day(&version["expires_at"]))
    };
    format!(
        "{} (the {kid} upload): {window}, {}, revision {}",
        text(version, "id"),
        text(version, "status"),
        count(version["revision"].as_i64().expect("a revision"))
    )
}

/// The tenant's keyset and its first version, written while the gate is
/// off: the last of the setup.
pub(super) async fn first_version(
    installation: &mut Installation,
    t: &mut Transcript,
    trust: &Operator,
    tenant: &str,
) -> (String, Value) {
    t.command(
        "operator remote keysets create --tenant ID --name uploaded-keys --status enabled --acknowledge-widening",
    );
    let created = installation
        .created(
            trust.leaf,
            ["keysets", "create"],
            &[
                "--tenant",
                tenant,
                "--name",
                "uploaded-keys",
                "--status",
                "enabled",
                "--acknowledge-widening",
            ],
            &trust.actor,
            &[("trust_keyset.create", "success_widening")],
        )
        .await;
    assert!(
        created["tenant_id"] == tenant
            && created["name"] == "uploaded-keys"
            && created["status"] == "enabled"
            && created["revision"] == 1,
        "the keyset is not the one asked for: {created}"
    );
    let keyset = text(&created, "id").to_owned();
    t.output(&[format!("keyset: {keyset} (uploaded-keys), enabled")]);

    t.command(
        "operator remote keyset-versions create --tenant ID --keyset ID --body signing-a.json --acknowledge-widening",
    );
    let body = version_body(key_set("signing-a", SIGNING_A), 0, Some(30));
    let file = installation.body_file("signing-a.json", &body);
    let written = installation
        .created(
            trust.leaf,
            ["keyset-versions", "create"],
            &[
                "--tenant",
                tenant,
                "--keyset",
                &keyset,
                "--body",
                &file,
                "--acknowledge-widening",
            ],
            &trust.actor,
            &[("trust_keyset_version.create", "success_widening")],
        )
        .await;
    t.output(&[format!("version {}", version_line("signing-a", &written))]);
    (keyset, written)
}

/// Step 4: a gated keyset version (A04, A05).
#[allow(clippy::too_many_arguments)]
pub(super) async fn keyset_version(
    installation: &mut Installation,
    t: &mut Transcript,
    first: &Operator,
    trust: &Operator,
    tenant: &str,
    keyset: &str,
    written: &Value,
) {
    let path = ["--tenant", tenant, "--keyset", keyset];
    t.caption("A gated keyset version (A04, A05): the trust_admin uploads a rotation key");
    t.note("The body holds a P-256 key \"signing-b\" with its private \"d\"");
    t.command(
        "operator remote keyset-versions create --tenant ID --keyset ID --body private.json --acknowledge-widening",
    );
    let mut private = key_set("signing-b", SIGNING_B);
    private["keys"][0]["d"] = json!(PRIVATE_D);
    let file = installation.body_file("private.json", &version_body(private, 20, None));
    let before = ledger(installation.pool()).await;
    let flags = [&path[..], &["--body", &file, "--acknowledge-widening"]].concat();
    let line = refused(
        installation,
        trust,
        ["keyset-versions", "create"],
        &flags,
        "invalid_request",
    );
    let unchanged = unchanged_line(installation.pool(), "the private upload", &before).await;
    t.output(&[line, unchanged]);

    t.note("The body holds \"signing-b\" with \"use\": \"sig\", from day 20, enabled");
    t.command(
        "operator remote keyset-versions create --tenant ID --keyset ID --body signing-b.json --acknowledge-widening",
    );
    // A member the upload accepts and the projection drops: the plan's
    // members below are the projection's, not the upload's.
    let mut rotation_set = key_set("signing-b", SIGNING_B);
    rotation_set["keys"][0]["use"] = json!("sig");
    let file = installation.body_file("signing-b.json", &version_body(rotation_set, 20, None));
    let before = ledger(installation.pool()).await;
    let flags = [&path[..], &["--body", &file, "--acknowledge-widening"]].concat();
    let rotation = pending(installation, trust, ["keyset-versions", "create"], &flags);
    assert_eq!(rotation.expected_revision, 0);
    let mut lines = vec![format!(
        "result: pending, not applied: operation {}, expected revision 0",
        rotation.id
    )];
    lines.extend(
        events(
            installation,
            &[(
                "administrative_operation.create",
                trust,
                &rotation.id,
                "success",
            )],
        )
        .await,
    );
    lines.extend(
        delta(
            installation.pool(),
            "the rotation key",
            &before,
            &PENDING_TABLES,
        )
        .await,
    );
    t.output(&lines);

    t.command("operator remote operations get --tenant ID --operation ID, the trust_admin");
    let body = operation(
        installation,
        trust,
        Some(tenant),
        &rotation,
        trust,
        "trust_keyset_version_create",
        "pending",
    );
    let planned = plan(&body);
    let second_version = text(&planned, "version_id").to_owned();
    let projection: Value = serde_json::from_str(text(&planned, "public_jwks")).unwrap();
    assert!(
        projection == key_set("signing-b", SIGNING_B),
        "the plan is not the upload's public projection"
    );
    let mut lines = operation_lines(&body).to_vec();
    lines.push(format!(
        "  plan: version {second_version}, public_jwks: kid signing-b, members crv, kid, kty, x, y"
    ));
    lines.push(
        "  (the upload's public projection, without its \"use\"; never the raw upload)".into(),
    );
    t.output(&lines);
    t.command("operator remote keyset-versions list --tenant ID --keyset ID");
    let listed = installation.read(trust.leaf, ["keyset-versions", "list"], &path);
    assert_eq!(
        listed["versions"],
        json!([written]),
        "the keyset's versions moved"
    );
    t.output(&[format!(
        "one version: {}",
        version_line("signing-a", written)
    )]);

    t.caption(
        "The trust_admin cannot approve its own upload; the first security_admin approves it",
    );
    t.command(APPROVE_TENANT);
    let before = ledger(installation.pool()).await;
    let mut lines = decide(installation, trust, "approve", Some(tenant), &rotation).refused(
        "approve",
        true,
        "refused by the server: forbidden",
    );
    lines.push(unchanged_line(installation.pool(), "the trust_admin's approve", &before).await);
    t.output(&lines);

    t.command(APPROVE_TENANT);
    let before = ledger(installation.pool()).await;
    let answer = decide(installation, first, "approve", Some(tenant), &rotation).applied();
    let rotated = answer["object"].clone();
    assert!(
        rotated["id"] == second_version.as_str()
            && rotated["keyset_id"] == keyset
            && rotated["effective_at"] == micros(20)
            && rotated["expires_at"].is_null()
            && rotated["status"] == "enabled",
        "the version is not the upload: {answer}"
    );
    let row = registry::get_trust_keyset_version(installation.pool(), tenant, &second_version)
        .await
        .unwrap();
    assert!(
        Value::Object(row.public_jwks) == projection,
        "the stored key is not the upload's projection"
    );
    let mut lines = vec![format!(
        "result: applied: version {second_version} as uploaded, enabled, from day 20"
    )];
    lines.extend(
        events(
            installation,
            &[
                (
                    "administrative_operation.approve",
                    first,
                    &rotation.id,
                    "success",
                ),
                (
                    "trust_keyset_version.create",
                    trust,
                    &second_version,
                    "success",
                ),
            ],
        )
        .await,
    );
    lines.extend(
        delta(
            installation.pool(),
            "the rotation's approval",
            &before,
            &[
                "administrative_operation",
                "audit_chain_head",
                "audit_event",
                "trust_keyset_version",
            ],
        )
        .await,
    );
    let read = operation(
        installation,
        trust,
        Some(tenant),
        &rotation,
        trust,
        "trust_keyset_version_create",
        "applied",
    );
    lines.push(format!("the operation is {}", text(&read, "outcome")));
    t.output(&lines);

    t.command("operator remote keyset-versions list --tenant ID --keyset ID");
    let listed = installation.read(trust.leaf, ["keyset-versions", "list"], &path);
    let mut expected = [written.clone(), rotated.clone()];
    expected.sort_by(|a, b| text(a, "id").cmp(text(b, "id")));
    assert_eq!(listed["versions"], json!(expected), "the keyset's versions");
    // A04's overlap: the first window ends after the second begins.
    assert!(written["expires_at"] == micros(30) && rotated["effective_at"] == micros(20));
    let mut lines = vec![format!("keyset {keyset}, its ID unchanged, two versions:")];
    lines.extend(expected.iter().map(|version| {
        let kid = if version["id"] == written["id"] {
            "signing-a"
        } else {
            "signing-b"
        };
        format!("  {}", version_line(kid, version))
    }));
    lines.push("  the windows overlap from day 20 to day 30; signing-a is untouched".into());
    t.output(&lines);
}

/// The approve on a tenant's path, as the transcript shows it.
const APPROVE_TENANT: &str = "operator remote operations approve --tenant ID --operation ID --request-digest=DIGEST --expected-revision 0";

/// The body of a source create named `name` on `issuer`, discovered at
/// `discovery`: reusable JWTs.
pub(super) fn source_body(name: &str, issuer: &str, discovery: &str) -> Value {
    json!({
        "name": name, "kind": "oidc_discovery", "exact_issuer": issuer,
        "discovery_url": discovery, "jwks_keyset_id": null, "token_review_endpoint": null,
        "ca_bundle_ref": null, "ca_fingerprint": null, "reviewer_credential_ref": null,
        "review_timeout_ms": null, "audiences": [PROOF_AUDIENCE], "algorithms": ["RS256"],
        "proof_bounds": {"max_ttl_s": 600}, "assertion_profile": "reusable_jwt",
        "stale_revocation_acknowledged": null, "replay_mode": "reusable",
        "status": "enabled",
    })
}

/// The `trust_admin`'s gated create of `body`, shown: the pending operation
/// and the ID its plan gives the source, which is not found.
async fn request_source(
    installation: &mut Installation,
    t: &mut Transcript,
    trust: &Operator,
    tenant: &str,
    body: &Value,
) -> (super::m1a_4_wire::Pending, String) {
    let name = text(body, "name");
    t.command(format!(
        "operator remote trust-sources create --tenant ID --body {name}.json --acknowledge-widening"
    ));
    let file = installation.body_file(&format!("{name}.json"), body);
    let before = ledger(installation.pool()).await;
    let request = pending(
        installation,
        trust,
        ["trust-sources", "create"],
        &[
            "--tenant",
            tenant,
            "--body",
            &file,
            "--acknowledge-widening",
        ],
    );
    assert_eq!(request.expected_revision, 0);
    let mut lines = vec![format!(
        "result: pending, not applied: operation {}, expected revision 0",
        request.id
    )];
    lines.extend(
        events(
            installation,
            &[(
                "administrative_operation.create",
                trust,
                &request.id,
                "success",
            )],
        )
        .await,
    );
    lines.extend(delta(installation.pool(), name, &before, &PENDING_TABLES).await);
    let read = operation(
        installation,
        trust,
        Some(tenant),
        &request,
        trust,
        "trust_source_create",
        "pending",
    );
    let source = text(&plan(&read), "id").to_owned();
    refused(
        installation,
        trust,
        ["trust-sources", "get"],
        &["--tenant", tenant, "--source", &source],
        "not_found",
    );
    lines.push(format!(
        "source {source}, as the operation plans it: not found"
    ));
    t.output(&lines);
    (request, source)
}

/// Step 5: a gated trust source (A05). `partner_entry` is the egress
/// allowlist entry of the partner's discovery document.
pub(super) async fn trust_source(
    installation: &mut Installation,
    t: &mut Transcript,
    first: &Operator,
    second: &Operator,
    trust: &Operator,
    tenant: &str,
    partner_entry: &str,
) {
    t.caption("A gated trust source (A05): the trust_admin asks for a partner CI source");
    let partner = source_body("partner-ci", PARTNER_ISSUER, PARTNER_DISCOVERY);
    let (request, source) = request_source(installation, t, trust, tenant, &partner).await;

    t.caption("Its egress entry is disabled before the approval: the approval writes nothing");
    t.command("operator remote egress-allowlist disable --entry ID --expected-revision 1");
    let disabled = installation
        .created(
            first.leaf,
            ["egress-allowlist", "disable"],
            &["--entry", partner_entry, "--expected-revision", "1"],
            &first.actor,
            &[("egress_allowlist_entry.disable", "success")],
        )
        .await;
    assert!(disabled["status"] == "disabled" && disabled["revision"] == 2);
    t.output(&[format!(
        "egress entry {partner_entry}: disabled, revision 2 (not widening: applied at once)"
    )]);
    t.command(APPROVE_TENANT);
    let before = ledger(installation.pool()).await;
    let mut lines = decide(installation, second, "approve", Some(tenant), &request).refused(
        "approve",
        true,
        "refused by the server: conflict",
    );
    lines.push(unchanged_line(installation.pool(), "the partner source's approve", &before).await);
    let read = operation(
        installation,
        trust,
        Some(tenant),
        &request,
        trust,
        "trust_source_create",
        "pending",
    );
    lines.push(format!("the operation is still {}", text(&read, "outcome")));
    t.output(&lines);

    t.command("operator remote operations cancel --tenant ID --operation ID, the trust_admin");
    let before = ledger(installation.pool()).await;
    let answer = decide(installation, trust, "cancel", Some(tenant), &request).applied();
    assert!(answer["id"] == request.id.as_str() && answer["outcome"] == "cancelled");
    let read = operation(
        installation,
        trust,
        Some(tenant),
        &request,
        trust,
        "trust_source_create",
        "cancelled",
    );
    let mut lines = operation_lines(&read).to_vec();
    lines.extend(
        events(
            installation,
            &[(
                "administrative_operation.cancel",
                trust,
                &request.id,
                "success",
            )],
        )
        .await,
    );
    lines.extend(delta(installation.pool(), "the cancel", &before, &PENDING_TABLES).await);
    refused(
        installation,
        trust,
        ["trust-sources", "get"],
        &["--tenant", tenant, "--source", &source],
        "not_found",
    );
    t.output(&lines);

    t.caption("A source on a listed destination: a distinct security_admin's approval writes it");
    let release = source_body("release-ci", RELEASE_ISSUER, RELEASE_DISCOVERY);
    let (request, source) = request_source(installation, t, trust, tenant, &release).await;
    t.command(APPROVE_TENANT);
    let before = ledger(installation.pool()).await;
    let answer = decide(installation, second, "approve", Some(tenant), &request).applied();
    assert_eq!(answer["object"]["id"], source.as_str(), "{answer}");
    let mut lines = vec![format!("result: applied: source {source}")];
    lines.extend(
        events(
            installation,
            &[
                (
                    "administrative_operation.approve",
                    second,
                    &request.id,
                    "success",
                ),
                ("trust_source.create", trust, &source, "success"),
            ],
        )
        .await,
    );
    lines.extend(
        delta(
            installation.pool(),
            "the release source's approval",
            &before,
            &[
                "administrative_operation",
                "audit_chain_head",
                "audit_event",
                "trust_source",
            ],
        )
        .await,
    );
    let read = operation(
        installation,
        trust,
        Some(tenant),
        &request,
        trust,
        "trust_source_create",
        "applied",
    );
    lines.push(format!("the operation is {}", text(&read, "outcome")));
    t.output(&lines);

    t.command("operator remote trust-sources get --tenant ID --source ID");
    let stored = installation.read(
        trust.leaf,
        ["trust-sources", "get"],
        &["--tenant", tenant, "--source", &source],
    );
    // Every member of the body, the policy's included, as requested.
    assert_written("the release source", &stored, &release);
    assert_eq!(stored, answer["object"]);
    t.output(&[format!(
        "source {source} (release-ci): {}, {}, revision 1, as the body asked",
        text(&stored, "kind"),
        text(&stored, "status")
    )]);
}
