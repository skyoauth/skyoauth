//! A05 with the built `skyoauth-operator` binary against the real admin
//! listener: the keyset version upload refusals and the egress allowlist
//! create refusals of A05's M1a stage, sent by `remote keyset-versions
//! create` and `remote egress-allowlist create` (`docs/proposals/
//! operator-cli-remote.md`, "S9b PR 2b, the keyset-version writes, as
//! built" and "S9b PR 4b, the egress allowlist writes, as built"), run as a
//! process over real mutual TLS on the stage of
//! [`super::binary_tenant_fixture`], with `widening_second_approver` off
//! ([`untoggled`]) and on ([`tenancy`], turned on through the binaries).
//! [`super::a05_wire`] sends the same refusals with the harness's client
//! and the gate off; [`super::a05`] pins the registry's reasons. The trust
//! source refusals through the binary are [`super::a05_binary_sources`]'s.
//!
//! **What is expected**, from `docs/contracts/public-api.md` and the
//! proposal, never from what the service answers:
//!
//! - The keyset version create (the row `.../keysets/{keyset}/versions`):
//!   "`public_jwks` passes the upload checks under the allowed algorithms
//!   before the transaction: a refused upload, a private member in
//!   `provenance` ... is 400 `invalid_request` and writes nothing,
//!   whatever the gate"; without the acknowledgement 422
//!   `widening_not_acknowledged`; applied (201) with the gate off, 202
//!   pending with it on, an instance `security_admin` approving.
//! - The egress allowlist create (the row `/admin/v1/egress-allowlist`):
//!   "without the acknowledgement a create, enabled or disabled, is 422
//!   `widening_not_acknowledged`, gate on or off; a destination the IR-152
//!   rule refuses is 400 `invalid_request`, after the authorization (403)
//!   and the acknowledgement (422), applied or pending alike".
//! - The binary (the proposal): the `--body` file is checked for JSON
//!   syntax only, "The server's schema is the one check of the members",
//!   and a create's destination rule "is the service's alone, and its 400
//!   is exit 1"; a refusal is exit 1, `skyoauth-operator: remote COMMAND:
//!   refused by the server: CODE` on standard error and nothing on standard
//!   output; `widening_not_acknowledged` adds its hint, and a 400 adds
//!   nothing (PR 4b's messages: "404, 400 and an enable's `conflict` (its
//!   stored destination refused) add nothing"; PR 2b's "Messages" names no
//!   hint for a keyset write's 400).
//!
//! **Why a refusal is the intended guard's.** Each refused body differs from
//! its route's control only in the member under test (the bad key or
//! member, the destination), and the control is sent through the same
//! binary, credential and flags, before and after the refusals: applied
//! with the gate off, pending and then approved with it on. "Refused by the
//! server" shows the request was sent (the binary does not check keys or
//! destinations itself), and with the gate on a 400 in place of the 202
//! shows the upload check, or the destination rule, refusing before the
//! gate queues anything. After each refusal the ledger (every table and the
//! audit chain's head, `super::ledger`) and the route's read are as before,
//! and no answer, read or stored key set names a JWK private member.
//! The 400 carries no reason: a private member or a key reference member
//! in a key is also outside its key type's member allowlist, which the
//! upload check refuses on its own (`UnexpectedMember`; with `x5u` dropped
//! from the reference members the upload is still refused, mutation check
//! of 2026-12-23), so for the keys these tests do not tell those checks
//! apart; [`super::a05`] pins the reason at library level.
//!
//! **Not covered here.** The token-header negatives, the unsafe key URL at
//! fetch, the discovered `jwks_uri` and the fetch through a disabled entry
//! need the verifier and the fetcher, which do not exist (see
//! [`super::a05`]). The binary's exits 5 and 6 are the operator's own
//! tests'.
//!
//! **A05 partial: no claim.** Registered on A05's planned M1a stage, these
//! count for nothing. The binary runs as in [`super::a22_binary`]
//! (`SKYOAUTH_OPERATOR_BIN`, which must be set: the tests fail otherwise).

use serde_json::{Value, json};
use skyoauth_service::admin_http::{EGRESS_ALLOWLIST, EGRESS_ENTRY, KEYSET_VERSIONS};

use super::{
    a05_wire::{
        ED25519_D, P256_D, P256_X, P256_Y, RSA_N, UNSAFE, WILDCARD, assert_no_private_member,
    },
    a22_binary::{Run, Workstation, refused},
    a22_tls_writes::SECOND,
    binary_tenant_fixture::{
        ED25519_X, KEYSET, OTHER, REQUESTER, TENANT, Tenancy, plan, printed_json, tenancy,
        unacknowledged, untoggled, version_uri,
    },
    ledger::{assert_unchanged, changed_tables, ledger},
    wire_fixture::at,
};

const DAY: u64 = 86_400;

/// Whether the stage's `widening_second_approver` is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Gate {
    Off,
    On,
}

impl Gate {
    pub(super) async fn stage(self) -> Tenancy {
        match self {
            Gate::Off => untoggled().await,
            Gate::On => tenancy().await,
        }
    }
}

/// `run` is the refusal `expected`; the ledger and `leaf`'s read of `read`
/// are as they were before it. `send` runs the binary.
pub(super) async fn assert_refused(
    tenancy: &Tenancy,
    what: &str,
    (leaf, read): (&'static str, &str),
    send: impl FnOnce() -> Run,
    expected: &Run,
) {
    let read_before = tenancy.raw(leaf, read).await;
    let before = ledger(&tenancy.stage.pool).await;
    let run = send();
    assert_eq!(&run, expected, "{what}");
    assert_unchanged(what, &before, &ledger(&tenancy.stage.pool).await);
    let read_after = tenancy.raw(leaf, read).await;
    assert_eq!(read_after, read_before, "{what}: the read after it");
    assert_no_private_member(&serde_json::from_str(&read_after).unwrap(), what);
}

// ---------------------------------------------------------------------------
// The keyset version create

/// `seconds` after the stage's bootstrap, in microseconds since the epoch.
fn micros(seconds: u64) -> i64 {
    let since = at(seconds).duration_since(std::time::UNIX_EPOCH).unwrap();
    i64::try_from(since.as_micros()).unwrap()
}

fn ed25519() -> Value {
    json!({"kty": "OKP", "crv": "Ed25519", "kid": "a05-ed25519", "x": ED25519_X})
}

fn p256() -> Value {
    json!({"kty": "EC", "crv": "P-256", "kid": "a05-p256", "x": P256_X, "y": P256_Y})
}

fn rsa() -> Value {
    json!({"kty": "RSA", "alg": "RS256", "kid": "a05-rsa", "n": RSA_N, "e": "AQAB"})
}

fn with(mut key: Value, member: &str, value: Value) -> Value {
    key[member] = value;
    key
}

/// A create body of an enabled version of `keys`, valid for 30 days from
/// the bootstrap, with `provenance`; no `acknowledge_widening` (only the
/// flag gives it).
fn version_text(keys: Vec<Value>, provenance: Value) -> String {
    json!({
        "public_jwks": {"keys": keys},
        "effective_at": micros(0),
        "expires_at": micros(30 * DAY),
        "status": "enabled",
        "provenance": provenance,
    })
    .to_string()
}

/// The control's body: the public Ed25519, P-256 and RSA keys, the keys the
/// refused uploads add a private or reference member to.
fn control_text() -> String {
    version_text(
        vec![ed25519(), p256(), rsa()],
        json!({"supplied_by": "a05"}),
    )
}

/// The refused uploads, each valid but for its one fault: what it is and
/// its body.
fn refused_uploads() -> Vec<(String, String)> {
    let provenance = json!({"supplied_by": "a05"});
    let mut keys: Vec<(String, Value)> = vec![
        (
            "the RFC 8037 Ed25519 private key (OKP d)".into(),
            with(ed25519(), "d", json!(ED25519_D)),
        ),
        (
            "the RFC 7517 P-256 private key (EC d)".into(),
            with(p256(), "d", json!(P256_D)),
        ),
        (
            "an oct key (k)".into(),
            json!({"kty": "oct", "kid": "a05-oct", "k": P256_D}),
        ),
    ];
    for member in ["d", "p", "q", "dp", "dq", "qi"] {
        keys.push((
            format!("an RSA key with {member}"),
            with(rsa(), member, json!(P256_D)),
        ));
    }
    let oth = json!([{"r": P256_D, "t": P256_D}]);
    keys.push(("an RSA key with oth".into(), with(rsa(), "oth", oth)));
    for (what, member, value) in [
        ("jku", "jku", json!("https://keys.a05.example/jwks.json")),
        ("x5u", "x5u", json!("https://keys.a05.example/cert.pem")),
        ("x5c", "x5c", json!(["MIIBszCCAVmgAwIBAgIUQ2VydGlmaWNhdGU"])),
        ("an embedded jwk", "jwk", ed25519()),
        (
            "jku of an http metadata URL",
            "jku",
            json!("http://169.254.169.254/latest/meta-data/"),
        ),
    ] {
        keys.push((
            format!("the Ed25519 key with {what}"),
            with(ed25519(), member, value),
        ));
    }
    let mut table: Vec<(String, String)> = keys
        .into_iter()
        .map(|(what, key)| {
            let text = version_text(vec![key], provenance.clone());
            (format!("an upload of {what}"), text)
        })
        .collect();
    // The good keys next to a bad one, before and after it: the whole
    // upload is refused.
    let bad = with(p256(), "d", json!(P256_D));
    for (what, keys) in [
        ("before", vec![ed25519(), bad.clone()]),
        ("after", vec![bad, ed25519()]),
    ] {
        let what = format!("an upload of the Ed25519 key {what} a P-256 private key");
        table.push((what, version_text(keys, provenance.clone())));
    }
    table.push((
        "a public upload whose provenance holds a private member in an array".into(),
        version_text(
            vec![ed25519()],
            json!({"supplied_by": "a05", "material": [{"d": ED25519_D}]}),
        ),
    ));
    table
}

/// `REQUESTER`'s `keyset-versions create` of the file `body` in `ks_a1`,
/// with `--acknowledge-widening` when `acknowledged`, then `more`.
fn create_version(tenancy: &Tenancy, body: &str, acknowledged: bool, more: &[&str]) -> Run {
    let mut flags = vec!["--tenant", TENANT, "--keyset", KEYSET, "--body", body];
    if acknowledged {
        flags.push("--acknowledge-widening");
    }
    flags.extend(more);
    tenancy
        .requester
        .run(&["keyset-versions", "create"], &flags)
}

/// The control upload through the binary: with the gate off applied at
/// once (exit 0, `--json` the version as its read serves it, revision 1),
/// with it on pending and then applied by `SECOND`'s approve; either way the
/// version's own table and the audit chain change (and the operation's
/// table with the gate on), and its stored key set is the three public keys,
/// each found by its `kid` with its public members, and no private member.
/// The version.
async fn keyset_control(tenancy: &Tenancy, gate: Gate, what: &str) -> Value {
    let stage = &tenancy.stage;
    let before = ledger(&stage.pool).await;
    let body = tenancy.body(&control_text());
    let (version, mut expected) = match gate {
        Gate::Off => {
            let run = create_version(tenancy, &body, true, &["--json"]);
            let printed: Value =
                serde_json::from_str(&run.stdout).unwrap_or_else(|_| panic!("{what}: {run:?}"));
            let id = printed["id"].as_str().unwrap().to_owned();
            let read = tenancy.raw(REQUESTER, &version_uri(&id)).await;
            let expected = Run {
                code: 0,
                stdout: printed_json(&read),
                stderr: String::new(),
            };
            assert_eq!(run, expected, "{what}");
            (serde_json::from_str::<Value>(&read).unwrap(), vec![])
        }
        Gate::On => {
            let run = create_version(tenancy, &body, true, &[]);
            let pending = (REQUESTER, "trust_keyset_version_create", 0);
            let operation = tenancy.pending(&run, Some(TENANT), pending).await;
            let id = plan(&operation)["version_id"].as_str().unwrap().to_owned();
            let version = tenancy
                .approved(&operation, Some(TENANT), &version_uri(&id))
                .await;
            (version, vec!["administrative_operation"])
        }
    };
    assert_eq!(
        (&version["status"], &version["revision"]),
        (&json!("enabled"), &json!(1)),
        "{what}: {version}"
    );
    expected.extend(["audit_chain_head", "audit_event", "trust_keyset_version"]);
    let after = ledger(&stage.pool).await;
    assert_eq!(changed_tables(&before, &after), expected, "{what}");
    let stored: String =
        sqlx::query_scalar("SELECT public_jwks::text FROM trust_keyset_version WHERE id = $1")
            .bind(version["id"].as_str().unwrap())
            .fetch_one(&stage.pool)
            .await
            .unwrap();
    let stored: Value = serde_json::from_str(&stored).unwrap();
    assert_no_private_member(&stored, what);
    let keys = stored["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 3, "{what}: {stored}");
    for (sent, members) in [
        (ed25519(), &["x"][..]),
        (p256(), &["x", "y"]),
        (rsa(), &["n", "e"]),
    ] {
        let key = keys.iter().find(|key| key["kid"] == sent["kid"]);
        let key = key.unwrap_or_else(|| panic!("{what}: {stored}"));
        for member in members {
            assert_eq!(key[member], sent[member], "{what}: {member} of {key}");
        }
    }
    version
}

async fn keyset_uploads(gate: Gate) {
    let tenancy = gate.stage().await;
    let versions = KEYSET_VERSIONS
        .replace("{tenant}", TENANT)
        .replace("{keyset}", KEYSET);
    keyset_control(&tenancy, gate, "the control before").await;
    let refusal = refused("keyset-versions create", "invalid_request");
    for (what, text) in refused_uploads() {
        let body = tenancy.body(&text);
        let what = format!("{what} ({gate:?})");
        let send = || create_version(&tenancy, &body, true, &[]);
        assert_refused(&tenancy, &what, (REQUESTER, &versions), send, &refusal).await;
    }
    // The control's own body without the flag: 422 and its hint, whatever
    // the gate.
    let body = tenancy.body(&control_text());
    let send = || create_version(&tenancy, &body, false, &[]);
    let expected = unacknowledged("keyset-versions create");
    let what = format!("the control's upload without --acknowledge-widening ({gate:?})");
    assert_refused(&tenancy, &what, (REQUESTER, &versions), send, &expected).await;
    keyset_control(&tenancy, gate, "the control after").await;
    tenancy.finish().await;
}

/// The keyset version create through the binary with the gate off. The
/// control, before and after the refusals: `ten_a`'s `trust_admin` uploads
/// the public Ed25519, P-256 and RSA keys, applied at once (exit 0), its
/// stored key set those three public keys. Each refused, exit 1 `refused by the
/// server: invalid_request` with no hint, the ledger and the versions read
/// unchanged: a key with a private member (`OKP` `d`, `EC` `d`, `RSA` `d`,
/// `p`, `q`, `dp`, `dq`, `qi`, `oth`, an `oct` `k`); the Ed25519 key with
/// `jku`, `x5u`, `x5c`, an embedded `jwk`, or a `jku` of an `http` metadata
/// URL; the Ed25519 key before or after a P-256 private key; a public set
/// whose `provenance` names `d` inside an array. The control's body without
/// `--acknowledge-widening` is exit 1 `widening_not_acknowledged` with its
/// hint. A mutation that let any one of those members through would apply
/// it (the control shows the rest of the body applies).
#[tokio::test(flavor = "multi_thread")]
async fn a05_neg_the_binary_keyset_upload_with_a_private_member_or_key_reference_is_refused_with_the_gate_off()
 {
    keyset_uploads(Gate::Off).await;
}

/// The same uploads with `widening_second_approver` on: the control is
/// pending (exit 0, the pending lines) and applied by a distinct instance
/// `security_admin`'s approve; each refused upload is still exit 1
/// `invalid_request` (the contract: "whatever the gate"), never pending:
/// no operation, no event, the ledger unchanged. An upload check moved
/// after the gate would leave these pending (exit 0) and fail the test.
#[tokio::test(flavor = "multi_thread")]
async fn a05_neg_the_binary_keyset_upload_with_a_private_member_or_key_reference_is_refused_with_the_gate_on()
 {
    keyset_uploads(Gate::On).await;
}

// ---------------------------------------------------------------------------
// The egress allowlist create

/// `workstation`'s `egress-allowlist create` of an enabled `oidc_discovery`
/// entry of `destination`, acknowledged when `acknowledged`, then `more`.
fn create_entry(
    workstation: &Workstation,
    destination: &str,
    acknowledged: bool,
    more: &[&str],
) -> Run {
    let mut flags = vec![
        "--purpose",
        "oidc_discovery",
        "--exact-destination",
        destination,
        "--status",
        "enabled",
    ];
    if acknowledged {
        flags.push("--acknowledge-widening");
    }
    flags.extend(more);
    workstation.run(&["egress-allowlist", "create"], &flags)
}

/// The control: `OTHER`'s acknowledged create of `destination`, applied at
/// once with the gate off (exit 0, `--json` the entry as its read serves it)
/// or pending and then applied by `SECOND`'s approve with it on; the entry
/// is enabled, of that destination, at revision 1.
async fn egress_control(tenancy: &Tenancy, gate: Gate, destination: &str) {
    let what = format!("the egress control on {destination} ({gate:?})");
    let before = ledger(&tenancy.stage.pool).await;
    let (entry, mut expected) = match gate {
        Gate::Off => {
            let run = create_entry(&tenancy.other, destination, true, &["--json"]);
            let printed: Value =
                serde_json::from_str(&run.stdout).unwrap_or_else(|_| panic!("{what}: {run:?}"));
            let uri = EGRESS_ENTRY.replace("{entry}", printed["id"].as_str().unwrap());
            let read = tenancy.raw(SECOND, &uri).await;
            let expected = Run {
                code: 0,
                stdout: printed_json(&read),
                stderr: String::new(),
            };
            assert_eq!(run, expected, "{what}");
            (serde_json::from_str::<Value>(&read).unwrap(), vec![])
        }
        Gate::On => {
            let run = create_entry(&tenancy.other, destination, true, &[]);
            let pending = (OTHER, "egress_allowlist_entry_create", 0);
            let operation = tenancy.pending(&run, None, pending).await;
            let uri =
                EGRESS_ENTRY.replace("{entry}", plan(&operation)["entry_id"].as_str().unwrap());
            let entry = tenancy.approved(&operation, None, &uri).await;
            (entry, vec!["administrative_operation"])
        }
    };
    let sent = (
        &entry["exact_destination"],
        &entry["status"],
        &entry["revision"],
    );
    assert_eq!(
        sent,
        (&json!(destination), &json!("enabled"), &json!(1)),
        "{what}"
    );
    expected.extend(["audit_chain_head", "audit_event", "egress_allowlist_entry"]);
    let after = ledger(&tenancy.stage.pool).await;
    assert_eq!(changed_tables(&before, &after), expected, "{what}");
}

async fn egress_creates(gate: Gate) {
    let tenancy = gate.stage().await;
    egress_control(&tenancy, gate, "https://a05-before.example/").await;
    let refusal = refused("egress-allowlist create", "invalid_request");
    for (what, destination) in UNSAFE.iter().chain([&("a wildcard host", WILDCARD)]) {
        let what = format!("the egress create of {what} ({gate:?})");
        let send = || create_entry(&tenancy.other, destination, true, &[]);
        assert_refused(&tenancy, &what, (SECOND, EGRESS_ALLOWLIST), send, &refusal).await;
    }
    // Without the acknowledgement: 422 first, for a valid destination and
    // for one the rule refuses alike (the contract: the 400 comes "after
    // the authorization (403) and the acknowledgement (422)").
    let expected = unacknowledged("egress-allowlist create");
    for destination in ["https://a05-unacknowledged.example/", UNSAFE[0].1] {
        let what = format!("the egress create of {destination} without the flag ({gate:?})");
        let send = || create_entry(&tenancy.other, destination, false, &[]);
        assert_refused(&tenancy, &what, (SECOND, EGRESS_ALLOWLIST), send, &expected).await;
    }
    egress_control(&tenancy, gate, "https://a05-after.example/").await;
    tenancy.finish().await;
}

/// The egress allowlist create through the binary with the gate off. The
/// control, before and after: an instance `security_admin`'s acknowledged
/// create of an `https` `oidc_discovery` destination, applied at once.
/// Each acknowledged create of a destination the IR-152 rule refuses (an
/// `http` URL, userinfo, a fragment, no path, a hex IPv4 host, an
/// upper-case host) or of a wildcard host is exit 1 `refused by the server:
/// invalid_request` with no hint; a create without `--acknowledge-widening`
/// is exit 1 `widening_not_acknowledged` with its hint, for a valid
/// destination and for an `http` one alike. Each leaves the ledger and the
/// allowlist read unchanged. A destination rule that let one through would
/// apply it, as the controls apply theirs.
#[tokio::test(flavor = "multi_thread")]
async fn a05_neg_the_binary_egress_create_of_an_unsafe_destination_is_refused_with_the_gate_off() {
    egress_creates(Gate::Off).await;
}

/// The same creates with `widening_second_approver` on: the controls are
/// pending and approved by a distinct instance `security_admin`; each
/// refused destination is still exit 1 `invalid_request` ("applied or
/// pending alike"), never pending, and the unacknowledged creates exit 1
/// `widening_not_acknowledged` ("gate on or off"); no operation is written.
/// The rule moved after the gate would leave them pending and fail here.
#[tokio::test(flavor = "multi_thread")]
async fn a05_neg_the_binary_egress_create_of_an_unsafe_destination_is_refused_with_the_gate_on() {
    egress_creates(Gate::On).await;
}
