//! A04 over the served keyset version routes: an audited rotation of a
//! tenant's uploaded keyset driven with the built `skyoauth-operator`
//! binary (`remote keyset-versions create`, `enable` and `disable`, and
//! `remote operations approve`), run as a process against the real admin
//! listener over mutual TLS, on the stage of
//! [`super::binary_tenant_fixture`] with the records of a rotation added
//! ([`rotation`]). Expected: parent, source, binding and grant IDs stable;
//! explicit old and new validity windows (tasks §8; T11.3, T11.6, T11.9,
//! T24.2; the expected answers are those of `docs/contracts/public-api.md`,
//! the rows `/admin/v1/tenants/{tenant}/keysets/{keyset}/versions` and
//! `.../versions/{version}`, and the audit table of
//! `docs/proposals/second-approver-gated-writes.md` section 7).
//!
//! **Evidence for A04's M1a stage** ("keyset lifecycle (keys outside their
//! window are M2's)"), which is `implemented`. The verifier's window
//! decision at token time (each key valid in its window, both in the
//! overlap, each refused outside its window and a disabled version's key
//! refused: the row's negative) is not here, because no verifier exists
//! yet (T11.3, T24.2); nor is the exchange through the overlap (A04's M2
//! stage).
//!
//! **The stage** ([`rotation`]): `ten_a` and `ten_b`, the requester
//! `adm_client_ed25519` (`ten_a`'s `trust_admin`) and the approver
//! `adm_client_ca2_ed25519` (instance `security_admin`) of
//! [`super::binary_tenant_fixture`], its keyset `ks_a1`, and, seeded with
//! the registry's bare writers (no served route writes them): a workload,
//! an `uploaded_jwks` trust source on `ks_a1`, a `generic_production`
//! binding on that source and a direct grant with that binding; a second
//! keyset `ks_a2` of `ten_a` with one version; and `ten_b`'s keyset
//! `ks_b1` with one version. [`Gate::Off`] leaves `widening_second_approver`
//! as bootstrapped (off), so a create and an enable apply at once;
//! [`Gate::On`] turns it on through the binaries, so each goes pending and
//! the approver's binary approves it. Every version of `ks_a1` is written
//! through the routes. A key is an Ed25519 public key derived from a fixed
//! seed (`ed25519-dalek`), uploaded with a `use` member, which the
//! contract's projection drops.
//!
//! **What is asserted** for every write ([`Rotation::created`],
//! [`Rotation::enabled`], [`Rotation::disabled`]):
//!
//! - the binary's output: an applied write prints with `--json` the
//!   version byte for byte as the listener serves its read afterwards and
//!   `"result":"applied"`; a pending one the documented pending lines of
//!   the operation the approver then reads
//!   ([`super::binary_tenant_fixture::Tenancy::pending`]), and the approve
//!   the version byte for byte as read ([`Tenancy::approved`]);
//! - the served version: exactly the members of the contract,
//!   `{"id","tenant_id","keyset_id","fingerprint","effective_at",
//!   "expires_at","status","provenance","revision"}`, with the path's
//!   tenant and keyset, the upload's window to the microsecond, status and
//!   provenance, revision 1 for a create and the expected revision plus one
//!   for an enable or a disable, and the fingerprint the contract defines
//!   (the unpadded base64url SHA-256 of the canonical projection,
//!   [`fingerprint`]), computed here from the upload;
//! - the stored version (`registry::get_trust_keyset_version`): the same,
//!   with `public_jwks` the contract's projection of the upload;
//! - the tables changed (`super::ledger`): the version and audit tables
//!   for a write applied at once, the operation and audit tables for a
//!   pending request, all four for an approve;
//! - the audit events appended, in chain order, as the proposal's table
//!   gives them: applied at once, the write's own event
//!   (`trust_keyset_version.create`, `.enable`, `.disable`) by the
//!   requester on the version, `success_widening` for a create or an
//!   enable with the gate off, `success` for a disable (not widening); a
//!   pending request, `administrative_operation.create` by the requester
//!   on the operation; an approve, `administrative_operation.approve` by
//!   the approver on the operation, then the write's own event by the
//!   requester on the version, `success`;
//! - the lineage ([`Lineage`]): the parent keyset, the source (still
//!   naming the parent), the binding and the grant read by their IDs with
//!   every column and revision as seeded, and the other keyset's and the
//!   other tenant's records unchanged, after every step.
//!
//! The refusals are [`super::a04_binary_refusals`]'s.

use std::{
    fmt::Write as _,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::KEYSET_VERSIONS,
    persistence::registry::{
        self, ActivationState, AssertionProfile, BindingProfile, GrantMode, JsonObject,
        NewPrincipal, NewPrincipalBinding, NewServiceGrant, NewTrustKeyset, NewTrustKeysetVersion,
        NewTrustSource, PrincipalBinding, PrincipalKind, ReplayMode, ServiceGrant, Status,
        TrustKeyset, TrustKeysetVersion, TrustSource, TrustSourceKind,
    },
};

use super::{
    a22_binary::Run,
    a22_binary_writes::{base64url, sha256},
    a22_tls_writes::SECOND,
    binary_tenant_fixture::{
        KEYSET, REQUESTED, REQUESTER, TENANT, Tenancy, appended, event_of, plan, printed_json,
        tenancy, untoggled, version_uri,
    },
    ledger::{changed_tables, ledger},
};

// ---------------------------------------------------------------------------
// Times and keys

/// The window bounds, in microseconds since the epoch, in increasing order,
/// 30 days apart, each with a microsecond part, so that a bound that lost
/// its microseconds would show. `T0` to `T2` is the old version's window,
/// `T1` to `T3` the new one's: they overlap from `T1` to `T2`.
pub(super) const T0: i64 = 1_790_000_000_000_001;
pub(super) const T1: i64 = 1_792_592_000_000_003;
pub(super) const T2: i64 = 1_795_184_000_000_002;
pub(super) const T3: i64 = 1_797_776_000_000_004;
pub(super) const T4: i64 = 1_800_368_000_000_005;
const _: () = assert!(T0 < T1 && T1 < T2 && T2 < T3 && T3 < T4);

/// The second keyset of `ten_a`, which no rotation touches.
pub(super) const OTHER_KEYSET: &str = "ks_a2";
pub(super) const OTHER_VERSION: &str = "kv_a2";
pub(super) const FOREIGN_TENANT: &str = "ten_b";
pub(super) const FOREIGN_KEYSET: &str = "ks_b1";
pub(super) const FOREIGN_VERSION: &str = "kv_b1";
const WORKLOAD: &str = "wld_a04";
const SOURCE: &str = "src_a04";
const BINDING: &str = "bnd_a04";
const GRANT: &str = "grt_a04";

/// The unpadded base64url Ed25519 public key of the secret `seed`
/// repeated.
fn public_x(seed: u8) -> String {
    base64url(
        &SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
    )
}

fn at(micros: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(u64::try_from(micros).unwrap())
}

fn object(value: Value) -> JsonObject {
    match value {
        Value::Object(map) => map,
        other => panic!("not a JSON object: {other}"),
    }
}

/// One keyset version create body: its keys (`(seed, kid)`, each an Ed25519
/// key with `use` `sig`), window, status and the file named in its
/// provenance.
#[derive(Clone, Debug)]
pub(super) struct Upload {
    pub(super) keys: Vec<(u8, &'static str)>,
    pub(super) effective_at: i64,
    pub(super) expires_at: Option<i64>,
    pub(super) status: &'static str,
    pub(super) file: &'static str,
}

impl Upload {
    pub(super) fn new(
        keys: &[(u8, &'static str)],
        (effective_at, expires_at): (i64, Option<i64>),
        status: &'static str,
        file: &'static str,
    ) -> Self {
        Self {
            keys: keys.to_vec(),
            effective_at,
            expires_at,
            status,
            file,
        }
    }

    /// The create body, as the `--body` file holds it.
    pub(super) fn text(&self) -> String {
        let keys: Vec<Value> = self
            .keys
            .iter()
            .map(|(seed, kid)| {
                json!({"kty": "OKP", "crv": "Ed25519", "use": "sig", "kid": kid,
                       "x": public_x(*seed)})
            })
            .collect();
        json!({
            "public_jwks": {"keys": keys},
            "effective_at": self.effective_at,
            "expires_at": self.expires_at,
            "status": self.status,
            "provenance": self.provenance(),
        })
        .to_string()
    }

    fn provenance(&self) -> Value {
        json!({"supplied_by": "a04", "file": self.file})
    }

    /// The keys by `kid` in byte order, as the projection sorts them.
    fn sorted(&self) -> Vec<(u8, &'static str)> {
        let mut keys = self.keys.clone();
        keys.sort_by(|a, b| a.1.as_bytes().cmp(b.1.as_bytes()));
        keys
    }

    /// The contract's canonical public projection of the upload: of an OKP
    /// key without `alg`, `crv`, `kid`, `kty` and `x` (`use` dropped), each
    /// `"name":"value"` in lexicographic member order, the keys sorted by
    /// `kid` and joined by `,` inside `{"keys":[...]}`, no whitespace.
    fn projection_text(&self) -> String {
        let mut text = String::from("{\"keys\":[");
        for (n, (seed, kid)) in self.sorted().into_iter().enumerate() {
            if n > 0 {
                text.push(',');
            }
            let x = public_x(seed);
            write!(
                text,
                "{{\"crv\":\"Ed25519\",\"kid\":\"{kid}\",\"kty\":\"OKP\",\"x\":\"{x}\"}}"
            )
            .unwrap();
        }
        text.push_str("]}");
        text
    }
}

/// The contract's fingerprint of `upload`: the unpadded base64url of the
/// SHA-256 of its canonical projection's bytes, 43 characters.
pub(super) fn fingerprint(upload: &Upload) -> String {
    let text = base64url(&sha256(upload.projection_text().as_bytes()));
    assert_eq!(text.len(), 43, "{text}");
    text
}

/// The version object the contract has the routes serve for `upload`
/// written as `id`, at `status` and `revision`.
pub(super) fn served(id: &str, upload: &Upload, status: &str, revision: i64) -> Value {
    json!({
        "id": id, "tenant_id": TENANT, "keyset_id": KEYSET,
        "fingerprint": fingerprint(upload),
        "effective_at": upload.effective_at, "expires_at": upload.expires_at,
        "status": status, "provenance": upload.provenance(), "revision": revision,
    })
}

/// The stored row of `upload` written as `id`: the projection as its
/// `public_jwks`.
fn stored(id: &str, upload: &Upload, status: Status, revision: i64) -> TrustKeysetVersion {
    let projection: Value = serde_json::from_str(&upload.projection_text()).unwrap();
    TrustKeysetVersion {
        id: id.into(),
        tenant_id: TENANT.into(),
        keyset_id: KEYSET.into(),
        public_jwks: object(projection),
        fingerprint: fingerprint(upload),
        effective_at: at(upload.effective_at),
        expires_at: upload.expires_at.map(at),
        status,
        provenance: object(upload.provenance()),
        revision,
    }
}

// ---------------------------------------------------------------------------
// The stage

/// Whether `widening_second_approver` is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Gate {
    Off,
    On,
}

/// The stage of [`rotation`].
pub(super) struct Rotation {
    pub(super) tenancy: Tenancy,
    pub(super) gate: Gate,
}

/// The records a rotation must leave alone, read by ID: the parent keyset
/// and the source, binding and grant on it, the other keyset of `ten_a`
/// with its version, and `ten_b`'s keyset with its version.
#[derive(Debug, PartialEq)]
pub(super) struct Lineage {
    keyset: TrustKeyset,
    source: TrustSource,
    binding: PrincipalBinding,
    grant: ServiceGrant,
    others: Vec<(TrustKeyset, TrustKeysetVersion)>,
}

/// A version seeded with the registry's bare writer: an enabled version of
/// one key, open-ended from `T0`, stored as the contract's projection with
/// its fingerprint.
fn seeded_version(
    tenant: &str,
    keyset: &str,
    id: &str,
    (seed, kid): (u8, &'static str),
) -> NewTrustKeysetVersion {
    let upload = Upload::new(&[(seed, kid)], (T0, None), "enabled", "seeded.jwks.json");
    NewTrustKeysetVersion {
        id: id.into(),
        tenant_id: tenant.into(),
        keyset_id: keyset.into(),
        public_jwks: object(serde_json::from_str(&upload.projection_text()).unwrap()),
        fingerprint: fingerprint(&upload),
        effective_at: at(T0),
        expires_at: None,
        status: Status::Enabled,
        provenance: object(json!({"supplied_by": "a04-seed"})),
    }
}

/// The stage (module docs) with the gate `gate`.
pub(super) async fn rotation(gate: Gate) -> Rotation {
    let tenancy = match gate {
        Gate::Off => untoggled().await,
        Gate::On => tenancy().await,
    };
    let pool = &tenancy.stage.pool;
    for (tenant, keyset) in [(TENANT, OTHER_KEYSET), (FOREIGN_TENANT, FOREIGN_KEYSET)] {
        let new = NewTrustKeyset {
            id: keyset.into(),
            tenant_id: tenant.into(),
            name: format!("a04-{keyset}"),
            status: Status::Enabled,
        };
        registry::test_support::create_trust_keyset(pool, &new)
            .await
            .unwrap();
    }
    for (tenant, keyset, id, key) in [
        (TENANT, OTHER_KEYSET, OTHER_VERSION, (90, "a04-other-key")),
        (
            FOREIGN_TENANT,
            FOREIGN_KEYSET,
            FOREIGN_VERSION,
            (91, "a04-foreign-key"),
        ),
    ] {
        let new = seeded_version(tenant, keyset, id, key);
        registry::test_support::create_trust_keyset_version(pool, &new)
            .await
            .unwrap();
    }
    let principal = NewPrincipal {
        id: WORKLOAD.into(),
        tenant_id: TENANT.into(),
        kind: PrincipalKind::Workload,
        name: "a04-release".into(),
        status: Status::Enabled,
    };
    registry::test_support::create_principal(pool, &principal)
        .await
        .unwrap();
    registry::test_support::create_trust_source(pool, &uploaded_source())
        .await
        .unwrap();
    let binding = NewPrincipalBinding {
        id: BINDING.into(),
        tenant_id: TENANT.into(),
        name: "a04-release".into(),
        trust_source_id: SOURCE.into(),
        profile: BindingProfile::GenericProduction,
        claim_match_policy: [("sub".to_owned(), "pipeline:partner/release".to_owned())].into(),
        workload_principal_id: WORKLOAD.into(),
        status: Status::Enabled,
    };
    registry::test_support::create_principal_binding(pool, &binding)
        .await
        .unwrap();
    let grant = NewServiceGrant {
        id: GRANT.into(),
        tenant_id: TENANT.into(),
        name: "a04-release".into(),
        actor_principal_id: WORKLOAD.into(),
        target_service_id: None,
        mode: GrantMode::Direct,
        scopes: vec!["read".into()],
        default_scopes: Some(vec!["read".into()]),
        resource_constraints: JsonObject::new(),
        max_ttl: 300,
        valid_until: None,
        status: Status::Enabled,
        activation_state: ActivationState::NotRequired,
        allowed_binding_ids: vec![BINDING.into()],
        resource_server_ids: Vec::new(),
    };
    registry::test_support::create_service_grant(pool, &grant)
        .await
        .unwrap();
    Rotation { tenancy, gate }
}

/// The `uploaded_jwks` source on `ks_a1`.
fn uploaded_source() -> NewTrustSource {
    NewTrustSource {
        id: SOURCE.into(),
        tenant_id: TENANT.into(),
        name: "a04-partner".into(),
        kind: TrustSourceKind::UploadedJwks,
        exact_issuer: "https://ci.partner.example".into(),
        discovery_url: None,
        jwks_keyset_id: Some(KEYSET.into()),
        cluster_id: None,
        token_review_endpoint: None,
        ca_bundle_ref: None,
        ca_fingerprint: None,
        reviewer_credential_ref: None,
        review_timeout_ms: None,
        audiences: vec!["https://skyoauth.example".into()],
        algorithms: Some(vec!["EdDSA".into()]),
        proof_bounds: object(json!({"max_age_seconds": 300})),
        assertion_profile: AssertionProfile::ReusableJwt,
        stale_revocation_acknowledged: None,
        replay_mode: ReplayMode::Reusable,
        status: Status::Enabled,
    }
}

/// Exit 0, `stdout`, nothing on standard error.
pub(super) fn ok(stdout: String) -> Run {
    Run {
        code: 0,
        stdout,
        stderr: String::new(),
    }
}

/// The tables a write applied at once changes.
fn applied_tables() -> Vec<String> {
    ["audit_chain_head", "audit_event", "trust_keyset_version"]
        .map(str::to_owned)
        .to_vec()
}

/// The tables an approve changes.
fn approved_tables() -> Vec<String> {
    let mut tables = applied_tables();
    tables.insert(0, "administrative_operation".to_owned());
    tables
}

impl Rotation {
    pub(super) fn pool(&self) -> &skyoauth_service::persistence::PgPool {
        &self.tenancy.stage.pool
    }

    /// The lineage as stored now.
    pub(super) async fn lineage(&self) -> Lineage {
        let pool = self.pool();
        let mut others = Vec::new();
        for (tenant, keyset, version) in [
            (TENANT, OTHER_KEYSET, OTHER_VERSION),
            (FOREIGN_TENANT, FOREIGN_KEYSET, FOREIGN_VERSION),
        ] {
            others.push((
                registry::get_trust_keyset(pool, tenant, keyset)
                    .await
                    .unwrap(),
                registry::get_trust_keyset_version(pool, tenant, version)
                    .await
                    .unwrap(),
            ));
        }
        let lineage = Lineage {
            keyset: registry::get_trust_keyset(pool, TENANT, KEYSET)
                .await
                .unwrap(),
            source: registry::get_trust_source(pool, TENANT, SOURCE)
                .await
                .unwrap(),
            binding: registry::get_principal_binding(pool, TENANT, BINDING)
                .await
                .unwrap(),
            grant: registry::get_service_grant(pool, TENANT, GRANT)
                .await
                .unwrap(),
            others,
        };
        assert_eq!(lineage.source.jwks_keyset_id.as_deref(), Some(KEYSET));
        assert_eq!(lineage.binding.trust_source_id, SOURCE);
        assert_eq!(lineage.grant.allowed_binding_ids, [BINDING]);
        lineage
    }

    /// The requester's binary: `keyset-versions create` of `upload` under
    /// `keyset` of `tenant`, with `more` after the flags.
    pub(super) fn create_in(
        &self,
        tenant: &str,
        keyset: &str,
        upload: &Upload,
        more: &[&str],
    ) -> Run {
        let body = self.tenancy.body(&upload.text());
        let mut flags = vec!["--tenant", tenant, "--keyset", keyset, "--body", &body];
        flags.extend(more);
        self.tenancy
            .requester
            .run(&["keyset-versions", "create"], &flags)
    }

    /// The requester's binary: `keyset-versions VERB` (`enable` or
    /// `disable`) of the version `id` of `keyset` of `tenant` at
    /// `revision`, with `more` after the flags.
    pub(super) fn patch_in(
        &self,
        (tenant, keyset): (&str, &str),
        verb: &str,
        id: &str,
        revision: i64,
        more: &[&str],
    ) -> Run {
        let revision = revision.to_string();
        let mut flags = vec![
            "--tenant",
            tenant,
            "--keyset",
            keyset,
            "--version",
            id,
            "--expected-revision",
            &revision,
        ];
        flags.extend(more);
        self.tenancy
            .requester
            .run(&["keyset-versions", verb], &flags)
    }

    /// The version `id` of `ks_a1` as the requester reads it, raw.
    pub(super) async fn read(&self, id: &str) -> String {
        self.tenancy.raw(REQUESTER, &version_uri(id)).await
    }

    /// The versions of `ks_a1` as the requester lists them.
    pub(super) async fn listed(&self) -> Value {
        let uri = KEYSET_VERSIONS
            .replace("{tenant}", TENANT)
            .replace("{keyset}", KEYSET);
        serde_json::from_str(&self.tenancy.raw(REQUESTER, &uri).await).unwrap()
    }

    /// The stored version `id` is `upload` at `status` and `revision`.
    pub(super) async fn assert_stored(
        &self,
        id: &str,
        upload: &Upload,
        status: Status,
        revision: i64,
    ) {
        let row = registry::get_trust_keyset_version(self.pool(), TENANT, id)
            .await
            .unwrap();
        assert_eq!(row, stored(id, upload, status, revision), "{upload:?}");
    }

    /// The acknowledged create of `upload` under `ks_a1`, applied at once
    /// (gate off) or pending and approved (gate on), asserted as the
    /// module docs say. The version as served.
    pub(super) async fn created(&self, upload: &Upload) -> Value {
        let stage = &self.tenancy.stage;
        let before = ledger(&stage.pool).await;
        let ack = "--acknowledge-widening";
        let (id, version) = match self.gate {
            Gate::Off => {
                let run = self.create_in(TENANT, KEYSET, upload, &[ack, "--json"]);
                let printed: Value =
                    serde_json::from_str(&run.stdout).unwrap_or_else(|_| panic!("{run:?}"));
                let id = printed["id"].as_str().unwrap().to_owned();
                let read = self.read(&id).await;
                assert_eq!(run, ok(printed_json(&read)));
                assert_eq!(
                    changed_tables(&before, &ledger(&stage.pool).await),
                    applied_tables()
                );
                let event = event_of(
                    "trust_keyset_version.create",
                    REQUESTER,
                    &id,
                    "success_widening",
                );
                assert_eq!(appended(stage, before.head).await, [event]);
                (id, serde_json::from_str(&read).unwrap())
            }
            Gate::On => {
                let run = self.create_in(TENANT, KEYSET, upload, &[ack]);
                let kind = (REQUESTER, "trust_keyset_version_create", 0);
                let operation = self.tenancy.pending(&run, Some(TENANT), kind).await;
                let id = plan(&operation)["version_id"].as_str().unwrap().to_owned();
                self.assert_requested(&before, &operation).await;
                let version = self
                    .approve(&operation, "trust_keyset_version.create", &id)
                    .await;
                (id, version)
            }
        };
        assert_eq!(version, served(&id, upload, upload.status, 1));
        let status = upload.status.parse().unwrap();
        self.assert_stored(&id, upload, status, 1).await;
        version
    }

    /// The acknowledged enable of the version `id` of `ks_a1` at
    /// `revision`, applied at once or pending and approved. The version as
    /// served, enabled at `revision` plus one.
    pub(super) async fn enabled(&self, id: &str, revision: i64) -> Value {
        let stage = &self.tenancy.stage;
        let before = ledger(&stage.pool).await;
        let ack = "--acknowledge-widening";
        let target = (TENANT, KEYSET);
        let version: Value = match self.gate {
            Gate::Off => {
                let run = self.patch_in(target, "enable", id, revision, &[ack, "--json"]);
                let read = self.read(id).await;
                assert_eq!(run, ok(printed_json(&read)));
                assert_eq!(
                    changed_tables(&before, &ledger(&stage.pool).await),
                    applied_tables()
                );
                let event = event_of(
                    "trust_keyset_version.enable",
                    REQUESTER,
                    id,
                    "success_widening",
                );
                assert_eq!(appended(stage, before.head).await, [event]);
                serde_json::from_str(&read).unwrap()
            }
            Gate::On => {
                let run = self.patch_in(target, "enable", id, revision, &[ack]);
                let kind = (REQUESTER, "trust_keyset_version_enable", revision);
                let operation = self.tenancy.pending(&run, Some(TENANT), kind).await;
                assert_eq!(plan(&operation)["version_id"], json!(id));
                self.assert_requested(&before, &operation).await;
                self.approve(&operation, "trust_keyset_version.enable", id)
                    .await
            }
        };
        let members = (&version["id"], &version["status"], &version["revision"]);
        assert_eq!(
            members,
            (&json!(id), &json!("enabled"), &json!(revision + 1))
        );
        version
    }

    /// The disable of the version `id` of `ks_a1` at `revision`, applied at
    /// once whatever the gate (200), with one `trust_keyset_version.disable`
    /// event `success`. The version as served, disabled at `revision` plus
    /// one.
    pub(super) async fn disabled(&self, id: &str, revision: i64) -> Value {
        let stage = &self.tenancy.stage;
        let before = ledger(&stage.pool).await;
        let run = self.patch_in((TENANT, KEYSET), "disable", id, revision, &["--json"]);
        let read = self.read(id).await;
        assert_eq!(run, ok(printed_json(&read)));
        assert_eq!(
            changed_tables(&before, &ledger(&stage.pool).await),
            applied_tables()
        );
        let event = event_of("trust_keyset_version.disable", REQUESTER, id, "success");
        assert_eq!(appended(stage, before.head).await, [event]);
        let version: Value = serde_json::from_str(&read).unwrap();
        let members = (&version["id"], &version["status"], &version["revision"]);
        assert_eq!(
            members,
            (&json!(id), &json!("disabled"), &json!(revision + 1))
        );
        version
    }

    /// A pending request wrote its operation and one
    /// `administrative_operation.create` event by the requester, and no
    /// version.
    async fn assert_requested(&self, before: &super::ledger::Ledger, operation: &Value) {
        let stage = &self.tenancy.stage;
        assert_eq!(
            changed_tables(before, &ledger(&stage.pool).await),
            REQUESTED
        );
        let id = operation["id"].as_str().unwrap();
        let event = event_of("administrative_operation.create", REQUESTER, id, "success");
        assert_eq!(appended(stage, before.head).await, [event]);
    }

    /// The approver's binary approves `operation`: its own row, the
    /// version, `administrative_operation.approve` by the approver, then
    /// `action` by the requester on the version `id`, both `success`. The
    /// version as served.
    pub(super) async fn approve(&self, operation: &Value, action: &str, id: &str) -> Value {
        let stage = &self.tenancy.stage;
        let before = ledger(&stage.pool).await;
        let version = self
            .tenancy
            .approved(operation, Some(TENANT), &version_uri(id))
            .await;
        assert_eq!(
            changed_tables(&before, &ledger(&stage.pool).await),
            approved_tables()
        );
        let op = operation["id"].as_str().unwrap();
        assert_eq!(
            appended(stage, before.head).await,
            [
                event_of("administrative_operation.approve", SECOND, op, "success"),
                event_of(action, REQUESTER, id, "success"),
            ]
        );
        version
    }

    pub(super) async fn finish(self) {
        self.tenancy.finish().await;
    }
}

/// `versions` (served objects) as the versions read lists them: by ID
/// byte-wise, one page, `next` `null`.
pub(super) fn page(versions: &[&Value]) -> Value {
    let mut versions = versions.to_vec();
    versions.sort_by(|a, b| a["id"].as_str().unwrap().cmp(b["id"].as_str().unwrap()));
    json!({"versions": versions, "next": null})
}

// ---------------------------------------------------------------------------
// The tests

/// The rotation of the module docs with the gate `gate`: the old version
/// (one key, `T0` to `T2`) uploaded enabled; the new one (another key under
/// another `kid`, `T1` to `T3`) uploaded disabled, then enabled next to the
/// old one, so that both are enabled and listed with their windows, which
/// overlap from `T1` to `T2`; the old one then disabled; and an open-ended
/// version (a third key, from `T2`) uploaded enabled, overlapping the new
/// one. After every step each version is stored and served as uploaded but
/// for its status and its own revision, and the lineage is unchanged.
async fn rotates(gate: Gate) {
    let rotation = rotation(gate).await;
    let lineage = rotation.lineage().await;
    let old = Upload::new(
        &[(1, "a04-old")],
        (T0, Some(T2)),
        "enabled",
        "old.jwks.json",
    );
    let new = Upload::new(
        &[(2, "a04-new")],
        (T1, Some(T3)),
        "disabled",
        "new.jwks.json",
    );
    let next = Upload::new(&[(3, "a04-next")], (T2, None), "enabled", "next.jwks.json");

    let old_version = rotation.created(&old).await;
    let old_id = old_version["id"].as_str().unwrap().to_owned();
    assert_eq!(rotation.lineage().await, lineage, "after the old create");
    let staged = rotation.created(&new).await;
    let new_id = staged["id"].as_str().unwrap().to_owned();
    assert_ne!(old_id, new_id);
    rotation
        .assert_stored(&old_id, &old, Status::Enabled, 1)
        .await;
    assert_eq!(rotation.listed().await, page(&[&old_version, &staged]));

    let new_version = rotation.enabled(&new_id, 1).await;
    assert_eq!(new_version, served(&new_id, &new, "enabled", 2));
    rotation
        .assert_stored(&new_id, &new, Status::Enabled, 2)
        .await;
    rotation
        .assert_stored(&old_id, &old, Status::Enabled, 1)
        .await;
    // The overlap: both enabled, the old window ending after the new one
    // begins (`T1` < `T2`, checked where the bounds are defined).
    assert_eq!(rotation.listed().await, page(&[&old_version, &new_version]));
    assert_eq!(rotation.lineage().await, lineage, "in the overlap");

    let retired = rotation.disabled(&old_id, 1).await;
    assert_eq!(retired, served(&old_id, &old, "disabled", 2));
    rotation
        .assert_stored(&old_id, &old, Status::Disabled, 2)
        .await;
    rotation
        .assert_stored(&new_id, &new, Status::Enabled, 2)
        .await;
    assert_eq!(rotation.lineage().await, lineage, "after the old disable");

    let next_version = rotation.created(&next).await;
    let next_id = next_version["id"].as_str().unwrap().to_owned();
    rotation
        .assert_stored(&new_id, &new, Status::Enabled, 2)
        .await;
    rotation
        .assert_stored(&old_id, &old, Status::Disabled, 2)
        .await;
    assert_eq!(
        rotation.listed().await,
        page(&[&retired, &new_version, &next_version])
    );
    assert_eq!(next_version, served(&next_id, &next, "enabled", 1));
    assert_eq!(rotation.lineage().await, lineage, "after the rotation");
    rotation.finish().await;
}

/// [`rotates`] with `widening_second_approver` off: each create and enable
/// applied at once (201, 200) with its `success_widening` event, the
/// disable with its `success` event.
#[tokio::test(flavor = "multi_thread")]
async fn a04_pos_an_audited_rotation_over_the_served_routes_overlaps_and_keeps_every_id() {
    rotates(Gate::Off).await;
}

/// [`rotates`] with `widening_second_approver` on: each create and enable a
/// pending operation (202) that writes no version, applied once the
/// instance `security_admin` approves it, with the request's and the
/// approve's events; the disable applied at once.
#[tokio::test(flavor = "multi_thread")]
async fn a04_pos_a_gated_rotation_over_the_served_routes_waits_for_each_approval() {
    rotates(Gate::On).await;
}

/// With `widening_second_approver` on, the re-enable of a disabled version
/// is a pending operation (202) that leaves it disabled, applied once the
/// instance `security_admin` approves it: the same version, at revision 3,
/// with the lineage unchanged.
#[tokio::test(flavor = "multi_thread")]
async fn a04_pos_a_gated_re_enable_over_the_served_routes_waits_for_a_second_approver() {
    let rotation = rotation(Gate::On).await;
    let lineage = rotation.lineage().await;
    let old = Upload::new(
        &[(1, "a04-old")],
        (T0, Some(T2)),
        "enabled",
        "old.jwks.json",
    );
    let version = rotation.created(&old).await;
    let id = version["id"].as_str().unwrap().to_owned();
    let retired = rotation.disabled(&id, 1).await;
    assert_eq!(retired, served(&id, &old, "disabled", 2));
    // Pending, then approved, each asserted by `enabled`.
    let again = rotation.enabled(&id, 2).await;
    assert_eq!(again, served(&id, &old, "enabled", 3));
    rotation.assert_stored(&id, &old, Status::Enabled, 3).await;
    assert_eq!(rotation.listed().await, page(&[&again]));
    assert_eq!(rotation.lineage().await, lineage, "after the re-enable");
    rotation.finish().await;
}
