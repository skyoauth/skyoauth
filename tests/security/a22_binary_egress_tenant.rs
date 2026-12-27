//! A22 with the built `skyoauth-operator` binary against the real admin
//! listener: the tenant's view of the instance egress allowlist (T11.2),
//! `remote egress-allowlist list --tenant ID`, on the stage of
//! [`super::a22_tls_writes`]. The operator's own tests
//! (`operator/tests/cli/remote_egress.rs`) run the command against scripted
//! bytes; here the service's own route answers
//! (`GET /admin/v1/tenants/{tenant}/egress-allowlist`).
//!
//! **The stage** ([`tenants`]): the bootstrapped instance, `ten_a` and
//! `ten_b` seeded, and the three client leaves the service accepts as
//! credential identities: [`TRUST`] `ten_a`'s `trust_admin`, [`SECURITY`]
//! an instance `security_admin`, and [`SECOND_LEAF`] as each test binds it
//! (`ten_a`'s `auditor`, the instance `auditor`, or `ten_b`'s
//! `trust_admin`). The
//! entries are seeded with the registry's bare writer
//! ([`super::a22_binary_egress::seed`]). The binary runs as in
//! [`super::a22_binary`] (`SKYOAUTH_OPERATOR_BIN`, which must be set: the
//! tests fail otherwise).
//!
//! **What is asserted**, from the contract
//! (`docs/contracts/public-api.md`, the row
//! `/admin/v1/tenants/{tenant}/egress-allowlist`): the tenant's
//! `trust_admin` and `auditor` read every entry, disabled ones included, by
//! ID, in pages, each entry `id`, `purpose`, `exact_destination` and
//! `status` with no `revision`, the values the instance's read gives; a
//! `--json` read is the listener's body byte for byte with `"result":"ok"`
//! last. Every other caller, the instance roles included, and a tenant that
//! does not exist are `forbidden`. A read writes nothing.
//!
//! **A22 M1a.** Registered on A22's M1a stage (scope `operator`), which is
//! `implemented`: these tests are part of its evidence.

use std::ops::Range;

use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::{EGRESS_ALLOWLIST, TENANT_EGRESS_ALLOWLIST},
    persistence::registry::{self, AdminRole, NewTenant, Status},
};

use super::{
    a22_binary::{Run, Workstation, refused},
    a22_binary_egress::{PAGE, id, seed},
    a22_binary_writes::workstation,
    a22_tls_writes::{FIRST, SECOND, Stage, assert_ok, stage},
    binary_tenant_fixture::printed_ok,
    ledger::{assert_unchanged, ledger},
    tls_fixture::{CLIENT_CA_2_REF, CLIENT_CA_REF, enroll},
};
use crate::harness::admin_tls::{Request, credential_identity};

/// `ten_a`'s `trust_admin`.
const TRUST: &str = FIRST;
/// The leaf each test binds, under `client_ca`.
const SECOND_LEAF: &str = "client_p256";
/// The instance `security_admin`, under the other CA.
const SECURITY: &str = SECOND;
const LIST: [&str; 2] = ["egress-allowlist", "list"];

struct Tenants {
    stage: Stage,
    trust: Workstation,
    second: Workstation,
    security: Workstation,
}

/// See the module docs: [`SECOND_LEAF`] holds `role` in `tenant` (`None`:
/// the instance).
async fn tenants(role: AdminRole, tenant: Option<&str>) -> Tenants {
    let stage = stage().await;
    for tenant in ["ten_a", "ten_b"] {
        registry::test_support::create_tenant(
            &stage.pool,
            &NewTenant {
                id: tenant.into(),
                name: format!("Tenant {tenant}"),
                secret_namespace: tenant.replace("ten_", "ns_"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for (leaf, role, tenant) in [
        (TRUST, AdminRole::TrustAdmin, Some("ten_a")),
        (SECOND_LEAF, role, tenant),
    ] {
        let identity = credential_identity(&stage.tls, leaf);
        let binding = Some((role, tenant));
        enroll(&stage.pool, leaf, &identity, CLIENT_CA_REF, binding).await;
    }
    stage
        .enroll(SECURITY, CLIENT_CA_2_REF, AdminRole::SecurityAdmin)
        .await;
    Tenants {
        trust: workstation(&stage, TRUST),
        second: workstation(&stage, SECOND_LEAF),
        security: workstation(&stage, SECURITY),
        stage,
    }
}

/// `list --tenant tenant` by `workstation` is exit 1 `forbidden`.
#[track_caller]
fn assert_forbidden(workstation: &Workstation, tenant: &str, who: &str) {
    let run = workstation.run(&LIST, &["--tenant", tenant]);
    assert_eq!(run, refused("egress-allowlist list", "forbidden"), "{who}");
}

fn view_uri(tenant: &str) -> String {
    TENANT_EGRESS_ALLOWLIST.replace("{tenant}", tenant)
}

/// The bytes of the 200 answer to `GET uri`, `leaf` presenting.
async fn raw(stage: &Stage, leaf: &'static str, uri: &str) -> String {
    let answer = stage.once(leaf, Request::get(uri)).await;
    assert_ok(&answer, uri);
    String::from_utf8(answer.body.to_vec()).unwrap()
}

/// `list --tenant tenant --json` by `workstation`, from `after`: the page,
/// which is the listener's body to `leaf` for the same request with
/// `"result":"ok"` last.
async fn page(
    stage: &Stage,
    (workstation, leaf): (&Workstation, &'static str),
    tenant: &str,
    after: Option<&str>,
) -> Value {
    let mut more = vec!["--tenant", tenant, "--json"];
    let mut uri = view_uri(tenant);
    if let Some(after) = after {
        more.extend(["--after", after]);
        uri = format!("{uri}?after={after}");
    }
    let run = workstation.run(&LIST, &more);
    let body = raw(stage, leaf, &uri).await;
    let expected = Run {
        code: 0,
        stdout: printed_ok(&body),
        stderr: String::new(),
    };
    assert_eq!(run, expected, "{leaf} {uri}");
    serde_json::from_str(&body).unwrap()
}

/// The entries `range` of the instance's read (`SECURITY`'s, its first two
/// pages), each without its `revision`: what the view must list.
async fn without_revisions(stage: &Stage, range: Range<usize>) -> Vec<Value> {
    let mut entries = Vec::new();
    let next = format!("{EGRESS_ALLOWLIST}?after={}", id(PAGE - 1));
    for uri in [EGRESS_ALLOWLIST.to_owned(), next] {
        let body = raw(stage, SECURITY, &uri).await;
        let body: Value = serde_json::from_str(&body).unwrap();
        entries.extend(body["egress_allowlist"].as_array().unwrap().clone());
    }
    for entry in &mut entries {
        let members = entry.as_object_mut().unwrap();
        assert!(members.remove("revision").is_some(), "{members:?}");
    }
    entries[range].to_vec()
}

/// The view through the binary, to `ten_a`'s `trust_admin` and `auditor`:
/// empty; two entries as text lines, the enabled and the disabled; then 101
/// entries in a full page whose `next` is its last ID and a page of the last
/// one, `null`. Each entry is the instance read's without its `revision`.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_reads_a_tenants_view_of_the_egress_allowlist() {
    let tenants = tenants(AdminRole::Auditor, Some("ten_a")).await;
    let stage = &tenants.stage;
    let readers = [(&tenants.trust, TRUST), (&tenants.second, SECOND_LEAF)];
    for reader in readers {
        let empty = page(stage, reader, "ten_a", None).await;
        assert_eq!(empty, json!({"egress_allowlist": [], "next": null}));
    }

    seed(stage, 0..2).await;
    let before = ledger(&stage.pool).await;
    let text = "egress_allowlist: 2\n\
        egress_allowlist[0].id: \"egr_p000\"\n\
        egress_allowlist[0].purpose: \"oidc_discovery\"\n\
        egress_allowlist[0].exact_destination: \"https://egress000.example/keys\"\n\
        egress_allowlist[0].status: \"enabled\"\n\
        egress_allowlist[1].id: \"egr_p001\"\n\
        egress_allowlist[1].purpose: \"jwks\"\n\
        egress_allowlist[1].exact_destination: \"https://egress001.example/keys\"\n\
        egress_allowlist[1].status: \"disabled\"\n\
        next: null\nresult: ok\n";
    for (workstation, leaf) in readers {
        let run = workstation.run(&LIST, &["--tenant", "ten_a"]);
        let expected = Run {
            code: 0,
            stdout: text.to_owned(),
            stderr: String::new(),
        };
        assert_eq!(run, expected, "{leaf}");
    }
    assert_unchanged("the text reads", &before, &ledger(&stage.pool).await);

    seed(stage, 2..PAGE + 1).await;
    let entries = without_revisions(stage, 0..PAGE + 1).await;
    let before = ledger(&stage.pool).await;
    for reader in readers {
        let first = page(stage, reader, "ten_a", None).await;
        assert_eq!(
            first,
            json!({"egress_allowlist": entries[..PAGE], "next": id(PAGE - 1)})
        );
        let last = page(stage, reader, "ten_a", Some(&id(PAGE - 1))).await;
        assert_eq!(
            last,
            json!({"egress_allowlist": entries[PAGE..], "next": null})
        );
    }
    assert_unchanged("the paged reads", &before, &ledger(&stage.pool).await);
    tenants.stage.finish().await;
}

/// Exit 1 `forbidden`, nothing on standard output and nothing written: the
/// instance `security_admin` and `auditor` on a tenant's view, `ten_a`'s
/// `trust_admin` and `auditor` on `ten_b`'s, `ten_b`'s `trust_admin` on
/// `ten_a`'s, and a tenant that does not exist. `ten_a`'s `trust_admin` is
/// refused the instance's list. The controls: each of these callers reads
/// what is its own.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_tenant_view_is_forbidden_to_every_other_caller() {
    let instance = tenants(AdminRole::Auditor, None).await;
    let stage = &instance.stage;
    seed(stage, 0..2).await;
    let before = ledger(&stage.pool).await;
    assert_forbidden(&instance.security, "ten_a", "instance security_admin");
    assert_forbidden(&instance.second, "ten_a", "instance auditor");
    assert_forbidden(&instance.trust, "ten_b", "ten_a's trust_admin");
    assert_forbidden(&instance.trust, "ten_none", "no such tenant");
    assert_forbidden(&instance.security, "ten_none", "no such tenant, instance");
    let run = instance.trust.run(&LIST, &[]);
    assert_eq!(run, refused("egress-allowlist list", "forbidden"));
    assert_unchanged("the refused reads", &before, &ledger(&stage.pool).await);
    page(stage, (&instance.trust, TRUST), "ten_a", None).await;
    let run = instance.security.run(&LIST, &[]);
    assert_eq!(run.code, 0, "{run:?}");
    instance.stage.finish().await;

    for (role, who) in [
        (AdminRole::Auditor, "ten_a's auditor"),
        (AdminRole::TrustAdmin, "ten_b's trust_admin"),
    ] {
        let (own, other) = match role {
            AdminRole::Auditor => ("ten_a", "ten_b"),
            _ => ("ten_b", "ten_a"),
        };
        let tenancy = tenants(role, Some(own)).await;
        let stage = &tenancy.stage;
        seed(stage, 0..2).await;
        let before = ledger(&stage.pool).await;
        assert_forbidden(&tenancy.second, other, who);
        assert_unchanged("the other tenant's", &before, &ledger(&stage.pool).await);
        page(stage, (&tenancy.second, SECOND_LEAF), own, None).await;
        tenancy.stage.finish().await;
    }
}
