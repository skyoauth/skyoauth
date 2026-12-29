//! The reads, refusals and control of the demo journey M1a-2
//! ([`super::m1a_2`], steps 4 to 9). A helper module with no tests of its
//! own.
//!
//! 4. each ID is read under its own tenant only: under the other tenant it
//!    is `not_found`, as an ID of its kind never written;
//! 5. a duplicate name within one tenant is `conflict` (the other tenant's
//!    same name never blocked it);
//! 6. crossed references (A29): tenant B's grant write naming tenant A's
//!    workload as its actor, tenant A's service as its target or tenant
//!    A's binding, and tenant B's binding naming tenant A's source or
//!    workload, are each `conflict`, as the same write naming an ID never
//!    written; the control, the same grant and binding naming only tenant
//!    B's own objects, apply, so it is the crossed reference that is
//!    refused;
//! 7. a write addressed to tenant A's object through tenant B (A49's
//!    probe): a principal update at its revision and at another, a grant
//!    disable and an audience added to a service identity, each the
//!    `not_found` of an ID never written;
//! 8. tenant B's `trust_admin` writing in tenant A: `forbidden`, a
//!    different code from step 7's, but the same for tenant A as for a
//!    tenant never written, and for tenant A's principal as for one never
//!    written;
//! 9. tenant A's audience (A43's write side): tenant B's `trust_admin`
//!    registering it again or updating its resource server is the
//!    `forbidden` of an audience never registered or a resource server
//!    never written; tenant B's grant, service principal and service
//!    audience naming it are each `conflict`, as for a resource server
//!    never written; tenant A's own service and grant on it apply.
//!
//! Each refusal's code is the contract's
//! (docs/proposals/workload-admin-routes.md and `admin_http`'s error table),
//! its first line of standard error asserted whole and no ID or name of the
//! journey anywhere in it, and a refusal and its twin are the same bytes (exit status 1,
//! nothing on standard output: [`Installation::refused`]). After each class
//! of refusal every table and the audit chain are read back against the
//! ledger taken before it, and the journey fails if anything changed.

use std::collections::BTreeSet;

use serde_json::json;
use skyoauth_service::ids::{IdKind, test_support::SequentialIds};

use super::helpers::{new_id, unchanged_line};
use super::installation::{Installation, assert_written, text};
use super::m1a_2::{
    BINDING, GRANT, SERVER_NAME, SERVICE, Side, WORKLOAD, binding_body, grant_body, service_body,
};
use super::runner::Transcript;
use crate::security::ledger::ledger;

/// The seed of the IDs never written, apart from the servers' generators.
const NEVER_SEED: u64 = 9;
/// An audience no resource server has.
const UNREGISTERED_AUDIENCE: &str = "https://c.api.example";

/// The `remote` command `words` as `leaf` with `flags`, refused with `code`:
/// its whole standard error. The first line is the refusal, asserted whole;
/// any line after it is the binary's fixed advice for that command and
/// code. No line holds an ID or a name of the journey.
fn refusal<const N: usize>(
    installation: &Installation,
    leaf: &str,
    words: [&str; N],
    flags: &[&str],
    code: &str,
) -> String {
    let stderr = installation.refused(leaf, words, flags, code);
    assert_eq!(
        stderr.lines().next(),
        Some(
            format!(
                "skyoauth-operator: remote {}: refused by the server: {code}",
                words.join(" ")
            )
            .as_str()
        ),
        "{words:?}: {stderr}"
    );
    assert_eq!(held(&stderr), None, "{words:?}: {stderr}");
    stderr
}

/// The labels a refusal may not hold: the names the journey gives, those of
/// the refused writes included.
const LABELS: [&str; 13] = [
    "example-a",
    "example-b",
    WORKLOAD,
    SERVICE,
    "ci",
    BINDING,
    GRANT,
    SERVER_NAME,
    "crossed",
    "crossed-direct",
    "audit-api",
    "taken-over",
    // Every sequential ID holds it.
    "_00000",
];

/// The first of [`LABELS`] that `text` holds: as a token (a run of letters,
/// digits, `_` and `-`), so a `principals` of the advice is not the label
/// `ci`, and a label of eight bytes or more, or `_00000`, anywhere.
pub(super) fn held(text: &str) -> Option<&'static str> {
    let tokens: BTreeSet<&str> = text
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .collect();
    LABELS.into_iter().find(|label| {
        tokens.contains(label) || ((label.len() >= 8 || *label == "_00000") && text.contains(label))
    })
}

/// The refusal line of `stderr` as the transcript shows it, the binary's
/// name cut to the `operator` the commands use.
fn shown(stderr: &str) -> &str {
    let line = stderr.lines().next().expect("a refusal line");
    line.strip_prefix("skyoauth-")
        .unwrap_or_else(|| panic!("a line not of the binary: {line}"))
}

/// The lines of one refusal and of its twin, the same command naming what
/// does not exist, which must have answered the same bytes.
#[track_caller]
fn pair(named: String, denied: String, twin: String, twin_denied: String) -> Vec<String> {
    assert_eq!(denied, twin_denied, "{named} and {twin}");
    vec![
        format!("names {named}"),
        format!("  {}", shown(&denied)),
        format!("names {twin}"),
        "  the same bytes".into(),
    ]
}

/// The families of a tenant's objects, in [`Side::objects`]' order: the
/// read's words and the flag naming the object.
const READS: [([&str; 2], &str); 5] = [
    (["principals", "get"], "--principal"),
    (["services", "get"], "--service"),
    (["trust-sources", "get"], "--source"),
    (["bindings", "get"], "--binding"),
    (["grants", "get"], "--grant"),
];

/// Runs steps 4 to 9 on the two tenants `a` and `b`.
pub(super) async fn denials(
    installation: &mut Installation,
    t: &mut Transcript,
    a: &Side,
    b: &Side,
) {
    let never = SequentialIds::with_seed(NEVER_SEED);
    let never_tenant = new_id(&never, IdKind::Tenant);
    let never_workload = new_id(&never, IdKind::WorkloadPrincipal);
    let never_service = new_id(&never, IdKind::ServicePrincipal);
    let never_source = new_id(&never, IdKind::TrustSource);
    let never_binding = new_id(&never, IdKind::PrincipalBinding);
    let never_grant = new_id(&never, IdKind::ServiceGrant);
    let never_server = new_id(&never, IdKind::ResourceServer);

    // 4. Each ID under its own tenant only.
    t.caption("Each ID is read under its own tenant only; under the other, as an ID never written: not found");
    t.command(
        "operator remote principals get, services get, trust-sources get, bindings get, grants get",
    );
    let before = ledger(installation.pool()).await;
    let never_ids = [
        &never_workload,
        &never_service,
        &never_source,
        &never_binding,
        &never_grant,
    ];
    let mut lines = Vec::new();
    for (owner, other) in [(a, b), (b, a)] {
        for (at, (words, flag)) in READS.into_iter().enumerate() {
            let id = text(&owner.objects[at], "id");
            let read = installation.read(owner.leaf, words, &["--tenant", &owner.id, flag, id]);
            assert_eq!(
                read, owner.objects[at],
                "{words:?} of tenant {}",
                owner.label
            );
            let crossed = refusal(
                installation,
                other.leaf,
                words,
                &["--tenant", &other.id, flag, id],
                "not_found",
            );
            let unwritten = refusal(
                installation,
                other.leaf,
                words,
                &["--tenant", &other.id, flag, never_ids[at]],
                "not_found",
            );
            assert_eq!(crossed, unwritten, "{words:?}");
        }
        lines.push(format!(
            "tenant {}'s 5 IDs under tenant {}: read, as written; under tenant {}: not_found",
            owner.label, owner.label, other.label
        ));
    }
    lines.push("an ID of each kind never written: not_found, the same bytes".into());
    lines.push(unchanged_line(installation.pool(), "the reads", &before).await);
    t.output(&lines);

    // 5. A duplicate name within a tenant.
    t.caption("A name is unique within its tenant only: a duplicate in one tenant is refused");
    let before = ledger(installation.pool()).await;
    t.command(format!(
        "operator remote principals create --tenant ID --name {WORKLOAD} --status enabled (B, again)"
    ));
    let denied = refusal(
        installation,
        b.leaf,
        ["principals", "create"],
        &["--tenant", &b.id, "--name", WORKLOAD, "--status", "enabled"],
        "conflict",
    );
    t.output(&[
        shown(&denied).to_owned(),
        "the line names no tenant, ID or label; tenant A's own release-pipeline never blocked B's"
            .into(),
        unchanged_line(installation.pool(), "the duplicate", &before).await,
    ]);

    // 6. Crossed references at write.
    t.caption("Crossed references: tenant B's trust_admin names one of tenant A's objects in a tenant B write");
    t.note(
        "crossed.json: a grant or binding named crossed, tenant B's own objects but for the one named\n\
         The direct grant tried later is crossed-direct: the control below takes the name crossed,\n\
         and a taken name is a conflict too\n\
         Every bindings and grants create from here on also has --acknowledge-widening\n\
         Beside each, the same command naming an ID never written: the same bytes\n\
         So the refusal tells nothing about tenant A",
    );
    let before = ledger(installation.pool()).await;
    let grant_create = |installation: &Installation, body: &serde_json::Value| {
        let file = installation.body_file("crossed.json", body);
        refusal(
            installation,
            b.leaf,
            ["grants", "create"],
            &["--tenant", &b.id, "--body", &file, "--acknowledge-widening"],
            "conflict",
        )
    };
    let crossed_grant = |actor: &str, target: &str, binding: &str| {
        grant_body("crossed", actor, Some(target), binding, &b.audience)
    };
    let (workload, service, binding) = (b.workload(), b.service(), b.binding());
    for (field, named, crossed_id, never_id, crossed, twin) in [
        (
            "actor",
            WORKLOAD,
            a.workload(),
            &never_workload,
            crossed_grant(a.workload(), service, binding),
            crossed_grant(&never_workload, service, binding),
        ),
        (
            "target",
            SERVICE,
            a.service(),
            &never_service,
            crossed_grant(workload, a.service(), binding),
            crossed_grant(workload, &never_service, binding),
        ),
        (
            "binding",
            BINDING,
            a.binding(),
            &never_binding,
            crossed_grant(workload, service, a.binding()),
            crossed_grant(workload, service, &never_binding),
        ),
    ] {
        t.command(format!(
            "operator remote grants create --tenant ID --body crossed.json ({field}: tenant A's {named})"
        ));
        let denied = grant_create(installation, &crossed);
        let twin_denied = grant_create(installation, &twin);
        t.output(&pair(
            format!("tenant A's {named}: {crossed_id}"),
            denied,
            format!("an ID never written: {never_id}"),
            twin_denied,
        ));
    }

    let binding_create = |installation: &Installation, source: &str, workload: &str| {
        let file =
            installation.body_file("crossed.json", &binding_body("crossed", source, workload));
        refusal(
            installation,
            b.leaf,
            ["bindings", "create"],
            &["--tenant", &b.id, "--body", &file, "--acknowledge-widening"],
            "conflict",
        )
    };
    t.command(
        "operator remote bindings create --tenant ID --body crossed.json (source: tenant A's ci)",
    );
    let denied = binding_create(installation, a.source(), workload);
    let twin = binding_create(installation, &never_source, workload);
    t.output(&pair(
        format!("tenant A's ci: {}", a.source()),
        denied,
        format!("an ID never written: {never_source}"),
        twin,
    ));
    t.command(format!(
        "operator remote bindings create --tenant ID --body crossed.json (workload: tenant A's {WORKLOAD})"
    ));
    let denied = binding_create(installation, b.source(), a.workload());
    let twin = binding_create(installation, b.source(), &never_workload);
    let mut lines = pair(
        format!("tenant A's {WORKLOAD}: {}", a.workload()),
        denied,
        format!("an ID never written: {never_workload}"),
        twin,
    );
    lines.push(unchanged_line(installation.pool(), "the crossed references", &before).await);
    t.output(&lines);

    control_of_crossings(installation, t, b).await;

    // 7. A write addressed to A's object through B.
    t.caption("A write addressed to tenant A's object through tenant B finds nothing, as an ID never written");
    let before = ledger(installation.pool()).await;
    t.note("Also --name taken-over --status enabled; the first one is tried at revision 2 too");
    t.command(format!(
        "operator remote principals update --tenant ID (B) --principal ID (A's {WORKLOAD}) --expected-revision 1"
    ));
    let rename =
        |installation: &Installation, tenant: &str, principal: &str, revision: &str, code: &str| {
            refusal(
                installation,
                b.leaf,
                ["principals", "update"],
                &[
                    "--tenant",
                    tenant,
                    "--principal",
                    principal,
                    "--name",
                    "taken-over",
                    "--status",
                    "enabled",
                    "--expected-revision",
                    revision,
                ],
                code,
            )
        };
    let denied = rename(installation, &b.id, a.workload(), "1", "not_found");
    let at_two = rename(installation, &b.id, a.workload(), "2", "not_found");
    assert_eq!(denied, at_two, "another revision gives another answer");
    let twin = rename(installation, &b.id, &never_workload, "1", "not_found");
    let mut lines = pair(
        format!("tenant A's {WORKLOAD}: {}", a.workload()),
        denied,
        format!("an ID never written: {never_workload}"),
        twin,
    );
    lines.push("at revision 2 as well: not_found, never stale_revision".into());
    t.output(&lines);

    t.command(format!(
        "operator remote grants disable --tenant ID (B) --grant ID (A's {GRANT}) --expected-revision 1"
    ));
    let disable = |installation: &Installation, tenant: &str, grant: &str, code: &str| {
        refusal(
            installation,
            b.leaf,
            ["grants", "disable"],
            &[
                "--tenant",
                tenant,
                "--grant",
                grant,
                "--expected-revision",
                "1",
            ],
            code,
        )
    };
    let denied = disable(installation, &b.id, a.grant(), "not_found");
    let twin = disable(installation, &b.id, &never_grant, "not_found");
    t.output(&pair(
        format!("tenant A's {GRANT}: {}", a.grant()),
        denied,
        format!("an ID never written: {never_grant}"),
        twin,
    ));

    t.note("Also --expected-revision 1, on this command and on the later audiences add");
    t.command(format!(
        "operator remote services audiences add --tenant ID (B) --service ID (A's {SERVICE}) --resource-server ID (B's)"
    ));
    let add = |installation: &Installation, service: &str, server: &str, code: &str| {
        refusal(
            installation,
            b.leaf,
            ["services", "audiences", "add"],
            &[
                "--tenant",
                &b.id,
                "--service",
                service,
                "--resource-server",
                server,
                "--expected-revision",
                "1",
            ],
            code,
        )
    };
    let denied = add(installation, a.service(), &b.audience, "not_found");
    let twin = add(installation, &never_service, &b.audience, "not_found");
    let mut lines = pair(
        format!("tenant A's {SERVICE}: {}", a.service()),
        denied,
        format!("an ID never written: {never_service}"),
        twin,
    );
    lines.push(unchanged_line(installation.pool(), "the writes through tenant B", &before).await);
    t.output(&lines);

    // 8. B's trust_admin writing in tenant A.
    t.caption(
        "Tenant B's trust_admin writing in tenant A: forbidden, as in a tenant never written",
    );
    let before = ledger(installation.pool()).await;
    t.command(format!(
        "operator remote principals create --tenant ID (A) --name {WORKLOAD} --status enabled, by B's trust_admin"
    ));
    let create = |installation: &Installation, tenant: &str| {
        refusal(
            installation,
            b.leaf,
            ["principals", "create"],
            &[
                "--tenant", tenant, "--name", WORKLOAD, "--status", "enabled",
            ],
            "forbidden",
        )
    };
    let denied = create(installation, &a.id);
    let twin = create(installation, &never_tenant);
    t.output(&pair(
        format!("tenant A: {}", a.id),
        denied,
        format!("a tenant never written: {never_tenant}"),
        twin,
    ));

    t.command(format!(
        "operator remote principals update --tenant ID (A) --principal ID (A's {WORKLOAD}), by B's trust_admin"
    ));
    let denied = rename(installation, &a.id, a.workload(), "1", "forbidden");
    let twin = rename(installation, &a.id, &never_workload, "1", "forbidden");
    let lines = pair(
        format!("tenant A's {WORKLOAD}: {}", a.workload()),
        denied,
        format!("an ID never written: {never_workload}"),
        twin,
    );
    t.output(&lines);

    t.command(format!(
        "operator remote grants disable --tenant ID (A) --grant ID (A's {GRANT}) --expected-revision 1, by B's"
    ));
    let denied = disable(installation, &a.id, a.grant(), "forbidden");
    let twin = disable(installation, &a.id, &never_grant, "forbidden");
    let mut lines = pair(
        format!("tenant A's {GRANT}: {}", a.grant()),
        denied,
        format!("an ID never written: {never_grant}"),
        twin,
    );
    lines.push(
        "not the not_found of a write through tenant B: this key may not write in tenant A at all"
            .into(),
    );
    lines.push(unchanged_line(installation.pool(), "the writes in tenant A", &before).await);
    t.output(&lines);

    // 9. Tenant A's audience (A43, the write side).
    audience(installation, t, a, b, &never_server).await;
}

/// The control of step 6: the grant and the binding of the crossed writes,
/// naming only tenant B's own objects, apply.
async fn control_of_crossings(installation: &mut Installation, t: &mut Transcript, b: &Side) {
    t.caption("Control: the same two writes, naming only tenant B's own objects, apply");
    t.command("operator remote bindings create --tenant ID --body crossed.json (all tenant B's)");
    let body = binding_body("crossed", b.source(), b.workload());
    let file = installation.body_file("crossed.json", &body);
    let binding = b
        .created(
            installation,
            ["bindings", "create"],
            &["--tenant", &b.id, "--body", &file, "--acknowledge-widening"],
            &[("principal_binding.create", "success_widening")],
        )
        .await;
    assert_written("B's binding", &binding, &body);
    t.output(&[format!("applied: {}", text(&binding, "id"))]);

    t.command("operator remote grants create --tenant ID --body crossed.json (all tenant B's)");
    let body = grant_body(
        "crossed",
        b.workload(),
        Some(b.service()),
        b.binding(),
        &b.audience,
    );
    let file = installation.body_file("crossed.json", &body);
    let grant = b
        .created(
            installation,
            ["grants", "create"],
            &["--tenant", &b.id, "--body", &file, "--acknowledge-widening"],
            &[("service_grant.create", "success_widening")],
        )
        .await;
    assert_written("B's grant", &grant, &body);
    t.output(&[format!("applied: {}", text(&grant, "id"))]);
}

/// Step 9 and tenant A's control on its own audience.
async fn audience(
    installation: &mut Installation,
    t: &mut Transcript,
    a: &Side,
    b: &Side,
    never_server: &str,
) {
    t.caption("Tenant A's audience: tenant B's trust_admin can neither write on it nor grant it");
    let before = ledger(installation.pool()).await;
    t.command(format!(
        "operator remote resource-servers create --body server.json ({}), by B's trust_admin",
        a.audience_url
    ));
    let register = |installation: &Installation, audience: &str| {
        let file = installation.body_file(
            "server.json",
            &json!({
                "audience": audience, "name": SERVER_NAME, "allowed_profiles": ["wif"],
                "scopes": ["read"], "constraint_versions": [{"version": 1, "dimensions": {}}],
                "status": "enabled",
            }),
        );
        refusal(
            installation,
            b.leaf,
            ["resource-servers", "create"],
            &["--body", &file],
            "forbidden",
        )
    };
    let denied = register(installation, a.audience_url);
    let twin = register(installation, UNREGISTERED_AUDIENCE);
    t.output(&pair(
        format!("tenant A's audience: {}", a.audience_url),
        denied,
        format!("an audience never registered: {UNREGISTERED_AUDIENCE}"),
        twin,
    ));

    t.note("server.json: name taken-over, the other members as before; also --expected-revision 1");
    t.command(
        "operator remote resource-servers update --resource-server ID (A's), by B's trust_admin",
    );
    let update = |installation: &Installation, server: &str| {
        let file = installation.body_file(
            "server.json",
            &json!({
                "name": "taken-over", "allowed_profiles": ["wif"], "scopes": ["read"],
                "constraint_versions": [{"version": 1, "dimensions": {}}], "status": "enabled",
            }),
        );
        refusal(
            installation,
            b.leaf,
            ["resource-servers", "update"],
            &[
                "--resource-server",
                server,
                "--body",
                &file,
                "--expected-revision",
                "1",
            ],
            "forbidden",
        )
    };
    let denied = update(installation, &a.audience);
    let twin = update(installation, never_server);
    t.output(&pair(
        format!("tenant A's api: {}", a.audience),
        denied,
        format!("an ID never written: {never_server}"),
        twin,
    ));

    t.command("operator remote grants create --tenant ID (B) --body crossed.json (direct, audience: A's api)");
    let grant = |installation: &Installation, server: &str| {
        let body = grant_body("crossed-direct", b.workload(), None, b.binding(), server);
        let file = installation.body_file("crossed.json", &body);
        refusal(
            installation,
            b.leaf,
            ["grants", "create"],
            &["--tenant", &b.id, "--body", &file, "--acknowledge-widening"],
            "conflict",
        )
    };
    let denied = grant(installation, &a.audience);
    let twin = grant(installation, never_server);
    t.output(&pair(
        format!("tenant A's api: {}", a.audience),
        denied,
        format!("an ID never written: {never_server}"),
        twin,
    ));

    t.command("operator remote services create --tenant ID (B) --body service.json (audit-api, audience: A's api)");
    let service = |installation: &Installation, server: &str| {
        let file = installation.body_file("service.json", &service_body("audit-api", server));
        refusal(
            installation,
            b.leaf,
            ["services", "create"],
            &["--tenant", &b.id, "--body", &file],
            "conflict",
        )
    };
    let denied = service(installation, &a.audience);
    let twin = service(installation, never_server);
    t.output(&pair(
        format!("tenant A's api: {}", a.audience),
        denied,
        format!("an ID never written: {never_server}"),
        twin,
    ));

    t.command("operator remote services audiences add --tenant ID (B) --service ID (B's) --resource-server ID (A's)");
    let add = |installation: &Installation, server: &str| {
        refusal(
            installation,
            b.leaf,
            ["services", "audiences", "add"],
            &[
                "--tenant",
                &b.id,
                "--service",
                b.service(),
                "--resource-server",
                server,
                "--expected-revision",
                "1",
            ],
            "conflict",
        )
    };
    let denied = add(installation, &a.audience);
    let twin = add(installation, never_server);
    let mut lines = pair(
        format!("tenant A's api: {}", a.audience),
        denied,
        format!("an ID never written: {never_server}"),
        twin,
    );
    lines.push(
        unchanged_line(
            installation.pool(),
            "tenant B on tenant A's audience",
            &before,
        )
        .await,
    );
    t.output(&lines);

    t.caption("Control: tenant A writes and grants on its own audience");
    t.command("operator remote services create --tenant ID (A) --body service.json (audit-api, audience: A's api)");
    let body = service_body("audit-api", &a.audience);
    let file = installation.body_file("service.json", &body);
    let service = a
        .created(
            installation,
            ["services", "create"],
            &["--tenant", &a.id, "--body", &file],
            &[
                ("principal.create", "success"),
                ("service_identity.create", "success"),
            ],
        )
        .await;
    assert_written("A's service", &service, &body);
    t.output(&[format!(
        "applied: {}, audience {}",
        text(&service, "id"),
        a.audience
    )]);
    t.command("operator remote grants create --tenant ID (A) --body grant.json (release-direct, direct, A's api)");
    let body = grant_body(
        "release-direct",
        a.workload(),
        None,
        a.binding(),
        &a.audience,
    );
    let file = installation.body_file("grant.json", &body);
    let grant = a
        .created(
            installation,
            ["grants", "create"],
            &["--tenant", &a.id, "--body", &file, "--acknowledge-widening"],
            &[("service_grant.create", "success_widening")],
        )
        .await;
    assert_written("A's grant", &grant, &body);
    t.output(&[format!(
        "applied: {}, audience {}",
        text(&grant, "id"),
        a.audience
    )]);
    t.note("Not shown: the exchange side (M2), export and reapply (not built), and the operation guards of A29");
}
