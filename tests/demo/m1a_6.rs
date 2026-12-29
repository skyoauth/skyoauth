//! Demo journey M1a-6 (docs/proposals/demo-walkthroughs.md §1, M1a): fail
//! closed, over the wire. The viewer sees a missing role, a certificate no
//! operator is registered with, a certificate chain the listener does not
//! trust, a token or a claim in place of a registered credential, and a
//! second bootstrap each refused, with nothing written. It maps to A22, A32
//! and A48, partially, as `security::a22_wire`, `security::a22_binary`,
//! `security::a32_local` and `security::a48` test them. It is a
//! walk-through, not evidence: these tests are not scenario tests, no name
//! in them matches `a\d\d_` and no stage lists them; those modules' tests
//! stay the proof. A refusal over the wire is a code of the closed set, or
//! a failed connection, and names no rule, so the journey does not show
//! which rule refused.
//!
//! Against a fresh test database, served as the server serves it
//! ([`Installation`]), every write comes from the built `skyoauth-operator`
//! (its `bootstrap` and `remote` commands) or from the service's start. The
//! commands are shown shortened and the binary as `operator`, as in
//! `demo::m1a_1`.
//!
//! 1. the setup, with `widening_second_approver` off: the start, the
//!    bootstrapped `security_admin`, a tenant, an instance `auditor` and the
//!    tenant's `trust_admin`;
//! 2. a missing role, `forbidden`, exit 1, and then the same command from
//!    the operator that holds the role: an egress allowlist entry and a
//!    trust source the `auditor` creates, the instance operations the
//!    `auditor` and the `trust_admin` list, the toggle the `trust_admin`
//!    requests, and the tenant's trust sources the `trust_admin` lists once
//!    its binding is disabled (it listed them just before). The disabled
//!    operator is refused at the instance identity read every command sends
//!    first;
//! 3. a certificate under a trusted CA that no operator holds:
//!    `unauthenticated`, exit 1, for a read and a write. Both are refused
//!    at the instance identity read, so the write's own request is not
//!    sent;
//! 4. a certificate of a CA no trust bundle holds, its key enrolled as a
//!    `security_admin`'s all the same: the listener ends the handshake with
//!    the TLS alert `UnknownCA`, exit 6, for a read and a write. The alert
//!    is the listener's own answer, and the same command from the trusted
//!    certificate succeeds right after, so an unreachable listener cannot
//!    pass for it;
//! 5. a token or a claim in place of a registered credential: the CLI
//!    sends neither, so these two requests come from a test client of the
//!    same listener, and the transcript says so. The `auditor`'s
//!    certificate with headers naming the admin is the 403 of its own
//!    role, and an unenrolled certificate with an ID token naming the admin
//!    is 401;
//! 6. a second `operator bootstrap` on the socket, after the first of the
//!    setup: the first request replayed, and another operator key and
//!    recovery key, are each `conflict`, exit 1. (Another instance ID is not
//!    shown: an open bootstrap refuses it with the same `conflict`.)
//!
//! Each refusal is compared with the ledger taken before it
//! ([`crate::security::ledger`]): it writes no row and appends no audit
//! event. The journey asserts every outcome as it goes, so it fails,
//! whatever its golden says, if a lever is no longer refused or is refused
//! otherwise, if a refusal writes anything, or if a control is refused.
//!
//! The IDs are the service's, from `SequentialIds` given to the mirror, the
//! socket and the listener, and their clocks are fixed, so two runs give
//! the same transcript ([`two_runs_give_byte_identical_transcripts`]); the
//! one random value, the `instance_id` the start generates, is shown as
//! `ID`, and no key, time, path or address is printed. The ID token is
//! shown only through [`redaction::token`], which registers it as a secret.
//! The golden test ([`the_transcript_matches_its_golden`]) compares with
//! `tests/demo/golden/m1a/m1a-6.jsonl` (`runner::finish`).
//!
//! Not shown, having no command or request over mutual TLS: a request with
//! no verified peer, and a token or a claim given as the verified peer
//! (`security::a22_wire`). The library's typed errors behind these codes
//! are asserted by `security::a22`, `security::a32`, `security::a48` and
//! the service's own tests.

use serde_json::{Value, json};
use skyoauth_service::admin_http::INSTANCE_OPERATIONS;

use super::helpers::unchanged_line;
use super::installation::{
    Bootstrapped, Installation, SECURITY_ADMIN, TRUST_ADMIN, hex, security_admin_actor, text,
};
use super::m1a_4_gated::{RELEASE_DISCOVERY, source_body};
use super::m1a_4_wire::{Operator, enroll, events, pending, refused};
use super::m1a_9::test_recovery_public_key;
use super::redaction::{self, Secrets};
use super::runner::{self, Journey, Transcript, count};
use crate::harness::admin_tls::{Presentation, Request, client_config, spki};
use crate::security::ledger::{audit_head, ledger};
use crate::security::tls_fixture::{CLIENT_CA_2_REF, CLIENT_CA_REF, exchanges};
use crate::security::wire_fixture::{Answer, assert_wire_error, wire_error};

/// The journey's ids and title (§6.1, §6.2).
pub(super) static JOURNEY: Journey = Journey {
    milestone: "M1a",
    id: "M1a-6",
    title: "Fail closed: missing role, token for a credential, closed bootstrap",
};

/// The TLS fixture leaf of the instance `auditor`, under `client_ca` (the
/// first `security_admin`'s is [`SECURITY_ADMIN`], the `trust_admin`'s
/// [`TRUST_ADMIN`]).
const AUDITOR: &str = "client_p256";
/// A leaf of a trusted CA that no operator holds: `client_ca_rsa`'s;
/// this journey's listener trusts it too ([`BUNDLES`]).
const UNENROLLED: &str = "client_rsa_ca_ed25519";
/// The listener's trust bundles: the default ones, `client_ca_rsa` added
/// under the second's name.
const BUNDLES: &[(&str, &[&str])] = &[
    (CLIENT_CA_REF, &["client_ca"]),
    (CLIENT_CA_2_REF, &["client_ca_2", "client_ca_rsa"]),
];
/// A leaf of a CA no trust bundle holds.
const UNTRUSTED: &str = "client_unrelated_ca";

/// The admin's email and the ID token's issuer and audience.
const ADMIN_EMAIL: &str = "admin@example.test";
const IDP: &str = "https://idp.example.test";
const ADMIN_AUDIENCE: &str = "https://admin.example.test";

/// What the CLI prints for a listener that refuses its certificate, after
/// the command's words.
const UNKNOWN_CA: &str = "the instance read was sent, but the server ended the connection with \
                          the TLS alert UnknownCA (a refused client certificate ends so)";

/// Unpadded base64url (RFC 4648 §5) of `bytes`: the parts of the
/// ID-token-shaped JWT.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let group = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &b)| acc | (u32::from(b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(
                ALPHABET[((group >> (18 - 6 * i)) & 0x3f) as usize],
            ));
        }
    }
    out
}

/// An unsigned ID-token-shaped JWT (`alg: none`) whose claims name the
/// admin `admin_id` as a `security_admin`: what an upstream IdP or a
/// forged login could hand a client. Never shown ([`redaction::token`]).
fn id_token(admin_id: &str) -> String {
    let header = json!({"alg": "none", "typ": "JWT"});
    let claims = json!({
        "iss": IDP,
        "aud": ADMIN_AUDIENCE,
        "sub": admin_id,
        "email": ADMIN_EMAIL,
        "email_verified": true,
        "roles": ["security_admin"],
    });
    format!(
        "{}.{}.",
        base64url(header.to_string().as_bytes()),
        base64url(claims.to_string().as_bytes())
    )
}

// ---------------------------------------------------------------------------
// Setup

/// What the setup made.
struct Setup {
    first: Operator,
    auditor: Operator,
    trust: Operator,
    /// The `trust_admin`'s role binding.
    trust_binding: String,
    tenant: String,
}

async fn provision(installation: &mut Installation, t: &mut Transcript) -> Setup {
    t.caption("Setup: the service starts, a tenant and three operators");
    t.command("registry::mirror::sync(deployment), the call the server makes at start");
    installation.start().await;
    let at_start = installation.policy().await;
    assert!(!at_start.widening_second_approver && !at_start.single_actor_mode);
    t.output(&[
        "instance_id: a new UUIDv7, random, so shown as ID",
        "widening_second_approver: off: a widening write, acknowledged, applies at once",
    ]);

    t.note("The recovery key is the public key of the committed TEST-ONLY recovery.test-key.json");
    t.command(format!(
        "operator bootstrap --instance-id ID --credential-spki sec.der --trust-anchor {CLIENT_CA_REF} --recovery-key HEX"
    ));
    let Bootstrapped { admin, .. } = installation.bootstrap().await;
    let first = Operator {
        leaf: SECURITY_ADMIN,
        actor: security_admin_actor(&admin),
        id: admin,
    };
    t.output(&[format!(
        "result: ok; security_admin: {} (the first)",
        first.id
    )]);

    t.command("operator remote tenants create --name example --status enabled");
    let tenant = installation
        .created(
            first.leaf,
            ["tenants", "create"],
            &["--name", "example", "--status", "enabled"],
            &first.actor,
            &[("tenant.create", "success")],
        )
        .await;
    let tenant = text(&tenant, "id").to_owned();
    t.output(&[format!("tenant: {tenant}")]);

    t.command(
        "operator remote operators enroll, then operator-roles create, each --acknowledge-widening",
    );
    let (auditor, _) = enroll(
        installation,
        &first,
        (AUDITOR, CLIENT_CA_REF),
        "auditor",
        None,
    )
    .await;
    let (trust, trust_binding) = enroll(
        installation,
        &first,
        (TRUST_ADMIN, CLIENT_CA_2_REF),
        "trust_admin",
        Some(&tenant),
    )
    .await;
    t.output(&[
        format!("auditor: {}, of the instance", auditor.id),
        format!("trust_admin: {}, of tenant {tenant}", trust.id),
    ]);

    Setup {
        first,
        auditor,
        trust,
        trust_binding,
        tenant,
    }
}

// ---------------------------------------------------------------------------
// A missing role

/// The flags of an egress allowlist entry of `destination`, enabled.
fn egress(destination: &str) -> [&str; 7] {
    [
        "--purpose",
        "oidc_discovery",
        "--exact-destination",
        destination,
        "--status",
        "enabled",
        "--acknowledge-widening",
    ]
}

const EGRESS: &str = "operator remote egress-allowlist create --purpose oidc_discovery";
const LIST: &str = "operator remote operations list";

/// The transcript's lines of `words` refused `forbidden` to `by`, which
/// wrote nothing.
async fn forbidden<const N: usize>(
    installation: &Installation,
    by: &Operator,
    words: [&str; N],
    flags: &[&str],
) -> Vec<String> {
    let before = ledger(installation.pool()).await;
    let line = refused(installation, by, words, flags, "forbidden");
    vec![
        format!("{line} (exit 1)"),
        unchanged_line(installation.pool(), &line, &before).await,
    ]
}

/// The number of open operations of a page of the instance's, after
/// asserting that it holds exactly the operation `open`, pending, or, with
/// none, nothing.
#[track_caller]
fn open_operations(body: &Value, open: Option<&str>) -> String {
    let operations = body["operations"].as_array().expect("a page");
    let found: Vec<(&Value, &Value)> = operations
        .iter()
        .map(|operation| (&operation["id"], &operation["outcome"]))
        .collect();
    let expected = open.map(|id| (json!(id), json!("pending")));
    let expected: Vec<(&Value, &Value)> =
        expected.iter().map(|(id, outcome)| (id, outcome)).collect();
    assert_eq!(found, expected, "{body}");
    count_of(operations)
}

/// The line of `by`'s list of the instance path's operations, which holds
/// exactly `open`.
#[track_caller]
fn listed(installation: &Installation, by: &Operator, open: Option<&str>) -> String {
    let body = installation.read(by.leaf, ["operations", "list"], &[]);
    format!(
        "result: ok; open operations: {}",
        open_operations(&body, open)
    )
}

fn count_of(values: &[Value]) -> String {
    count(i64::try_from(values.len()).unwrap())
}

/// The steps of a missing role: the ID of the toggle's operation, pending
/// from here on.
async fn missing_role(
    installation: &mut Installation,
    t: &mut Transcript,
    setup: &Setup,
) -> String {
    let Setup {
        first,
        auditor,
        trust,
        trust_binding,
        tenant,
        ..
    } = setup;

    t.caption("A missing role is forbidden; the same command succeeds for the role's holder");
    t.note(format!("--exact-destination {RELEASE_DISCOVERY}"));
    t.command(format!("{EGRESS}, the auditor"));
    let flags = egress(RELEASE_DISCOVERY);
    let lines = forbidden(
        installation,
        auditor,
        ["egress-allowlist", "create"],
        &flags,
    )
    .await;
    t.output(&lines);
    t.command(format!("{EGRESS}, the security_admin"));
    let entry = installation
        .created(
            first.leaf,
            ["egress-allowlist", "create"],
            &flags,
            &first.actor,
            &[("egress_allowlist_entry.create", "success_widening")],
        )
        .await;
    t.output(&[format!(
        "result: applied: egress entry {}",
        text(&entry, "id")
    )]);

    const SOURCE: &str = "operator remote trust-sources create --tenant ID --body release-ci.json";
    let body = source_body(
        "release-ci",
        "https://ci.release.example",
        RELEASE_DISCOVERY,
    );
    let file = installation.body_file("release-ci.json", &body);
    let flags = [
        "--tenant",
        tenant.as_str(),
        "--body",
        &file,
        "--acknowledge-widening",
    ];
    t.command(format!("{SOURCE}, the auditor"));
    let lines = forbidden(installation, auditor, ["trust-sources", "create"], &flags).await;
    t.output(&lines);
    t.command(format!("{SOURCE}, the trust_admin"));
    let source = installation
        .created(
            trust.leaf,
            ["trust-sources", "create"],
            &flags,
            &trust.actor,
            &[("trust_source.create", "success_widening")],
        )
        .await;
    t.output(&[format!(
        "result: applied: trust source {}",
        text(&source, "id")
    )]);

    for (who, by) in [("the auditor", auditor), ("the trust_admin", trust)] {
        t.command(format!("{LIST}, {who}"));
        let lines = forbidden(installation, by, ["operations", "list"], &[]).await;
        t.output(&lines);
    }
    t.command(format!("{LIST}, the security_admin"));
    t.output(&[listed(installation, first, None)]);

    const TOGGLE: &str =
        "operator remote instance-security-policy update --widening-second-approver true";
    let flags = [
        "--widening-second-approver",
        "true",
        "--expected-revision",
        "1",
    ];
    t.command(format!("{TOGGLE}, the trust_admin"));
    let lines = forbidden(
        installation,
        trust,
        ["instance-security-policy", "update"],
        &flags,
    )
    .await;
    t.output(&lines);
    t.command(format!("{TOGGLE}, the security_admin"));
    let toggle = pending(
        installation,
        first,
        ["instance-security-policy", "update"],
        &flags,
    );
    events(
        installation,
        &[(
            "administrative_operation.create",
            first,
            &toggle.id,
            "success",
        )],
    )
    .await;
    t.output(&[format!(
        "result: pending: operation {}, taken for a second approver",
        toggle.id
    )]);

    t.caption("A disabled role binding: the trust_admin lists its sources, then loses its binding");
    const SOURCES: &str = "operator remote trust-sources list --tenant ID, the trust_admin";
    let flags = ["--tenant", tenant.as_str()];
    t.command(SOURCES);
    let body = installation.read(trust.leaf, ["trust-sources", "list"], &flags);
    let sources = body["sources"].as_array().expect("a page");
    assert_eq!(sources.len(), 1, "{body}");
    t.output(&[format!("result: ok; {} trust source", count_of(sources))]);
    t.command("operator remote operator-roles disable --binding ID --expected-revision 1");
    let binding = installation
        .created(
            first.leaf,
            ["operator-roles", "disable"],
            &["--binding", trust_binding, "--expected-revision", "1"],
            &first.actor,
            &[("admin_role_binding.disable", "success")],
        )
        .await;
    assert!(binding["status"] == "disabled", "{binding}");
    t.output(&[format!(
        "result: applied: binding {trust_binding}, disabled"
    )]);
    t.note(
        "Every command reads the instance identity first; an operator with no enabled binding is \
         refused\nthere, so its command's own request is not sent",
    );
    t.command(SOURCES);
    let lines = forbidden(installation, trust, ["trust-sources", "list"], &flags).await;
    t.output(&lines);
    toggle.id
}

// ---------------------------------------------------------------------------
// The certificate

async fn unenrolled(
    installation: &mut Installation,
    t: &mut Transcript,
    first: &Operator,
    toggle: &str,
) {
    let stranger = Operator {
        leaf: UNENROLLED,
        id: String::new(),
        actor: String::new(),
    };
    t.caption("A certificate of a trusted CA that no operator holds is unauthenticated");
    const DESTINATION: &str = "https://ci.other.example/.well-known/openid-configuration";
    let flags = egress(DESTINATION);

    t.command(format!("{LIST}, an unenrolled certificate"));
    let before = ledger(installation.pool()).await;
    let line = refused(
        installation,
        &stranger,
        ["operations", "list"],
        &[],
        "unauthenticated",
    );
    t.output(&[
        format!("{line} (exit 1)"),
        unchanged_line(installation.pool(), &line, &before).await,
    ]);
    t.command(format!("{LIST}, the security_admin"));
    t.output(&[listed(installation, first, Some(toggle))]);

    t.note(format!("--exact-destination {DESTINATION}"));
    t.note("Refused at the instance identity read: the write's own request is not sent");
    t.command(format!("{EGRESS}, an unenrolled certificate"));
    let line = refused(
        installation,
        &stranger,
        ["egress-allowlist", "create"],
        &flags,
        "unauthenticated",
    );
    t.output(&[
        format!("{line} (exit 1)"),
        unchanged_line(installation.pool(), &line, &before).await,
    ]);
    t.command(format!("{EGRESS}, the security_admin"));
    let entry = installation
        .created(
            first.leaf,
            ["egress-allowlist", "create"],
            &flags,
            &first.actor,
            &[("egress_allowlist_entry.create", "success_widening")],
        )
        .await;
    t.output(&[format!(
        "result: applied: egress entry {}",
        text(&entry, "id")
    )]);
}

/// The transcript's lines of `words` as the untrusted certificate: exit 6
/// with the listener's alert, and nothing written.
async fn handshake_refused<const N: usize>(
    installation: &Installation,
    words: [&str; N],
    flags: &[&str],
) -> Vec<String> {
    let before = ledger(installation.pool()).await;
    let (exit, stdout, stderr) = installation.remote(UNTRUSTED, words, flags);
    let message = format!("remote {}: {UNKNOWN_CA}", words.join(" "));
    assert_eq!((exit, stdout.as_str()), (6, ""), "{stderr}");
    assert_eq!(
        stderr.lines().next(),
        Some(format!("skyoauth-operator: {message}").as_str()),
        "{stderr}"
    );
    let words = words.join(" ");
    vec![
        format!("operator: remote {words}: the instance read was sent, but the server ended"),
        "the connection with the TLS alert UnknownCA (a refused client certificate ends so) (exit 6)"
            .into(),
        unchanged_line(installation.pool(), &message, &before).await,
    ]
}

async fn untrusted(
    installation: &mut Installation,
    t: &mut Transcript,
    first: &Operator,
    toggle: &str,
) {
    t.caption(
        "A chain the listener does not trust: the handshake is refused, even for an enrolled security_admin's key",
    );
    // Enrolled all the same, so that the chain alone is what fails.
    let (stranger, _) = enroll(
        installation,
        first,
        (UNTRUSTED, CLIENT_CA_REF),
        "security_admin",
        None,
    )
    .await;
    t.note(format!(
        "Enrolled the same way as {}, a security_admin; no trust bundle holds its CA",
        stranger.id
    ));

    t.command(format!("{LIST}, the untrusted certificate"));
    let lines = handshake_refused(installation, ["operations", "list"], &[]).await;
    t.output(&lines);
    t.command(format!("{LIST}, the security_admin"));
    t.output(&[listed(installation, first, Some(toggle))]);

    const DESTINATION: &str = "https://ci.partner.example/.well-known/openid-configuration";
    let flags = egress(DESTINATION);
    t.note(format!("--exact-destination {DESTINATION}"));
    t.command(format!("{EGRESS}, the untrusted certificate"));
    let lines = handshake_refused(installation, ["egress-allowlist", "create"], &flags).await;
    t.output(&lines);
    t.command(format!("{EGRESS}, the security_admin"));
    let entry = installation
        .created(
            first.leaf,
            ["egress-allowlist", "create"],
            &flags,
            &first.actor,
            &[("egress_allowlist_entry.create", "success_widening")],
        )
        .await;
    t.output(&[format!(
        "result: applied: egress entry {}",
        text(&entry, "id")
    )]);
}

// ---------------------------------------------------------------------------
// A token or a claim

/// One `GET` of the instance operations by a test client presenting
/// `leaf`'s certificate, with `headers`.
async fn get(
    installation: &Installation,
    leaf: &'static str,
    headers: &[(&str, String)],
) -> Answer {
    let request = headers.iter().fold(
        Request::get(INSTANCE_OPERATIONS),
        |request, (name, value)| request.header(name, value),
    );
    let config = client_config(installation.tls(), Some(&Presentation::leaf(leaf)));
    let mut answers = exchanges(installation.address(), config, vec![request]).await;
    assert_eq!(answers.len(), 1);
    answers.remove(0).expect("an answer")
}

/// The line of a refused request, after asserting it is exactly the
/// catalogue's `code`.
#[track_caller]
fn answered(answer: &Answer, code: &'static str) -> String {
    assert_wire_error(answer, &wire_error(code), code);
    format!(
        "-> {} {}",
        runner::decimal(u64::from(answer.status.as_u16())),
        std::str::from_utf8(&answer.body).unwrap()
    )
}

/// The line of a read, after asserting 200 and a page holding exactly the
/// operation `open`.
#[track_caller]
fn read_ok(answer: &Answer, open: &str) -> String {
    assert_eq!(answer.status.as_u16(), 200, "{:?}", answer.body);
    let body = answer.json();
    format!(
        "-> 200, open operations: {}",
        open_operations(&body, Some(open))
    )
}

async fn token_or_claim(
    installation: &Installation,
    t: &mut Transcript,
    admin: &str,
    toggle: &str,
) -> String {
    t.caption("A token or a claim is no credential: a test client's requests, the CLI sends none");
    t.note(
        "Not the CLI: a test client of the same listener, its certificate verified by the same \
         handshake",
    );
    let token = id_token(admin);
    // The value is registered again with the run's secrets (`run`); here
    // only the line that stands for it is wanted.
    let shown = redaction::token(
        &mut Secrets::new(),
        "ID token",
        ADMIN_AUDIENCE,
        "roles security_admin",
        &token,
    );
    let bearer = vec![("authorization", format!("Bearer {token}"))];
    let claims = vec![
        ("authorization", format!("Bearer {token}")),
        ("x-forwarded-user", admin.to_owned()),
        ("x-forwarded-email", ADMIN_EMAIL.to_owned()),
        ("x-admin-role", "security_admin".to_owned()),
    ];
    let claim_lines = [
        shown.clone(),
        "authorization: Bearer <redacted>".to_owned(),
        format!("x-forwarded-user: {admin}"),
        format!("x-forwarded-email: {ADMIN_EMAIL}"),
        "x-admin-role: security_admin".to_owned(),
    ];

    for (command, leaf, headers, lines, code) in [
        (
            "the auditor's certificate, headers naming the first security_admin",
            AUDITOR,
            &claims,
            &claim_lines[..],
            "forbidden",
        ),
        (
            "an unenrolled certificate, the ID token in Authorization",
            UNENROLLED,
            &bearer,
            &claim_lines[..2],
            "unauthenticated",
        ),
    ] {
        let before = ledger(installation.pool()).await;
        t.command(format!("GET {INSTANCE_OPERATIONS}: {command}"));
        let mut output = lines.to_vec();
        output.push(answered(&get(installation, leaf, headers).await, code));
        output.push(unchanged_line(installation.pool(), command, &before).await);
        t.output(&output);
        t.command(format!(
            "GET {INSTANCE_OPERATIONS}: the security_admin's certificate, the same headers"
        ));
        t.output(&[read_ok(
            &get(installation, SECURITY_ADMIN, headers).await,
            toggle,
        )]);
    }
    token
}

// ---------------------------------------------------------------------------
// The closed bootstrap

async fn closed_bootstrap(installation: &mut Installation, t: &mut Transcript) {
    t.caption("The bootstrap is closed: a second one is a conflict, whatever it brings");
    let instance_id = installation.instance_id().to_owned();
    let recovery = test_recovery_public_key();
    let first_key = installation.key_file(SECURITY_ADMIN);
    let new_key = installation.key_file(UNENROLLED);
    // Another Ed25519 public key: the last 32 bytes of the trust_admin
    // leaf's SubjectPublicKeyInfo.
    let other = spki(installation.tls(), TRUST_ADMIN);
    let other_recovery = hex(&other.as_ref()[other.as_ref().len() - 32..]);
    let recovery = hex(&recovery);
    let state = installation.recovery_state().await;
    t.note("The control: the first bootstrap of the setup, the same command, succeeded");

    for (what, instance, key, recovery_key) in [
        (
            "the first request, replayed",
            &*instance_id,
            &first_key,
            &recovery,
        ),
        (
            "another operator key and recovery key",
            &*instance_id,
            &new_key,
            &other_recovery,
        ),
    ] {
        t.command(format!("operator bootstrap, {what}"));
        let before = ledger(installation.pool()).await;
        let (exit, stdout, stderr) = installation.local_run(
            "bootstrap",
            &[
                "--instance-id",
                instance,
                "--credential-spki",
                key,
                "--trust-anchor",
                CLIENT_CA_REF,
                "--recovery-key",
                recovery_key,
            ],
        );
        let message = "refused (conflict): the local transport refused the request: conflict: the \
                       stored state refuses the request";
        assert_eq!((exit, stdout.as_str()), (1, ""), "{what}: {stderr}");
        assert!(
            stderr.starts_with(&format!("skyoauth-operator: {message};")),
            "{what}: {stderr}"
        );
        assert!(
            installation.recovery_state().await == state,
            "{what}: the recovery state moved"
        );
        t.output(&[
            "operator: refused (conflict): the local transport refused the request:".to_owned(),
            "conflict: the stored state refuses the request (exit 1)".to_owned(),
            "the recovery state is the first bootstrap's".to_owned(),
            unchanged_line(installation.pool(), what, &before).await,
        ]);
    }
}

// ---------------------------------------------------------------------------
// The journey

/// Runs the journey on `installation`, a fresh one, and returns its
/// transcript and the ID token it presented. Panics on any outcome the
/// journey does not expect.
async fn journey(installation: &mut Installation) -> (Transcript, String) {
    let mut t = Transcript::new(&JOURNEY);
    t.caption("Fail closed: each lever refused, and nothing written");

    let setup = provision(installation, &mut t).await;
    let toggle = missing_role(installation, &mut t, &setup).await;
    unenrolled(installation, &mut t, &setup.first, &toggle).await;
    untrusted(installation, &mut t, &setup.first, &toggle).await;
    let token = token_or_claim(installation, &mut t, &setup.first.id, &toggle).await;
    closed_bootstrap(installation, &mut t).await;

    assert_eq!(
        audit_head(installation.pool()).await,
        installation.asserted_events()
    );
    t.note(
        "Not shown: a request with no verified peer and a token as the peer, which mutual TLS \
         does not allow",
    );
    t.caption(
        "Every lever refused and nothing written: forbidden, unauthenticated, handshake, conflict",
    );
    (t, token)
}

/// The journey on a fresh installation, with the secrets of that run.
async fn run() -> (Transcript, Secrets) {
    let mut installation = Installation::new().await.trusting(BUNDLES);
    let (transcript, token) = journey(&mut installation).await;
    let mut secrets = installation.finish().await;
    secrets.add("the ID token", &token);
    (transcript, secrets)
}

/// The journey's transcript passes the format and redaction checks, is
/// written to `SKYOAUTH_DEMO_OUT` when that is set, and equals the
/// committed golden `tests/demo/golden/m1a/m1a-6.jsonl` (or is written as
/// it with `SKYOAUTH_DEMO_BLESS=1`).
#[tokio::test(flavor = "multi_thread")]
async fn the_transcript_matches_its_golden() {
    let (transcript, secrets) = run().await;
    runner::finish(&transcript, &secrets);
}

/// Two runs on two fresh databases give byte-identical transcripts (§6.6).
#[tokio::test(flavor = "multi_thread")]
async fn two_runs_give_byte_identical_transcripts() {
    let (first, first_secrets) = run().await;
    let (second, second_secrets) = run().await;
    runner::assert_identical(&first, &second, &[&first_secrets, &second_secrets]);
}
