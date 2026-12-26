//! What M1a-4's steps share ([`super::m1a_4`], [`enroll`] with
//! [`super::m1a_6`] too): the two decisions' output,
//! a pending request and its operation as the CLI reads it, and the checks
//! of what a command changed and recorded. A helper module with no tests of
//! its own.

use serde_json::{Value, json};
use skyoauth_service::persistence::PgPool;

use super::installation::{Installation, assert_written, security_admin_actor, text};
use super::runner::count;
use crate::security::ledger::{Ledger, ledger};

/// The tables a pending request, a cancel and a reject change: the
/// operation, its event and the audit chain's head, and nothing else.
pub(super) const PENDING_TABLES: [&str; 3] = [
    "administrative_operation",
    "audit_chain_head",
    "audit_event",
];

/// The start of each line of the operation a decision shows for review.
const REVIEW: &str = "skyoauth-operator: review: ";

/// One operator as the journey enrolled it: its TLS leaf, its ID and its
/// audit `actor`.
pub(super) struct Operator {
    pub(super) leaf: &'static str,
    pub(super) id: String,
    pub(super) actor: String,
}

/// A pending operation as its request answered it.
pub(super) struct Pending {
    pub(super) id: String,
    pub(super) digest: String,
    pub(super) expected_revision: i64,
}

/// The answer of the gated write `words` with `flags` as `by`, which must
/// be pending (exit 0, nothing on standard error).
#[track_caller]
pub(super) fn pending<const N: usize>(
    installation: &Installation,
    by: &Operator,
    words: [&str; N],
    flags: &[&str],
) -> Pending {
    let (exit, stdout, stderr) = installation.remote(by.leaf, words, flags);
    assert_eq!(
        (exit, stderr.as_str()),
        (0, ""),
        "{words:?}: {stdout}{stderr}"
    );
    let answer: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(answer["result"], "pending", "{words:?}: {stdout}");
    Pending {
        id: text(&answer, "operation_id").to_owned(),
        digest: text(&answer, "request_digest").to_owned(),
        expected_revision: answer["expected_revision"]
            .as_i64()
            .expect("an expected_revision"),
    }
}

/// What a decision printed: its exit code, its standard output, whether it
/// showed the operation for review (which it does after reading it and
/// before sending the decision) and the other lines of its standard error.
pub(super) struct Decided {
    exit: i32,
    stdout: String,
    reviewed: bool,
    stderr: Vec<String>,
}

/// `remote operations DECISION` of `pending` as `by`, on the path of
/// `tenant` or, with none, the instance's. An approve echoes the request's
/// digest and expected revision.
pub(super) fn decide(
    installation: &Installation,
    by: &Operator,
    decision: &str,
    tenant: Option<&str>,
    pending: &Pending,
) -> Decided {
    let digest = format!("--request-digest={}", pending.digest);
    let revision = pending.expected_revision.to_string();
    let mut flags = vec!["--operation", pending.id.as_str()];
    if let Some(tenant) = tenant {
        flags.extend(["--tenant", tenant]);
    }
    if decision == "approve" {
        flags.extend([digest.as_str(), "--expected-revision", &revision]);
    }
    let (exit, stdout, stderr) = installation.remote(by.leaf, ["operations", decision], &flags);
    let (review, stderr): (Vec<&str>, Vec<&str>) =
        stderr.lines().partition(|line| line.starts_with(REVIEW));
    Decided {
        exit,
        stdout,
        reviewed: !review.is_empty(),
        stderr: stderr.into_iter().map(str::to_owned).collect(),
    }
}

impl Decided {
    /// The answer of a decision that applied, after its review.
    #[track_caller]
    pub(super) fn applied(self) -> Value {
        assert!(
            self.exit == 0 && self.reviewed && self.stderr.is_empty(),
            "not applied: exit {}, {:?}",
            self.exit,
            self.stderr
        );
        let answer: Value = serde_json::from_str(&self.stdout).unwrap();
        assert_eq!(answer["result"], "applied", "{answer}");
        answer
    }

    /// The transcript's lines of a refused decision, after asserting exit 1,
    /// nothing on standard output, whether it showed a review (`reviewed`:
    /// without one the CLI's read was refused and no decision was sent),
    /// and the first line of standard error, `skyoauth-operator: remote
    /// operations DECISION: ` then `message`.
    #[track_caller]
    pub(super) fn refused(self, decision: &str, reviewed: bool, message: &str) -> Vec<String> {
        let expected = format!("skyoauth-operator: remote operations {decision}: {message}");
        assert_eq!(
            (self.exit, self.stdout.as_str(), self.reviewed),
            (1, "", reviewed),
            "{:?}",
            self.stderr
        );
        assert_eq!(self.stderr.first(), Some(&expected), "{:?}", self.stderr);
        vec![
            if reviewed {
                "review: the operation as read, on standard error (not shown here)".into()
            } else {
                "no review printed: the read was refused, so nothing was sent".into()
            },
            format!("operator: remote operations {decision}: {message}"),
        ]
    }
}

/// The transcript's line of the refusal of `words` with `flags` as `by`
/// with the code `code`, on the wire.
#[track_caller]
pub(super) fn refused<const N: usize>(
    installation: &Installation,
    by: &Operator,
    words: [&str; N],
    flags: &[&str],
    code: &str,
) -> String {
    let stderr = installation.refused(by.leaf, words, flags, code);
    let line = format!("remote {}: refused by the server: {code}", words.join(" "));
    assert_eq!(
        stderr.lines().next(),
        Some(format!("skyoauth-operator: {line}").as_str()),
        "{stderr}"
    );
    format!("operator: {line}")
}

/// The operation of `pending` as `by` reads it, on the path of `tenant` or,
/// with none, the instance's, after asserting it is the request's, of
/// `requester`, of `kind` and with `outcome`: the object.
#[track_caller]
pub(super) fn operation(
    installation: &Installation,
    by: &Operator,
    tenant: Option<&str>,
    pending: &Pending,
    requester: &Operator,
    kind: &str,
    outcome: &str,
) -> Value {
    let mut flags = vec!["--operation", pending.id.as_str()];
    if let Some(tenant) = tenant {
        flags.extend(["--tenant", tenant]);
    }
    let body = installation.read(by.leaf, ["operations", "get"], &flags);
    assert!(
        body["id"] == pending.id.as_str()
            && body["kind"] == kind
            && body["actor_id"] == requester.id.as_str()
            && body["outcome"] == outcome
            && body["expected_revision"] == pending.expected_revision
            && body["request_digest"] == pending.digest.as_str(),
        "the operation read is not the request's: {body}"
    );
    body
}

/// The plan of an operation as read.
pub(super) fn plan(operation: &Value) -> Value {
    serde_json::from_str(text(operation, "plan")).unwrap()
}

/// The transcript's lines of an operation as read.
pub(super) fn operation_lines(body: &Value) -> [String; 2] {
    [
        format!("{}: {}", text(body, "id"), text(body, "kind")),
        format!(
            "  requester {}, outcome {}",
            text(body, "actor_id"),
            text(body, "outcome")
        ),
    ]
}

/// What a command changed since `before`: each changed table with its row
/// counts before and after, byte-wise by name, one line each. Panics unless
/// the changed tables are exactly `expected` and the audit chain is intact.
pub(super) async fn delta(
    pool: &PgPool,
    what: &str,
    before: &Ledger,
    expected: &[&str],
) -> Vec<String> {
    let after = ledger(pool).await;
    assert!(
        after.tables.len() == before.tables.len(),
        "{what}: the tables changed"
    );
    let mut changed = Vec::new();
    let mut names = Vec::new();
    for (old, new) in before.tables.iter().zip(&after.tables) {
        assert!(old.0 == new.0, "{what}: the tables changed");
        if old != new {
            names.push(new.0.as_str());
            changed.push(if old.1 == new.1 {
                format!("  {}: rows {}, updated in place", new.0, count(new.1))
            } else {
                format!("  {}: rows {} -> {}", new.0, count(old.1), count(new.1))
            });
        }
    }
    assert!(
        names == expected,
        "{what}: changed {names:?}, where {expected:?} was expected"
    );
    let mut lines = vec!["tables changed, and no other:".to_owned()];
    lines.extend(changed);
    lines
}

/// The transcript's lines of the events the last command appended, after
/// asserting each is `(action, actor, object, outcome)` of `expected`, in
/// that order; accounts for them.
pub(super) async fn events(
    installation: &mut Installation,
    expected: &[(&str, &Operator, &str, &str)],
) -> Vec<String> {
    let head = installation.asserted_events();
    let found = installation.events_after(head).await;
    let shown: Vec<(&str, &str, &str, &str)> = found
        .iter()
        .map(|event| {
            (
                event.action.as_str(),
                event.actor.as_str(),
                event.object_id.as_str(),
                event.outcome.as_str(),
            )
        })
        .collect();
    let expected_shown: Vec<(&str, &str, &str, &str)> = expected
        .iter()
        .map(|(action, by, object, outcome)| (*action, by.actor.as_str(), *object, *outcome))
        .collect();
    assert_eq!(shown, expected_shown, "the events");
    installation.account(found.len());
    expected
        .iter()
        .zip(head + 1..)
        .map(|((action, by, _, outcome), sequence)| {
            format!(
                "  sequence {}: {action}, actor {}, outcome {outcome}",
                count(sequence),
                by.id
            )
        })
        .collect()
}

/// An operator enrolled with `leaf`'s key, holding `role` (in `tenant`, if
/// any), by the `security_admin` `by`, the gate off: it and its binding's
/// ID.
pub(super) async fn enroll(
    installation: &mut Installation,
    by: &Operator,
    (leaf, anchor): (&'static str, &str),
    role: &str,
    tenant: Option<&str>,
) -> (Operator, String) {
    let key_file = installation.key_file(leaf);
    let enrolled = installation
        .created(
            by.leaf,
            ["operators", "enroll"],
            &[
                "--public-key",
                &key_file,
                "--trust-anchor-ref",
                anchor,
                "--acknowledge-widening",
            ],
            &by.actor,
            &[
                ("admin_identity.create", "success_widening"),
                ("admin_credential.create", "success_widening"),
            ],
        )
        .await;
    let id = text(&enrolled["operator"], "id").to_owned();
    assert_eq!(
        text(&enrolled["credential"], "public_identity"),
        installation.identity(leaf)
    );
    let mut flags = vec!["--operator", id.as_str(), "--role", role];
    if let Some(tenant) = tenant {
        flags.extend(["--tenant", tenant]);
    }
    flags.push("--acknowledge-widening");
    let binding = installation
        .created(
            by.leaf,
            ["operator-roles", "create"],
            &flags,
            &by.actor,
            &[("admin_role_binding.create", "success_widening")],
        )
        .await;
    assert_written(
        "the role binding",
        &binding,
        &json!({"admin_id": id, "role": role, "tenant_id": tenant, "status": "enabled"}),
    );
    let operator = Operator {
        leaf,
        actor: security_admin_actor(&id),
        id,
    };
    (operator, text(&binding, "id").to_owned())
}
