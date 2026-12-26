//! The decisions on a pending operation (S9b PR 1b-a;
//! `docs/proposals/operator-cli-remote.md`, "Instance binding", "D3 gated
//! writes" and "Timeouts"): `remote operations approve`, `cancel` and
//! `reject`, each over two connections ([`decide`]).
//!
//! 1. The first connection: the instance read, then the operation read
//!    (`GET .../operations/{operation}`, its 200 of the operation's exact
//!    shape, [`Object::operation`], else exit 6), the connection's last,
//!    so its answer may close the connection. The operation
//!    is shown for review (the caller's `review`, before any check; if it
//!    cannot be shown, [`RemoteError::NotReviewed`], exit 3, and the
//!    decision is not sent), then
//!    an approve checks it: the digest recomputed from its envelope
//!    ([`recomputed_digest`], the preimage of public-api OQ-API-14) must
//!    equal both its `request_digest` and `--request-digest`, its
//!    `expected_revision` `--expected-revision`, and its `outcome` must be
//!    `pending`. Every decision of an operation of the instance's alone
//!    ([`INSTANCE_KINDS`]) must be without `--tenant`
//!    ([`Mismatch::Scope`]), and every decision of a principal binding, a
//!    service grant or a trust keyset operation, a tenant's alone
//!    ([`BINDING_KINDS`], [`GRANT_KINDS`], [`TRUST_KEYSET_KINDS`]), with
//!    `--tenant` ([`Mismatch::TenantScope`]). Any
//!    mismatch is [`RemoteError::Mismatch`], exit 1: the decision is not
//!    sent (the first connection's reads were). A cancel and a reject
//!    check nothing else of it.
//! 2. The second connection: its handshake's end-entity certificate must
//!    be the first's, byte for byte (else exit 6, nothing sent on it);
//!    then the instance read (a complete refusal or another instance is
//!    exit 1, any other failure exit 6: the decision is not sent), and the
//!    decision, the connection's last ([`Session::write`]): an approve's
//!    body exactly `{"request_digest":"...","expected_revision":N}`, a
//!    cancel's and a reject's exactly `{}`.
//!
//! The answer must be the decision's exact 200: an approve's
//! `{"result":"applied","operation_id":"<--operation>","object":{...}}`,
//! its `object` of the operation's kind ([`Decision::answer`]: a trust
//! source of the `--tenant` for [`TRUST_SOURCE_KINDS`], the plan's source,
//! a keyset version of the `--tenant` for [`KEYSET_VERSION_KINDS`], the
//! plan's version of the plan's keyset, each at the revision its write
//! leaves from the operation's `expected_revision`, which must be one the
//! service gives such an operation; the instance security policy for
//! [`POLICY_UPDATE_KIND`], of the `--instance-id` and of its plan's
//! `widening_second_approver`, one revision past the operation's; the
//! egress allowlist entry of the plan
//! for [`EGRESS_CREATE_KIND`] and [`EGRESS_ENABLE_KIND`]; the role binding
//! of the plan for [`ROLE_CREATE_KIND`] and [`ROLE_ENABLE_KIND`]; the
//! operator and credential, or the credential, of the plan for
//! [`ENROLL_KIND`] and [`CREDENTIAL_ADD_KIND`]; the principal binding of
//! the plan, of the `--tenant`, for [`BINDING_KINDS`]; the service grant
//! of the plan, of the `--tenant`, for [`GRANT_KINDS`]; the trust keyset
//! of the plan, of the `--tenant`, for [`TRUST_KEYSET_KINDS`]; any object
//! for the kinds whose read the client lacks), a cancel's
//! `{"id":"<--operation>","outcome":"cancelled"}`, a reject's
//! `"rejected"`. Any other 2xx, or one of another shape, is
//! [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`]: exit 5, the
//! decision may have been applied. One `--total-wait` spans both
//! connections. No error holds a byte of a response or a value of the
//! command line.

use std::fmt;

use sha2::{Digest as _, Sha256};

// The strings of `C` are escaped as RFC 8785 escapes them, as the recovery
// challenge's writer escapes its own (the service's `push_string`).
use crate::recovery::canonical::push_string;

use super::{
    binding_write::{
        BINDING_CREATE_KIND, BINDING_DELETE_KIND, BINDING_UPDATE_KIND, PrincipalBindingPlan,
    },
    client::{Deadline, NotSent, ReadFailure, RemoteError, Session, Step, Waits},
    config::{
        DIGEST_TEXT_BYTES, Endpoint, ExpectedRevision, InstanceId, PathValue, RequestDigest,
        ServerName,
    },
    egress_write::{EGRESS_CREATE_KIND, EGRESS_ENABLE_KIND, EgressPlan},
    enroll_write::{CREDENTIAL_ADD_KIND, ENROLL_KIND, KeyPlan},
    grant_write::{
        GRANT_AUDIENCE_ADD_KIND, GRANT_BINDING_ADD_KIND, GRANT_CREATE_KIND, GRANT_DELETE_KIND,
        GRANT_UPDATE_KIND, GrantPlan,
    },
    http::Request,
    json::{self, Value, member_in},
    keyset_parent_write::{KEYSET_PARENT_CREATE_KIND, KEYSET_PARENT_ENABLE_KIND, KeysetParentPlan},
    keyset_write::KeysetPlan,
    policy_write::{POLICY_UPDATE_KIND, toggle_plan},
    reads::{MAX_ID_BYTES, Object, is_stored_id},
    role_write::{BindingPlan, ROLE_CREATE_KIND, ROLE_ENABLE_KIND},
    tls::ClientTls,
};

/// What a decision's operation read does not match: the decision is never
/// sent (exit 1). Each but [`Mismatch::Scope`] and [`Mismatch::TenantScope`]
/// is an approve's only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mismatch {
    /// The operation is of an instance-only kind ([`INSTANCE_KINDS`]) and
    /// the decision has `--tenant`: the service never makes such an
    /// operation under a tenant (`service/src/operation/mod.rs`,
    /// `requester_role`, which refuses each of those kinds with a tenant),
    /// so no decision of it is the service's to answer.
    Scope,
    /// The operation is of a tenant-only kind ([`BINDING_KINDS`],
    /// [`GRANT_KINDS`], [`TRUST_KEYSET_KINDS`]) and the
    /// decision has no `--tenant`: the service finds such an operation on
    /// its tenant's path only (`service/src/operation/read.rs`, "What is
    /// found"), so none on the instance's is the service's to answer.
    TenantScope,
    /// The digest recomputed from the operation's envelope is not its
    /// `request_digest`.
    Digest,
    /// The recomputed digest is not `--request-digest`.
    RequestDigest,
    /// The operation's `expected_revision` is not `--expected-revision`.
    ExpectedRevision,
    /// The operation's `outcome` is not `pending`.
    Outcome,
}

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Scope => {
                "the operation's kind is the instance's alone, and the decision has --tenant"
            }
            Self::TenantScope => {
                "the operation's kind is a tenant's alone, and the decision has no --tenant"
            }
            Self::Digest => {
                "the operation's request_digest is not the digest of its envelope as read"
            }
            Self::RequestDigest => "the operation's digest is not --request-digest",
            Self::ExpectedRevision => {
                "the operation's expected_revision is not --expected-revision"
            }
            Self::Outcome => "the operation is not pending",
        })
    }
}

/// The operation kinds whose approve answers a trust source as its
/// `object`, checked against the trust source read's shape, its
/// `tenant_id` the `--tenant`, its `id` the plan's (a create's `id`, an
/// update's `source_id`), and at the revision its write leaves: a
/// create's 1 from `--expected-revision` 0, an update's one past
/// `--expected-revision`, itself from 1; its `proof_bounds` an object, not
/// the read's `null`. With [`KEYSET_VERSION_KINDS`], the kinds the client
/// has a read of, and [`POLICY_UPDATE_KIND`] (S9b PR 3: the instance
/// security policy, of the plan's `widening_second_approver`, one revision
/// past `--expected-revision`) and [`EGRESS_CREATE_KIND`] and
/// [`EGRESS_ENABLE_KIND`] (S9b PR 4b: the egress allowlist entry of the
/// plan), [`ROLE_CREATE_KIND`] and [`ROLE_ENABLE_KIND`] (S9b PR 5b: the
/// role binding of the plan) and [`ENROLL_KIND`] and
/// [`CREDENTIAL_ADD_KIND`] (S9b PR 5d: the operator and credential, or the
/// credential, of the plan) and [`BINDING_KINDS`] (S10b-8: the principal
/// binding of the plan) and [`GRANT_KINDS`] (S10b-10: the service grant of
/// the plan) and [`TRUST_KEYSET_KINDS`] (the trust keyset of the plan); the
/// other kinds' `object` is checked to be an
/// object only, and shown as received: any kind the client does not know.
pub const TRUST_SOURCE_KINDS: [&str; 2] = ["trust_source_create", "trust_source_update"];

/// The operation kinds of the instance alone, which the service never makes
/// under a tenant (`service/src/operation/mod.rs`, `requester_role`: each
/// is refused with a tenant): a decision of one with `--tenant` is never
/// sent ([`Mismatch::Scope`]).
pub const INSTANCE_KINDS: [&str; 7] = [
    POLICY_UPDATE_KIND,
    EGRESS_CREATE_KIND,
    EGRESS_ENABLE_KIND,
    ENROLL_KIND,
    CREDENTIAL_ADD_KIND,
    ROLE_CREATE_KIND,
    ROLE_ENABLE_KIND,
];

/// The operation kinds whose approve answers a keyset version as its
/// `object` (S9b PR 2a), checked against the keyset version read's shape
/// (its nine members and its window), its `tenant_id` the `--tenant`, its
/// `id` and `keyset_id` the plan's `version_id` and `keyset_id` (the plan
/// exactly the service's members of its kind), and at the revision its
/// write leaves: a create's 1 from `--expected-revision` 0, an enable's one
/// past `--expected-revision`, itself from 1, `enabled`.
pub const KEYSET_VERSION_KINDS: [&str; 2] =
    ["trust_keyset_version_create", "trust_keyset_version_enable"];

/// The operation kinds whose approve answers a principal binding as its
/// `object` (S10b-8), checked against the binding read's shape, its
/// `tenant_id` the `--tenant`, and against the operation's `plan` (the
/// service's exact members of its kind, `PrincipalBindingPlan::parse`):
/// a create's new binding of the plan's ID and six members at revision 1,
/// an update's binding of the plan's ID and new members one revision past
/// `--expected-revision`, a delete's binding as the plan holds it, at
/// `--expected-revision` (`PrincipalBindingPlan::is_applied`). The kinds
/// are a tenant's alone (`service/src/operation/read.rs`): a decision of
/// one without `--tenant` is never sent ([`Mismatch::TenantScope`]), and
/// no answer is an approve's without it.
pub const BINDING_KINDS: [&str; 3] = [
    BINDING_CREATE_KIND,
    BINDING_UPDATE_KIND,
    BINDING_DELETE_KIND,
];

/// The operation kinds whose approve answers a service grant as its
/// `object` (S10b-10), checked against the grant read's shape, its
/// `tenant_id` the `--tenant`, a row the table stores, and against the
/// operation's `plan` (the service's exact members of its kind, every
/// stored row it carries whole, `GrantPlan::parse`): a create's new grant
/// of the plan's `grant_id` and members at revision 1, an update's grant
/// of the plan's `grant_id` and eight new members one revision past
/// `--expected-revision`, a delete's grant as the plan holds it, at
/// `--expected-revision`, an addition's the plan's grant one revision on
/// with the ID added to its list (`GrantPlan::is_applied`). The kinds are
/// a tenant's alone (`service/src/operation/read.rs`): a decision of one
/// without `--tenant` is never sent ([`Mismatch::TenantScope`]), and no
/// answer is an approve's without it.
pub const GRANT_KINDS: [&str; 5] = [
    GRANT_CREATE_KIND,
    GRANT_UPDATE_KIND,
    GRANT_DELETE_KIND,
    GRANT_BINDING_ADD_KIND,
    GRANT_AUDIENCE_ADD_KIND,
];

/// The operation kinds whose approve answers a trust keyset, the parent of
/// its versions, as its `object` (identity-registry IR-052, "Keyset parent
/// writes"), checked against the keyset read's shape, its `tenant_id` the
/// `--tenant`, and against the operation's `plan` (the service's exact four
/// members of its kind, `KeysetParentPlan::parse`): its `id` and `name` the
/// plan's `keyset_id` and `name`; a create's `status` the plan's, at
/// revision 1 from `--expected-revision` 0; a re-enable's `enabled`, one
/// revision past `--expected-revision`, itself from 1. The kinds are a
/// tenant's alone (`service/src/operation/read.rs`): a decision of one
/// without `--tenant` is never sent ([`Mismatch::TenantScope`]), and no
/// answer is an approve's without it.
pub const TRUST_KEYSET_KINDS: [&str; 2] = [KEYSET_PARENT_CREATE_KIND, KEYSET_PARENT_ENABLE_KIND];

/// Whether `kind` is a tenant's alone ([`BINDING_KINDS`], [`GRANT_KINDS`],
/// [`TRUST_KEYSET_KINDS`]): a decision of it needs `--tenant`.
fn is_tenant_kind(kind: &str) -> bool {
    BINDING_KINDS.contains(&kind)
        || GRANT_KINDS.contains(&kind)
        || TRUST_KEYSET_KINDS.contains(&kind)
}

/// The decision a command sends on the pending operation `operation` (the
/// instance's without `tenant`, the tenant's with it). `Debug` prints the
/// type's name only.
pub struct Decision {
    /// `--tenant`.
    pub tenant: Option<PathValue>,
    /// `--operation`.
    pub operation: PathValue,
    /// Which decision.
    pub kind: DecisionKind,
}

impl fmt::Debug for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Decision(..)")
    }
}

/// Which decision, with what an approve echoes.
#[derive(Clone, PartialEq, Eq)]
pub enum DecisionKind {
    /// `approve`: the operation's `request_digest` and `expected_revision`,
    /// as reviewed.
    Approve {
        /// `--request-digest`.
        request_digest: RequestDigest,
        /// `--expected-revision`.
        expected_revision: ExpectedRevision,
    },
    /// `cancel`.
    Cancel,
    /// `reject`.
    Reject,
}

/// Where a remote command connects and with what: the client's TLS
/// configuration, `--endpoint`, `--server-name`, `--instance-id` and the
/// waits.
pub struct Remote<'a> {
    /// The client's TLS configuration.
    pub tls: &'a ClientTls,
    /// `--endpoint`.
    pub endpoint: &'a Endpoint,
    /// `--server-name`.
    pub server_name: &'a ServerName,
    /// `--instance-id`.
    pub instance_id: &'a InstanceId,
    /// `--total-wait` and `--idle-wait`.
    pub waits: Waits,
}

impl fmt::Debug for Remote<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Remote(..)")
    }
}

impl Decision {
    /// The decision's request.
    fn request(&self) -> Request {
        let tenant = self.tenant.as_ref();
        match &self.kind {
            DecisionKind::Approve {
                request_digest,
                expected_revision,
            } => Request::approve(tenant, &self.operation, request_digest, *expected_revision),
            DecisionKind::Cancel => Request::cancel(tenant, &self.operation),
            DecisionKind::Reject => Request::reject(tenant, &self.operation),
        }
    }

    /// Checks the reviewed `operation` against what the decision requires:
    /// its scope (every decision), then an approve's digest, revision and
    /// outcome.
    ///
    /// # Errors
    ///
    /// [`RemoteError::Mismatch`]: the decision must not be sent.
    pub fn check(&self, operation: &Object) -> Result<(), RemoteError> {
        if self.tenant.is_some()
            && text(operation, "kind").is_some_and(|kind| INSTANCE_KINDS.contains(&kind))
        {
            return Err(RemoteError::Mismatch(Mismatch::Scope));
        }
        if self.tenant.is_none() && text(operation, "kind").is_some_and(is_tenant_kind) {
            return Err(RemoteError::Mismatch(Mismatch::TenantScope));
        }
        let DecisionKind::Approve {
            request_digest,
            expected_revision,
        } = &self.kind
        else {
            return Ok(());
        };
        let mismatch = |mismatch| Err(RemoteError::Mismatch(mismatch));
        let recomputed = recomputed_digest(operation);
        if recomputed.is_none() || recomputed.as_deref() != text(operation, "request_digest") {
            return mismatch(Mismatch::Digest);
        }
        if recomputed.as_deref() != Some(request_digest.as_str()) {
            return mismatch(Mismatch::RequestDigest);
        }
        let revision = expected_revision.get().to_string();
        if member(operation, "expected_revision") != Some(&Value::Number(revision)) {
            return mismatch(Mismatch::ExpectedRevision);
        }
        if text(operation, "outcome") != Some("pending") {
            return mismatch(Mismatch::Outcome);
        }
        Ok(())
    }

    /// The decision's answer of `status` with `body`, checked: its members
    /// but an approve's `result` (which must be `applied`). `kind` is the
    /// reviewed operation's: an approve's `object` is the object the direct
    /// write of that kind answers (public-api, the approve row), checked
    /// against its read's shape where the client has one
    /// ([`TRUST_SOURCE_KINDS`], [`KEYSET_VERSION_KINDS`]), else only an
    /// object. The operation's plan is not given: an approve of a trust
    /// source or a keyset version kind, of [`POLICY_UPDATE_KIND`], of an
    /// egress, a role binding or a principal binding kind, whose `object`
    /// is checked against its plan, is answered by
    /// [`Self::answer_planned`] only.
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
    /// other status or shape, and for any answer to a decision of one of
    /// [`BINDING_KINDS`], [`GRANT_KINDS`] or [`TRUST_KEYSET_KINDS`] without
    /// `--tenant` (a tenant's kinds alone): exit 5.
    pub fn answer(&self, kind: &str, status: u16, body: &[u8]) -> Result<Object, RemoteError> {
        self.answer_planned(kind, "", status, body)
    }

    /// [`Self::answer`], `plan` the reviewed operation's `plan` (its text):
    /// an approve of [`TRUST_SOURCE_KINDS`] answers the plan's source, one
    /// of [`KEYSET_VERSION_KINDS`] the plan's version, one of
    /// [`POLICY_UPDATE_KIND`] the instance security policy of the plan's
    /// `widening_second_approver` (its `instance_id` not compared: only
    /// [`decide`] compares it, with `--instance-id`), one of
    /// [`EGRESS_CREATE_KIND`] or [`EGRESS_ENABLE_KIND`] the plan's entry,
    /// one of [`ROLE_CREATE_KIND`] or [`ROLE_ENABLE_KIND`] the plan's
    /// binding, one of [`BINDING_KINDS`] the plan's principal binding, one
    /// of [`GRANT_KINDS`] the plan's service grant, one of
    /// [`TRUST_KEYSET_KINDS`] the plan's trust keyset.
    ///
    /// # Errors
    ///
    /// As [`Self::answer`].
    pub fn answer_planned(
        &self,
        kind: &str,
        plan: &str,
        status: u16,
        body: &[u8],
    ) -> Result<Object, RemoteError> {
        self.answer_in(kind, plan, None, status, body)
    }

    /// [`Self::answer_planned`], the policy an approve of
    /// [`POLICY_UPDATE_KIND`] answers also of the instance `instance` when
    /// given ([`decide`]'s `--instance-id`).
    fn answer_in(
        &self,
        kind: &str,
        plan: &str,
        instance: Option<&InstanceId>,
        status: u16,
        body: &[u8],
    ) -> Result<Object, RemoteError> {
        let shape = RemoteError::WriteFailed(ReadFailure::Shape);
        // A tenant's kind alone: a decision of one without `--tenant`
        // ([`Mismatch::TenantScope`] in [`Self::check`]) has no answer that
        // fits, a cancel's or a reject's as an approve's.
        if self.tenant.is_none() && is_tenant_kind(kind) {
            return Err(shape);
        }
        let Some(Value::Object(members)) = json::parse(body).filter(|_| status == 200) else {
            return Err(shape);
        };
        let id = Value::String(self.operation.as_str().to_owned());
        let fits = match (&self.kind, members.as_slice()) {
            (
                DecisionKind::Approve {
                    expected_revision, ..
                },
                [
                    (result, Value::String(applied)),
                    (operation_id, value),
                    (object, applied_object @ Value::Object(_)),
                ],
            ) => {
                result == "result"
                    && applied == "applied"
                    && operation_id == "operation_id"
                    && *value == id
                    && object == "object"
                    && is_of_kind(
                        kind,
                        plan,
                        applied_object,
                        self.tenant.as_ref(),
                        instance,
                        *expected_revision,
                    )
            }
            (
                DecisionKind::Cancel | DecisionKind::Reject,
                [(name, value), (outcome, Value::String(revoked))],
            ) => {
                let expected = if self.kind == DecisionKind::Cancel {
                    "cancelled"
                } else {
                    "rejected"
                };
                name == "id" && *value == id && outcome == "outcome" && revoked == expected
            }
            _ => false,
        };
        if !fits {
            return Err(shape);
        }
        let shown = match self.kind {
            DecisionKind::Approve { .. } => members.into_iter().skip(1).collect(),
            DecisionKind::Cancel | DecisionKind::Reject => members,
        };
        Ok(Object::of_members(shown))
    }
}

/// Sends `decision` at `remote` over two connections (the module docs):
/// the operation read and its review and checks on the first, the
/// decision after the instance read on the second, whose server
/// certificate must be the first's. `review` is shown the operation as
/// read, before any check; its error (the caller's
/// [`RemoteError::NotReviewed`] when the review cannot be shown) ends the
/// decision before the second connection. `progress` is told each step
/// as it starts. The checked answer's members
/// ([`Decision::answer_planned`], the reviewed operation's plan, a
/// policy's `instance_id` also the `--instance-id`).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1, the review's mismatches included),
/// a review that could not be shown ([`RemoteError::NotReviewed`], exit
/// 3), a write's unknown outcome ([`RemoteError::is_unknown`], exit 5),
/// else exit 6: nothing was changed.
pub fn decide(
    remote: &Remote<'_>,
    decision: &Decision,
    review: &mut dyn FnMut(&Object) -> Result<(), RemoteError>,
    progress: &mut dyn FnMut(Step),
) -> Result<Object, RemoteError> {
    let deadline = Deadline::new(remote.waits);
    let tenant = decision.tenant.as_ref();
    let mut first = Session::connect_within(
        remote.tls,
        remote.endpoint,
        remote.server_name,
        deadline,
        progress,
    )?;
    first.read_instance(remote.instance_id, false, progress)?;
    let body = first.read(
        &Request::operation(tenant, &decision.operation),
        true,
        progress,
    )?;
    let operation = Object::operation(body.as_bytes(), tenant, &decision.operation)?;
    // The review must be shown before the decision can be sent.
    review(&operation)?;
    decision.check(&operation)?;
    // Borrowed from the reviewed operation, which outlives the decision.
    let kind = text(&operation, "kind").unwrap_or_default();
    let plan = text(&operation, "plan").unwrap_or_default();
    let certificate = first.end_entity().map(<[u8]>::to_vec);
    // The first connection ends (its `close_notify` was sent after the
    // operation read) before the second is made.
    drop(first);
    let mut second = Session::connect_within(
        remote.tls,
        remote.endpoint,
        remote.server_name,
        deadline,
        progress,
    )
    .map_err(|error| match error {
        RemoteError::NotSent(not_sent) => RemoteError::WriteNotSent(not_sent),
        error => error,
    })?;
    if !same_certificate(certificate.as_deref(), second.end_entity()) {
        return Err(RemoteError::WriteNotSent(NotSent::OtherCertificate));
    }
    // A refusal or another instance is exit 1 here too; every other
    // failure of this read is exit 6, as a read's: the decision is not
    // sent.
    second.read_instance(remote.instance_id, false, progress)?;
    let (status, answer) = second.write(&decision.request(), progress)?;
    decision.answer_in(
        kind,
        plan,
        Some(remote.instance_id),
        status,
        answer.as_bytes(),
    )
}

/// Whether an approve's `object` is the object of an operation of `kind`
/// of `tenant`: a trust source for [`TRUST_SOURCE_KINDS`], a keyset
/// version for [`KEYSET_VERSION_KINDS`], each of its read's shape; any
/// object for another kind (the caller matched an object). A trust source
/// and a keyset version are also at the revision the approved write
/// leaves ([`is_applied`]), and a trust source's `proof_bounds` is an
/// object ([`has_bounds`]). A trust source is the one the operation's
/// `plan` names ([`is_planned_source`]); a keyset version the plan's
/// (which must be the service's exact members of its kind,
/// [`KeysetPlan::parse`]): its `id` the plan's `version_id`, its
/// `keyset_id` the plan's ([`KeysetPlan::is_version`]); the plan's other
/// members are compared with nothing. For [`POLICY_UPDATE_KIND`] (S9b PR
/// 3), the instance security policy of its read's shape, of the instance
/// `instance` when given ([`decide`]'s `--instance-id`), its
/// `widening_second_approver` the one of the operation's `plan` (which
/// must be the toggle's exact two members, [`toggle_plan`]), at the
/// revision its write leaves (a decision of it with `--tenant` is never
/// sent: [`Mismatch::Scope`]); its `single_actor_mode` is not compared.
/// For [`EGRESS_CREATE_KIND`] and [`EGRESS_ENABLE_KIND`]
/// (S9b PR 4b), the egress allowlist entry of its read's shape of the
/// operation's `plan` (which must be the service's exact five members,
/// [`EgressPlan::parse`]): its `id` the plan's `entry_id`, its `purpose`
/// and `exact_destination` the plan's, a create's `status` the plan's, at
/// the revision its write leaves ([`is_applied`]: an enable's `enabled`);
/// the plan's `requester_credential_id` is compared with nothing. For
/// [`ROLE_CREATE_KIND`] and [`ROLE_ENABLE_KIND`] (S9b PR 5b), the role
/// binding of its read's shape of the operation's `plan` (the service's
/// exact five members, [`BindingPlan::parse`]): its `id` the plan's
/// `binding_id`, its `admin_id`, `role` and `tenant_id` the plan's,
/// `enabled`, at the revision its write leaves ([`is_applied`]); the
/// plan's `requester_credential_id` is compared with nothing. For
/// [`ENROLL_KIND`] and [`CREDENTIAL_ADD_KIND`] (S9b PR 5d), at
/// `--expected-revision` 0, the object of the operation's `plan` (the
/// service's exact members, [`KeyPlan::parse`], [`KeyPlan::is_object`]):
/// an enrollment's operator of the plan's `admin_id` and `created_at_us`,
/// `enabled`, and its credential; a credential add's credential; the
/// credential of the plan's `credential_id`, `admin_id`, key (its public
/// identity) and trust anchor reference, `enabled` and unrevoked. For
/// [`BINDING_KINDS`] (S10b-8), only with `tenant` (a tenant's kinds alone),
/// the principal binding of its read's shape, of `tenant`, of the
/// operation's `plan` (the service's exact members of its kind, of
/// `tenant`, [`PrincipalBindingPlan::parse`]) as its approve writes it at
/// `expected_revision` ([`PrincipalBindingPlan::is_applied`]): a create's
/// of the plan's `binding_id` and six binding members at revision 1, an
/// update's of the plan's `binding_id` and four new members one past
/// `expected_revision`, a delete's the plan's `binding`, member for
/// member, at `expected_revision`; the plan's `requester_credential_id`,
/// the values of a create's stored trust source and workload principal
/// (beyond their shape, IDs, tenant and the principal's kind) and an
/// update's `changed` and `prior` are compared with nothing. For
/// [`GRANT_KINDS`] (S10b-10), only with `tenant`, the service grant of its
/// read's shape, of `tenant`, a row the table stores
/// ([`Object::is_grant`]), of the operation's `plan` (the service's exact
/// members of its kind, of `tenant`, every stored row it carries whole,
/// [`GrantPlan::parse`]) as its approve writes it at `expected_revision`
/// ([`GrantPlan::is_applied`]); the plan's `requester_credential_id`, its
/// stored rows beyond their checks, and an update's `changed` and `prior`
/// are compared with nothing. For [`TRUST_KEYSET_KINDS`], only with
/// `tenant`, the trust keyset of its read's shape, of `tenant`, of the
/// operation's `plan` (the service's exact four members of its kind,
/// [`KeysetParentPlan::parse`]): its `id` and `name` the plan's
/// `keyset_id` and `name`, a create's `status` the plan's
/// ([`KeysetParentPlan::is_keyset`]), at the revision its write leaves
/// ([`is_applied`]: a re-enable's `enabled`); the plan's
/// `requester_credential_id` and a re-enable's `prior_name` are compared
/// with nothing.
fn is_of_kind(
    kind: &str,
    plan: &str,
    object: &Value,
    tenant: Option<&PathValue>,
    instance: Option<&InstanceId>,
    expected_revision: ExpectedRevision,
) -> bool {
    if TRUST_SOURCE_KINDS.contains(&kind) {
        Object::is_trust_source(object, tenant)
            && has_bounds(object)
            && is_planned_source(kind, plan, object)
            && is_applied(kind, object, expected_revision)
    } else if KEYSET_VERSION_KINDS.contains(&kind) {
        Object::is_keyset_version(object, tenant)
            && KeysetPlan::parse(plan, kind).is_some_and(|plan| plan.is_version(object))
            && is_applied(kind, object, expected_revision)
    } else if kind == POLICY_UPDATE_KIND {
        Object::is_policy(object, instance)
            && toggle_plan(plan).is_some_and(|widening| {
                object.member("widening_second_approver") == Some(&Value::Bool(widening))
            })
            && is_applied(kind, object, expected_revision)
    } else if kind == EGRESS_CREATE_KIND || kind == EGRESS_ENABLE_KIND {
        Object::is_egress_entry(object)
            && EgressPlan::parse(plan)
                .is_some_and(|plan| plan.is_entry(object, kind == EGRESS_CREATE_KIND))
            && is_applied(kind, object, expected_revision)
    } else if kind == ROLE_CREATE_KIND || kind == ROLE_ENABLE_KIND {
        Object::is_role_binding(object)
            && BindingPlan::parse(plan).is_some_and(|plan| plan.is_binding(object))
            && is_applied(kind, object, expected_revision)
    } else if kind == ENROLL_KIND || kind == CREDENTIAL_ADD_KIND {
        // The service queues both at `expected_revision` 0 (their rows have
        // no revision): any other is not one of theirs.
        expected_revision.get() == 0
            && KeyPlan::parse(plan, kind).is_some_and(|plan| plan.is_object(object))
    } else if BINDING_KINDS.contains(&kind) {
        // A binding operation is a tenant's alone: without `--tenant`, no
        // answer is its approve's.
        tenant.is_some_and(|tenant| {
            Object::is_binding(object, Some(tenant))
                && PrincipalBindingPlan::parse(kind, plan, tenant.as_str())
                    .is_some_and(|plan| plan.is_applied(object, expected_revision))
        })
    } else if GRANT_KINDS.contains(&kind) {
        // A grant operation is a tenant's alone too.
        tenant.is_some_and(|tenant| {
            Object::is_grant(object, tenant)
                && GrantPlan::parse(kind, plan, tenant.as_str())
                    .is_some_and(|plan| plan.is_applied(object, expected_revision))
        })
    } else if TRUST_KEYSET_KINDS.contains(&kind) {
        // A trust keyset operation is a tenant's alone too.
        tenant.is_some_and(|tenant| {
            Object::is_keyset(object, tenant)
                && KeysetParentPlan::parse(plan, kind).is_some_and(|plan| plan.is_keyset(object))
                && is_applied(kind, object, expected_revision)
        })
    } else {
        true
    }
}

/// Whether a trust source's `proof_bounds` is an object, as an approved
/// create's or update's always is: the service answers the bounds the
/// write stored, an object (`service/src/admin_http/objects.rs`,
/// `SourceObject`). The read's shape also takes `null`, which only a read
/// or the short disable answers, for stored bounds it cannot render. A
/// direct create's or full replacement's applied answer is held to it too
/// ([`SourceWrite`](super::SourceWrite)).
pub(super) fn has_bounds(object: &Value) -> bool {
    matches!(object.member("proof_bounds"), Some(Value::Object(_)))
}

/// Whether the trust source `object` is the source its operation's `plan`
/// (a JSON object's text) names: its `id` the plan's `id` for a create,
/// the plan's `source_id` for an update
/// (`service/src/operation/source_plan.rs`), that ID one the store can
/// hold ([`is_stored_id`], at most [`MAX_ID_BYTES`]:
/// `service/migrations/0004_trust_binding_grant.sql` l.143-146), though
/// the read's shape takes any text.
/// Nothing else of the plan is read, nor its shape checked.
fn is_planned_source(kind: &str, plan: &str, object: &Value) -> bool {
    let named = if kind == "trust_source_create" {
        "id"
    } else {
        "source_id"
    };
    json::parse(plan.as_bytes()).is_some_and(|plan| {
        plan.member(named)
            .and_then(Value::as_str)
            .filter(|id| is_stored_id(id, MAX_ID_BYTES))
            .is_some_and(|id| object.member("id").and_then(Value::as_str) == Some(id))
    })
}

/// Whether `object` is what the approved operation of `kind` (of
/// [`TRUST_SOURCE_KINDS`], [`KEYSET_VERSION_KINDS`],
/// [`POLICY_UPDATE_KIND`], whose policy row is from revision 1 too, the
/// two egress kinds, an entry's as a keyset version's, the two role
/// binding kinds, a binding's the same, created enabled, or
/// [`TRUST_KEYSET_KINDS`], a keyset's as a keyset version's) at
/// `expected_revision` (the approve's `--expected-revision`, already
/// checked equal to the operation's) wrote. A create has no target
/// revision: the service gives its operation `expected_revision` 0
/// (`service/src/trust/source.rs`, `service/src/trust/keyset.rs`), and its
/// new row is at revision 1 (a keyset version enabled or disabled, as its
/// body asked). An update or an enable targets a stored row, whose
/// revision is from 1 (migrations 0004 and 0007), so its operation's
/// `expected_revision` is from 1 ([`ExpectedRevision::is_stored`], the
/// direct writes' check too), and the row is at one more (none at
/// 2^63 - 1); an enabled keyset version, entry, binding or keyset, and a
/// created binding, is `enabled`. Any other
/// `expected_revision` is not one of such an operation: no answer matches.
/// The object's `id` (and a version's `keyset_id`) is compared with the
/// operation's plan by the caller ([`is_of_kind`]), not here.
fn is_applied(kind: &str, object: &Value, expected_revision: ExpectedRevision) -> bool {
    let revision = match kind {
        "trust_source_create"
        | "trust_keyset_version_create"
        | EGRESS_CREATE_KIND
        | ROLE_CREATE_KIND
        | KEYSET_PARENT_CREATE_KIND => (expected_revision.get() == 0).then_some(1),
        "trust_source_update"
        | "trust_keyset_version_enable"
        | POLICY_UPDATE_KIND
        | EGRESS_ENABLE_KIND
        | ROLE_ENABLE_KIND
        | KEYSET_PARENT_ENABLE_KIND => expected_revision
            .successor()
            .filter(|_| expected_revision.is_stored()),
        _ => None,
    };
    let enabled = !matches!(
        kind,
        "trust_keyset_version_enable"
            | EGRESS_ENABLE_KIND
            | ROLE_CREATE_KIND
            | ROLE_ENABLE_KIND
            | KEYSET_PARENT_ENABLE_KIND
    ) || object.member("status").and_then(Value::as_str) == Some("enabled");
    enabled
        && revision.is_some_and(|revision| {
            object.member("revision") == Some(&Value::Number(revision.to_string()))
        })
}

/// Whether the second connection's end-entity certificate is the first's,
/// byte for byte (neither missing).
fn same_certificate(first: Option<&[u8]>, second: Option<&[u8]>) -> bool {
    first.is_some() && first == second
}

/// The digest of the operation's envelope, as the server computes its
/// `request_digest` (public-api OQ-API-14): SHA-256 of
/// `skyoauth.administrative_operation.v1`, an LF, and `C`, the members
/// `actor_id`, `expected_revision`, `expires_at`, `id`, `kind`, `plan` and
/// `tenant_id` in that order, no whitespace, the strings escaped as RFC
/// 8785 escapes them, the integers as read, the `plan` string's value
/// spliced in verbatim; then unpadded base64url. `None` when a member is
/// not of the operation's shape.
#[must_use]
pub fn recomputed_digest(operation: &Object) -> Option<String> {
    let mut c = String::from("{\"actor_id\":");
    push_string(&mut c, text(operation, "actor_id")?);
    for name in ["expected_revision", "expires_at"] {
        let Some(Value::Number(number)) = member(operation, name) else {
            return None;
        };
        c.push_str(&format!(",\"{name}\":{number}"));
    }
    c.push_str(",\"id\":");
    push_string(&mut c, text(operation, "id")?);
    c.push_str(",\"kind\":");
    push_string(&mut c, text(operation, "kind")?);
    c.push_str(",\"plan\":");
    c.push_str(text(operation, "plan")?);
    c.push_str(",\"tenant_id\":");
    match member(operation, "tenant_id")? {
        Value::Null => c.push_str("null"),
        Value::String(tenant) => push_string(&mut c, tenant),
        _ => return None,
    }
    c.push('}');
    let digest = Sha256::new()
        .chain_update(b"skyoauth.administrative_operation.v1\n")
        .chain_update(c.as_bytes())
        .finalize();
    let text = base64url(&digest);
    debug_assert_eq!(text.len(), DIGEST_TEXT_BYTES);
    Some(text)
}

/// The member `name` of `object`.
fn member<'a>(object: &'a Object, name: &str) -> Option<&'a Value> {
    member_in(object.members(), name)
}

/// The string member `name` of `object`.
fn text<'a>(object: &'a Object, name: &str) -> Option<&'a str> {
    member(object, name).and_then(Value::as_str)
}

/// The base64url alphabet (RFC 4648 section 5).
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// `bytes` as unpadded base64url. A `--public-key`'s DER too, as an
/// enrollment's body sends it ([`super::enroll_write`]).
pub(super) fn base64url(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let group = chunk.iter().enumerate().fold(0_u32, |group, (at, byte)| {
            group | u32::from(*byte) << (16 - 8 * at)
        });
        for at in 0..=chunk.len() {
            let index = (group >> (18 - 6 * at)) & 63;
            out.push(char::from(BASE64URL[index as usize]));
        }
    }
    out
}

#[cfg(test)]
mod tests;
