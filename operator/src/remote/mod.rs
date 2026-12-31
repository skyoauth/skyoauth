//! The D3 provisioning client (`docs/proposals/operator-cli-remote.md`,
//! S9a): the `remote` command family's connection to the admin API over
//! mutual TLS with the workstation operator's credential, and its first
//! read, `remote status`. The connection flags' values are parsed and the
//! client's credential files read, every check made, before any
//! connection.
//!
//! - [`config`]: `--endpoint HOST:PORT` ([`Endpoint`]), `--server-name`
//!   ([`ServerName`], the endpoint's host by default) and `--instance-id`
//!   ([`InstanceId`], a lowercase hyphenated UUID compared byte for byte),
//!   and the default waits ([`DEFAULT_TOTAL_WAIT`], [`READ_IDLE_WAIT`]).
//!   Their errors ([`ValueError`]) are usage errors, exit 2.
//! - Unix only (the first release is Linux only): the client key
//!   (`--key`, [`ClientKey`]: one PKCS#8 PEM section, an Ed25519 or ECDSA
//!   P-256 key, in a file owned by the effective user of mode 0600
//!   exactly, its bytes wiped on drop) and the certificate files
//!   (`--cert` and `--ca`, [`CertificateChain`]). A file that cannot be
//!   read as required is exit 3, a refused content exit 1
//!   ([`CredentialError`]). Or, with `--key-source pkcs11`, the key of a
//!   PKCS#11 token ([`Pkcs11Key`], `docs/proposals/operator-cli-pkcs11.md`):
//!   the module and the PIN file checked as files are, then the token, the
//!   login and the key objects, each refusal naming its flag.
//!
//! No type here shows a key, a certificate, a path, the endpoint or the
//! server name: `Debug` prints the type's name only, no value type
//! implements `Display`, and an error names its flag and the kind of its
//! failure, never a value given on the command line or a byte of a file.
//!
//! - Unix only: the TLS client ([`ClientTls`]: `rustls`, TLS 1.3 only, the
//!   `--ca` alone as trust, the key loaded by the provider and checked
//!   against the two canonical public key forms and the first `--cert`
//!   certificate, key loading steps 4 to 6), the bounded HTTP/1.1 client
//!   ([`http`]'s limits, [`MAX_INSTANCE_IDENTITY_BODY_BYTES`]) and the
//!   instance binding ([`read_instance_identity`], its errors
//!   [`RemoteError`]: exit 1 for a refusal, exit 6 for every other failure,
//!   never exit 5, a read changing nothing).
//! - S9b, PR 1a, the reads: [`read_route`], one connection whose requests
//!   are sent one after the other, the instance read first and the
//!   command's request only after a matching one (the connection itself is
//!   not public, so nothing else can be sent on it); the routes of the operations and the trust sources
//!   ([`Request`], each built from checked [`PathValue`]s, with its 2xx
//!   cap, [`MAX_OBJECT_BODY_BYTES`] or [`MAX_PAGE_BODY_BYTES`]); and their
//!   200 bodies, each checked against its route's exact shape before
//!   anything of it is shown ([`Object`], [`Page`], their values a
//!   [`Value`] of the service's compact JSON): a body of another shape,
//!   or a page whose `next` is not an ID the client can send back, is
//!   exit 6.
//! - S9b, PR 1b-a, the decisions: [`decide`] (`remote operations
//!   approve`, `cancel` and `reject`, a [`Decision`]): the operation read
//!   and its review on a first connection (an approve's
//!   [`RequestDigest`] and [`ExpectedRevision`] checked against it, the
//!   digest recomputed by [`recomputed_digest`]; a [`Mismatch`] is exit 1
//!   and the decision is not sent), then the write on a second connection
//!   to the same server certificate, after its instance read. A write sent
//!   and then failed, or answered outside its route's 200 (an approve's
//!   `object` checked by the operation's kind, [`TRUST_SOURCE_KINDS`]) and
//!   the catalogue's refusals, is exit 5 ([`RemoteError::is_unknown`]);
//!   since S9b PR 2a also [`KEYSET_VERSION_KINDS`], whose `object` is
//!   checked against the keyset version read's shape; each kind's
//!   `object` at the revision its write leaves from an expected revision
//!   the service gives such an operation (a create's 1 from 0, an
//!   update's or an enable's one past the expected one, itself from 1).
//! - S9b, PR 1b-b, the trust source writes: [`write_source`] (`remote
//!   trust-sources create`, `update` and `disable`, a [`SourceWrite`]),
//!   the instance read then the write on one connection. The `--body`
//!   file ([`read_body`], at most [`MAX_BODY_BYTES`], read as `--cert` is)
//!   is checked for JSON syntax only ([`Syntax`], exit 1), a member its
//!   flag gives refused in it ([`FlagMember`], exit 2), and sent as given
//!   with the flags' members appended. The answer is [`Written`]: the
//!   applied source (201 for a create, 200 for an update or a disable) or
//!   the pending operation (202), each checked against its read's shape;
//!   any other 2xx is exit 5.
//! - S9b PR 2a, the keyset version reads: the routes of a keyset's
//!   versions ([`Request::keyset_versions_list`],
//!   [`Request::keyset_version`]) and their shapes
//!   ([`Object::keyset_version`], [`Page::keyset_versions`]: the version's
//!   nine members, no key, of the `--tenant` and the `--keyset`, in a
//!   window the service takes, a page's IDs increasing past `--after` and
//!   its `next` its last element's ID), read by [`read_route`] as the
//!   others.
//! - S9b PR 2b, the keyset version writes: [`write_keyset`] (`remote
//!   keyset-versions create`, `enable` and `disable`, a [`KeysetWrite`]),
//!   one connection as [`write_source`]'s. The create's `--body` file
//!   ([`read_keyset_body`], at most [`MAX_KEYSET_BODY_BYTES`], the route's
//!   own cap) is checked as a trust source's; the enable's and the
//!   disable's body is the client's own. The answer is [`Written`], the
//!   applied version checked against the keyset version read's shape of
//!   the `--tenant` and the `--keyset`, or the pending operation.
//! - S9b PR 3, the instance security policy: its read
//!   ([`Request::instance_security_policy`], [`Object::policy`], of the
//!   `--instance-id`) by [`read_route`] as the others, and its toggle,
//!   [`write_policy`] (`remote instance-security-policy update`, a
//!   [`PolicyWrite`]), one connection as [`write_keyset`]'s, its body the
//!   client's own. The answer is [`Written`]: the applied policy or the
//!   pending operation of [`POLICY_UPDATE_KIND`].
//! - S9b PR 4a, the egress allowlist reads: the instance's routes
//!   ([`Request::egress_allowlist_list`], [`Request::egress_allowlist_entry`])
//!   and their shapes ([`Object::egress_entry`], [`Page::egress_allowlist`]:
//!   the entry's five members, a page's IDs increasing past `--after` and
//!   its `next` its last element's ID), read by [`read_route`] as the
//!   others; and the tenant view of the entries (T11.2,
//!   [`Request::tenant_egress_allowlist_list`],
//!   [`Page::tenant_egress_allowlist`]: each entry's four members, without
//!   `revision`, with the same page rule).
//! - S9b PR 4b, the egress allowlist writes: [`write_egress`] (`remote
//!   egress-allowlist create`, `enable` and `disable`, an [`EgressWrite`]),
//!   one connection as [`write_policy`]'s, each body the client's own (a
//!   create's from `--purpose` ([`EgressPurpose`]), `--exact-destination`
//!   and `--status`, at most [`MAX_BODY_BYTES`]). The answer is
//!   [`Written`]: the applied entry or the pending operation of
//!   [`EGRESS_CREATE_KIND`] or [`EGRESS_ENABLE_KIND`]. A decision of an
//!   operation of [`INSTANCE_KINDS`] with `--tenant` is never sent.
//! - S9b PR 5a, the operator, credential and role binding reads: the
//!   instance's routes ([`Request::operators_list`], [`Request::operator`],
//!   [`Request::credentials_list`], [`Request::credential`],
//!   [`Request::operator_roles_list`], [`Request::operator_role`]) and
//!   their shapes ([`Object::operator`], [`Object::credential`],
//!   [`Object::operator_role`], [`Page::operators`], [`Page::credentials`],
//!   [`Page::operator_roles`]: a credential revoked only if disabled, a
//!   binding's scope one its role takes, each page as an egress allowlist
//!   page), read by [`read_route`] as the others.
//! - S9b PR 5b, the role binding writes: [`write_role`] (`remote
//!   operator-roles create`, `enable` and `disable`, a [`RoleWrite`]), one
//!   connection as [`write_egress`]'s, each body the client's own (a
//!   create's from `--operator`, `--role` ([`OperatorRole`]) and
//!   `--tenant`, its scope). The answer is [`Written`]: the applied binding
//!   or the pending operation of [`ROLE_CREATE_KIND`] or
//!   [`ROLE_ENABLE_KIND`], whose approve answers the binding of its plan.
//! - S9b PR 5c, the operator and credential narrowings: [`write_operator`]
//!   (`remote operators disable` and `remote credentials revoke`, an
//!   [`OperatorWrite`]), one connection as [`write_role`]'s, each body
//!   exactly `{"status":"disabled"}`. Never gated: the answer is the
//!   applied operator or credential ([`Written::Applied`]) only, a 202 a
//!   contradiction (exit 5).
//! - S9b PR 5d, the enrollment and the credential add: [`write_enroll`]
//!   (`remote operators enroll` and `remote credentials add`, an
//!   [`EnrollWrite`]), one connection as [`write_role`]'s, each body the
//!   client's own, of a `--public-key` file ([`read_public_key`], a
//!   [`PublicKey`]) and a `--trust-anchor-ref` ([`TrustAnchorRef`]). The
//!   answer is [`Written`]: the applied operator and credential, or
//!   credential, or the pending operation of [`ENROLL_KIND`] or
//!   [`CREDENTIAL_ADD_KIND`], whose approve answers the object of its plan.
//! - S10b-1, the resource servers: the instance's routes
//!   ([`Request::resource_servers_list`], [`Request::resource_server`]) and
//!   their shapes ([`Object::resource_server`], [`Page::resource_servers`]:
//!   the resource server's eight members, a page as a keyset versions
//!   page), read by [`read_route`] as the others; and their writes,
//!   [`write_resource_server`] (`remote resource-servers create`, `update`
//!   and `disable`, a [`ServerWrite`]), one connection as
//!   [`write_source`]'s, the `--body` file of a create or an update read
//!   and checked as a trust source's ([`read_body`]). Never gated: the
//!   answer is the applied resource server ([`Written::Applied`]) only, a
//!   202 a contradiction (exit 5).
//! - S10b-2, the tenant assignments of a resource server: its routes
//!   ([`Request::tenant_assignments_list`], [`Request::tenant_assignment`])
//!   and their shapes ([`Object::tenant_assignment`],
//!   [`Page::tenant_assignments`]: the assignment's eight members, its
//!   `resource_server_id` the one asked for, a page as a resource servers
//!   page), read by [`read_route`] as the others; and their writes,
//!   [`write_tenant_assignment`] (`remote tenant-assignments create`,
//!   `update` and `disable`, an [`AssignmentWrite`]), one connection and
//!   one rule as [`write_resource_server`]'s. Never gated: the answer is
//!   the applied assignment ([`Written::Applied`]) only, a 202 a
//!   contradiction (exit 5).
//! - S10b-3, the actions of a resource server: its routes
//!   ([`Request::actions_list`], [`Request::action`]) and their shapes
//!   ([`Object::action`], [`Page::actions`]: the action's nine members, its
//!   `resource_server_id` the one asked for, a page as a tenant assignments
//!   page), read by [`read_route`] as the others; and their writes,
//!   [`write_action`] (`remote actions create` and `update`, an
//!   [`ActionWrite`]), one connection and one rule as
//!   [`write_tenant_assignment`]'s, but with no short disable, which the
//!   service does not take for an action: an update is always the full
//!   replacement. Never gated: the answer is the applied action
//!   ([`Written::Applied`]) only, a 202 a contradiction (exit 5).
//! - S10b-4, the checker identities of a resource server: its routes
//!   ([`Request::checkers_list`], [`Request::checker`]) and their shapes
//!   ([`Object::checker`], [`Page::checkers`]: the checker's seven members,
//!   its `resource_server_id` the one asked for, its tenant set sorted, a
//!   page as an actions page), read by [`read_route`] as the others; and
//!   their writes, [`write_checker`] (`remote checkers create`, `update`,
//!   `tenants add` and `tenants remove`, a [`CheckerWrite`]), one
//!   connection and one rule as [`write_action`]'s, each body the client's
//!   own: a create's and an update's key the `--public-key` file read as an
//!   enrollment's ([`read_public_key`]), a tenant removal the client's one
//!   `DELETE` ([`Method::Delete`]). Never gated: the answer is the applied
//!   checker ([`Written::Applied`]) only, a 202 a contradiction (exit 5).
//! - S10b-5, the instance's tenants: its routes ([`Request::tenants_list`],
//!   [`Request::tenant`]) and their shapes ([`Object::tenant`],
//!   [`Page::tenants`]: the tenant's eight members, the policy's two
//!   mirrors among them, a page as a resource servers page), read by
//!   [`read_route`] as the others; and their writes, [`write_tenant`]
//!   (`remote tenants create`, `update` and `disable`, a [`TenantWrite`]),
//!   one connection and one rule as [`write_resource_server`]'s, each body
//!   the client's own, built from its flags ([`TenantBodyTooLarge`] past
//!   [`MAX_BODY_BYTES`], or, on a create or a disabling update, for a
//!   name the widest update could not carry within it, which would leave
//!   a tenant no update could enable again). Never gated: the answer is
//!   the applied tenant ([`Written::Applied`]) only, a 202 a
//!   contradiction (exit 5).
//! - S10b-6, a tenant's workload and service principals: their routes
//!   ([`Request::principals_list`], [`Request::principal`]) and their
//!   shapes ([`Object::principal`], [`Page::principals`]: the principal's
//!   seven members, its `kind` never `human`, its `name` one the column
//!   stores, [`PrincipalName`]; a page as a tenants page), read by
//!   [`read_route`] as the others; and their writes, [`write_principal`]
//!   (`remote principals create`, of a workload principal, `update` and
//!   `disable`, a [`PrincipalWrite`]), one connection and one rule as
//!   [`write_tenant`]'s, each body the client's own, built from its flags
//!   ([`PrincipalBodyTooLarge`] past [`MAX_BODY_BYTES`], which no name the
//!   column stores reaches). Never gated: the answer is the applied
//!   principal ([`Written::Applied`]) only, a 202 a contradiction (exit 5).
//! - S10b-7, a tenant's service identities: their routes
//!   ([`Request::services_list`], [`Request::service`]) and their shapes
//!   ([`Object::service`], [`Page::services`]: the identity's eight
//!   members, its audiences sorted, its `max_resource_constraints` an
//!   object or `null`; a page as a principals page), read by [`read_route`]
//!   as the others; and their writes, [`write_service`] (`remote services
//!   create`, `update`, `disable`, `audiences add` and `audiences remove`,
//!   a [`ServiceWrite`]), one connection and one rule as
//!   [`write_checker`]'s: a create's or an update's `--body` file read and
//!   checked as a resource server's ([`read_body`]), an audience write's
//!   body the client's own, a removal a `DELETE`. Never gated: the answer
//!   is the applied identity ([`Written::Applied`]) only, a 202 a
//!   contradiction (exit 5).
//! - S10b-8, a tenant's principal bindings: their routes
//!   ([`Request::bindings_list`], [`Request::binding`]) and their shapes
//!   ([`Object::binding`], [`Page::bindings`]: the binding's nine members,
//!   its policy holding the predicates its profile requires; a page as a
//!   services page), read by [`read_route`] as the others; and their
//!   writes, [`write_binding`] (`remote bindings create`, `update`,
//!   `disable` and `delete`, a [`BindingWrite`]), one connection as
//!   [`write_source`]'s, a create's or an update's `--body` file read and
//!   checked as a trust source's ([`read_body`]), a delete's body the
//!   client's own. Gated but a disable: the answer is [`Written`], the
//!   applied binding or the pending operation of [`BINDING_CREATE_KIND`],
//!   [`BINDING_UPDATE_KIND`] or [`BINDING_DELETE_KIND`], whose approve
//!   answers the binding of its plan.
//! - S10b-9, a tenant's service grants: their routes
//!   ([`Request::grants_list`], [`Request::grant`]) and their shapes
//!   ([`Object::grant`], [`Page::grants`]: the grant's sixteen members,
//!   each a value its tables store, its mode, target, activation state and
//!   status consistent, its default scopes among its scopes, at least one
//!   binding; a page as a bindings page, no two of its grants with one
//!   name), read by [`read_route`] as the others.
//! - S10b-10, their writes: [`write_grant`] (`remote grants create`,
//!   `update`, `disable`, `delete`, `bindings add` and `remove`, and
//!   `audiences add` and `remove`, a [`GrantWrite`]), one connection as
//!   [`write_binding`]'s, a create's or an update's `--body` file read and
//!   checked as a trust source's ([`read_body`]), every other body the
//!   client's own. Gated but a disable-only update, a list removal and the
//!   create of a dormant impersonation grant: the answer is [`Written`],
//!   the applied grant or the pending operation of [`GRANT_CREATE_KIND`],
//!   [`GRANT_UPDATE_KIND`], [`GRANT_DELETE_KIND`],
//!   [`GRANT_BINDING_ADD_KIND`] or [`GRANT_AUDIENCE_ADD_KIND`], whose
//!   approve answers the grant of its plan.
//! - A tenant's trust keysets, the parents of their versions (identity-
//!   registry IR-052): their routes ([`Request::keysets_list`],
//!   [`Request::keyset`]) and their shapes ([`Object::keyset`],
//!   [`Page::keysets`]: the keyset's five members, its `name` one the
//!   column stores, [`KeysetName`]; a page as a principals page, no two of
//!   its keysets with one name), read by [`read_route`] as the others; and
//!   their writes, [`write_keyset_parent`] (`remote keysets create` and
//!   `update`, a [`KeysetParentWrite`]), one connection as
//!   [`write_principal`]'s, each body the client's own, built from its
//!   flags ([`KeysetBodyTooLarge`] past [`MAX_BODY_BYTES`], which no name
//!   the column stores reaches). Gated, a create always and an update when
//!   it enables a disabled keyset: the answer is [`Written`], the applied
//!   keyset or the pending operation of [`KEYSET_PARENT_CREATE_KIND`] or
//!   [`KEYSET_PARENT_ENABLE_KIND`] ([`TRUST_KEYSET_KINDS`]), whose approve
//!   answers the keyset of its plan.
//! - The instance's issuer keys, the public access-token signer's (the M2
//!   decision record, "Operator CLI commands for issuer keys"): their
//!   routes ([`Request::issuer_keys_list`], [`Request::issuer_key`]) and
//!   their shapes ([`Object::issuer_key`], [`Page::issuer_keys`]: the key's
//!   ten members, published at least 420 seconds before it may sign, its
//!   end after that; a page as a resource servers page), read by
//!   [`read_route`] as the others; and their writes, [`write_issuer_key`]
//!   (`remote issuer-keys enroll`, `promote`, `retire` and `disable`, an
//!   [`IssuerKeyWrite`]), one connection and one rule as
//!   [`write_checker`]'s, each body the client's own: an enrollment's key
//!   the `--public-key` file read as an operator enrollment's
//!   ([`read_public_key`]). Never gated: the answer is the applied key
//!   ([`Written::Applied`]) only, a 202 a contradiction (exit 5).
//! - T13.3, the dry runs (public-api API-164): each write above but a
//!   decision has a `dry_run` method (`--dry-run`), which sends the same
//!   request at its path under `/admin/v1/dry-run` (its 2xx at most
//!   [`MAX_DRY_RUN_BODY_BYTES`]) after the instance read, as a read is
//!   sent, and checks the 200 against what the write would do (the
//!   `dry_run` module): a [`Preview`], applied or pending. Nothing is changed:
//!   every failure is exit 1 (a refusal) or 6, but an answer that is not a
//!   dry run's, which may be a write's ([`ReadFailure::NotDryRun`], exit
//!   5).
//! - The rule of the binary's result writer ([`output`]): an empty output
//!   is not written, an output that cannot be written is exit 3 but never
//!   lowers a 5, and a committed write that no channel could report is 5.

#[cfg(unix)]
mod action_write;
#[cfg(unix)]
mod assignment_write;
#[cfg(unix)]
mod binding_write;
#[cfg(unix)]
mod body;
#[cfg(unix)]
mod checker_write;
#[cfg(unix)]
mod client;
pub mod config;
#[cfg(unix)]
mod credential;
#[cfg(unix)]
mod decide;
#[cfg(unix)]
mod der;
#[cfg(unix)]
mod dry_run;
#[cfg(unix)]
mod egress_write;
#[cfg(unix)]
mod enroll_write;
#[cfg(unix)]
mod grant_write;
#[cfg(unix)]
pub mod http;
#[cfg(unix)]
mod issuer_key_write;
#[cfg(unix)]
mod json;
#[cfg(unix)]
mod keyset_parent_write;
#[cfg(unix)]
mod keyset_write;
#[cfg(unix)]
mod operator_write;
pub mod output;
#[cfg(unix)]
mod pem;
#[cfg(unix)]
mod pkcs11;
#[cfg(unix)]
mod policy_write;
#[cfg(unix)]
mod principal_write;
#[cfg(unix)]
mod reads;
#[cfg(unix)]
mod resource_server_write;
#[cfg(unix)]
mod role_write;
#[cfg(unix)]
mod route;
#[cfg(unix)]
mod service_write;
#[cfg(unix)]
mod source_write;
#[cfg(unix)]
mod tenant_write;
#[cfg(unix)]
mod tls;

#[cfg(unix)]
pub use action_write::{ActionVerb, ActionWrite, write_action};
#[cfg(unix)]
pub use assignment_write::{AssignmentVerb, AssignmentWrite, write_tenant_assignment};
#[cfg(unix)]
pub use binding_write::{
    BINDING_CREATE_KIND, BINDING_DELETE_KIND, BINDING_UPDATE_KIND, BindingVerb, BindingWrite,
    write_binding,
};
#[cfg(unix)]
pub use body::{
    BodyError, FlagMember, MAX_BODY_BYTES, MAX_BODY_DEPTH, MAX_KEYSET_BODY_BYTES, Syntax,
};
#[cfg(unix)]
pub use checker_write::{CheckerVerb, CheckerWrite, write_checker};
#[cfg(unix)]
pub use client::{
    Body, CommandDeadline, Handshake, InstanceIdentity, NotSent, ReadFailure, RemoteError, Step,
    Waits, read_instance_identity, read_route,
};
pub use config::{
    APPROVE_IDLE_WAIT, APPROVE_REQUEST_DEADLINE, DEFAULT_TOTAL_WAIT, EgressPurpose, Endpoint,
    ExpectedRevision, Host, InstanceId, IssuerAlgorithm, KEYSET_CREATE_IDLE_WAIT,
    KEYSET_CREATE_REQUEST_DEADLINE, KeyReference, KeysetName, MAX_KEY_REFERENCE_BYTES,
    MAX_KEYSET_NAME_BYTES, MAX_PATH_VALUE_BYTES, MAX_PRINCIPAL_NAME_BYTES,
    MAX_TRUST_ANCHOR_REF_BYTES, MAX_WAIT, MIN_APPROVE_WAIT, MIN_KEYSET_CREATE_WAIT, MIN_READ_WAIT,
    MIN_WRITE_WAIT, OperatorRole, PathValue, PrincipalName, READ_IDLE_WAIT, READ_REQUEST_DEADLINE,
    RequestDigest, ServerName, TrustAnchorRef, ValueError, WRITE_IDLE_WAIT, WRITE_REQUEST_DEADLINE,
};
#[cfg(unix)]
pub use credential::{
    CertificateChain, ClientKey, ContentProblem, CredentialError, CredentialFlag, FileProblem,
    MAX_CERTIFICATE_FILE_BYTES, MAX_CERTIFICATES, MAX_KEY_FILE_BYTES, MAX_PIN_FILE_BYTES,
    MAX_PUBLIC_KEY_FILE_BYTES, PublicKey, PublicKeyProblem, read_body, read_keyset_body,
    read_public_key,
};
#[cfg(unix)]
pub use decide::{
    BINDING_KINDS, Decision, DecisionKind, GRANT_KINDS, INSTANCE_KINDS, KEYSET_VERSION_KINDS,
    Mismatch, Remote, TRUST_KEYSET_KINDS, TRUST_SOURCE_KINDS, decide, recomputed_digest,
};
#[cfg(unix)]
pub use der::KeyKind;
#[cfg(unix)]
pub use dry_run::Preview;
#[cfg(unix)]
pub use egress_write::{
    EGRESS_CREATE_KIND, EGRESS_ENABLE_KIND, EgressBodyTooLarge, EgressWrite, write_egress,
};
#[cfg(unix)]
pub use enroll_write::{CREDENTIAL_ADD_KIND, ENROLL_KIND, EnrollWrite, write_enroll};
#[cfg(unix)]
pub use grant_write::{
    GRANT_AUDIENCE_ADD_KIND, GRANT_BINDING_ADD_KIND, GRANT_CREATE_KIND, GRANT_DELETE_KIND,
    GRANT_UPDATE_KIND, GrantVerb, GrantWrite, write_grant,
};
#[cfg(unix)]
pub use http::{
    MAX_DRY_RUN_BODY_BYTES, MAX_INSTANCE_IDENTITY_BODY_BYTES, MAX_OBJECT_BODY_BYTES,
    MAX_PAGE_BODY_BYTES, MAX_WRITE_BODY_BYTES, Malformed, Method, Request,
};
#[cfg(unix)]
pub use issuer_key_write::{IssuerKeyVerb, IssuerKeyWrite, write_issuer_key};
#[cfg(unix)]
pub use json::{MAX_DEPTH, Value};
#[cfg(unix)]
pub use keyset_parent_write::{
    KEYSET_PARENT_CREATE_KIND, KEYSET_PARENT_ENABLE_KIND, KeysetBodyTooLarge, KeysetParentVerb,
    KeysetParentWrite, write_keyset_parent,
};
#[cfg(unix)]
pub use keyset_write::{
    KEYSET_CREATE_KIND, KEYSET_ENABLE_KIND, KeysetVerb, KeysetWrite, write_keyset,
};
#[cfg(unix)]
pub use operator_write::{OperatorWrite, Reread, reread_operator, write_operator};
#[cfg(unix)]
pub use pkcs11::{Pkcs11Key, SignerFailed, SignerTimedOut};
#[cfg(unix)]
pub use policy_write::{POLICY_UPDATE_KIND, PolicyWrite, write_policy};
#[cfg(unix)]
pub use principal_write::{PrincipalBodyTooLarge, PrincipalVerb, PrincipalWrite, write_principal};
#[cfg(unix)]
pub use reads::{Object, Page};
#[cfg(unix)]
pub use resource_server_write::{ServerVerb, ServerWrite, write_resource_server};
#[cfg(unix)]
pub use role_write::{ROLE_CREATE_KIND, ROLE_ENABLE_KIND, RoleWrite, write_role};
#[cfg(unix)]
pub use service_write::{ServiceVerb, ServiceWrite, write_service};
#[cfg(unix)]
pub use source_write::{CREATE_KIND, SourceVerb, SourceWrite, UPDATE_KIND, Written, write_source};
#[cfg(unix)]
pub use tenant_write::{TenantBodyTooLarge, TenantVerb, TenantWrite, write_tenant};
#[cfg(unix)]
pub use tls::{ALPN_HTTP_1_1, ClientTls, KX_GROUPS};
