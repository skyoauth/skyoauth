//! The 200 bodies of the `list` and `get` reads
//! (`docs/proposals/operator-cli-remote.md`, "Commands" and "JSON: an
//! exact-shape codec"), checked against their route's shape before
//! anything of them is shown: the body is [`json`](super::json)'s compact
//! form, each object has exactly its members, in the service's order
//! (public-api §7.1, the operation and the trust source rows), each of its
//! type, and each value of a closed set one of the set.
//!
//! - An operation: `id` (1 to [`MAX_ID_BYTES`] bytes, the column's bound,
//!   so a write's pending answer never names an empty one), `tenant_id`
//!   (`null` on the instance routes, the
//!   `--tenant` on the tenant's), `actor_id`, `kind`, `request_digest`
//!   (the digest's text as the service writes it, [`Kind::Digest`], so a
//!   write's pending answer never names an empty or malformed one),
//!   `expected_revision`, `expires_at`, `plan` (a string),
//!   `outcome` (`pending`, `applied`, `cancelled` or `rejected`) and
//!   `revision`.
//! - A trust source: its 21 members, `tenant_id` the `--tenant`.
//! - A keyset version (S9b PR 2a): `id` (a string of 1 to
//!   [`MAX_ID_BYTES`] bytes, since S9b PR 4b, as an egress entry's),
//!   `tenant_id` (the `--tenant`),
//!   `keyset_id` (the `--keyset`), `fingerprint`, `effective_at` (an
//!   integer), `expires_at` (an integer or `null`), `status` (`enabled` or
//!   `disabled`), `provenance` (an object, never `null`) and `revision`
//!   (an integer of at least 1). It holds no key: the fingerprint names
//!   them. Its window is one the service takes: both times in the
//!   registry's range, `expires_at`, when set, after `effective_at`.
//! - The instance security policy (S9b PR 3): `instance_id` (the
//!   `--instance-id`), `widening_second_approver` and `single_actor_mode`
//!   (each `true` or `false`), `audit_sink_config_digest` (lowercase
//!   hexadecimal of at least one byte, or `null`), `audit_sink_validated_at`
//!   (`null`, or a stored time when the digest is not `null`: only a
//!   configured sink can have been validated) and `revision` (an integer
//!   of at least 1).
//! - An egress allowlist entry (S9b PR 4a): `id` (a string of 1 to
//!   [`MAX_ID_BYTES`] bytes, the column's bound; its prefix is not read), `purpose`
//!   (`oidc_discovery`, `jwks` or `token_review`), `exact_destination` (a
//!   string the column can hold, as received, since S9b PR 4b
//!   ([`is_destination`]): 1 to [`MAX_DESTINATION_BYTES`] bytes, no ASCII
//!   whitespace and no control character; the URL rule is the
//!   service's), `status` (`enabled` or `disabled`) and `revision` (an
//!   integer of at least 1). It names no tenant: an entry is the
//!   instance's. The tenant view lists an entry with the same members but
//!   `revision` (T11.2).
//! - A stored ID (every [`Kind::NonEmptyUpTo`]) holds no NUL, which a
//!   column of `text` cannot hold, though JSON can escape one (`\u0000`).
//! - An operator (S9b PR 5a): `id` (1 to [`MAX_ID_BYTES`] bytes, not a
//!   reserved actor ID, [`is_operator_id`]), `status`
//!   (`enabled` or `disabled`) and `created_at` (a stored time). No
//!   revision (OQ-IR-16).
//! - A credential: `id`, `admin_id` (each 1 to [`MAX_ID_BYTES`] bytes, the
//!   `admin_id` an operator's ID, [`is_operator_id`], and the
//!   `--operator`), `public_identity` (`spki-sha256:` and
//!   64 lowercase hexadecimal digits, [`is_public_identity`]),
//!   `trust_anchor_ref` (a string the column can hold, as received: the
//!   rule of an egress destination, [`is_destination`]), `status` and
//!   `revoked_at` (`null` or a stored time, set only on a disabled
//!   credential, [`is_revocation`]). A list's summary is the same without
//!   `public_identity` and `trust_anchor_ref`.
//! - A role binding: `id`, `admin_id` (an operator's ID,
//!   [`is_operator_id`]), `role` (a stored role name,
//!   [`ROLES`]), `tenant_id` (`null` or 1 to [`MAX_ID_BYTES`] bytes; `null`
//!   exactly for `security_admin`, either for `auditor`, [`is_scope`]),
//!   `status` and `revision` (an integer of at least 1).
//! - A resource server (S10b-1): `id` (1 to [`MAX_ID_BYTES`] bytes),
//!   `audience` (the rule of an egress destination, [`is_destination`]),
//!   `name` (non-empty), `allowed_profiles` (an array of the stored profile
//!   names, [`PROFILES`]), `scopes` (an array of scope tokens the column
//!   takes, [`is_scope_token`]), `constraint_versions` (an array of any
//!   values, or `null` for a stored value the service cannot render),
//!   `status` and `revision` (an integer of at least 1). It names no
//!   tenant: a resource server is the instance's.
//! - A tenant assignment (S10b-2): `id`, `resource_server_id` (the
//!   resource server asked for) and `tenant_id` (each 1 to
//!   [`MAX_ID_BYTES`] bytes), `allowed_profiles` and `allowed_scopes` (as a
//!   resource server's `allowed_profiles` and `scopes`),
//!   `constraint_versions` (as a resource server's), `status` and
//!   `revision` (an integer of at least 1).
//! - An action (S10b-3): `id` and `resource_server_id` (the resource
//!   server asked for; each 1 to [`MAX_ID_BYTES`] bytes), `action_name`
//!   (the column checks of an egress destination, [`is_destination`]),
//!   `required_scopes` (as a resource server's `scopes`),
//!   `accepted_profiles` (as its `allowed_profiles`),
//!   `required_resource_dimensions` (an array of non-empty strings),
//!   `live_check_required` and `stream_capable` (`true` or `false`),
//!   `max_stream_duration_seconds` (an integer of 1 to 3600, or `null`, and
//!   `null` unless `stream_capable` is `true`),
//!   `max_session_lease_seconds` (an integer of 1 to 15), `status` and
//!   `revision` (an integer of at least 1). No other member is ever `null`.
//! - A checker identity (S10b-4): `id` and `resource_server_id` (the
//!   resource server asked for; each 1 to [`MAX_ID_BYTES`] bytes),
//!   `public_mtls_identity` (as a credential's `public_identity`,
//!   [`is_public_identity`]), `key_algorithm` (`ed25519` or `p256`),
//!   `allowed_tenant_ids` (an array of stored tenant IDs, strictly
//!   increasing byte-wise, as the service reads them), `status` and
//!   `revision` (an integer of at least 1). No member is ever `null`.
//! - A tenant (S10b-5): `id` and `secret_namespace` (each 1 to
//!   [`MAX_ID_BYTES`] bytes; the namespace's form is not read), `name`
//!   (non-empty, of any length), `status`, `created_at` (a stored time),
//!   `revision` (an integer of at least 1), and `single_actor_mode` and
//!   `widening_second_approver` (each `true` or `false`, the instance
//!   security policy's). No member is ever `null`.
//! - A principal (S10b-6): `id` (1 to [`MAX_ID_BYTES`] bytes), `tenant_id`
//!   (the `--tenant`), `kind` (`workload` or `service`: no route lists or
//!   reads a human principal), `name` (as its column stores one,
//!   [`PrincipalName`]), `status`, `created_at` (a stored time) and
//!   `revision` (an integer of at least 1). No member is ever `null`.
//! - A service identity (S10b-7): `id` and `tenant_id` (the `--tenant`;
//!   each 1 to [`MAX_ID_BYTES`] bytes), `name` (the column checks of an
//!   egress destination, [`is_destination`]), `max_scopes` (as a resource
//!   server's `scopes`), `max_resource_constraints` (an object, or `null`
//!   for a stored value the service cannot render), `resource_server_ids`
//!   (an array of stored resource server IDs, strictly increasing
//!   byte-wise, as a checker's tenants), `status` and `revision` (an
//!   integer of at least 1).
//! - A principal binding (S10b-8): `id` and `tenant_id` (the `--tenant`),
//!   `name` (as a service identity's), `trust_source_id`, `profile`
//!   (`github_production`, `kubernetes_production` or `generic_production`),
//!   `claim_match_policy` (a non-empty object of strings, its claims sorted
//!   byte-wise, holding each claim its profile requires with a value that
//!   is not empty), `workload_principal_id`, `status` and `revision` (an
//!   integer of at least 1); each ID 1 to [`MAX_ID_BYTES`] bytes.
//! - A service grant (S10b-9): `id` and `tenant_id` (the `--tenant`),
//!   `name` (as a service identity's), `actor_principal_id`,
//!   `target_service_id` (`null` exactly for a `direct` grant), `mode`
//!   (`direct`, `delegation` or `impersonation`), `scopes` (as a resource
//!   server's), `default_scopes` (`null`, or not empty and each one of
//!   `scopes`), `resource_constraints` (an object holding no NUL, or
//!   `null` for a stored value the service cannot render), `max_ttl` (an
//!   integer from 1 to 300), `valid_until` (a stored time or `null`),
//!   `status`, `activation_state` (`requires_reapproval` exactly for an
//!   `impersonation` grant, which is `disabled`, else `not_required`),
//!   `allowed_binding_ids` (as a checker's tenants, not empty) and
//!   `resource_server_ids` (as a checker's tenants) and `revision` (an
//!   integer of at least 1); each ID 1 to [`MAX_ID_BYTES`] bytes. No two
//!   grants of a page share a name.
//! - A trust keyset, the parent of its versions: `id` and `tenant_id` (the
//!   `--tenant`; each 1 to [`MAX_ID_BYTES`] bytes), `name` (as its column
//!   stores one, [`KeysetName`]), `status` and `revision` (an integer of at
//!   least 1). No member is ever `null`. No two keysets of a page share a
//!   name.
//! - An issuer key: `id` (the `kid`, 1 to [`MAX_ID_BYTES`] bytes),
//!   `algorithm`, `public_key_der` and `"signing_key_reference"` (each a
//!   non-empty string), `published_at` and `activate_after` (stored
//!   times, the second at least 420 seconds after the first),
//!   `valid_until` (a stored time after `activate_after`, or `null`),
//!   `signing_state` (`active`, `standby` or `retired`), `status` and
//!   `revision` (an integer of at least 1). No tenant: a key is the
//!   instance's.
//! - A page: `{"operations":[...],"next":...}`,
//!   `{"sources":[...],"next":...}`, `{"versions":[...],"next":...}`,
//!   `{"egress_allowlist":[...],"next":...}` (the instance's, or the
//!   tenant view's), `{"operators":[...],
//!   "next":...}`, `{"credentials":[...],"next":...}`,
//!   `{"operator_roles":[...],"next":...}`,
//!   `{"resource_servers":[...],"next":...}`,
//!   `{"tenant_assignments":[...],"next":...}`,
//!   `{"actions":[...],"next":...}`,
//!   `{"checker_identities":[...],"next":...}`,
//!   `{"tenants":[...],"next":...}`,
//!   `{"principals":[...],"next":...}`,
//!   `{"services":[...],"next":...}`,
//!   `{"bindings":[...],"next":...}`,
//!   `{"grants":[...],"next":...}`,
//!   `{"keysets":[...],"next":...}` or
//!   `{"issuer_keys":[...],"next":...}`,
//!   each element as above, `next` `null` or an ID the client can send
//!   back as `--after` (a [`PathValue`] that does not start with `--`: such
//!   a `next` is refused for now, though `--after=<cursor>` could send it
//!   back, and the refusal is lifted in a follow-up PR, lead ruling
//!   2026-12-18). A page's `next`, but an operations or a sources page's,
//!   is also its last element's ID, as the service writes it, and its IDs
//!   strictly increasing, each above the `--after` cursor, so that paging
//!   advances ([`advances`]).
//! - A `get`'s object has the `id` asked for.
//!
//! A body that is not of its shape is [`ReadFailure::Shape`] of the request:
//! exit 6, nothing changed. Nothing of the body is shown in the error.

use super::{
    client::{ReadFailure, RemoteError},
    config::{InstanceId, KeysetName, OperatorRole, PathValue, PrincipalName, RequestDigest},
    json::{self, Value},
};
use crate::{identity::PUBLIC_IDENTITY_PREFIX, recovery::DEPLOYMENT_OPERATOR_ACTOR};

/// A member's type.
#[derive(Clone, Copy)]
enum Kind {
    /// A string.
    Text,
    /// A string or `null`.
    TextOrNull,
    /// A string of at least one byte and at most this many.
    NonEmptyUpTo(usize),
    /// A string as [`Kind::NonEmptyUpTo`], or `null`.
    NonEmptyUpToOrNull(usize),
    /// An operator identity's ID ([`is_operator_id`]).
    OperatorId,
    /// An egress destination as the column stores one ([`is_destination`]).
    Destination,
    /// A credential's trust anchor reference: its column's checks are a
    /// destination's ([`is_destination`]).
    Reference,
    /// A credential's public identity ([`is_public_identity`]).
    PublicIdentity,
    /// A principal's name as its column stores one ([`PrincipalName`]).
    PrincipalName,
    /// A trust keyset's name as its column stores one ([`KeysetName`]).
    KeysetName,
    /// A stored time ([`time`]).
    Time,
    /// A stored time, or `null`.
    TimeOrNull,
    /// One of these strings.
    OneOf(&'static [&'static str]),
    /// An integer that a 64-bit signed integer holds.
    Integer,
    /// An integer as [`Kind::Integer`], or `null`.
    IntegerOrNull,
    /// An integer as [`Kind::Integer`] of at least 1 (a revision the
    /// service checks so).
    Positive,
    /// An integer of 1 to 2147483647, or `null`: an `integer` column
    /// checked positive, as the service reads one for a plan
    /// (`review_timeout_ms`: `i32::try_from` in
    /// `service/src/operation/binding_plan.rs`, and its column's
    /// `CHECK (review_timeout_ms > 0)` in `0004_trust_binding_grant.sql`).
    PositiveI32OrNull,
    /// An integer of 1 to 300: a service grant's `max_ttl`, in seconds (its
    /// `integer` column's `CHECK (max_ttl BETWEEN 1 AND 300)`,
    /// `service/migrations/0004_trust_binding_grant.sql`, read as an `i32`).
    Ttl,
    /// An integer of 1 to 15: an action's `max_session_lease_seconds` (its
    /// column's check, `service/migrations/0003_resource_servers.sql`).
    LeaseSeconds,
    /// An integer of 1 to 3600, or `null`: an action's
    /// `max_stream_duration_seconds` (its column's check, the same file).
    StreamSecondsOrNull,
    /// `true` or `false`.
    Bool,
    /// `true`, `false` or `null`.
    BoolOrNull,
    /// The lowercase hexadecimal text of at least one byte, or `null`.
    HexOrNull,
    /// An operation's `request_digest`: canonical unpadded base64url of 32
    /// bytes, 43 characters ([`RequestDigest::parse`], `--request-digest`'s
    /// rule), the only text the service writes there: the stored 32 bytes
    /// (`RequestDigest`, `service/src/operation/digest.rs`) through its
    /// `base64url::encode` (`service/src/jwk/base64url.rs`), in an
    /// operation read's body and a write's 202 alike
    /// (`service/src/admin_http/operations.rs`, `OperationBody`). Not
    /// recomputed here: an approve's check does that
    /// ([`super::decide::recomputed_digest`]).
    Digest,
    /// An array of strings.
    Texts,
    /// An array of strings, or `null`.
    TextsOrNull,
    /// An array of stored credential profile names ([`PROFILES`]).
    Profiles,
    /// An array of scope tokens the column takes ([`is_scope_token`]).
    Scopes,
    /// An array as [`Kind::Scopes`], or `null` (a service grant's
    /// `default_scopes`).
    ScopesOrNull,
    /// An array of names the column takes ([`is_name`]): the domain
    /// `skyoauth_string_list` (`service/migrations/0003_resource_servers.sql`
    /// l.41-44).
    Names,
    /// An array of stored IDs ([`is_stored_id`], at most [`MAX_ID_BYTES`]
    /// bytes each), strictly increasing byte-wise: a checker's tenant set
    /// ([`CHECKER`]).
    SortedIds,
    /// An array of any values, or `null`.
    ArrayOrNull,
    /// An object of any members, or `null`.
    ObjectOrNull,
    /// An object of any members.
    Object,
    /// An object a `jsonb` column stores ([`is_jsonb`]: no NUL in a member
    /// name or a string, at any depth), or `null`: a service grant's
    /// `resource_constraints`, `null` where the service cannot render the
    /// stored value.
    JsonbObjectOrNull,
    /// A principal binding's `claim_match_policy` as the `0004` check keeps
    /// it and the service renders it ([`is_claim_policy`]).
    ClaimPolicy,
}

/// The operation object's members.
const OPERATION: [(&str, Kind); 10] = [
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("tenant_id", Kind::TextOrNull),
    ("actor_id", Kind::Text),
    ("kind", Kind::Text),
    ("request_digest", Kind::Digest),
    ("expected_revision", Kind::Integer),
    ("expires_at", Kind::Integer),
    ("plan", Kind::Text),
    (
        "outcome",
        Kind::OneOf(&["pending", "applied", "cancelled", "rejected"]),
    ),
    ("revision", Kind::Integer),
];

/// The trust source object's members.
const TRUST_SOURCE: [(&str, Kind); 21] = [
    ("id", Kind::Text),
    ("tenant_id", Kind::Text),
    ("name", Kind::Text),
    (
        "kind",
        Kind::OneOf(&["oidc_discovery", "uploaded_jwks", "kubernetes_token_review"]),
    ),
    ("exact_issuer", Kind::Text),
    ("discovery_url", Kind::TextOrNull),
    ("jwks_keyset_id", Kind::TextOrNull),
    ("cluster_id", Kind::TextOrNull),
    ("token_review_endpoint", Kind::TextOrNull),
    ("ca_bundle_ref", Kind::TextOrNull),
    ("ca_fingerprint", Kind::TextOrNull),
    ("reviewer_credential_ref", Kind::TextOrNull),
    ("review_timeout_ms", Kind::IntegerOrNull),
    ("audiences", Kind::Texts),
    ("algorithms", Kind::TextsOrNull),
    ("proof_bounds", Kind::ObjectOrNull),
    (
        "assertion_profile",
        Kind::OneOf(&["on_demand_jwt", "reusable_jwt", "projected_service_account"]),
    ),
    ("stale_revocation_acknowledged", Kind::BoolOrNull),
    ("replay_mode", Kind::OneOf(&["reusable", "single_use"])),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("revision", Kind::Integer),
];

/// The keyset version object's members (`service/src/admin_http/objects.rs`,
/// `KeysetVersionObject`): never its key set.
const KEYSET_VERSION: [(&str, Kind); 9] = [
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("tenant_id", Kind::Text),
    ("keyset_id", Kind::Text),
    ("fingerprint", Kind::Text),
    ("effective_at", Kind::Integer),
    ("expires_at", Kind::IntegerOrNull),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("provenance", Kind::Object),
    ("revision", Kind::Positive),
];

/// The instance security policy's members (`service/src/admin_http/objects.rs`,
/// `PolicyObject`): the audit sink's digest is a hexadecimal string of
/// bytes, which the store holds non-empty; its validation time is checked
/// with the digest ([`is_sink`]).
const POLICY: [(&str, Kind); 6] = [
    ("instance_id", Kind::Text),
    ("widening_second_approver", Kind::Bool),
    ("single_actor_mode", Kind::Bool),
    ("audit_sink_config_digest", Kind::HexOrNull),
    ("audit_sink_validated_at", Kind::IntegerOrNull),
    ("revision", Kind::Positive),
];

/// The egress allowlist entry's members (`service/src/admin_http/objects.rs`,
/// `EgressEntryObject`): no tenant.
const EGRESS_ENTRY: [(&str, Kind); 5] = [
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    (
        "purpose",
        Kind::OneOf(&["oidc_discovery", "jwks", "token_review"]),
    ),
    ("exact_destination", Kind::Destination),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("revision", Kind::Positive),
];

/// An egress allowlist entry as the tenant view lists it
/// (`service/src/admin_http/objects.rs`, `EgressViewObject`): the entry's
/// members without `revision`, in the same order.
const EGRESS_VIEW: [(&str, Kind); 4] = [
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    (
        "purpose",
        Kind::OneOf(&["oidc_discovery", "jwks", "token_review"]),
    ),
    ("exact_destination", Kind::Destination),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
];

/// The operator object's members (`service/src/admin_http/objects.rs`,
/// `OperatorObject`; `service/migrations/0005_operator.sql` l.101-107, its
/// time's range `service/migrations/0007_registry_shape.sql` l.99-102).
const OPERATOR: [(&str, Kind); 3] = [
    ("id", Kind::OperatorId),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("created_at", Kind::Time),
];

/// The credential object's members (`service/src/admin_http/objects.rs`,
/// `CredentialObject`; `service/migrations/0005_operator.sql` l.111-156,
/// the revocation time's range `service/migrations/0007_registry_shape.sql`
/// l.104-107). Its `admin_id` is an operator's `id`
/// (`admin_credential_admin_id_fkey`), so non-empty too.
const CREDENTIAL: [(&str, Kind); 6] = [
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("admin_id", Kind::OperatorId),
    ("public_identity", Kind::PublicIdentity),
    ("trust_anchor_ref", Kind::Reference),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("revoked_at", Kind::TimeOrNull),
];

/// A credential as a list returns it (`CredentialSummaryObject`): the
/// credential without its public identity and trust anchor reference.
const CREDENTIAL_SUMMARY: [(&str, Kind); 4] = [
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("admin_id", Kind::OperatorId),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("revoked_at", Kind::TimeOrNull),
];

/// The role binding object's members (`service/src/admin_http/objects.rs`,
/// `RoleBindingObject`; `service/migrations/0005_operator.sql` l.166-189).
/// Its `tenant_id` is a tenant's `id` (`admin_role_binding_tenant_id_fkey`,
/// non-empty by `service/migrations/0002_foundation.sql` l.72) or `null`.
const ROLE_BINDING: [(&str, Kind); 6] = [
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("admin_id", Kind::OperatorId),
    ("role", Kind::OneOf(&ROLES)),
    ("tenant_id", Kind::NonEmptyUpToOrNull(MAX_ID_BYTES)),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("revision", Kind::Positive),
];

/// The resource server object's members (`service/src/admin_http/objects.rs`,
/// `ResourceServerObject`; `service/migrations/0003_resource_servers.sql`
/// l.77-95): no tenant. Its `audience` has an egress destination's column
/// checks ([`is_destination`]), its `name` is non-empty, and its
/// `constraint_versions` is an array, or `null` where the service cannot
/// render the stored value (a read, and the short disable's answer).
const RESOURCE_SERVER: [(&str, Kind); 8] = [
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("audience", Kind::Destination),
    ("name", Kind::NonEmptyUpTo(usize::MAX)),
    ("allowed_profiles", Kind::Profiles),
    ("scopes", Kind::Scopes),
    ("constraint_versions", Kind::ArrayOrNull),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("revision", Kind::Positive),
];

/// The tenant assignment object's members (`service/src/admin_http/objects.rs`,
/// `AssignmentObject`; `service/migrations/0003_resource_servers.sql`
/// l.105-127): its `resource_server_id` and `tenant_id` each a stored row's
/// ID (non-empty, at most [`MAX_ID_BYTES`] bytes), and its
/// `constraint_versions` an array, or `null` where the service cannot
/// render the stored value (a read, and the short disable's answer), as a
/// resource server's.
const TENANT_ASSIGNMENT: [(&str, Kind); 8] = [
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("resource_server_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("tenant_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("allowed_profiles", Kind::Profiles),
    ("allowed_scopes", Kind::Scopes),
    ("constraint_versions", Kind::ArrayOrNull),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("revision", Kind::Positive),
];

/// The action object's members (`service/src/admin_http/objects.rs`,
/// `ActionObject`; `service/migrations/0003_resource_servers.sql`
/// `resource_action`): its `resource_server_id` a stored row's ID, its
/// `action_name` non-empty, at most 2048 bytes and with no whitespace or
/// control character (an egress destination's column checks,
/// [`is_destination`]), its three lists those of their domains, its stream
/// settings within their column checks, and no member but
/// `max_stream_duration_seconds` ever `null` (the service renders every
/// stored action).
const ACTION: [(&str, Kind); 12] = [
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("resource_server_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("action_name", Kind::Destination),
    ("required_scopes", Kind::Scopes),
    ("accepted_profiles", Kind::Profiles),
    ("required_resource_dimensions", Kind::Names),
    ("live_check_required", Kind::Bool),
    ("stream_capable", Kind::Bool),
    ("max_stream_duration_seconds", Kind::StreamSecondsOrNull),
    ("max_session_lease_seconds", Kind::LeaseSeconds),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("revision", Kind::Positive),
];

/// Whether an action's members, each already of its kind ([`ACTION`]), are a
/// row the table stores: a duration only on a stream-capable action
/// (`resource_action_stream_duration_capable_check`).
fn is_stored_action(members: &[(String, Value)]) -> bool {
    let member = |name: &str| json::member_in(members, name);
    member("stream_capable") == Some(&Value::Bool(true))
        || member("max_stream_duration_seconds") == Some(&Value::Null)
}

/// The checker identity object's members (`service/src/admin_http/objects.rs`,
/// `CheckerObject`; `service/migrations/0003_resource_servers.sql`
/// l.135-193): its `resource_server_id` a stored row's ID; its
/// `public_mtls_identity` the identity the service derives from the key
/// (`spki-sha256:` and 64 lowercase hexadecimal digits, the only form it
/// stores, [`is_public_identity`]); its `key_algorithm` one the column
/// takes; its `allowed_tenant_ids` the tenant rows of the checker, each a
/// stored tenant ID, read `ORDER BY tenant_id COLLATE "C"` under a primary
/// key, so strictly increasing byte-wise ([`Kind::SortedIds`]). No member
/// is ever `null`, and the object holds no key: the identity names it.
const CHECKER: [(&str, Kind); 7] = [
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("resource_server_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("public_mtls_identity", Kind::PublicIdentity),
    ("key_algorithm", Kind::OneOf(&KEY_ALGORITHMS)),
    ("allowed_tenant_ids", Kind::SortedIds),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("revision", Kind::Positive),
];

/// The tenant object's members (`service/src/admin_http/objects.rs`,
/// `TenantObject`; `service/migrations/0002_foundation.sql` l.71-79, the
/// bounds `service/migrations/0003_resource_servers.sql` l.69-72, the
/// revision and the time's range `service/migrations/0007_registry_shape.sql`
/// l.45-50): its `id` and `secret_namespace` each non-empty and at most
/// [`MAX_ID_BYTES`] bytes (the namespace's form is the generator's, not
/// read: a stored row may hold another); its `name` non-empty, with no
/// bound (only a write's body bounds it); its `created_at` a stored time;
/// and the instance security policy's two mirrors, each `true` or `false`,
/// which every tenant object carries. No member is ever `null`.
const TENANT: [(&str, Kind); 8] = [
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("name", Kind::NonEmptyUpTo(usize::MAX)),
    ("secret_namespace", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("created_at", Kind::Time),
    ("revision", Kind::Positive),
    ("single_actor_mode", Kind::Bool),
    ("widening_second_approver", Kind::Bool),
];

/// The principal object's members (`service/src/admin_http/objects.rs`,
/// `PrincipalObject`; `service/migrations/0002_foundation.sql`, the
/// `principal` table, its IDs' bounds `0004_trust_binding_grant.sql`
/// l.56-59, the revision and the time's range `0007_registry_shape.sql`
/// l.57-63): its `id` and `tenant_id` each non-empty and
/// at most [`MAX_ID_BYTES`] bytes; its `kind` `workload` or `service` (the
/// routes answer a human principal as a missing one, 404, and list none);
/// its `name` one the column stores ([`Kind::PrincipalName`]); its
/// `created_at` a stored time. No member is ever `null`.
const PRINCIPAL: [(&str, Kind); 7] = [
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("tenant_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("kind", Kind::OneOf(&["workload", "service"])),
    ("name", Kind::PrincipalName),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("created_at", Kind::Time),
    ("revision", Kind::Positive),
];

/// The trust keyset object's members (`service/src/admin_http/objects.rs`,
/// `KeysetObject`; `service/migrations/0004_trust_binding_grant.sql`, the
/// `trust_keyset` table, its revision from 1): its `id` and `tenant_id`
/// each non-empty and at most [`MAX_ID_BYTES`] bytes; its `name` one the
/// column stores ([`Kind::KeysetName`]). No member is ever `null`.
const KEYSET: [(&str, Kind); 5] = [
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("tenant_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("name", Kind::KeysetName),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("revision", Kind::Positive),
];

/// The issuer key object's members (`service/src/admin_http/objects.rs`,
/// `IssuerKeyObject`; `service/migrations/0013_issuer_key_version.sql`
/// and `0019_issuer_key_rules.sql`, the `issuer_key_version` table): no
/// tenant. Its `id` (the `kid`) non-empty and at most [`MAX_ID_BYTES`]
/// bytes; its `algorithm`, `public_key_der` (the stored key as unpadded
/// base64url) and `"signing_key_reference"` non-empty; its three times
/// stored times, `valid_until` `null` for a key with no end; its
/// `signing_state` and `status` their columns' names. The checks across
/// its members are [`is_stored_issuer_key`]'s.
const ISSUER_KEY: [(&str, Kind); 10] = [
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("algorithm", Kind::NonEmptyUpTo(usize::MAX)),
    ("public_key_der", Kind::NonEmptyUpTo(usize::MAX)),
    ("signing_key_reference", Kind::NonEmptyUpTo(usize::MAX)),
    ("published_at", Kind::Time),
    ("activate_after", Kind::Time),
    ("valid_until", Kind::TimeOrNull),
    (
        "signing_state",
        Kind::OneOf(&["active", "standby", "retired"]),
    ),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("revision", Kind::Positive),
];

/// The shortest time an issuer key is published before it may sign, in
/// microseconds: the JWKS cache time and the clock skew's ceiling, 420
/// seconds (`issuer_key_version_publication_wait_check`,
/// `service/migrations/0019_issuer_key_rules.sql`).
const PUBLICATION_WAIT_MICROSECONDS: i128 = 420_000_000;

/// Whether the issuer key of `members` (of [`ISSUER_KEY`]'s shape) is one
/// the `issuer_key_version` table stores: its `activate_after` at least
/// [`PUBLICATION_WAIT_MICROSECONDS`] after its `published_at`, and its
/// `valid_until`, when set, after its `activate_after`.
fn is_stored_issuer_key(members: &[(String, Value)]) -> bool {
    let at = |name: &str| json::member_in(members, name).and_then(time);
    let (Some(published_at), Some(activate_after)) = (at("published_at"), at("activate_after"))
    else {
        return false;
    };
    let ends_after = match json::member_in(members, "valid_until") {
        Some(Value::Null) => true,
        Some(end) => time(end).is_some_and(|end| end > activate_after),
        None => false,
    };
    i128::from(activate_after) - i128::from(published_at) >= PUBLICATION_WAIT_MICROSECONDS
        && ends_after
}

/// The service identity object's members (`service/src/admin_http/objects.rs`,
/// `ServiceObject`; `service/migrations/0004_trust_binding_grant.sql`, the
/// `service_identity` and `service_identity_resource_server` tables): its
/// `id` and `tenant_id` each non-empty and at most [`MAX_ID_BYTES`] bytes;
/// its `name` the column's checks of an egress destination (non-empty, at
/// most 2048 bytes, no whitespace or control character,
/// [`is_destination`]); its `max_scopes` scope tokens the domain takes
/// ([`Kind::Scopes`]); its `max_resource_constraints` an object, or `null`
/// where the service cannot render the stored value (a read, the short
/// disable's answer and an audience removal's); its `resource_server_ids`
/// its audience rows, each a stored ID, read `ORDER BY resource_server_id
/// COLLATE "C"` under a primary key, so strictly increasing byte-wise
/// ([`Kind::SortedIds`]). It has no `created_at`.
const SERVICE: [(&str, Kind); 8] = [
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("tenant_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("name", Kind::Destination),
    ("max_scopes", Kind::Scopes),
    ("max_resource_constraints", Kind::ObjectOrNull),
    ("resource_server_ids", Kind::SortedIds),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("revision", Kind::Positive),
];

/// The principal binding object's members (`service/src/admin_http/objects.rs`,
/// `PrincipalBindingObject`; `service/migrations/0004_trust_binding_grant.sql`
/// l.273-319, the `principal_binding` table): its `id` and `tenant_id`
/// each non-empty and at most [`MAX_ID_BYTES`] bytes; its `name` the
/// column's checks of an egress destination (non-empty, at most 2048
/// bytes, no whitespace or control character, [`is_destination`]); its
/// `trust_source_id` and `workload_principal_id` each at most
/// [`MAX_ID_BYTES`] bytes and a stored row's (its foreign keys), so not
/// empty; its `profile` one of [`BINDING_PROFILES`]; its
/// `claim_match_policy` a non-empty object of strings, keys sorted
/// ([`Kind::ClaimPolicy`]), with every predicate its profile requires
/// ([`has_required_claims`], the `0008` checks); no `created_at`.
const BINDING: [(&str, Kind); 9] = [
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("tenant_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("name", Kind::Destination),
    ("trust_source_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("profile", Kind::OneOf(&BINDING_PROFILES)),
    ("claim_match_policy", Kind::ClaimPolicy),
    ("workload_principal_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("revision", Kind::Positive),
];

/// A principal binding as a delete's plan holds it
/// (`service/src/operation/grant_plan.rs`, `binding_object`): [`BINDING`]'s
/// members and kinds, their names sorted byte-wise as the plan's canonical
/// text writes every object (`canonical_plan`).
const PLANNED_BINDING: [(&str, Kind); 9] = [
    ("claim_match_policy", Kind::ClaimPolicy),
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("name", Kind::Destination),
    ("profile", Kind::OneOf(&BINDING_PROFILES)),
    ("revision", Kind::Positive),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("tenant_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("trust_source_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("workload_principal_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
];

/// Whether `value` is a principal binding as a delete's plan holds it
/// ([`PLANNED_BINDING`]), holding every predicate its profile requires
/// (a stored row's, [`super::binding_write`]).
pub(super) fn is_planned_binding(value: &Value) -> bool {
    matches!(value, Value::Object(members)
        if fits(members, &PLANNED_BINDING, &[]) && is_bound(members))
}

/// A trust source as a binding create's plan holds it
/// (`service/src/operation/binding_plan.rs`, `trust_source_object`):
/// [`TRUST_SOURCE`]'s members, their names sorted byte-wise as the plan's
/// canonical text writes every object, its `id` and `tenant_id` stored IDs,
/// its `proof_bounds` the stored JSON's text (a string, not an object) and
/// its `revision` from 1, as the service reads it back (`read_trust_source`).
const PLANNED_TRUST_SOURCE: [(&str, Kind); 21] = [
    ("algorithms", Kind::TextsOrNull),
    (
        "assertion_profile",
        Kind::OneOf(&["on_demand_jwt", "reusable_jwt", "projected_service_account"]),
    ),
    ("audiences", Kind::Texts),
    ("ca_bundle_ref", Kind::TextOrNull),
    ("ca_fingerprint", Kind::TextOrNull),
    ("cluster_id", Kind::TextOrNull),
    ("discovery_url", Kind::TextOrNull),
    ("exact_issuer", Kind::Text),
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("jwks_keyset_id", Kind::TextOrNull),
    (
        "kind",
        Kind::OneOf(&["oidc_discovery", "uploaded_jwks", "kubernetes_token_review"]),
    ),
    ("name", Kind::Text),
    ("proof_bounds", Kind::Text),
    ("replay_mode", Kind::OneOf(&["reusable", "single_use"])),
    ("review_timeout_ms", Kind::PositiveI32OrNull),
    ("reviewer_credential_ref", Kind::TextOrNull),
    ("revision", Kind::Positive),
    ("stale_revocation_acknowledged", Kind::BoolOrNull),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("tenant_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("token_review_endpoint", Kind::TextOrNull),
];

/// A principal as a binding create's plan holds it
/// (`service/src/operation/grant_plan.rs`, `principal_object`):
/// [`PRINCIPAL`]'s members and kinds, their names sorted byte-wise.
const PLANNED_PRINCIPAL: [(&str, Kind); 7] = [
    ("created_at", Kind::Time),
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("kind", Kind::OneOf(&["workload", "service"])),
    ("name", Kind::PrincipalName),
    ("revision", Kind::Positive),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("tenant_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
];

/// Whether `value` is the trust source `id` of `tenant` as a binding
/// create's plan holds it ([`PLANNED_TRUST_SOURCE`]: every member, of its
/// type), the source the service selects for it, of the binding's tenant
/// (`check_binding_references`, `service/src/admin/workload.rs`).
pub(super) fn is_planned_trust_source(value: &Value, tenant: &str, id: &Value) -> bool {
    let tenant = Value::String(tenant.to_owned());
    let pinned = [(TENANT_ID, &tenant), ("id", id)];
    matches!(value, Value::Object(members) if fits(members, &PLANNED_TRUST_SOURCE, &pinned))
}

/// Whether `value` is the principal `id` of `tenant` as a binding create's
/// plan holds it ([`PLANNED_PRINCIPAL`]: every member, of its type), a
/// workload principal of the binding's tenant, the only one the service
/// selects for it (`check_binding_references`).
pub(super) fn is_planned_workload_principal(value: &Value, tenant: &str, id: &Value) -> bool {
    let tenant = Value::String(tenant.to_owned());
    let workload = Value::String("workload".to_owned());
    let pinned = [(TENANT_ID, &tenant), ("id", id), ("kind", &workload)];
    matches!(value, Value::Object(members) if fits(members, &PLANNED_PRINCIPAL, &pinned))
}

/// Whether `value` is the principal `id` of `tenant` as a grant create's
/// plan holds it ([`PLANNED_PRINCIPAL`]: every member, of its type), a
/// service principal of the grant's tenant, the only one the service
/// selects for its target (`check_grant_references`,
/// `service/src/admin/workload.rs`).
pub(super) fn is_planned_service_principal(value: &Value, tenant: &str, id: &Value) -> bool {
    let tenant = Value::String(tenant.to_owned());
    let service = Value::String("service".to_owned());
    let pinned = [(TENANT_ID, &tenant), ("id", id), ("kind", &service)];
    matches!(value, Value::Object(members) if fits(members, &PLANNED_PRINCIPAL, &pinned))
}

/// The stored names of a principal binding's profile: the column's check
/// (`service/migrations/0004_trust_binding_grant.sql` l.293-294), the
/// service's `BindingProfile`.
pub(super) const BINDING_PROFILES: [&str; 3] = [
    "github_production",
    "kubernetes_production",
    "generic_production",
];

/// The claims a principal binding of `profile` requires in its
/// `claim_match_policy`, each with a non-empty string: a copy of the
/// service's table (`service/src/persistence/registry/predicate.rs`,
/// `required_claims`), the `0008` checks' sets, which the client cannot
/// import. None for a profile the column refuses.
pub(super) fn required_claims(profile: &str) -> Option<&'static [&'static str]> {
    match profile {
        "github_production" => Some(&[
            "repository_owner_id",
            "repository_id",
            "event_name",
            "ref",
            "environment",
            "workflow_ref",
        ]),
        "kubernetes_production" => Some(&[
            "kubernetes.io/serviceaccount/namespace",
            "kubernetes.io/serviceaccount/service-account.name",
            "kubernetes.io/serviceaccount/service-account.uid",
        ]),
        "generic_production" => Some(&["sub"]),
        _ => None,
    }
}

/// Whether the claim match policy `policy` (its claims and values) holds
/// every claim `profile` requires ([`required_claims`]), each with a
/// value that is not empty (a whitespace-only one is not empty): the
/// service's `validate_claim_match_policy` and the `0008` checks. A
/// principal binding's rule, a body's and a plan's.
pub(super) fn has_required_claims(profile: &str, policy: &[(String, Value)]) -> bool {
    required_claims(profile).is_some_and(|claims| {
        claims.iter().all(|claim| {
            matches!(json::member_in(policy, claim), Some(Value::String(value)) if !value.is_empty())
        })
    })
}

/// Whether `policy` is a principal binding's `claim_match_policy` as the
/// store keeps it and the service renders it: an object, not empty, each
/// value a string (the `0004` check), no name or value holding a NUL
/// (`jsonb` refuses `\u0000`), the names strictly increasing byte-wise
/// (the service renders the stored map, a `BTreeMap`, in its order, and
/// a plan's canonical text sorts them the same way).
pub(super) fn is_claim_policy(policy: &Value) -> bool {
    let Value::Object(members) = policy else {
        return false;
    };
    !members.is_empty()
        && members.iter().all(|(name, value)| {
            !name.contains('\0') && matches!(value, Value::String(text) if !text.contains('\0'))
        })
        && members
            .windows(2)
            .all(|pair| pair[0].0.as_bytes() < pair[1].0.as_bytes())
}

/// Whether the principal binding of `members` (of [`BINDING`]'s shape)
/// holds every predicate its profile requires ([`has_required_claims`]).
fn is_bound(members: &[(String, Value)]) -> bool {
    let profile = json::member_in(members, "profile").and_then(Value::as_str);
    match (profile, json::member_in(members, "claim_match_policy")) {
        (Some(profile), Some(Value::Object(policy))) => has_required_claims(profile, policy),
        _ => false,
    }
}

/// The service grant object's members (`service/src/admin_http/objects.rs`,
/// `ServiceGrantObject`; `service/migrations/0004_trust_binding_grant.sql`
/// l.383-501, the `service_grant`, `service_grant_binding` and
/// `service_grant_resource_server` tables, and the range of `valid_until`,
/// `0007_registry_shape.sql` l.94-97): its `id`, `tenant_id`,
/// `actor_principal_id` and `target_service_id` (or `null`) each non-empty
/// and at most [`MAX_ID_BYTES`] bytes (the actor and the target a stored
/// row's, by their foreign keys); its `name` the column's checks of an
/// egress destination ([`is_destination`]); its `mode` and
/// `activation_state` their columns' names; its `scopes` and
/// `default_scopes` scope tokens the domain `skyoauth_scope_list` takes;
/// its `resource_constraints` an object `jsonb` stores, or `null` where the
/// service cannot render the stored value (the list and the single read);
/// its `max_ttl` from 1 to 300; its `valid_until` whole microseconds in
/// the registry's range or `null`; its two lists their rows' IDs, read
/// `ORDER BY ... COLLATE "C"` under a primary key, so strictly increasing
/// byte-wise. The checks across its members are [`is_stored_grant`]'s.
const GRANT: [(&str, Kind); 16] = [
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("tenant_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("name", Kind::Destination),
    ("actor_principal_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("target_service_id", Kind::NonEmptyUpToOrNull(MAX_ID_BYTES)),
    ("mode", Kind::OneOf(&GRANT_MODES)),
    ("scopes", Kind::Scopes),
    ("default_scopes", Kind::ScopesOrNull),
    ("resource_constraints", Kind::JsonbObjectOrNull),
    ("max_ttl", Kind::Ttl),
    ("valid_until", Kind::TimeOrNull),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    (
        "activation_state",
        Kind::OneOf(&["not_required", "requires_reapproval"]),
    ),
    ("allowed_binding_ids", Kind::SortedIds),
    ("resource_server_ids", Kind::SortedIds),
    ("revision", Kind::Positive),
];

/// The stored names of a service grant's mode: the column's check
/// (`service/migrations/0004_trust_binding_grant.sql` l.404-405), the
/// service's `GrantMode`.
const GRANT_MODES: [&str; 3] = ["direct", "delegation", "impersonation"];

/// Whether the service grant of `members` (of [`GRANT`]'s shape) is one
/// the `service_grant` table stores (`0004_trust_binding_grant.sql`
/// l.433-449, and l.595-668 for its bindings): a target exactly when its
/// mode is not `direct` (`service_grant_target_mode_check`);
/// `requires_reapproval` exactly for `impersonation`
/// (`service_grant_activation_mode_check`), which is `disabled`
/// (`service_grant_impersonation_disabled_check`); `default_scopes` `null`,
/// or not empty and each one of `scopes` (`service_grant_default_scopes_check`,
/// `jsonb` containment); and at least one binding (the deferred
/// `service_grant_binding_keeps_one` check: no committed grant is without
/// one). A grant create's plan too, whose members of these names are the
/// grant's ([`super::grant_write`]).
pub(super) fn is_stored_grant(members: &[(String, Value)]) -> bool {
    let member = |name: &str| json::member_in(members, name);
    let mode = member("mode").and_then(Value::as_str);
    let impersonation = mode == Some("impersonation");
    let targeted = !matches!(member("target_service_id"), Some(Value::Null) | None);
    let reapproval =
        member("activation_state").and_then(Value::as_str) == Some("requires_reapproval");
    let disabled = member("status").and_then(Value::as_str) == Some("disabled");
    let defaults = match (member("default_scopes"), member("scopes")) {
        (Some(Value::Null), Some(_)) => true,
        (Some(Value::Array(defaults)), Some(Value::Array(scopes))) => {
            !defaults.is_empty() && defaults.iter().all(|scope| scopes.contains(scope))
        }
        _ => false,
    };
    let bound = matches!(member("allowed_binding_ids"), Some(Value::Array(ids)) if !ids.is_empty());
    mode.is_some()
        && targeted == (mode != Some("direct"))
        && reapproval == impersonation
        && (disabled || !impersonation)
        && defaults
        && bound
}

/// A service grant as a plan holds it (`service/src/operation/grant_plan.rs`,
/// `grant_object`): [`GRANT`]'s members and kinds, their names sorted
/// byte-wise as the plan's canonical text writes every object, but its
/// `resource_constraints` the stored object's JSON text (a string, not an
/// object; [`json_text`]).
const PLANNED_GRANT: [(&str, Kind); 16] = [
    (
        "activation_state",
        Kind::OneOf(&["not_required", "requires_reapproval"]),
    ),
    ("actor_principal_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("allowed_binding_ids", Kind::SortedIds),
    ("default_scopes", Kind::ScopesOrNull),
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("max_ttl", Kind::Ttl),
    ("mode", Kind::OneOf(&GRANT_MODES)),
    ("name", Kind::Destination),
    ("resource_constraints", Kind::Text),
    ("resource_server_ids", Kind::SortedIds),
    ("revision", Kind::Positive),
    ("scopes", Kind::Scopes),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("target_service_id", Kind::NonEmptyUpToOrNull(MAX_ID_BYTES)),
    ("tenant_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("valid_until", Kind::TimeOrNull),
];

/// Whether `value` is the service grant `id` of `tenant` as a plan holds
/// it ([`PLANNED_GRANT`]: every member, of its type), a row the table
/// stores ([`is_stored_grant`]), its `resource_constraints` the JSON text
/// of an object ([`json_text`]): a stored grant a grant delete's or list
/// addition's plan carries ([`super::grant_write`]).
pub(super) fn is_planned_grant(value: &Value, tenant: &str, id: &Value) -> bool {
    let tenant = Value::String(tenant.to_owned());
    let pinned = [(TENANT_ID, &tenant), ("id", id)];
    matches!(value, Value::Object(members)
        if fits(members, &PLANNED_GRANT, &pinned)
            && is_stored_grant(members)
            && json::member_in(members, "resource_constraints")
                .is_some_and(|text| is_planned_grant_member("resource_constraints", text)))
}

/// Whether `value` is the grant member `name` as a plan holds it, of its
/// [`PLANNED_GRANT`] kind, a `resource_constraints` the JSON text of an
/// object ([`json_text`]): a grant create's or update's new members and an
/// update's `prior` ([`super::grant_write`]). False for a name the grant
/// lacks.
pub(super) fn is_planned_grant_member(name: &str, value: &Value) -> bool {
    PLANNED_GRANT
        .iter()
        .find(|(member, _)| *member == name)
        .is_some_and(|(_, kind)| is(value, *kind))
        && (name != "resource_constraints"
            || value
                .as_str()
                .and_then(json_text)
                .is_some_and(|object| matches!(object, Value::Object(_))))
}

/// A resource server as a grant create's plan holds it
/// (`service/src/operation/grant_plan.rs`, `resource_server_object`):
/// [`RESOURCE_SERVER`]'s members and kinds, their names sorted byte-wise,
/// its `constraint_versions` the stored array's JSON text ([`json_text`]).
const PLANNED_RESOURCE_SERVER: [(&str, Kind); 8] = [
    ("allowed_profiles", Kind::Profiles),
    ("audience", Kind::Destination),
    ("constraint_versions", Kind::Text),
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("name", Kind::NonEmptyUpTo(usize::MAX)),
    ("revision", Kind::Positive),
    ("scopes", Kind::Scopes),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
];

/// Whether `value` is the resource server `id` as a grant create's plan
/// holds it ([`PLANNED_RESOURCE_SERVER`]: every member, of its type), its
/// `constraint_versions` the JSON text of an array ([`json_text`]).
pub(super) fn is_planned_resource_server(value: &Value, id: &Value) -> bool {
    matches!(value, Value::Object(members)
        if fits(members, &PLANNED_RESOURCE_SERVER, &[("id", id)]) && has_versions_text(members))
}

/// A tenant assignment as an audience addition's plan holds it
/// (`service/src/operation/grant_plan.rs`, `assignment_object`):
/// [`TENANT_ASSIGNMENT`]'s members and kinds, their names sorted byte-wise,
/// its `constraint_versions` the stored array's JSON text ([`json_text`]).
const PLANNED_ASSIGNMENT: [(&str, Kind); 8] = [
    ("allowed_profiles", Kind::Profiles),
    ("allowed_scopes", Kind::Scopes),
    ("constraint_versions", Kind::Text),
    ("id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("resource_server_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
    ("revision", Kind::Positive),
    ("status", Kind::OneOf(&["enabled", "disabled"])),
    ("tenant_id", Kind::NonEmptyUpTo(MAX_ID_BYTES)),
];

/// Whether `value` is the assignment of the resource server `server` to
/// `tenant` as an audience addition's plan holds it
/// ([`PLANNED_ASSIGNMENT`]: every member, of its type), its
/// `constraint_versions` the JSON text of an array ([`json_text`]), and
/// `enabled`: the service queues the addition of an enabled assignment's
/// resource server only (`check_added_server`,
/// `service/src/admin/workload.rs`).
pub(super) fn is_planned_assignment(value: &Value, tenant: &str, server: &Value) -> bool {
    let tenant = Value::String(tenant.to_owned());
    let enabled = Value::String("enabled".to_owned());
    let pinned = [
        (TENANT_ID, &tenant),
        ("resource_server_id", server),
        ("status", &enabled),
    ];
    matches!(value, Value::Object(members)
        if fits(members, &PLANNED_ASSIGNMENT, &pinned) && has_versions_text(members))
}

/// Whether the `constraint_versions` of `members` is the JSON text of an
/// array ([`json_text`]).
fn has_versions_text(members: &[(String, Value)]) -> bool {
    json::member_in(members, "constraint_versions")
        .and_then(Value::as_str)
        .and_then(json_text)
        .is_some_and(|versions| matches!(versions, Value::Array(_)))
}

/// The value the JSON text `text` holds, when a plan can hold it as the
/// service writes one (`serde_json`'s compact form of a value read from
/// `jsonb`): the service's compact JSON ([`json::parse`]: no whitespace,
/// its escapes only), every object's member names strictly increasing
/// byte-wise (`serde_json`'s map is sorted), and no NUL in a name or a
/// string ([`is_jsonb`]); else `None`. A number is taken in any form the
/// grammar allows: the client cannot rewrite one as the service does.
pub(super) fn json_text(text: &str) -> Option<Value> {
    fn sorted(value: &Value) -> bool {
        match value {
            Value::Array(elements) => elements.iter().all(sorted),
            Value::Object(members) => {
                members
                    .windows(2)
                    .all(|pair| pair[0].0.as_bytes() < pair[1].0.as_bytes())
                    && members.iter().all(|(_, value)| sorted(value))
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => true,
        }
    }
    json::parse(text.as_bytes()).filter(|value| sorted(value) && is_jsonb(value))
}

/// Whether `micros` is a time the registry stores, in microseconds from
/// the Unix epoch: from [`EARLIEST_MICROSECONDS`] to
/// [`LATEST_MICROSECONDS`]. A grant body's `valid_until` too
/// ([`super::body`]: the service refuses any other, 400).
pub(super) fn is_stored_micros(micros: i64) -> bool {
    (EARLIEST_MICROSECONDS..=LATEST_MICROSECONDS).contains(&micros)
}

/// Whether no two objects of `page` hold the same string in `member`, each
/// holding one: a grant's or a keyset's `name` (each table's
/// `UNIQUE (tenant_id, name)`, a page reading one snapshot of one tenant)
/// and an issuer key's `public_key_der` (unique across the table).
fn has_distinct(page: &Page, member: &str) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    page.objects.iter().all(|object| {
        json::member_in(object.members(), member)
            .and_then(Value::as_str)
            .is_some_and(|value| seen.insert(value))
    })
}

/// Whether `value` holds no NUL in a member name or a string, at any
/// depth: PostgreSQL's `jsonb` refuses `\u0000`, so no stored `jsonb`
/// value holds one, though JSON can escape it.
fn is_jsonb(value: &Value) -> bool {
    match value {
        Value::String(text) => !text.contains('\0'),
        Value::Array(elements) => elements.iter().all(is_jsonb),
        Value::Object(members) => members
            .iter()
            .all(|(name, value)| !name.contains('\0') && is_jsonb(value)),
        Value::Null | Value::Bool(_) | Value::Number(_) => true,
    }
}

/// The stored names of a checker key's algorithm: the column's check
/// `resource_server_checker_key_algorithm_check`
/// (`service/migrations/0003_resource_servers.sql` l.157-159).
pub(super) const KEY_ALGORITHMS: [&str; 2] = ["ed25519", "p256"];

/// The stored credential profile names: the domain
/// `skyoauth_profile_list` (`service/migrations/0003_resource_servers.sql`
/// l.35-39).
pub(super) const PROFILES: [&str; 3] = ["wif", "human_cli", "human_session"];

/// The stored role names: the service's `AdminRole`
/// (`service/src/persistence/registry/model.rs`), the column's check
/// (`service/migrations/0005_operator.sql` l.174-176); the names of
/// [`OperatorRole`], the one list (S9b PR 5c).
const ROLES: [&str; 5] = OperatorRole::NAMES;

/// The longest stored ID, in bytes, each non-empty too (`CHECK (id <> '')`):
/// an egress entry's (`service/migrations/0002_foundation.sql` l.311, and
/// `egress_allowlist_entry_id_octet_length_check`,
/// `service/migrations/0005_operator.sql` l.65-66), a keyset version's
/// (`trust_keyset_version_id_octet_length_check`,
/// `service/migrations/0004_trust_binding_grant.sql` l.96-98), an admin
/// credential's, an egress plan's `requester_credential_id`
/// (`admin_credential_id_octet_length_check`, `0005_operator.sql`
/// l.112-114), an operator's (`admin_identity_id_octet_length_check`,
/// l.102-104) and so a credential's and a binding's `admin_id`
/// (`admin_credential_admin_id_octet_length_check`, l.115-118;
/// `admin_role_binding_admin_id_octet_length_check`, l.170-173), a role
/// binding's (`admin_role_binding_id_octet_length_check`, l.167-169), an
/// operation's (`administrative_operation_id_octet_length_check`,
/// l.252-254) and a binding's `tenant_id` (`admin_role_binding_tenant_id_octet_length_check`,
/// l.177-180; a tenant's `CHECK (id <> '')`,
/// `service/migrations/0002_foundation.sql` l.72): `octet_length(id) <=
/// 255`.
pub(super) const MAX_ID_BYTES: usize = 255;

/// The prefix of every actor ID reserved for an offline recovery key: a copy
/// of the service's `RECOVERY_KEY_ACTOR_PREFIX`
/// (`service/src/persistence/registry/operator.rs`).
const RECOVERY_KEY_ACTOR_PREFIX: &str = "recovery_key:";

/// The longest `exact_destination`, in bytes: a copy of the service's
/// `MAX_DESTINATION_BYTES` (`service/src/admin/egress.rs`), the column's
/// bound (`service/migrations/0002_foundation.sql` l.323,
/// `octet_length(exact_destination) <= 2048`); an egress plan's bound too
/// (`super::egress_write`).
pub(super) const MAX_DESTINATION_BYTES: usize = 2048;

/// Whether `text` is an `exact_destination` the column can hold
/// (`service/migrations/0002_foundation.sql` l.321-323): not empty, at most
/// [`MAX_DESTINATION_BYTES`] bytes, and with no ASCII whitespace
/// (`[:space:]` under `COLLATE "C"`) and no control character
/// (`[:cntrl:]`, U+0000 to U+001F and U+007F to U+009F, which
/// [`char::is_control`] is). The URL rule beyond it is the service's.
pub(super) fn is_destination(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_DESTINATION_BYTES
        && !text
            .chars()
            .any(|character| character.is_ascii_whitespace() || character.is_control())
}

/// The earliest time the service takes for a keyset version, in
/// microseconds from the Unix epoch: a copy of the service's
/// `EARLIEST_MICROSECONDS` (`service/src/persistence/registry/model.rs`,
/// PostgreSQL's earliest `timestamptz`), which the client cannot import.
/// It is also the lower bound of every stored time, the policy's
/// `audit_sink_validated_at` included
/// (`service/migrations/0007_registry_shape.sql` l.69-72:
/// `>= timestamptz '4714-11-24 00:00:00+00 BC'`).
const EARLIEST_MICROSECONDS: i64 = -210_866_803_200_000_000;

/// The latest such time: a copy of the service's `LATEST_MICROSECONDS`
/// (the same file), `i64::MAX - 1`, the upper bound of the same checks
/// (`<= timestamptz '294247-01-10 04:00:54.775806+00'`).
const LATEST_MICROSECONDS: i64 = i64::MAX - 1;

/// The name of the operations page's array.
const OPERATIONS: &str = "operations";
/// The name of the trust sources page's array.
const SOURCES: &str = "sources";
/// The name of the keyset versions page's array.
const VERSIONS: &str = "versions";
/// The name of the egress allowlist page's array.
const EGRESS_ALLOWLIST: &str = "egress_allowlist";
/// The name of the operators page's array.
const OPERATORS: &str = "operators";
/// The name of an operator's credentials page's array.
const CREDENTIALS: &str = "credentials";
/// The name of the role bindings page's array.
const OPERATOR_ROLES: &str = "operator_roles";
/// The name of the resource servers page's array.
const RESOURCE_SERVERS: &str = "resource_servers";
/// The name of a resource server's tenant assignments page's array.
const TENANT_ASSIGNMENTS: &str = "tenant_assignments";
/// The name of a resource server's actions page's array.
const ACTIONS: &str = "actions";
/// The name of a resource server's checker identities page's array.
const CHECKER_IDENTITIES: &str = "checker_identities";
/// The name of the tenants page's array.
const TENANTS: &str = "tenants";
/// The name of a tenant's principals page's array.
const PRINCIPALS: &str = "principals";
/// The name of a tenant's service identities page's array.
const SERVICES: &str = "services";
/// The name of a tenant's principal bindings page's array.
const BINDINGS: &str = "bindings";
/// The name of a tenant's service grants page's array.
const GRANTS: &str = "grants";
/// The name of a tenant's trust keysets page's array.
const KEYSETS: &str = "keysets";
/// The name of the instance's issuer keys page's array.
const ISSUER_KEYS: &str = "issuer_keys";
/// The member that names a tenant assignment's, an action's or a checker's
/// resource server.
const RESOURCE_SERVER_ID: &str = "resource_server_id";
/// The member that names a credential's operator.
const ADMIN_ID: &str = "admin_id";
/// The name of a page's cursor.
const NEXT: &str = "next";
/// The member that names an object's tenant.
const TENANT_ID: &str = "tenant_id";
/// The member that names a keyset version's keyset.
const KEYSET_ID: &str = "keyset_id";
/// The member that names the instance security policy's instance.
const INSTANCE_ID: &str = "instance_id";

/// One object of a read, checked: its members in the service's order.
/// `Debug` prints the type's name only.
pub struct Object(Vec<(String, Value)>);

impl std::fmt::Debug for Object {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Object(..)")
    }
}

impl Object {
    /// The operation `operation` of the instance (no `tenant`) or of
    /// `tenant`, from the body of `GET .../operations/{operation}`.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that operation's object.
    pub fn operation(
        body: &[u8],
        tenant: Option<&PathValue>,
        operation: &PathValue,
    ) -> Result<Self, RemoteError> {
        let object = parse(body)
            .and_then(|value| checked(value, &OPERATION, &[(TENANT_ID, &tenant_of(tenant))]))
            .filter(|object| object.is(operation))
            .ok_or(SHAPE)?;
        Ok(object)
    }

    /// The trust source `source` of `tenant`, from the body of
    /// `GET /admin/v1/tenants/{tenant}/trust-sources/{source}`.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that source's object.
    pub fn trust_source(
        body: &[u8],
        tenant: &PathValue,
        source: &PathValue,
    ) -> Result<Self, RemoteError> {
        let object = parse(body)
            .and_then(|value| checked(value, &TRUST_SOURCE, &[(TENANT_ID, &text(tenant))]))
            .filter(|object| object.is(source))
            .ok_or(SHAPE)?;
        Ok(object)
    }

    /// The version `version` of the keyset `keyset` of `tenant`, from the
    /// body of `GET /admin/v1/tenants/{tenant}/keysets/{keyset}/versions/
    /// {version}`.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that version's object.
    pub fn keyset_version(
        body: &[u8],
        tenant: &PathValue,
        keyset: &PathValue,
        version: &PathValue,
    ) -> Result<Self, RemoteError> {
        let pinned = [(TENANT_ID, &text(tenant)), (KEYSET_ID, &text(keyset))];
        one(body, &KEYSET_VERSION, &pinned, version, in_window)
    }

    /// The instance security policy of the instance `instance` (the
    /// `--instance-id`, which the instance read compared with the service's
    /// own, the policy row's), from the body of
    /// `GET /admin/v1/instance-security-policy`.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that policy's object.
    pub fn policy(body: &[u8], instance: &InstanceId) -> Result<Self, RemoteError> {
        let object = parse(body)
            .and_then(|value| checked(value, &POLICY, &[(INSTANCE_ID, &instance_of(instance))]))
            .filter(|object| is_sink(object.members()))
            .ok_or(SHAPE)?;
        Ok(object)
    }

    /// The egress allowlist entry `entry`, from the body of
    /// `GET /admin/v1/egress-allowlist/{entry}`.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that entry's object.
    pub fn egress_entry(body: &[u8], entry: &PathValue) -> Result<Self, RemoteError> {
        one(body, &EGRESS_ENTRY, &[], entry, |_| true)
    }

    /// The operator `operator`, from the body of
    /// `GET /admin/v1/operators/{admin}`.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that operator's object.
    pub fn operator(body: &[u8], operator: &PathValue) -> Result<Self, RemoteError> {
        one(body, &OPERATOR, &[], operator, |_| true)
    }

    /// The credential `credential` of the operator `operator` (its
    /// `admin_id`), whole, from the body of
    /// `GET /admin/v1/operators/{admin}/credentials/{credential}`: revoked
    /// only if disabled (`is_revocation`).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that credential's object.
    pub fn credential(
        body: &[u8],
        operator: &PathValue,
        credential: &PathValue,
    ) -> Result<Self, RemoteError> {
        let pinned = [(ADMIN_ID, &text(operator))];
        one(body, &CREDENTIAL, &pinned, credential, is_revocation)
    }

    /// The role binding `binding`, from the body of
    /// `GET /admin/v1/operator-roles/{binding}`: its scope one its role
    /// takes (`is_scope`).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that binding's object.
    pub fn operator_role(body: &[u8], binding: &PathValue) -> Result<Self, RemoteError> {
        one(body, &ROLE_BINDING, &[], binding, is_scope)
    }

    /// The resource server `server`, from the body of
    /// `GET /admin/v1/resource-servers/{rs}`.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that resource server's object.
    pub fn resource_server(body: &[u8], server: &PathValue) -> Result<Self, RemoteError> {
        one(body, &RESOURCE_SERVER, &[], server, |_| true)
    }

    /// The tenant assignment `assignment` of the resource server `server`,
    /// from the body of
    /// `GET /admin/v1/resource-servers/{rs}/tenant-assignments/{assignment}`:
    /// its `resource_server_id` the one asked for.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that assignment's object.
    pub fn tenant_assignment(
        body: &[u8],
        server: &PathValue,
        assignment: &PathValue,
    ) -> Result<Self, RemoteError> {
        let pinned = [(RESOURCE_SERVER_ID, &text(server))];
        one(body, &TENANT_ASSIGNMENT, &pinned, assignment, |_| true)
    }

    /// The action `action` of the resource server `server`, from the body
    /// of `GET /admin/v1/resource-servers/{rs}/actions/{action}`: its
    /// `resource_server_id` the one asked for.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that action's object.
    pub fn action(
        body: &[u8],
        server: &PathValue,
        action: &PathValue,
    ) -> Result<Self, RemoteError> {
        let pinned = [(RESOURCE_SERVER_ID, &text(server))];
        one(body, &ACTION, &pinned, action, is_stored_action)
    }

    /// The checker identity `checker` of the resource server `server`, from
    /// the body of
    /// `GET /admin/v1/resource-servers/{rs}/checker-identities/{checker}`:
    /// its `resource_server_id` the one asked for.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that checker's object.
    pub fn checker(
        body: &[u8],
        server: &PathValue,
        checker: &PathValue,
    ) -> Result<Self, RemoteError> {
        let pinned = [(RESOURCE_SERVER_ID, &text(server))];
        one(body, &CHECKER, &pinned, checker, |_| true)
    }

    /// The tenant `tenant`, from the body of `GET /admin/v1/tenants/
    /// {tenant}`.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that tenant's object.
    pub fn tenant(body: &[u8], tenant: &PathValue) -> Result<Self, RemoteError> {
        one(body, &TENANT, &[], tenant, |_| true)
    }

    /// The principal `principal` of `tenant`, from the body of
    /// `GET /admin/v1/tenants/{tenant}/principals/{principal}`: its
    /// `tenant_id` the one asked for.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that principal's object.
    pub fn principal(
        body: &[u8],
        tenant: &PathValue,
        principal: &PathValue,
    ) -> Result<Self, RemoteError> {
        let pinned = [(TENANT_ID, &text(tenant))];
        one(body, &PRINCIPAL, &pinned, principal, |_| true)
    }

    /// The service identity `service` of `tenant`, from the body of
    /// `GET /admin/v1/tenants/{tenant}/services/{service}`: its `tenant_id`
    /// the one asked for.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that service identity's object.
    pub fn service(
        body: &[u8],
        tenant: &PathValue,
        service: &PathValue,
    ) -> Result<Self, RemoteError> {
        let pinned = [(TENANT_ID, &text(tenant))];
        one(body, &SERVICE, &pinned, service, |_| true)
    }

    /// The principal binding `binding` of `tenant`, from the body of
    /// `GET /admin/v1/tenants/{tenant}/bindings/{binding}`: its `tenant_id`
    /// the one asked for, holding every predicate its profile requires.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that binding's object.
    pub fn binding(
        body: &[u8],
        tenant: &PathValue,
        binding: &PathValue,
    ) -> Result<Self, RemoteError> {
        let pinned = [(TENANT_ID, &text(tenant))];
        one(body, &BINDING, &pinned, binding, is_bound)
    }

    /// The service grant `grant` of `tenant`, from the body of
    /// `GET /admin/v1/tenants/{tenant}/grants/{grant}`: its `tenant_id` the
    /// one asked for, a grant the table stores (`is_stored_grant`).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that grant's object.
    pub fn grant(body: &[u8], tenant: &PathValue, grant: &PathValue) -> Result<Self, RemoteError> {
        let pinned = [(TENANT_ID, &text(tenant))];
        one(body, &GRANT, &pinned, grant, is_stored_grant)
    }

    /// The trust keyset `keyset` of `tenant`, from the body of
    /// `GET /admin/v1/tenants/{tenant}/keysets/{keyset}`: its `tenant_id`
    /// the one asked for.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that keyset's object.
    pub fn keyset(
        body: &[u8],
        tenant: &PathValue,
        keyset: &PathValue,
    ) -> Result<Self, RemoteError> {
        let pinned = [(TENANT_ID, &text(tenant))];
        one(body, &KEYSET, &pinned, keyset, |_| true)
    }

    /// The issuer key `kid`, from the body of
    /// `GET /admin/v1/issuer-keys/{kid}`: one the table stores
    /// (`is_stored_issuer_key`).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not that issuer key's object.
    pub fn issuer_key(body: &[u8], kid: &PathValue) -> Result<Self, RemoteError> {
        one(body, &ISSUER_KEY, &[], kid, is_stored_issuer_key)
    }

    /// The object's members, in the service's order.
    #[must_use]
    pub fn members(&self) -> &[(String, Value)] {
        &self.0
    }

    /// The object of `members`, checked by the caller (a decision's
    /// answer, [`super::decide`]).
    pub(crate) const fn of_members(members: Vec<(String, Value)>) -> Self {
        Self(members)
    }

    /// Whether `value` is a trust source object of `tenant`, as a `get`
    /// reads one (an approve's `object`, [`super::decide`]); no trust
    /// source is the instance's (`tenant` `None`). Checked borrowed, as
    /// [`checked`] checks a read's object.
    pub(crate) fn is_trust_source(value: &Value, tenant: Option<&PathValue>) -> bool {
        is_of(value, &TRUST_SOURCE, tenant)
    }

    /// Whether `value` is a keyset version object of `tenant`, as a `get`
    /// reads one (an approve's `object`, [`super::decide`]); no keyset
    /// version is the instance's (`tenant` `None`). Its keyset is not
    /// compared: the approve names none.
    pub(crate) fn is_keyset_version(value: &Value, tenant: Option<&PathValue>) -> bool {
        is_of(value, &KEYSET_VERSION, tenant)
            && matches!(value, Value::Object(members) if in_window(members))
    }

    /// Whether `value` is a version of the keyset `keyset` of `tenant`, as
    /// a `get` reads one, in its window (`in_window`; a keyset version
    /// write's applied `object`, [`super::keyset_write`]); checked
    /// borrowed.
    pub(crate) fn is_keyset_version_in(
        value: &Value,
        tenant: &PathValue,
        keyset: &PathValue,
    ) -> bool {
        let pinned = [(TENANT_ID, &text(tenant)), (KEYSET_ID, &text(keyset))];
        matches!(value, Value::Object(members)
            if fits(members, &KEYSET_VERSION, &pinned) && in_window(members))
    }

    /// Whether `value` is an operation object of the instance (no
    /// `tenant`) or of `tenant`, as a `get` reads one (a write's pending
    /// `operation`, [`super::source_write`]); checked borrowed.
    pub(crate) fn is_operation(value: &Value, tenant: Option<&PathValue>) -> bool {
        is_of(value, &OPERATION, tenant)
    }

    /// Whether `value` is an instance security policy object, of the
    /// instance `instance` when given (a policy write's applied `object`,
    /// [`super::policy_write`]; an approve's, [`super::decide`], of the
    /// `--instance-id` in a decision sent, of none in an answer checked
    /// alone); checked borrowed, as [`Object::policy`] checks a
    /// read's ([`is_sink`] too).
    pub(crate) fn is_policy(value: &Value, instance: Option<&InstanceId>) -> bool {
        let pinned = instance.map(instance_of);
        let pinned = pinned.as_ref().map(|id| (INSTANCE_ID, id));
        matches!(value, Value::Object(members)
            if fits(members, &POLICY, pinned.as_slice()) && is_sink(members))
    }

    /// Whether `value` is an egress allowlist entry object, as a `get`
    /// reads one (an egress write's applied `object`,
    /// [`super::egress_write`], and an approve's, [`super::decide`]);
    /// checked borrowed.
    pub(crate) fn is_egress_entry(value: &Value) -> bool {
        matches!(value, Value::Object(members) if fits(members, &EGRESS_ENTRY, &[]))
    }

    /// Whether `value` is a role binding object, as a `get` reads one, its
    /// scope one its role takes (a role binding write's applied `object`,
    /// [`super::role_write`], and an approve's, [`super::decide`]); checked
    /// borrowed.
    pub(crate) fn is_role_binding(value: &Value) -> bool {
        matches!(value, Value::Object(members)
            if fits(members, &ROLE_BINDING, &[]) && is_scope(members))
    }

    /// Whether `value` is an operator object, as a `get` reads one (an
    /// operator disable's applied `object`, [`super::operator_write`]);
    /// checked borrowed.
    pub(crate) fn is_operator(value: &Value) -> bool {
        matches!(value, Value::Object(members) if fits(members, &OPERATOR, &[]))
    }

    /// Whether `value` is a credential object, whole, as a `get` reads one,
    /// revoked only if disabled (a credential revocation's applied
    /// `object`, [`super::operator_write`]); checked borrowed.
    pub(crate) fn is_credential(value: &Value) -> bool {
        matches!(value, Value::Object(members)
            if fits(members, &CREDENTIAL, &[]) && is_revocation(members))
    }

    /// Whether `value` is a resource server object, as a `get` reads one (a
    /// resource server write's applied `object`,
    /// [`super::resource_server_write`]); checked borrowed.
    pub(crate) fn is_resource_server(value: &Value) -> bool {
        matches!(value, Value::Object(members) if fits(members, &RESOURCE_SERVER, &[]))
    }

    /// Whether `value` is a tenant assignment object of the resource server
    /// `server`, as a `get` reads one (a tenant assignment write's applied
    /// `object`, [`super::assignment_write`]); checked borrowed.
    pub(crate) fn is_tenant_assignment(value: &Value, server: &PathValue) -> bool {
        let pinned = [(RESOURCE_SERVER_ID, &text(server))];
        matches!(value, Value::Object(members) if fits(members, &TENANT_ASSIGNMENT, &pinned))
    }

    /// Whether `value` is an action object of the resource server `server`,
    /// as a `get` reads one (an action write's applied `object`,
    /// [`super::action_write`]); checked borrowed.
    pub(crate) fn is_action(value: &Value, server: &PathValue) -> bool {
        let pinned = [(RESOURCE_SERVER_ID, &text(server))];
        matches!(value, Value::Object(members)
            if fits(members, &ACTION, &pinned) && is_stored_action(members))
    }

    /// Whether `value` is a checker identity object of the resource server
    /// `server`, as a `get` reads one (a checker write's applied `object`,
    /// [`super::checker_write`]); checked borrowed.
    pub(crate) fn is_checker(value: &Value, server: &PathValue) -> bool {
        let pinned = [(RESOURCE_SERVER_ID, &text(server))];
        matches!(value, Value::Object(members) if fits(members, &CHECKER, &pinned))
    }

    /// Whether `value` is a tenant object, as a `get` reads one (a tenant
    /// write's applied `object`, [`super::tenant_write`]); checked borrowed.
    pub(crate) fn is_tenant(value: &Value) -> bool {
        matches!(value, Value::Object(members) if fits(members, &TENANT, &[]))
    }

    /// Whether `value` is a principal object of `tenant`, as a `get` reads
    /// one (a principal write's applied `object`,
    /// [`super::principal_write`]); checked borrowed.
    pub(crate) fn is_principal(value: &Value, tenant: &PathValue) -> bool {
        let pinned = [(TENANT_ID, &text(tenant))];
        matches!(value, Value::Object(members) if fits(members, &PRINCIPAL, &pinned))
    }

    /// Whether `value` is a service identity object of `tenant`, as a `get`
    /// reads one (a service write's applied `object`,
    /// [`super::service_write`]); checked borrowed.
    pub(crate) fn is_service(value: &Value, tenant: &PathValue) -> bool {
        let pinned = [(TENANT_ID, &text(tenant))];
        matches!(value, Value::Object(members) if fits(members, &SERVICE, &pinned))
    }

    /// Whether `value` is a principal binding object of `tenant`, as a `get`
    /// reads one, holding every predicate its profile requires (a binding
    /// write's applied `object`, [`super::binding_write`]; an approve's,
    /// [`super::decide`], of the `--tenant` when given); checked borrowed.
    pub(crate) fn is_binding(value: &Value, tenant: Option<&PathValue>) -> bool {
        let pinned = tenant.map(text);
        let pinned = pinned.as_ref().map(|tenant| (TENANT_ID, tenant));
        matches!(value, Value::Object(members)
            if fits(members, &BINDING, pinned.as_slice()) && is_bound(members))
    }

    /// Whether `value` is a service grant object of `tenant`, as a `get`
    /// reads one, a row the table stores ([`is_stored_grant`]): a grant
    /// write's applied `object` ([`super::grant_write`]), an approve's
    /// ([`super::decide`]); checked borrowed.
    pub(crate) fn is_grant(value: &Value, tenant: &PathValue) -> bool {
        let pinned = [(TENANT_ID, &text(tenant))];
        matches!(value, Value::Object(members)
            if fits(members, &GRANT, &pinned) && is_stored_grant(members))
    }

    /// Whether `value` is a trust keyset object of `tenant`, as a `get`
    /// reads one (a keyset write's applied `object`,
    /// [`super::keyset_parent_write`]; an approve's, [`super::decide`]);
    /// checked borrowed.
    pub(crate) fn is_keyset(value: &Value, tenant: &PathValue) -> bool {
        let pinned = [(TENANT_ID, &text(tenant))];
        matches!(value, Value::Object(members) if fits(members, &KEYSET, &pinned))
    }

    /// Whether `value` is an issuer key object, as a `get` reads one (an
    /// issuer key write's applied `object`, [`super::issuer_key_write`]);
    /// checked borrowed.
    pub(crate) fn is_issuer_key(value: &Value) -> bool {
        matches!(value, Value::Object(members)
            if fits(members, &ISSUER_KEY, &[]) && is_stored_issuer_key(members))
    }

    /// The object's `id`, its first member.
    fn id(&self) -> Option<&str> {
        self.0.first().and_then(|(_, value)| value.as_str())
    }

    /// Whether the object's `id` is `id`.
    fn is(&self, id: &PathValue) -> bool {
        self.id() == Some(id.as_str())
    }
}

/// One page of a list, checked: its objects and its cursor. `Debug` prints
/// the type's name only.
pub struct Page {
    name: &'static str,
    objects: Vec<Object>,
    next: Option<PathValue>,
}

impl std::fmt::Debug for Page {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Page(..)")
    }
}

impl Page {
    /// A page of the operations of the instance (no `tenant`) or of
    /// `tenant`, from the body of `GET .../operations`.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn operations(body: &[u8], tenant: Option<&PathValue>) -> Result<Self, RemoteError> {
        page(
            body,
            OPERATIONS,
            &OPERATION,
            &[(TENANT_ID, &tenant_of(tenant))],
        )
    }

    /// A page of the trust sources of `tenant`, from the body of
    /// `GET /admin/v1/tenants/{tenant}/trust-sources`.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn trust_sources(body: &[u8], tenant: &PathValue) -> Result<Self, RemoteError> {
        page(body, SOURCES, &TRUST_SOURCE, &[(TENANT_ID, &text(tenant))])
    }

    /// A page of the versions of the keyset `keyset` of `tenant` after the
    /// cursor `after` (`--after`), from the body of
    /// `GET /admin/v1/tenants/{tenant}/keysets/{keyset}/versions`: each
    /// element of that tenant and keyset, in its window (`in_window`);
    /// their IDs strictly increasing byte-wise and each above `after` (the
    /// service lists `id > after` by ID, byte-wise), so that a page cannot
    /// repeat the cursor and paging always advances; and `next`, when set,
    /// the last element's ID (the service sets it to that ID exactly when
    /// a version follows, so a `next` on an empty page, or another ID, is
    /// not the service's).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn keyset_versions(
        body: &[u8],
        tenant: &PathValue,
        keyset: &PathValue,
        after: Option<&PathValue>,
    ) -> Result<Self, RemoteError> {
        let pinned = [(TENANT_ID, &text(tenant)), (KEYSET_ID, &text(keyset))];
        advancing(body, VERSIONS, &KEYSET_VERSION, &pinned, after, in_window)
    }

    /// A page of the instance's egress allowlist entries after the cursor
    /// `after` (`--after`), from the body of `GET /admin/v1/egress-allowlist`:
    /// each element of the entry's shape, their IDs strictly increasing
    /// byte-wise and each above `after` (the service lists `id > after` by
    /// ID, byte-wise), and `next`, when set, the last element's ID (the
    /// service sets it to that ID when the page is full, so a `next` on an
    /// empty page, or another ID, is not the service's).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn egress_allowlist(body: &[u8], after: Option<&PathValue>) -> Result<Self, RemoteError> {
        advancing(body, EGRESS_ALLOWLIST, &EGRESS_ENTRY, &[], after, |_| true)
    }

    /// A page of the tenant view of the instance's egress allowlist after
    /// the cursor `after`, from the body of
    /// `GET /admin/v1/tenants/{tenant}/egress-allowlist`: each element of
    /// the view's shape (an entry without its `revision`; it names no
    /// tenant, so nothing in it is pinned to `--tenant`), with the instance
    /// page's rule (`advances`; the service sets `next` when the page is
    /// full).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn tenant_egress_allowlist(
        body: &[u8],
        after: Option<&PathValue>,
    ) -> Result<Self, RemoteError> {
        advancing(body, EGRESS_ALLOWLIST, &EGRESS_VIEW, &[], after, |_| true)
    }

    /// A page of the instance's operators after the cursor `after`, from
    /// the body of `GET /admin/v1/operators`, with an egress allowlist
    /// page's rule (`advances`; the service sets `next` when the page is
    /// full).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn operators(body: &[u8], after: Option<&PathValue>) -> Result<Self, RemoteError> {
        advancing(body, OPERATORS, &OPERATOR, &[], after, |_| true)
    }

    /// A page of the credentials of the operator `operator` after the
    /// cursor `after`, as summaries, from the body of
    /// `GET /admin/v1/operators/{admin}/credentials`: each of that
    /// operator (its `admin_id`), revoked only if disabled
    /// (`is_revocation`), with an egress allowlist page's rule.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn credentials(
        body: &[u8],
        operator: &PathValue,
        after: Option<&PathValue>,
    ) -> Result<Self, RemoteError> {
        let pinned = [(ADMIN_ID, &text(operator))];
        let shape = &CREDENTIAL_SUMMARY;
        advancing(body, CREDENTIALS, shape, &pinned, after, is_revocation)
    }

    /// A page of the role bindings after the cursor `after`, from the body
    /// of `GET /admin/v1/operator-roles`: each of a scope its role takes
    /// (`is_scope`), with an egress allowlist page's rule.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn operator_roles(body: &[u8], after: Option<&PathValue>) -> Result<Self, RemoteError> {
        advancing(body, OPERATOR_ROLES, &ROLE_BINDING, &[], after, is_scope)
    }

    /// A page of the resource servers after the cursor `after`, from the
    /// body of `GET /admin/v1/resource-servers`, with a keyset versions
    /// page's rule (`advances`: the service lists `id > after` by ID,
    /// byte-wise, and sets `next` to the last ID exactly when a resource
    /// server follows it, whatever cut the page, so never on an empty page).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn resource_servers(body: &[u8], after: Option<&PathValue>) -> Result<Self, RemoteError> {
        advancing(body, RESOURCE_SERVERS, &RESOURCE_SERVER, &[], after, |_| {
            true
        })
    }

    /// A page of the tenant assignments of the resource server `server`
    /// after the cursor `after`, from the body of
    /// `GET /admin/v1/resource-servers/{rs}/tenant-assignments`: each of
    /// that resource server (its `resource_server_id`), with a resource
    /// servers page's rule (`advances`; the service lists the server's
    /// assignments `id > after` by ID, byte-wise, and sets `next` to the
    /// last ID exactly when one of them follows it).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn tenant_assignments(
        body: &[u8],
        server: &PathValue,
        after: Option<&PathValue>,
    ) -> Result<Self, RemoteError> {
        let pinned = [(RESOURCE_SERVER_ID, &text(server))];
        let shape = &TENANT_ASSIGNMENT;
        advancing(body, TENANT_ASSIGNMENTS, shape, &pinned, after, |_| true)
    }

    /// A page of the actions of the resource server `server` after the
    /// cursor `after`, from the body of
    /// `GET /admin/v1/resource-servers/{rs}/actions`: each of that resource
    /// server (its `resource_server_id`), with a tenant assignments page's
    /// rule (`advances`; the service lists the server's actions
    /// `id > after` by ID, byte-wise, and sets `next` to the last ID exactly
    /// when one of them follows it).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn actions(
        body: &[u8],
        server: &PathValue,
        after: Option<&PathValue>,
    ) -> Result<Self, RemoteError> {
        let pinned = [(RESOURCE_SERVER_ID, &text(server))];
        advancing(body, ACTIONS, &ACTION, &pinned, after, is_stored_action)
    }

    /// A page of the checker identities of the resource server `server`
    /// after the cursor `after`, from the body of
    /// `GET /admin/v1/resource-servers/{rs}/checker-identities`: each of
    /// that resource server (its `resource_server_id`), with an actions
    /// page's rule (`advances`; the service lists the server's checkers
    /// `id > after` by ID, byte-wise, and sets `next` to the last ID exactly
    /// when one of them follows it).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn checkers(
        body: &[u8],
        server: &PathValue,
        after: Option<&PathValue>,
    ) -> Result<Self, RemoteError> {
        let pinned = [(RESOURCE_SERVER_ID, &text(server))];
        advancing(body, CHECKER_IDENTITIES, &CHECKER, &pinned, after, |_| true)
    }

    /// A page of the instance's tenants after the cursor `after`, from the
    /// body of `GET /admin/v1/tenants`, with a resource servers page's rule
    /// (`advances`: the service lists `id > after` by ID, byte-wise,
    /// enabled and disabled alike, and sets `next` to the last ID exactly
    /// when a tenant follows it, whatever cut the page).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn tenants(body: &[u8], after: Option<&PathValue>) -> Result<Self, RemoteError> {
        advancing(body, TENANTS, &TENANT, &[], after, |_| true)
    }

    /// A page of the workload and service principals of `tenant` after the
    /// cursor `after`, from the body of
    /// `GET /admin/v1/tenants/{tenant}/principals`: each of that tenant (its
    /// `tenant_id`), with a tenants page's rule (`advances`: the service
    /// lists the tenant's principals `id > after` by ID, byte-wise, enabled
    /// and disabled alike, never a human one, and sets `next` to the last ID
    /// exactly when one follows it, whatever cut the page).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn principals(
        body: &[u8],
        tenant: &PathValue,
        after: Option<&PathValue>,
    ) -> Result<Self, RemoteError> {
        let pinned = [(TENANT_ID, &text(tenant))];
        advancing(body, PRINCIPALS, &PRINCIPAL, &pinned, after, |_| true)
    }

    /// A page of the service identities of `tenant` after the cursor
    /// `after`, from the body of `GET /admin/v1/tenants/{tenant}/services`:
    /// each of that tenant (its `tenant_id`), with a principals page's rule
    /// (`advances`: the service lists the tenant's identities `id > after`
    /// by ID, byte-wise, enabled and disabled alike, and sets `next` to the
    /// last ID exactly when one follows it, whatever cut the page).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn services(
        body: &[u8],
        tenant: &PathValue,
        after: Option<&PathValue>,
    ) -> Result<Self, RemoteError> {
        let pinned = [(TENANT_ID, &text(tenant))];
        advancing(body, SERVICES, &SERVICE, &pinned, after, |_| true)
    }

    /// A page of the principal bindings of `tenant` after the cursor
    /// `after`, from the body of `GET /admin/v1/tenants/{tenant}/bindings`:
    /// each of that tenant (its `tenant_id`) and holding every predicate its
    /// profile requires, with a principals page's rule (`advances`: the
    /// service lists the tenant's bindings `id > after` by ID, byte-wise,
    /// enabled and disabled alike, and sets `next` to the last ID exactly
    /// when one follows it, whatever cut the page).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn bindings(
        body: &[u8],
        tenant: &PathValue,
        after: Option<&PathValue>,
    ) -> Result<Self, RemoteError> {
        let pinned = [(TENANT_ID, &text(tenant))];
        advancing(body, BINDINGS, &BINDING, &pinned, after, is_bound)
    }

    /// A page of the service grants of `tenant` after the cursor `after`,
    /// from the body of `GET /admin/v1/tenants/{tenant}/grants`: each of
    /// that tenant (its `tenant_id`) and one the table stores
    /// (`is_stored_grant`), no two with the same name (the table's
    /// `UNIQUE (tenant_id, name)`), with a principals page's rule
    /// (`advances`: the service lists the tenant's grants `id > after` by
    /// ID, byte-wise, enabled and disabled alike, and sets `next` to the
    /// last ID exactly when one follows it, whatever cut the page).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn grants(
        body: &[u8],
        tenant: &PathValue,
        after: Option<&PathValue>,
    ) -> Result<Self, RemoteError> {
        let pinned = [(TENANT_ID, &text(tenant))];
        let page = advancing(body, GRANTS, &GRANT, &pinned, after, is_stored_grant)?;
        if has_distinct(&page, "name") {
            Ok(page)
        } else {
            Err(SHAPE)
        }
    }

    /// A page of the trust keysets of `tenant` after the cursor `after`,
    /// from the body of `GET /admin/v1/tenants/{tenant}/keysets`: each of
    /// that tenant (its `tenant_id`), no two with the same name (the
    /// table's `UNIQUE (tenant_id, name)`), with a principals page's rule
    /// (`advances`: the service lists the tenant's keysets `id > after` by
    /// ID, byte-wise, enabled and disabled alike, and sets `next` to the
    /// last ID exactly when one follows it, whatever cut the page).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn keysets(
        body: &[u8],
        tenant: &PathValue,
        after: Option<&PathValue>,
    ) -> Result<Self, RemoteError> {
        let pinned = [(TENANT_ID, &text(tenant))];
        let page = advancing(body, KEYSETS, &KEYSET, &pinned, after, |_| true)?;
        if has_distinct(&page, "name") {
            Ok(page)
        } else {
            Err(SHAPE)
        }
    }

    /// A page of the instance's issuer keys, from the body of
    /// `GET /admin/v1/issuer-keys`, each one the table stores
    /// (`is_stored_issuer_key`), with a resource servers page's rule
    /// (`advances`: the service lists `kid > after` by `kid`, byte-wise,
    /// retired and disabled keys alike, and sets `next` to the last `kid`
    /// exactly when a key follows it), no two keys with the same
    /// `public_key_der` and at most one of them active (the table's two
    /// unique indexes, `service/migrations/0019_issuer_key_rules.sql`).
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn issuer_keys(body: &[u8], after: Option<&PathValue>) -> Result<Self, RemoteError> {
        let page = advancing(
            body,
            ISSUER_KEYS,
            &ISSUER_KEY,
            &[],
            after,
            is_stored_issuer_key,
        )?;
        let active = page.objects.iter().filter(|object| {
            json::member_in(object.members(), "signing_state").and_then(Value::as_str)
                == Some("active")
        });
        if has_distinct(&page, "public_key_der") && active.count() <= 1 {
            Ok(page)
        } else {
            Err(SHAPE)
        }
    }

    /// The name of the page's array: `operations`, `sources`, `versions`,
    /// `egress_allowlist`, `operators`, `credentials`, `operator_roles`,
    /// `resource_servers`, `tenant_assignments`, `actions`,
    /// `checker_identities`, `tenants`, `principals`, `services`,
    /// `bindings`, `grants`, `keysets` or `issuer_keys`.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The page's objects, in the service's order.
    #[must_use]
    pub fn objects(&self) -> &[Object] {
        &self.objects
    }

    /// The cursor of the next page, `None` for the last.
    #[must_use]
    pub const fn next(&self) -> Option<&PathValue> {
        self.next.as_ref()
    }
}

/// A body that is not of its route's shape.
const SHAPE: RemoteError = RemoteError::RequestFailed(ReadFailure::Shape);

fn parse(body: &[u8]) -> Option<Value> {
    json::parse(body)
}

/// The `tenant_id` of an operation on the routes of `tenant`: `null` on
/// the instance routes.
fn tenant_of(tenant: Option<&PathValue>) -> Value {
    tenant.map_or(Value::Null, text)
}

/// A path value as a JSON string.
fn text(value: &PathValue) -> Value {
    Value::String(value.as_str().into())
}

/// An instance ID as a JSON string.
fn instance_of(instance: &InstanceId) -> Value {
    Value::String(instance.as_str().into())
}

/// Whether the keyset version of `members` (of [`KEYSET_VERSION`]'s shape)
/// has a window the service takes ([`is_window`]).
fn in_window(members: &[(String, Value)]) -> bool {
    let member = |name: &str| json::member_in(members, name);
    match (member("effective_at"), member("expires_at")) {
        (Some(effective), Some(expires)) => is_window(effective, expires),
        _ => false,
    }
}

/// Whether `effective` and `expires` are a window the service takes
/// (`window` and `time` in `service/src/admin_http/keysets.rs`): each an
/// integer from [`EARLIEST_MICROSECONDS`] to [`LATEST_MICROSECONDS`],
/// `expires` `null` (no expiry) or after `effective`. A version read's
/// window, and a create's body's (`body::keyset_body`: the service refuses
/// any other, 400).
pub(super) fn is_window(effective: &Value, expires: &Value) -> bool {
    match expires {
        Value::Null => time(effective).is_some(),
        _ => matches!((time(effective), time(expires)), (Some(start), Some(end)) if end > start),
    }
}

/// `value` as a stored time: an integer from [`EARLIEST_MICROSECONDS`] to
/// [`LATEST_MICROSECONDS`].
fn time(value: &Value) -> Option<i64> {
    match value {
        Value::Number(text) => text
            .parse::<i64>()
            .ok()
            .filter(|at| (EARLIEST_MICROSECONDS..=LATEST_MICROSECONDS).contains(at)),
        _ => None,
    }
}

/// Whether `page` advances past the cursor `after`: its elements' IDs
/// strictly increasing byte-wise, the first above `after` when given, and
/// its `next`, when set, its last element's ID. The rule of every page but
/// an operations or a sources page ([`advancing`]).
fn advances(page: &Page, after: Option<&PathValue>) -> bool {
    let mut previous = after.map(PathValue::as_str);
    for object in &page.objects {
        let id = object.id();
        if id.is_none() || id <= previous {
            return false;
        }
        previous = id;
    }
    let last = page.objects.last().and_then(Object::id);
    page.next
        .as_ref()
        .is_none_or(|next| Some(next.as_str()) == last)
}

/// Whether the policy of `members` (of [`POLICY`]'s shape) has an audit
/// sink the store can hold: none, configured (`audit_sink_config_digest`)
/// and not validated, or configured and validated at a stored time
/// ([`time`]; `service/migrations/0007_registry_shape.sql` l.69-72). A
/// validation time without a digest is not: "only a configured sink can
/// have been validated" (`service/migrations/0002_foundation.sql`
/// l.169-170). One check for the read ([`Object::policy`]) and for a
/// write's or an approve's object ([`Object::is_policy`]).
fn is_sink(members: &[(String, Value)]) -> bool {
    let member = |name: &str| json::member_in(members, name);
    match member("audit_sink_validated_at") {
        Some(Value::Null) => true,
        Some(at) => {
            matches!(member("audit_sink_config_digest"), Some(Value::String(_)))
                && time(at).is_some()
        }
        None => false,
    }
}

/// Whether the credential of `members` (of [`CREDENTIAL`]'s or
/// [`CREDENTIAL_SUMMARY`]'s shape) is revoked only if disabled: the
/// store's `admin_credential_revoked_disabled_check`
/// (`service/migrations/0005_operator.sql` l.154-155, `revoked_at IS NULL
/// OR status = 'disabled'`). A disabled credential with no revocation time
/// passes, as the column takes it, though the service's writes set both.
fn is_revocation(members: &[(String, Value)]) -> bool {
    let member = |name: &str| json::member_in(members, name);
    member("revoked_at") == Some(&Value::Null)
        || member("status").and_then(Value::as_str) == Some("disabled")
}

/// Whether the role binding of `members` (of [`ROLE_BINDING`]'s shape) has
/// a scope its role takes: the store's `admin_role_binding_scope_check`
/// (`service/migrations/0005_operator.sql` l.183-184, `role = 'auditor' OR
/// (tenant_id IS NULL) = (role = 'security_admin')`): `security_admin`
/// the instance's only, `trust_admin`, `client_admin` and `provider_admin`
/// a tenant's only, `auditor` either. A role binding plan's too
/// ([`super::role_write`]).
pub(super) fn is_scope(members: &[(String, Value)]) -> bool {
    let role = json::member_in(members, "role").and_then(Value::as_str);
    let instance = json::member_in(members, TENANT_ID) == Some(&Value::Null);
    role == Some("auditor") || instance == (role == Some("security_admin"))
}

/// Whether `text` is a credential's public identity as the service derives
/// one (`canonical_public_identity`, `service/src/identity.rs`):
/// [`PUBLIC_IDENTITY_PREFIX`] and the 64 lowercase hexadecimal digits of a
/// SHA-256 digest. The column takes any string of 1 to 2048 bytes
/// (`service/migrations/0005_operator.sql` l.127-129), but no production
/// write of the service stores another: only its test sources do, the
/// `test-support` bootstrap input, the `test-support`
/// `create_admin_credential` (`service/src/persistence/registry/
/// test_support.rs`, an identity string as given) and the test-only
/// recovery `IssueChallenge` (`service/src/persistence/registry/
/// recovery.rs`, whose plan's identity a restore enrolls as given).
fn is_public_identity(text: &str) -> bool {
    text.strip_prefix(PUBLIC_IDENTITY_PREFIX)
        .is_some_and(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// Whether `value` is an object of `shape` whose `tenant_id` is `tenant`'s
/// ([`tenant_of`]); checked borrowed, nothing copied.
fn is_of(value: &Value, shape: &[(&str, Kind)], tenant: Option<&PathValue>) -> bool {
    matches!(value, Value::Object(members) if fits(members, shape, &[(TENANT_ID, &tenant_of(tenant))]))
}

/// The members of a checked object, for a rule beyond their kinds.
type Rule = fn(&[(String, Value)]) -> bool;

/// The object `id` of `shape` in `body`, its members named in `pinned` of
/// their values there, `rule` holding of it: a `get`'s object.
fn one(
    body: &[u8],
    shape: &[(&str, Kind)],
    pinned: &[(&str, &Value)],
    id: &PathValue,
    rule: Rule,
) -> Result<Object, RemoteError> {
    parse(body)
        .and_then(|value| checked(value, shape, pinned))
        .filter(|object| object.is(id) && rule(object.members()))
        .ok_or(SHAPE)
}

/// The page named `name` of `body` ([`page`]) after the cursor `after`,
/// `rule` holding of each element, that [`advances`].
fn advancing(
    body: &[u8],
    name: &'static str,
    shape: &[(&str, Kind)],
    pinned: &[(&str, &Value)],
    after: Option<&PathValue>,
    rule: Rule,
) -> Result<Page, RemoteError> {
    let page = page(body, name, shape, pinned)?;
    let ruled = page.objects.iter().all(|object| rule(object.members()));
    if ruled && advances(&page, after) {
        Ok(page)
    } else {
        Err(SHAPE)
    }
}

/// The page named `name` of `body`, its elements objects of `shape` whose
/// members named in `pinned` have their values there.
fn page(
    body: &[u8],
    name: &'static str,
    shape: &[(&str, Kind)],
    pinned: &[(&str, &Value)],
) -> Result<Page, RemoteError> {
    let Some(Value::Object(members)) = parse(body) else {
        return Err(SHAPE);
    };
    let [(array, Value::Array(elements)), (cursor, next)] =
        <[_; 2]>::try_from(members).map_err(|_| SHAPE)?
    else {
        return Err(SHAPE);
    };
    if array != name || cursor != NEXT {
        return Err(SHAPE);
    }
    let next = match next {
        Value::Null => None,
        // A `next` that starts with `--` is refused for now (exit 6), though
        // `--after=--x` could send it back (only `--after --x` is a usage
        // error). Lead ruling 2026-12-18: the refusal stays in this PR and
        // is lifted in a follow-up, which accepts such a `next` and prints
        // the next line in the `--after=<cursor>` form. Generated operation
        // and source IDs are `oper_`/`tsrc_` base32, so current paging does
        // not meet such a cursor; the lift is opaque-cursor future-proofing
        // (low priority).
        Value::String(next) if !next.starts_with("--") => {
            Some(PathValue::parse(&next).map_err(|_| SHAPE)?)
        }
        _ => return Err(SHAPE),
    };
    let objects = elements
        .into_iter()
        .map(|element| checked(element, shape, pinned).ok_or(SHAPE))
        .collect::<Result<_, _>>()?;
    Ok(Page {
        name,
        objects,
        next,
    })
}

/// `value` as an object of exactly the members of `shape`, in its order,
/// each of its kind, and each member named in `pinned` of its value there
/// (its `tenant_id`, a keyset version's `keyset_id`).
fn checked(value: Value, shape: &[(&str, Kind)], pinned: &[(&str, &Value)]) -> Option<Object> {
    let Value::Object(members) = value else {
        return None;
    };
    fits(&members, shape, pinned).then_some(Object(members))
}

/// Whether `members` are exactly those of `shape`, in its order, each of
/// its kind, each member named in `pinned` of its value there; borrowed,
/// nothing copied.
fn fits(members: &[(String, Value)], shape: &[(&str, Kind)], pinned: &[(&str, &Value)]) -> bool {
    members.len() == shape.len()
        && members
            .iter()
            .zip(shape)
            .all(|((name, value), (expected, kind))| name == expected && is(value, *kind))
        && pinned.iter().all(|(pin, expected)| {
            members
                .iter()
                .any(|(name, value)| name == pin && value == *expected)
        })
}

/// Whether `text` is an ID a column of `text` can hold: 1 to `most` bytes
/// and no NUL (which PostgreSQL's `text` never holds, though JSON can
/// escape one as `\u0000`). A role binding plan's IDs too
/// ([`super::role_write`]).
pub(super) fn is_stored_id(text: &str, most: usize) -> bool {
    !text.is_empty() && text.len() <= most && !text.contains('\0')
}

/// Whether `text` is an operator identity's ID: a stored ID of at most
/// [`MAX_ID_BYTES`] bytes ([`is_stored_id`]) that is not reserved for an
/// actor that is not an operator identity, the store's
/// `admin_identity_id_not_reserved_check`
/// (`service/migrations/0009_reserved_ids_and_dormant_grants.sql` l.14-31,
/// the service's `is_reserved_actor_id`): neither exactly
/// [`DEPLOYMENT_OPERATOR_ACTOR`] nor beginning with
/// [`RECOVERY_KEY_ACTOR_PREFIX`], byte-wise, with no case folding (so
/// `recovery_key` alone is an operator's ID). Every operator ID a read
/// takes: an operator's `id`, a credential's and a binding's `admin_id`,
/// and a role binding plan's ([`super::role_write`]).
pub(super) fn is_operator_id(text: &str) -> bool {
    is_stored_id(text, MAX_ID_BYTES)
        && text != DEPLOYMENT_OPERATOR_ACTOR
        && !text.starts_with(RECOVERY_KEY_ACTOR_PREFIX)
}

/// Whether `value` is of `kind`.
fn is(value: &Value, kind: Kind) -> bool {
    match (kind, value) {
        (Kind::NonEmptyUpTo(most) | Kind::NonEmptyUpToOrNull(most), Value::String(text)) => {
            is_stored_id(text, most)
        }
        (Kind::OperatorId, Value::String(text)) => is_operator_id(text),
        (Kind::Destination | Kind::Reference, Value::String(text)) => is_destination(text),
        (Kind::PublicIdentity, Value::String(text)) => is_public_identity(text),
        (Kind::PrincipalName, Value::String(text)) => PrincipalName::parse(text).is_ok(),
        (Kind::KeysetName, Value::String(text)) => KeysetName::parse(text).is_ok(),
        (Kind::Digest, Value::String(text)) => RequestDigest::parse(text).is_ok(),
        (Kind::Time | Kind::TimeOrNull, Value::Number(text)) => {
            is_integer(text) && time(value).is_some()
        }
        (Kind::Text | Kind::TextOrNull, Value::String(_))
        | (
            Kind::TextOrNull
            | Kind::IntegerOrNull
            | Kind::PositiveI32OrNull
            | Kind::BoolOrNull
            | Kind::TextsOrNull
            | Kind::ObjectOrNull
            | Kind::NonEmptyUpToOrNull(_)
            | Kind::TimeOrNull
            | Kind::ScopesOrNull
            | Kind::JsonbObjectOrNull
            | Kind::StreamSecondsOrNull,
            Value::Null,
        )
        | (Kind::Bool | Kind::BoolOrNull, Value::Bool(_))
        | (Kind::HexOrNull, Value::Null)
        | (Kind::ObjectOrNull | Kind::Object, Value::Object(_)) => true,
        (Kind::HexOrNull, Value::String(text)) => {
            !text.is_empty()
                && text.len() % 2 == 0
                && text
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        }
        (Kind::OneOf(set), Value::String(text)) => set.contains(&text.as_str()),
        (Kind::Integer | Kind::IntegerOrNull, Value::Number(text)) => is_integer(text),
        (Kind::Positive, Value::Number(text)) => {
            is_integer(text) && !text.starts_with('-') && text != "0"
        }
        (Kind::PositiveI32OrNull, Value::Number(text)) => {
            is_integer(text) && text.parse::<i32>().is_ok_and(|number| number > 0)
        }
        (Kind::LeaseSeconds, Value::Number(text)) => {
            is_integer(text)
                && text
                    .parse::<i32>()
                    .is_ok_and(|seconds| (1..=15).contains(&seconds))
        }
        (Kind::StreamSecondsOrNull, Value::Number(text)) => {
            is_integer(text)
                && text
                    .parse::<i32>()
                    .is_ok_and(|seconds| (1..=3600).contains(&seconds))
        }
        (Kind::Ttl, Value::Number(text)) => {
            is_integer(text)
                && text
                    .parse::<i32>()
                    .is_ok_and(|seconds| (1..=300).contains(&seconds))
        }
        (Kind::JsonbObjectOrNull, Value::Object(_)) => is_jsonb(value),
        (Kind::Texts | Kind::TextsOrNull, Value::Array(elements)) => elements
            .iter()
            .all(|element| matches!(element, Value::String(_))),
        (Kind::Profiles, Value::Array(elements)) => elements.iter().all(
            |element| matches!(element, Value::String(text) if PROFILES.contains(&text.as_str())),
        ),
        (Kind::Scopes | Kind::ScopesOrNull, Value::Array(elements)) => elements
            .iter()
            .all(|element| matches!(element, Value::String(text) if is_scope_token(text))),
        (Kind::Names, Value::Array(elements)) => elements
            .iter()
            .all(|element| matches!(element, Value::String(text) if is_name(text))),
        (Kind::SortedIds, Value::Array(elements)) => {
            let mut previous: Option<&str> = None;
            elements.iter().all(|element| match element {
                Value::String(text)
                    if is_stored_id(text, MAX_ID_BYTES)
                        && previous.is_none_or(|previous| previous < text.as_str()) =>
                {
                    previous = Some(text);
                    true
                }
                _ => false,
            })
        }
        (Kind::ArrayOrNull, Value::Array(_) | Value::Null) => true,
        (Kind::ClaimPolicy, policy) => is_claim_policy(policy),
        _ => false,
    }
}

/// Whether `text` is a scope token the column takes: the domain
/// `skyoauth_scope_list` (`service/migrations/0003_resource_servers.sql`
/// l.29-32, `^[]!#-[^-~]+$`), one or more of `!`, `#` to `[` and `]` to `~`
/// (RFC 6749 section 3.3's `scope-token`). An action body's scopes too
/// ([`super::body`]).
pub(super) fn is_scope_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| matches!(byte, b'!' | b'#'..=b'[' | b']'..=b'~'))
}

/// Whether `text` is a name the domain `skyoauth_string_list` stores
/// (`service/migrations/0003_resource_servers.sql` l.41-44): not empty,
/// and without a NUL, which no `jsonb` string holds (PostgreSQL refuses
/// `\u0000` in `jsonb`, and the service a NUL in any body string). An
/// action body's dimensions too ([`super::body`]).
pub(super) fn is_name(text: &str) -> bool {
    !text.is_empty() && !text.contains('\0')
}

/// Whether `text` is an integer in its shortest form (no fraction, no
/// exponent, no `-0`) that a 64-bit signed integer holds. An enrollment
/// plan's `created_at_us` too ([`super::enroll_write`]).
pub(super) fn is_integer(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    let shortest = match digits.as_bytes() {
        [b'0'] => text == "0",
        [b'1'..=b'9', rest @ ..] => rest.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    shortest && text.parse::<i64>().is_ok()
}

/// `operation`, an operation's JSON text, once with each `request_digest`
/// the service never writes ([`Kind::Digest`]) in place of its own: empty,
/// a character short, a character over, padded, with a character outside
/// the alphabet (`+`, `/`, a space, a two-byte one in 43 bytes) and with a
/// noncanonical last character. The write families' pending-answer tests
/// and the reads' own.
#[cfg(test)]
pub(super) fn off_digests(operation: &str) -> Vec<String> {
    const MEMBER: &str = "\"request_digest\":\"";
    let start = operation.find(MEMBER).map(|at| at + MEMBER.len());
    let end = start.and_then(|start| operation[start..].find('"').map(|length| start + length));
    let (Some(start), Some(end)) = (start, end) else {
        panic!("no request_digest in the operation");
    };
    let a = |count: usize| "A".repeat(count);
    [
        String::new(),
        a(42),
        a(44),
        format!("{}=", a(43)),
        format!("{}B", a(42)),
        format!("+{}", a(42)),
        format!("/{}", a(42)),
        format!("{} ", a(42)),
        format!("\u{e9}{}", a(41)),
    ]
    .iter()
    .map(|digest| format!("{}{digest}{}", &operation[..start], &operation[end..]))
    .collect()
}

#[cfg(test)]
mod tests;
