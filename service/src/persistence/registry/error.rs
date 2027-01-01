//! Typed errors of the registry functions and their SQLSTATE mapping.

use std::{borrow::Cow, error::Error as StdError, fmt};

use sqlx::error::DatabaseError;

/// `unique_violation`.
const UNIQUE_VIOLATION: &str = "23505";
/// `foreign_key_violation`.
const FOREIGN_KEY_VIOLATION: &str = "23503";
/// `check_violation`, also raised by a domain's `CHECK`.
const CHECK_VIOLATION: &str = "23514";
/// `not_null_violation`.
const NOT_NULL_VIOLATION: &str = "23502";
/// `serialization_failure`.
const SERIALIZATION_FAILURE: &str = "40001";
/// `deadlock_detected`.
const DEADLOCK_DETECTED: &str = "40P01";
/// The project SQLSTATE every guard trigger raises (migrations README,
/// "Conventions").
const GUARD: &str = "SK001";

/// Every constraint of the tables the registry writes (`tenant`,
/// `principal`, `audit_event` and `audit_chain_head`, the five `0003`
/// tables, the nine `0004` tables, `consumed_assertion` and the operator
/// tables `admin_identity`, `admin_credential` and `admin_role_binding` of
/// `0005`, `egress_allowlist_entry`, which the egress writes of
/// [`crate::admin::egress`] write, `instance_security_policy` and
/// `recovery_state` and `recovery_key_history`, which bootstrap and the
/// restore write, and `administrative_operation`,
/// which the recovery challenges write), of the seven human-login tables of
/// `0014`, the three browser-state tables of `0015` and the four
/// native-state tables of `0016`, which [`crate::persistence::human`]
/// writes and reads, of the `0017` policy snapshots, whose foreign keys
/// refuse the delete of a binding or grant they name, and of the three list
/// domains, as migrations `0002` to `0005`, `0007`, `0008`, `0009` and
/// `0014` to `0017` name them, the
/// constraint names that the `0010` assignment guards raise
/// ([`ASSIGNMENT_ACTIVE`], and on the `0014` and `0016` tables
/// [`HUMAN_ASSIGNMENT_ACTIVE`]), the name the `0014` active-provider guard
/// raises (`human_provider_active_enabled`), the two names the
/// `0011` egress guard trigger raises ([`EGRESS_ENTRY_ENABLED`]), and the
/// four names the `0005` approval, audit and revocation guards raise
/// ([`SAME_TENANT_OPERATION`] and [`DISTINCT_APPROVER`]), sorted
/// byte-wise. A unique, foreign key or check violation maps to a typed
/// variant only for a name listed here. The database test
/// `registry_constraint_names_match_the_catalog` keeps the list equal to the
/// catalog: the named constraints, the triggers of the `0010` guard function,
/// and the names the guard functions raise with `CONSTRAINT = '...'`.
pub const KNOWN_CONSTRAINTS: &[&str] = &[
    // The three operator tables of `0005` (`operator.rs`).
    "admin_credential_admin_id_fkey",
    "admin_credential_admin_id_octet_length_check",
    "admin_credential_id_check",
    "admin_credential_id_octet_length_check",
    "admin_credential_key_algorithm_check",
    "admin_credential_pkey",
    "admin_credential_public_identity_check",
    "admin_credential_public_identity_key",
    "admin_credential_public_identity_octet_length_check",
    "admin_credential_revoked_at_range_check",
    "admin_credential_revoked_disabled_check",
    "admin_credential_status_check",
    "admin_credential_trust_anchor_ref_check",
    "admin_credential_trust_anchor_ref_no_space_check",
    "admin_credential_trust_anchor_ref_octet_length_check",
    "admin_identity_created_at_range_check",
    "admin_identity_id_check",
    "admin_identity_id_not_reserved_check",
    "admin_identity_id_octet_length_check",
    "admin_identity_pkey",
    "admin_identity_status_check",
    "admin_role_binding_admin_id_fkey",
    "admin_role_binding_admin_id_octet_length_check",
    "admin_role_binding_admin_id_role_tenant_id_key",
    "admin_role_binding_id_check",
    "admin_role_binding_id_octet_length_check",
    "admin_role_binding_pkey",
    "admin_role_binding_revision_check",
    "admin_role_binding_role_check",
    "admin_role_binding_scope_check",
    "admin_role_binding_status_check",
    "admin_role_binding_tenant_id_fkey",
    "admin_role_binding_tenant_id_octet_length_check",
    // The operations of `0005`, written by the recovery challenges
    // (`recovery.rs`).
    "administrative_operation_actor_id_check",
    "administrative_operation_actor_id_octet_length_check",
    "administrative_operation_approve_kind_check",
    // Raised by the `0005` approval guard, not a catalog constraint
    // ([`DISTINCT_APPROVER`]).
    "administrative_operation_approver_distinct",
    "administrative_operation_approves_id_octet_length_check",
    "administrative_operation_approves_operation_id_fkey",
    // Raised by the `0005` approval guard, not a catalog constraint
    // ([`SAME_TENANT_OPERATION`]).
    "administrative_operation_approves_same_tenant",
    "administrative_operation_approves_self_check",
    "administrative_operation_audit_id_fkey",
    "administrative_operation_audit_id_octet_length_check",
    // Raised by the `0005` audit guard, not a catalog constraint
    // ([`SAME_TENANT_OPERATION`]).
    "administrative_operation_audit_same_tenant",
    "administrative_operation_challenge_expiry_check",
    "administrative_operation_challenge_hash_octet_length_check",
    "administrative_operation_consumed_at_range_check",
    "administrative_operation_consumed_before_expiry_check",
    "administrative_operation_credential_key_algorithm_check",
    "administrative_operation_credential_key_algorithm_kind_check",
    "administrative_operation_expected_revision_check",
    "administrative_operation_expires_at_range_check",
    "administrative_operation_id_check",
    "administrative_operation_id_octet_length_check",
    "administrative_operation_immutable_plan_check",
    "administrative_operation_kind_check",
    "administrative_operation_kind_no_space_check",
    "administrative_operation_kind_octet_length_check",
    "administrative_operation_outcome_check",
    "administrative_operation_pkey",
    "administrative_operation_request_digest_octet_length_check",
    "administrative_operation_revision_check",
    "administrative_operation_revocation_check",
    "administrative_operation_revocation_id_octet_length_check",
    "administrative_operation_revocation_operation_id_fkey",
    "administrative_operation_revoked_at_range_check",
    // Raised by the `0005` revocation guard, not a catalog constraint
    // ([`SAME_TENANT_OPERATION`]).
    "administrative_operation_revokes_same_tenant",
    "administrative_operation_revokes_self_check",
    "administrative_operation_tenant_id_fkey",
    "administrative_operation_tenant_id_octet_length_check",
    // The human-login anchors of `0014`, written by
    // `crate::persistence::human`.
    "application_origin_canonical_origin_https_check",
    "application_origin_canonical_origin_key",
    "application_origin_canonical_origin_octet_length_check",
    "application_origin_created_at_range_check",
    "application_origin_id_check",
    "application_origin_id_octet_length_check",
    "application_origin_pkey",
    "application_origin_security_reason_check",
    "application_origin_security_reason_status_check",
    "application_origin_security_revision_check",
    "application_origin_security_status_check",
    "application_origin_tenant_id_fkey",
    "application_origin_tenant_id_id_key",
    "application_origin_tenant_id_octet_length_check",
    "audience_tenant_assignment_constraint_versions_check",
    "audience_tenant_assignment_id_check",
    "audience_tenant_assignment_id_octet_length_check",
    "audience_tenant_assignment_pkey",
    "audience_tenant_assignment_resource_server_id_fkey",
    "audience_tenant_assignment_revision_check",
    "audience_tenant_assignment_server_id_octet_length_check",
    "audience_tenant_assignment_status_check",
    "audience_tenant_assignment_tenant_id_fkey",
    "audience_tenant_assignment_tenant_id_octet_length_check",
    "audience_tenant_assignment_tenant_id_resource_server_id_key",
    "audit_chain_head_check",
    "audit_chain_head_head_hash_check",
    "audit_chain_head_pkey",
    "audit_chain_head_sequence_check",
    "audit_chain_head_singleton_check",
    "audit_event_action_check",
    "audit_event_action_octet_length_check",
    "audit_event_actor_check",
    "audit_event_check",
    "audit_event_id_check",
    "audit_event_id_octet_length_check",
    "audit_event_new_revision_check",
    "audit_event_object_id_check",
    "audit_event_object_id_octet_length_check",
    "audit_event_outcome_check",
    "audit_event_pkey",
    "audit_event_prev_hash_check",
    "audit_event_previous_revision_check",
    "audit_event_sequence_check",
    "audit_event_sequence_key",
    "audit_event_tenant_id_fkey",
    "audit_event_tenant_id_octet_length_check",
    "audit_event_timestamp_range_check",
    // The browser-flow bindings of `0015`, written by
    // `crate::persistence::human`.
    "browser_flow_binding_canonical_origin_https_check",
    "browser_flow_binding_canonical_origin_octet_length_check",
    "browser_flow_binding_consumed_at_range_check",
    "browser_flow_binding_created_at_range_check",
    "browser_flow_binding_expires_at_range_check",
    "browser_flow_binding_flow_kind_check",
    "browser_flow_binding_hash_key_version_check",
    "browser_flow_binding_hash_key_version_octet_length_check",
    "browser_flow_binding_id_hash_octet_length_check",
    "browser_flow_binding_lifetime_check",
    "browser_flow_binding_origin_id_fkey",
    "browser_flow_binding_origin_id_octet_length_check",
    "browser_flow_binding_origin_kind_check",
    "browser_flow_binding_pkey",
    "browser_flow_binding_tenant_flow_key",
    "browser_flow_binding_tenant_id_fkey",
    "browser_flow_binding_tenant_id_octet_length_check",
    // The CLI refresh credentials and families of `0016`, written by
    // `crate::persistence::human`.
    "cli_refresh_credential_consumed_at_range_check",
    "cli_refresh_credential_expires_at_range_check",
    "cli_refresh_credential_family_generation_key",
    "cli_refresh_credential_family_id_fkey",
    "cli_refresh_credential_family_id_octet_length_check",
    "cli_refresh_credential_family_key",
    "cli_refresh_credential_generation_check",
    "cli_refresh_credential_hash_key_version_check",
    "cli_refresh_credential_hash_key_version_octet_length_check",
    "cli_refresh_credential_id_check",
    "cli_refresh_credential_id_octet_length_check",
    "cli_refresh_credential_issued_at_range_check",
    "cli_refresh_credential_lifetime_check",
    "cli_refresh_credential_parent_check",
    "cli_refresh_credential_parent_id_fkey",
    "cli_refresh_credential_parent_id_octet_length_check",
    "cli_refresh_credential_parent_key",
    "cli_refresh_credential_pkey",
    "cli_refresh_credential_retry_encryption_key_ref_check",
    "cli_refresh_credential_retry_envelope_check",
    "cli_refresh_credential_retry_id_hash_octet_length_check",
    "cli_refresh_credential_retry_key_ref_no_space_check",
    "cli_refresh_credential_retry_key_ref_octet_length_check",
    "cli_refresh_credential_retry_payload_hash_octet_length_check",
    "cli_refresh_credential_retry_policy_revision_check",
    "cli_refresh_credential_retry_receipt_check",
    "cli_refresh_credential_retry_response_octet_length_check",
    "cli_refresh_credential_retry_successor_check",
    "cli_refresh_credential_retry_until_range_check",
    "cli_refresh_credential_retry_window_check",
    "cli_refresh_credential_tenant_id_fkey",
    "cli_refresh_credential_tenant_id_octet_length_check",
    "cli_refresh_credential_token_hash_key",
    "cli_refresh_credential_token_hash_octet_length_check",
    "cli_refresh_family_absolute_expires_at_range_check",
    "cli_refresh_family_absolute_lifetime_check",
    // As `human_access_policy_assignment_active` below.
    "cli_refresh_family_assignment_active",
    "cli_refresh_family_authentication_client_audience_key",
    "cli_refresh_family_authentication_fkey",
    "cli_refresh_family_authentication_id_octet_length_check",
    "cli_refresh_family_client_id_octet_length_check",
    "cli_refresh_family_created_at_range_check",
    "cli_refresh_family_current_generation_check",
    "cli_refresh_family_id_check",
    "cli_refresh_family_id_octet_length_check",
    "cli_refresh_family_idle_deadline_check",
    "cli_refresh_family_idle_expires_at_range_check",
    "cli_refresh_family_idle_timeout_seconds_check",
    "cli_refresh_family_last_issued_at_range_check",
    "cli_refresh_family_pkey",
    "cli_refresh_family_policy_fkey",
    "cli_refresh_family_principal_id_octet_length_check",
    "cli_refresh_family_revoked_at_range_check",
    "cli_refresh_family_server_id_octet_length_check",
    "cli_refresh_family_tenant_id_fkey",
    "cli_refresh_family_tenant_id_id_key",
    "cli_refresh_family_tenant_id_octet_length_check",
    "consumed_assertion_consumed_at_range_check",
    "consumed_assertion_digest_key_version_check",
    "consumed_assertion_digest_key_version_octet_length_check",
    "consumed_assertion_pkey",
    "consumed_assertion_replay_key_digest_octet_length_check",
    "consumed_assertion_retain_until_range_check",
    "consumed_assertion_retention_check",
    "consumed_assertion_tenant_id_octet_length_check",
    "consumed_assertion_trust_source_id_fkey",
    "consumed_assertion_trust_source_id_octet_length_check",
    // The egress allowlist (`0002`, `0005`), written by `crate::admin::egress`
    // (`instance.rs`).
    "egress_allowlist_entry_exact_destination_check",
    "egress_allowlist_entry_exact_destination_check1",
    "egress_allowlist_entry_exact_destination_check2",
    "egress_allowlist_entry_id_check",
    "egress_allowlist_entry_id_octet_length_check",
    "egress_allowlist_entry_pkey",
    "egress_allowlist_entry_purpose_check",
    "egress_allowlist_entry_purpose_exact_destination_key",
    "egress_allowlist_entry_revision_check",
    "egress_allowlist_entry_status_check",
    // The `0014` policies, authentications and providers.
    // Not a catalog constraint: the name the `0014` assignment guard
    // trigger of the same name raises ([`HUMAN_ASSIGNMENT_ACTIVE`]).
    "human_access_policy_assignment_active",
    "human_access_policy_assignment_fkey",
    "human_access_policy_client_audience_key",
    "human_access_policy_client_id_fkey",
    "human_access_policy_client_id_octet_length_check",
    "human_access_policy_consumer_check",
    "human_access_policy_id_check",
    // Added by `0016`: the target of an authorization code's policy reference.
    "human_access_policy_id_client_audience_key",
    "human_access_policy_id_octet_length_check",
    "human_access_policy_max_ttl_check",
    "human_access_policy_origin_audience_key",
    "human_access_policy_origin_id_fkey",
    "human_access_policy_origin_id_octet_length_check",
    "human_access_policy_origin_max_ttl_check",
    "human_access_policy_pkey",
    "human_access_policy_refresh_absolute_limit_seconds_check",
    "human_access_policy_refresh_idle_timeout_seconds_check",
    "human_access_policy_refresh_idle_within_absolute_check",
    "human_access_policy_refresh_native_only_check",
    "human_access_policy_required_authentication_check",
    "human_access_policy_revision_check",
    "human_access_policy_server_id_octet_length_check",
    "human_access_policy_status_check",
    "human_access_policy_tenant_id_fkey",
    "human_access_policy_tenant_id_id_key",
    "human_access_policy_tenant_id_octet_length_check",
    "human_authentication_auth_time_range_check",
    "human_authentication_expires_at_range_check",
    "human_authentication_id_check",
    "human_authentication_id_octet_length_check",
    "human_authentication_pkey",
    "human_authentication_principal_id_fkey",
    "human_authentication_principal_id_octet_length_check",
    // Added by `0016`: the target of a refresh family's authentication
    // reference.
    "human_authentication_principal_key",
    "human_authentication_principal_kind_check",
    // Added by `0015`: the target of a session's authentication reference.
    "human_authentication_principal_provider_key",
    "human_authentication_provider_auth_epoch_check",
    "human_authentication_provider_id_fkey",
    "human_authentication_provider_id_octet_length_check",
    "human_authentication_revoked_at_range_check",
    "human_authentication_tenant_auth_generation_check",
    "human_authentication_tenant_id_fkey",
    "human_authentication_tenant_id_id_key",
    "human_authentication_tenant_id_octet_length_check",
    "human_authentication_validity_check",
    "human_authentication_verified_auth_context_check",
    // Raised by the `0014` active-provider guard, not a catalog
    // constraint: disabling the tenant's active provider.
    "human_provider_active_enabled",
    "human_provider_app_callback_config_check",
    "human_provider_auth_epoch_check",
    "human_provider_client_auth_method_check",
    "human_provider_client_auth_method_no_space_check",
    "human_provider_client_auth_method_octet_length_check",
    "human_provider_credential_ref_check",
    "human_provider_credential_ref_no_space_check",
    "human_provider_credential_ref_octet_length_check",
    "human_provider_credential_revision_check",
    "human_provider_id_check",
    "human_provider_id_octet_length_check",
    "human_provider_issuer_check",
    "human_provider_issuer_no_space_check",
    "human_provider_issuer_octet_length_check",
    "human_provider_metadata_check",
    "human_provider_name_check",
    "human_provider_name_no_space_check",
    "human_provider_name_octet_length_check",
    "human_provider_native_callback_uri_check",
    "human_provider_native_callback_uri_no_space_check",
    "human_provider_native_callback_uri_octet_length_check",
    "human_provider_pkey",
    "human_provider_revision_check",
    "human_provider_status_check",
    "human_provider_tenant_id_fkey",
    "human_provider_tenant_id_id_key",
    "human_provider_tenant_id_name_key",
    "human_provider_tenant_id_octet_length_check",
    "human_provider_upstream_client_id_check",
    "human_provider_upstream_client_id_no_space_check",
    "human_provider_upstream_client_id_octet_length_check",
    // The policy row and the recovery state, written by bootstrap
    // (`bootstrap.rs`). Their single-row unique indexes are not
    // constraints; bootstrap maps a `23505` on them itself.
    "instance_security_policy_audit_sink_config_digest_check",
    "instance_security_policy_audit_sink_validated_at_range_check",
    "instance_security_policy_check",
    "instance_security_policy_instance_id_check",
    "instance_security_policy_instance_id_octet_length_check",
    "instance_security_policy_pkey",
    "instance_security_policy_revision_check",
    "instance_security_policy_signature_algorithm_policy_check",
    // The public signer's keys (`0013`), written by
    // `crate::admin::issuer_key` (`issuer_key.rs`).
    "issuer_key_version_activate_after_range_check",
    "issuer_key_version_activation_check",
    "issuer_key_version_algorithm_check",
    "issuer_key_version_kid_check",
    "issuer_key_version_kid_octet_length_check",
    "issuer_key_version_pkey",
    "issuer_key_version_public_key_check",
    "issuer_key_version_publication_wait_check",
    "issuer_key_version_published_at_range_check",
    "issuer_key_version_retired_at_check",
    "issuer_key_version_retired_at_range_check",
    "issuer_key_version_signing_key_reference_check",
    "issuer_key_version_signing_state_check",
    "issuer_key_version_status_check",
    "issuer_key_version_valid_until_range_check",
    "issuer_key_version_validity_check",
    // The native authorization requests and codes of `0016`, written by
    // `crate::persistence::human`.
    // As `human_access_policy_assignment_active` above.
    "oauth_authorization_code_assignment_active",
    "oauth_authorization_code_auth_id_octet_length_check",
    "oauth_authorization_code_client_id_octet_length_check",
    "oauth_authorization_code_code_hash_octet_length_check",
    "oauth_authorization_code_consumed_at_range_check",
    "oauth_authorization_code_expires_at_range_check",
    "oauth_authorization_code_hash_key_version_check",
    "oauth_authorization_code_hash_key_version_octet_length_check",
    "oauth_authorization_code_human_access_policy_revision_check",
    "oauth_authorization_code_issued_at_range_check",
    "oauth_authorization_code_lifetime_check",
    "oauth_authorization_code_pkce_challenge_check",
    "oauth_authorization_code_pkce_method_check",
    "oauth_authorization_code_pkey",
    "oauth_authorization_code_policy_fkey",
    "oauth_authorization_code_policy_id_octet_length_check",
    "oauth_authorization_code_principal_id_octet_length_check",
    "oauth_authorization_code_redirect_uri_check",
    "oauth_authorization_code_redirect_uri_loopback_check",
    "oauth_authorization_code_redirect_uri_no_space_check",
    "oauth_authorization_code_redirect_uri_octet_length_check",
    "oauth_authorization_code_request_fkey",
    "oauth_authorization_code_request_id_octet_length_check",
    "oauth_authorization_code_request_key",
    "oauth_authorization_code_server_id_octet_length_check",
    "oauth_authorization_code_tenant_id_fkey",
    "oauth_authorization_code_tenant_id_octet_length_check",
    "oauth_authorization_request_approval_check",
    "oauth_authorization_request_approved_at_range_check",
    // As `human_access_policy_assignment_active` above.
    "oauth_authorization_request_assignment_active",
    "oauth_authorization_request_assignment_fkey",
    "oauth_authorization_request_auth_id_octet_length_check",
    "oauth_authorization_request_authentication_fkey",
    "oauth_authorization_request_browser_flow_fkey",
    "oauth_authorization_request_browser_flow_key",
    "oauth_authorization_request_client_id_fkey",
    "oauth_authorization_request_client_id_octet_length_check",
    "oauth_authorization_request_client_state_key_ref_check",
    "oauth_authorization_request_client_state_octet_length_check",
    "oauth_authorization_request_code_key",
    "oauth_authorization_request_confirmation_status_check",
    "oauth_authorization_request_consumed_at_range_check",
    "oauth_authorization_request_created_at_range_check",
    "oauth_authorization_request_csrf_verifier_octet_length_check",
    "oauth_authorization_request_expires_at_range_check",
    "oauth_authorization_request_flow_hash_octet_length_check",
    "oauth_authorization_request_flow_kind_check",
    "oauth_authorization_request_hash_key_version_check",
    "oauth_authorization_request_hash_key_version_octet_length_check",
    "oauth_authorization_request_id_check",
    "oauth_authorization_request_id_hash_key",
    "oauth_authorization_request_id_hash_octet_length_check",
    "oauth_authorization_request_id_octet_length_check",
    "oauth_authorization_request_lifetime_check",
    "oauth_authorization_request_pkce_challenge_check",
    "oauth_authorization_request_pkce_method_check",
    "oauth_authorization_request_pkey",
    "oauth_authorization_request_principal_check",
    "oauth_authorization_request_principal_id_octet_length_check",
    "oauth_authorization_request_provider_auth_epoch_check",
    "oauth_authorization_request_provider_id_fkey",
    "oauth_authorization_request_provider_id_octet_length_check",
    "oauth_authorization_request_redirect_uri_check",
    "oauth_authorization_request_redirect_uri_loopback_check",
    "oauth_authorization_request_redirect_uri_no_space_check",
    "oauth_authorization_request_redirect_uri_octet_length_check",
    "oauth_authorization_request_request_digest_octet_length_check",
    "oauth_authorization_request_server_id_octet_length_check",
    "oauth_authorization_request_state_key_ref_no_space_check",
    "oauth_authorization_request_state_key_ref_octet_length_check",
    "oauth_authorization_request_status_check",
    "oauth_authorization_request_tenant_auth_generation_check",
    "oauth_authorization_request_tenant_id_fkey",
    "oauth_authorization_request_tenant_id_id_key",
    "oauth_authorization_request_tenant_id_octet_length_check",
    // The `0014` OAuth clients and their audiences.
    "oauth_client_client_id_check",
    "oauth_client_client_id_key",
    "oauth_client_client_id_no_space_check",
    "oauth_client_client_id_octet_length_check",
    "oauth_client_display_name_check",
    "oauth_client_display_name_no_control_check",
    "oauth_client_display_name_octet_length_check",
    "oauth_client_id_check",
    "oauth_client_id_octet_length_check",
    "oauth_client_name_check",
    "oauth_client_name_no_space_check",
    "oauth_client_name_octet_length_check",
    "oauth_client_pkey",
    "oauth_client_redirect_rules_check",
    // As `human_access_policy_assignment_active` above.
    "oauth_client_resource_server_assignment_active",
    "oauth_client_resource_server_assignment_fkey",
    "oauth_client_resource_server_client_id_fkey",
    "oauth_client_resource_server_client_id_octet_length_check",
    "oauth_client_resource_server_pkey",
    "oauth_client_resource_server_server_id_octet_length_check",
    "oauth_client_resource_server_tenant_id_octet_length_check",
    "oauth_client_revision_check",
    "oauth_client_status_check",
    "oauth_client_tenant_id_fkey",
    "oauth_client_tenant_id_id_key",
    "oauth_client_tenant_id_name_key",
    "oauth_client_tenant_id_octet_length_check",
    // The OIDC transactions of `0015`.
    "oidc_transaction_browser_flow_fkey",
    "oidc_transaction_browser_flow_hash_octet_length_check",
    "oidc_transaction_consumed_at_range_check",
    "oidc_transaction_created_at_range_check",
    "oidc_transaction_expected_callback_uri_check",
    "oidc_transaction_expected_callback_uri_no_space_check",
    "oidc_transaction_expected_callback_uri_octet_length_check",
    "oidc_transaction_expected_issuer_check",
    "oidc_transaction_expected_issuer_no_space_check",
    "oidc_transaction_expected_issuer_octet_length_check",
    "oidc_transaction_expires_at_range_check",
    "oidc_transaction_flow_kind_check",
    "oidc_transaction_hash_key_version_check",
    "oidc_transaction_hash_key_version_octet_length_check",
    "oidc_transaction_lifetime_check",
    "oidc_transaction_native_request_id_check",
    // Added by `0016`: the native transaction's request.
    "oidc_transaction_native_request_id_fkey",
    "oidc_transaction_native_request_id_octet_length_check",
    "oidc_transaction_native_request_kind_check",
    "oidc_transaction_nonce_hash_octet_length_check",
    "oidc_transaction_origin_id_fkey",
    "oidc_transaction_origin_id_octet_length_check",
    "oidc_transaction_origin_kind_check",
    "oidc_transaction_pkce_context_key_ref_check",
    "oidc_transaction_pkce_context_key_ref_no_space_check",
    "oidc_transaction_pkce_context_key_ref_octet_length_check",
    "oidc_transaction_pkey",
    "oidc_transaction_protected_pkce_context_octet_length_check",
    "oidc_transaction_provider_auth_epoch_check",
    "oidc_transaction_provider_id_fkey",
    "oidc_transaction_provider_id_octet_length_check",
    "oidc_transaction_state_hash_octet_length_check",
    "oidc_transaction_tenant_auth_generation_check",
    "oidc_transaction_tenant_id_fkey",
    "oidc_transaction_tenant_id_octet_length_check",
    "oidc_transaction_validated_return_path_check",
    "oidc_transaction_validated_return_path_no_space_check",
    "oidc_transaction_validated_return_path_octet_length_check",
    // The policy snapshots of `0017`, which no writer writes yet. Their
    // binding, grant and policy keys also refuse the delete of a binding or
    // grant they name (`23503` on that delete).
    "policy_revision_assignment_fkey",
    "policy_revision_created_at_range_check",
    "policy_revision_dependency_revisions_check",
    "policy_revision_effective_constraints_check",
    "policy_revision_grant_id_fkey",
    "policy_revision_grant_id_octet_length_check",
    "policy_revision_human_access_policy_id_fkey",
    "policy_revision_human_access_policy_id_octet_length_check",
    "policy_revision_id_check",
    "policy_revision_id_octet_length_check",
    "policy_revision_invalidated_at_check",
    "policy_revision_invalidated_at_range_check",
    "policy_revision_pkey",
    "policy_revision_profile_check",
    "policy_revision_profile_shape_check",
    "policy_revision_selected_binding_id_fkey",
    "policy_revision_selected_binding_id_octet_length_check",
    "policy_revision_server_id_octet_length_check",
    "policy_revision_snapshot_digest_octet_length_check",
    "policy_revision_tenant_id_fkey",
    "policy_revision_tenant_id_id_key",
    "policy_revision_tenant_id_octet_length_check",
    "principal_binding_claim_match_policy_check",
    "principal_binding_generic_production_predicates_check",
    "principal_binding_github_production_predicates_check",
    "principal_binding_id_check",
    "principal_binding_id_octet_length_check",
    "principal_binding_kubernetes_production_predicates_check",
    "principal_binding_name_check",
    "principal_binding_name_no_space_check",
    "principal_binding_name_octet_length_check",
    "principal_binding_pkey",
    "principal_binding_profile_check",
    "principal_binding_revision_check",
    "principal_binding_status_check",
    "principal_binding_tenant_id_fkey",
    "principal_binding_tenant_id_id_key",
    "principal_binding_tenant_id_id_workload_principal_id_key",
    "principal_binding_tenant_id_name_key",
    "principal_binding_tenant_id_octet_length_check",
    "principal_binding_trust_source_id_fkey",
    "principal_binding_trust_source_id_octet_length_check",
    "principal_binding_workload_principal_id_fkey",
    "principal_binding_workload_principal_id_octet_length_check",
    "principal_binding_workload_principal_kind_check",
    "principal_created_at_range_check",
    "principal_id_check",
    "principal_id_octet_length_check",
    "principal_kind_check",
    "principal_name_check",
    "principal_name_no_control_check",
    "principal_name_octet_length_check",
    "principal_pkey",
    "principal_revision_check",
    "principal_status_check",
    "principal_tenant_id_fkey",
    "principal_tenant_id_id_key",
    "principal_tenant_id_id_kind_key",
    "principal_tenant_id_kind_name_key",
    "principal_tenant_id_octet_length_check",
    // The recovery key history, written by bootstrap and the restore
    // (`0005`). Its per-half unique indexes are not constraints.
    "recovery_key_history_algorithm_check",
    "recovery_key_history_epoch_check",
    "recovery_key_history_epoch_identity_key",
    "recovery_key_history_identity_key",
    "recovery_key_history_identity_octet_length_check",
    "recovery_key_history_key_length_check",
    "recovery_key_history_pkey",
    "recovery_state_algorithm_check",
    "recovery_state_current_key_fkey",
    "recovery_state_instance_id_check",
    "recovery_state_instance_id_fkey",
    "recovery_state_instance_id_octet_length_check",
    "recovery_state_key_identity_octet_length_check",
    "recovery_state_key_length_check",
    "recovery_state_pkey",
    "recovery_state_recovery_key_epoch_check",
    "recovery_state_revision_check",
    "resource_action_action_name_check",
    "resource_action_action_name_no_space_check",
    "resource_action_action_name_octet_length_check",
    "resource_action_id_check",
    "resource_action_id_octet_length_check",
    "resource_action_max_session_lease_seconds_check",
    "resource_action_max_stream_duration_seconds_check",
    "resource_action_pkey",
    "resource_action_resource_server_id_action_name_key",
    "resource_action_resource_server_id_fkey",
    "resource_action_resource_server_id_octet_length_check",
    "resource_action_revision_check",
    "resource_action_status_check",
    "resource_action_stream_duration_capable_check",
    "resource_server_audience_check",
    "resource_server_audience_key",
    "resource_server_audience_no_space_check",
    "resource_server_audience_octet_length_check",
    "resource_server_audience_printable_check",
    "resource_server_checker_id_check",
    "resource_server_checker_id_octet_length_check",
    "resource_server_checker_id_resource_server_id_key",
    "resource_server_checker_key_algorithm_check",
    "resource_server_checker_pkey",
    "resource_server_checker_public_mtls_identity_check",
    "resource_server_checker_public_mtls_identity_key",
    "resource_server_checker_public_mtls_identity_octet_length_check",
    "resource_server_checker_resource_server_id_fkey",
    "resource_server_checker_resource_server_id_octet_length_check",
    "resource_server_checker_revision_check",
    "resource_server_checker_status_check",
    "resource_server_checker_tenant_assignment_fkey",
    "resource_server_checker_tenant_checker_fkey",
    "resource_server_checker_tenant_checker_id_octet_length_check",
    "resource_server_checker_tenant_pkey",
    "resource_server_checker_tenant_server_id_octet_length_check",
    "resource_server_checker_tenant_tenant_id_octet_length_check",
    "resource_server_constraint_versions_check",
    "resource_server_id_check",
    "resource_server_id_octet_length_check",
    "resource_server_name_check",
    "resource_server_pkey",
    "resource_server_revision_check",
    "resource_server_status_check",
    "service_grant_activation_mode_check",
    "service_grant_activation_state_check",
    "service_grant_actor_principal_id_fkey",
    "service_grant_actor_principal_id_octet_length_check",
    "service_grant_actor_principal_kind_check",
    "service_grant_binding_actor_principal_id_octet_length_check",
    "service_grant_binding_binding_id_fkey",
    "service_grant_binding_binding_id_octet_length_check",
    "service_grant_binding_grant_id_fkey",
    "service_grant_binding_grant_id_octet_length_check",
    "service_grant_binding_pkey",
    "service_grant_binding_tenant_id_octet_length_check",
    "service_grant_default_scopes_check",
    "service_grant_id_check",
    "service_grant_id_octet_length_check",
    "service_grant_impersonation_disabled_check",
    "service_grant_max_ttl_check",
    "service_grant_mode_check",
    "service_grant_name_check",
    "service_grant_name_no_space_check",
    "service_grant_name_octet_length_check",
    "service_grant_pkey",
    "service_grant_resource_constraints_check",
    // Not a catalog constraint: the name the `0010` guard trigger of
    // the same name raises with its `23514` ([`ASSIGNMENT_ACTIVE`]).
    "service_grant_resource_server_assignment_active",
    "service_grant_resource_server_assignment_fkey",
    "service_grant_resource_server_grant_id_fkey",
    "service_grant_resource_server_grant_id_octet_length_check",
    "service_grant_resource_server_pkey",
    "service_grant_resource_server_server_id_octet_length_check",
    "service_grant_resource_server_tenant_id_octet_length_check",
    "service_grant_revision_check",
    "service_grant_status_check",
    "service_grant_target_mode_check",
    "service_grant_target_service_id_fkey",
    "service_grant_target_service_id_octet_length_check",
    "service_grant_tenant_id_fkey",
    "service_grant_tenant_id_id_actor_principal_id_key",
    "service_grant_tenant_id_id_key",
    "service_grant_tenant_id_name_key",
    "service_grant_tenant_id_octet_length_check",
    "service_grant_valid_until_range_check",
    "service_identity_id_check",
    "service_identity_id_fkey",
    "service_identity_id_octet_length_check",
    "service_identity_max_resource_constraints_check",
    "service_identity_name_check",
    "service_identity_name_no_space_check",
    "service_identity_name_octet_length_check",
    "service_identity_pkey",
    "service_identity_principal_kind_check",
    // As above, the `0010` guard of the identity's audience rows.
    "service_identity_resource_server_assignment_active",
    "service_identity_resource_server_assignment_fkey",
    "service_identity_resource_server_pkey",
    "service_identity_resource_server_server_id_octet_length_check",
    "service_identity_resource_server_service_id_fkey",
    "service_identity_resource_server_service_id_octet_length_check",
    "service_identity_resource_server_tenant_id_octet_length_check",
    "service_identity_revision_check",
    "service_identity_status_check",
    "service_identity_tenant_id_fkey",
    "service_identity_tenant_id_id_key",
    "service_identity_tenant_id_name_key",
    "service_identity_tenant_id_octet_length_check",
    // The browser sessions of `0015`.
    "session_absolute_expires_at_range_check",
    "session_absolute_lifetime_check",
    "session_created_at_range_check",
    "session_csrf_verifier_octet_length_check",
    "session_hash_key_version_check",
    "session_hash_key_version_octet_length_check",
    "session_human_authentication_id_fkey",
    "session_human_authentication_id_octet_length_check",
    "session_id_hash_key",
    "session_id_hash_octet_length_check",
    "session_idle_deadline_check",
    "session_idle_expires_at_range_check",
    "session_idle_timeout_seconds_check",
    "session_internal_ref_check",
    "session_internal_ref_octet_length_check",
    "session_last_seen_at_range_check",
    "session_last_seen_check",
    "session_origin_id_fkey",
    "session_origin_id_octet_length_check",
    "session_pkey",
    "session_principal_id_octet_length_check",
    "session_provider_id_octet_length_check",
    "session_revoked_at_range_check",
    "session_tenant_id_fkey",
    "session_tenant_id_internal_ref_key",
    "session_tenant_id_octet_length_check",
    "session_upstream_sid_check",
    "session_upstream_sid_octet_length_check",
    "session_upstream_sub_check",
    "session_upstream_sub_octet_length_check",
    "skyoauth_profile_list_check",
    "skyoauth_scope_list_check",
    "skyoauth_string_list_check",
    "tenant_created_at_range_check",
    "tenant_id_check",
    "tenant_id_octet_length_check",
    // The `0014` login state, read only by `crate::persistence::human`.
    "tenant_login_state_active_provider_id_fkey",
    "tenant_login_state_active_provider_id_octet_length_check",
    "tenant_login_state_auth_generation_check",
    "tenant_login_state_pkey",
    "tenant_login_state_revision_check",
    "tenant_login_state_tenant_id_fkey",
    "tenant_login_state_tenant_id_octet_length_check",
    "tenant_name_check",
    "tenant_pkey",
    "tenant_revision_check",
    "tenant_secret_namespace_check",
    "tenant_secret_namespace_key",
    "tenant_secret_namespace_octet_length_check",
    "tenant_status_check",
    "trust_keyset_id_check",
    "trust_keyset_id_octet_length_check",
    "trust_keyset_name_check",
    "trust_keyset_name_no_space_check",
    "trust_keyset_name_octet_length_check",
    "trust_keyset_pkey",
    "trust_keyset_revision_check",
    "trust_keyset_status_check",
    "trust_keyset_tenant_id_fkey",
    "trust_keyset_tenant_id_id_key",
    "trust_keyset_tenant_id_name_key",
    "trust_keyset_tenant_id_octet_length_check",
    "trust_keyset_version_effective_at_range_check",
    "trust_keyset_version_expires_at_range_check",
    "trust_keyset_version_fingerprint_check",
    "trust_keyset_version_fingerprint_no_space_check",
    "trust_keyset_version_fingerprint_octet_length_check",
    "trust_keyset_version_id_check",
    "trust_keyset_version_id_octet_length_check",
    "trust_keyset_version_keyset_id_fkey",
    "trust_keyset_version_keyset_id_octet_length_check",
    "trust_keyset_version_pkey",
    "trust_keyset_version_provenance_check",
    "trust_keyset_version_public_jwks_check",
    "trust_keyset_version_revision_check",
    "trust_keyset_version_status_check",
    "trust_keyset_version_tenant_id_fkey",
    "trust_keyset_version_tenant_id_id_key",
    "trust_keyset_version_tenant_id_octet_length_check",
    "trust_keyset_version_validity_check",
    "trust_source_algorithms_check",
    "trust_source_algorithms_kind_check",
    "trust_source_assertion_profile_check",
    "trust_source_audiences_check",
    "trust_source_audiences_octet_length_check",
    "trust_source_audiences_printable_check",
    "trust_source_ca_bundle_ref_check",
    "trust_source_ca_bundle_ref_no_space_check",
    "trust_source_ca_bundle_ref_octet_length_check",
    "trust_source_ca_fingerprint_check",
    "trust_source_ca_fingerprint_no_space_check",
    "trust_source_ca_fingerprint_octet_length_check",
    "trust_source_cluster_id_check",
    "trust_source_cluster_id_key",
    "trust_source_cluster_id_octet_length_check",
    "trust_source_discovery_url_check",
    // Raised by the `0011` egress guard trigger, not a catalog constraint.
    "trust_source_discovery_url_egress_enabled",
    "trust_source_discovery_url_kind_check",
    "trust_source_discovery_url_no_space_check",
    "trust_source_discovery_url_octet_length_check",
    "trust_source_exact_issuer_check",
    "trust_source_exact_issuer_no_space_check",
    "trust_source_exact_issuer_octet_length_check",
    "trust_source_id_check",
    "trust_source_id_octet_length_check",
    "trust_source_jwks_keyset_id_fkey",
    "trust_source_jwks_keyset_id_kind_check",
    "trust_source_jwks_keyset_id_octet_length_check",
    "trust_source_kind_check",
    "trust_source_name_check",
    "trust_source_name_no_space_check",
    "trust_source_name_octet_length_check",
    "trust_source_pkey",
    "trust_source_proof_bounds_check",
    "trust_source_replay_mode_check",
    "trust_source_review_timeout_ms_check",
    "trust_source_reviewer_credential_ref_check",
    "trust_source_reviewer_credential_ref_no_space_check",
    "trust_source_reviewer_credential_ref_octet_length_check",
    "trust_source_revision_check",
    "trust_source_single_use_replay_check",
    "trust_source_stale_revocation_acknowledged_check",
    "trust_source_stale_revocation_kind_check",
    "trust_source_status_check",
    "trust_source_tenant_id_fkey",
    "trust_source_tenant_id_id_key",
    "trust_source_tenant_id_name_key",
    "trust_source_tenant_id_octet_length_check",
    "trust_source_token_review_endpoint_check",
    // Raised by the `0011` egress guard trigger, not a catalog constraint.
    "trust_source_token_review_endpoint_egress_enabled",
    "trust_source_token_review_endpoint_no_space_check",
    "trust_source_token_review_endpoint_octet_length_check",
    "trust_source_token_review_fields_kind_check",
    "trust_source_token_review_profile_check",
];

/// The constraint names that the two `0010` guard triggers raise with a
/// `check_violation` (`23514`) when the audience tenant assignment of a new
/// audience row of a service identity or a grant is not enabled (IR-080;
/// provisional lead pick, 2026-11-22). Each is the name of the trigger that
/// raises it; both are in [`KNOWN_CONSTRAINTS`]. They map to
/// [`InvariantKind::AssignmentActive`], not to [`InvariantKind::Check`].
pub const ASSIGNMENT_ACTIVE: [&str; 2] = [
    "service_grant_resource_server_assignment_active",
    "service_identity_resource_server_assignment_active",
];

/// The constraint names that the `0010` guard function raises through the
/// two triggers `0014` adds, when the audience tenant assignment of a new
/// OAuth client audience row or human access policy is not enabled
/// (IR-080), and through the three triggers `0016` adds, when that of a new
/// native authorization request, authorization code or CLI refresh family
/// is not. Kept apart from [`ASSIGNMENT_ACTIVE`], whose two names a
/// security test pins; both are in [`KNOWN_CONSTRAINTS`] and map to
/// [`InvariantKind::AssignmentActive`] too.
pub const HUMAN_ASSIGNMENT_ACTIVE: [&str; 5] = [
    "cli_refresh_family_assignment_active",
    "human_access_policy_assignment_active",
    "oauth_authorization_code_assignment_active",
    "oauth_authorization_request_assignment_active",
    "oauth_client_resource_server_assignment_active",
];

/// The constraint names that the `0011` egress guard trigger of
/// `trust_source` raises with a `check_violation` (`23514`) when a written
/// destination matches no enabled egress allowlist entry of its purpose
/// (IR-152; provisional lead pick, 2026-11-22), one per destination column.
/// They are not catalog constraints; both are in [`KNOWN_CONSTRAINTS`]. They
/// map to [`InvariantKind::EgressEntryEnabled`], not to
/// [`InvariantKind::Check`].
pub const EGRESS_ENTRY_ENABLED: [&str; 2] = [
    "trust_source_discovery_url_egress_enabled",
    "trust_source_token_review_endpoint_egress_enabled",
];

/// The constraint names that the `0005` approval, audit and revocation
/// guards of `administrative_operation` raise with a `check_violation`
/// (`23514`) when an operation of any kind names an approved operation of
/// another tenant, an operation names an audit event of another tenant, or
/// a revoked row names a revoking operation of another tenant (IR-054; the
/// tenants compare with `IS NOT DISTINCT FROM`, so the instance, `NULL`, is
/// a tenant of its own). The approve and revocation names were ruled by the
/// user on 2026-11-23 (`docs/proposals/second-approver-gated-writes.md`,
/// D15; the names are the proposal's), the audit name and the approval
/// guard's other kinds on 2026-11-24 (relayed by the lead; provisional),
/// all folded into `0005`. They are not catalog constraints; all three are
/// in [`KNOWN_CONSTRAINTS`]. They map to
/// [`InvariantKind::SameTenantOperation`], not to [`InvariantKind::Check`]
/// (inferred: a kind of their own, as the `0010` and `0011` guard names
/// have; the audit name shares it, since it is the same rule on another
/// reference of the operation).
pub const SAME_TENANT_OPERATION: [&str; 3] = [
    "administrative_operation_approves_same_tenant",
    "administrative_operation_audit_same_tenant",
    "administrative_operation_revokes_same_tenant",
];

/// The constraint name that the `0005` approval guard raises with a
/// `check_violation` (`23514`) when an `approve` has the actor of the
/// operation it approves (IR-054: no self-approval; ruled as for
/// [`SAME_TENANT_OPERATION`]). Not a catalog constraint; it is in
/// [`KNOWN_CONSTRAINTS`]. It maps to [`InvariantKind::DistinctApprover`]
/// (inferred, as above).
pub const DISTINCT_APPROVER: [&str; 1] = ["administrative_operation_approver_distinct"];

/// The error of a registry function.
///
/// The variants carry only constraint names from [`KNOWN_CONSTRAINTS`],
/// table and column names, and the claim names of
/// [`required_claims`](super::required_claims), never a value from the
/// request or the row, and
/// `Display` and `Debug` print nothing else. The one exception is the row ID
/// of [`RegistryError::UnreadableTimestamp`], which `Display` and `Debug`
/// leave out (inferred). The database's own message for a retryable or an
/// unmapped error is reachable only through [`std::error::Error::source`]
/// of [`RegistryError::Retry`] and [`RegistryError::Other`]: that source is
/// the raw [`sqlx::Error`], whose message and detail may quote request or
/// row values, so logging must not walk the source chain.
///
/// The enum is `#[non_exhaustive]`: a later task may add a variant, so a
/// `match` outside this crate needs a wildcard arm.
#[non_exhaustive]
pub enum RegistryError {
    /// No row has the given ID (in the given tenant, for a tenant-owned
    /// table), or a list set does not contain the item to remove (a
    /// checker's tenant, or a service identity's audience, a grant's binding
    /// or a grant's audience).
    NotFound,
    /// The row exists, but its revision is not the expected one: another
    /// write came first. Nothing was changed.
    StaleRevision,
    /// A unique key (`23505`) already holds the value: the primary key or
    /// another unique constraint, named by `constraint`.
    AlreadyExists {
        /// The violated constraint, for example `tenant_secret_namespace_key`.
        constraint: &'static str,
    },
    /// A foreign key (`23503`), check (`23514`) or not-null (`23502`)
    /// constraint rejected the write.
    Invariant {
        /// Which kind of constraint.
        kind: InvariantKind,
        /// The violated constraint, so callers can tell a length bound
        /// (`…_octet_length_check`) from a character rule (`…_no_space_check`)
        /// or a list domain (`skyoauth_scope_list_check`). `None` for a
        /// not-null violation, which PostgreSQL does not name.
        constraint: Option<&'static str>,
    },
    /// A guard trigger rejected the write (`SK001`), for example a change to
    /// an immutable column or a revision that does not advance by one. The
    /// grant binding-set check (`service_grant_has_binding` and
    /// `service_grant_binding_keeps_one`) is a deferred constraint trigger,
    /// so inside a transaction it fails at the caller's commit, not at the
    /// statement: map the commit's error with `RegistryError::from`.
    Guard,
    /// A stored `timestamptz` is outside the range the registry reads
    /// (`infinity`, `-infinity`, or a finite time after `i64::MAX - 1`
    /// microseconds from the Unix epoch), so the row cannot be returned. The
    /// `0007` range checks keep such a time out; a row written while a check
    /// was dropped (or left in place by a `NOT VALID` re-add), or read from
    /// a schema not yet migrated to `0007`, can still hold one. It is not an
    /// [`Self::Invariant`]: no write was rejected (lead ruling, 2026-11-21).
    UnreadableTimestamp {
        /// The table, for example `tenant`.
        table: &'static str,
        /// The column, for example `created_at`.
        column: &'static str,
        /// The ID of the row (`instance_id` for the instance security
        /// policy), so an operator can repair it (migrations README, "What
        /// 0007 adds"). `Display` and `Debug` leave it out (inferred: the
        /// no-values convention covers row values, and an ID is one).
        id: String,
    },
    /// The database aborted the transaction with `40001`
    /// (`serialization_failure`) or `40P01` (`deadlock_detected`): retry
    /// the whole transaction. A `40001` is never [`Self::StaleRevision`]:
    /// it means the transaction conflicts with a concurrent one, not that
    /// the caller must read the row again. As for [`Self::Other`], the
    /// wrapped [`sqlx::Error`] is reachable only as the
    /// [`source`](StdError::source).
    Retry(sqlx::Error),
    /// Any other error: a connection or decode failure, an unexpected
    /// SQLSTATE, or a constraint missing from [`KNOWN_CONSTRAINTS`].
    Other(sqlx::Error),
    /// The ID of a new operator identity is reserved for an actor that is
    /// not an operator identity (`deployment_operator`, or one beginning
    /// with `recovery_key:`; see
    /// [`is_reserved_actor_id`](super::is_reserved_actor_id)). Returned
    /// before any statement runs; nothing was written.
    ReservedActorId,
    /// The `claim_match_policy` of a binding lacks a predicate its profile
    /// requires, or holds it with an empty value (ADR-016 items 2 to 4;
    /// [`validate_claim_match_policy`](super::validate_claim_match_policy)).
    /// Returned before any statement runs; nothing was written. The first
    /// unmet predicate, in the order of
    /// [`required_claims`](super::required_claims), is the one named.
    RequiredPredicate {
        /// The claim name of the predicate, from
        /// [`required_claims`](super::required_claims), for example
        /// `repository_owner_id`; never a value of the policy.
        claim: &'static str,
        /// Whether the key is absent or its value is empty.
        problem: PredicateProblem,
    },
    /// A binding's profile does not fit its trust source, at the binding's
    /// write or at a write of the source that changes its exact issuer or
    /// `assertion_profile` (ADR-016 item 4; the predicate module's docs,
    /// which say what fits). Returned before the write; nothing was
    /// written.
    TemplateMisfit,
}

/// Why a required predicate is unmet, in [`RegistryError::RequiredPredicate`].
/// `Display` prints `missing` or `empty`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PredicateProblem {
    /// The policy has no key with the claim name (byte-wise).
    Missing,
    /// The policy has the key with an empty string. A whitespace-only value
    /// is not empty.
    Empty,
}

impl fmt::Display for PredicateProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "missing",
            Self::Empty => "empty",
        })
    }
}

/// The kind of constraint behind [`RegistryError::Invariant`].
///
/// The enum is `#[non_exhaustive]` (since `0010` added
/// [`Self::AssignmentActive`]): a later guard may add a kind, so a `match`
/// outside this crate needs a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvariantKind {
    /// `23503`: a referenced row does not exist, for example a checker
    /// tenant without an assignment of the checker's resource server.
    ForeignKey,
    /// `23514`: a table or domain `CHECK`.
    Check,
    /// `23502`: a required column is `NULL`.
    NotNull,
    /// `23514` from a `0010` guard trigger ([`ASSIGNMENT_ACTIVE`], and
    /// [`HUMAN_ASSIGNMENT_ACTIVE`] for the two `0014` and the three `0016`
    /// adds): the audience tenant assignment that a new audience row of a
    /// service identity, a grant or an OAuth client, a new human access
    /// policy, or a new native authorization request, authorization code or
    /// CLI refresh family, references exists but is not enabled (IR-080; provisional lead pick,
    /// 2026-11-22). A missing assignment is [`Self::ForeignKey`] instead.
    AssignmentActive,
    /// `23514` from the `0011` egress guard trigger of `trust_source`
    /// ([`EGRESS_ENTRY_ENABLED`]): a written destination (`discovery_url` or
    /// `token_review_endpoint`) matches no egress allowlist entry of its
    /// purpose, or only one that is not enabled (IR-152; provisional lead
    /// pick, 2026-11-22). The service refuses such a write first, with its
    /// own error; this is what a registry writer or raw SQL gets.
    EgressEntryEnabled,
    /// `23514` from a `0005` approval, audit or revocation guard of
    /// `administrative_operation` ([`SAME_TENANT_OPERATION`]): an operation
    /// of any kind names an approved operation of another tenant, an
    /// operation names an audit event of another tenant, or a revocation a
    /// revoking operation of another tenant (the instance counts as a tenant
    /// of its own). A missing operation or audit event is
    /// [`Self::ForeignKey`] instead.
    SameTenantOperation,
    /// `23514` from the `0005` approval guard of `administrative_operation`
    /// ([`DISTINCT_APPROVER`]): an `approve` whose actor is the actor of the
    /// operation it approves (IR-054).
    DistinctApprover,
}

impl InvariantKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::ForeignKey => "foreign key",
            Self::Check => "check",
            Self::NotNull => "not-null",
            Self::AssignmentActive => "active-assignment",
            Self::EgressEntryEnabled => "enabled-egress-entry",
            Self::SameTenantOperation => "same-tenant-operation",
            Self::DistinctApprover => "distinct-approver",
        }
    }
}

/// The decode error a row's `FromRow` returns for a time outside the readable
/// range, carried to [`RegistryError::from`] as the source of a
/// [`sqlx::Error::ColumnDecode`], which turns it into
/// [`RegistryError::UnreadableTimestamp`].
pub(super) struct UnreadableTimestamp {
    pub(super) table: &'static str,
    pub(super) column: &'static str,
    pub(super) id: String,
}

/// Like `Display`, `Debug` leaves out the row ID, as
/// [`RegistryError::UnreadableTimestamp`] does: the `Debug` of a
/// [`sqlx::Error::ColumnDecode`] that carries this error prints it.
impl fmt::Debug for UnreadableTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnreadableTimestamp")
            .field("table", &self.table)
            .field("column", &self.column)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for UnreadableTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{} is outside the readable timestamp range",
            self.table, self.column
        )
    }
}

impl StdError for UnreadableTimestamp {}

/// The unique indexes, not constraints, whose `23505` a registry write maps
/// to [`RegistryError::AlreadyExists`] like a unique constraint's: the two
/// per-half indexes of `recovery_key_history` (`0005`), which a restore's
/// history insert meets when a concurrent writer enrolled a half first
/// (`docs/proposals/recovery-hybrid-key.md`, section 7); and the two of
/// `issuer_key_version` (`0019`), which a second enrollment of one public
/// key and a second active row meet. Sorted byte-wise.
const KNOWN_UNIQUE_INDEXES: &[&str] = &[
    "issuer_key_version_one_active_key",
    "issuer_key_version_public_key_key",
    "recovery_key_history_mldsa87_half",
    "recovery_key_history_p384_half",
];

/// The constraint name as listed in [`KNOWN_CONSTRAINTS`].
fn known_constraint(name: &str) -> Option<&'static str> {
    KNOWN_CONSTRAINTS
        .binary_search(&name)
        .ok()
        .map(|index| KNOWN_CONSTRAINTS[index])
}

/// The unique index name as listed in [`KNOWN_UNIQUE_INDEXES`].
fn known_unique_index(name: &str) -> Option<&'static str> {
    KNOWN_UNIQUE_INDEXES
        .binary_search(&name)
        .ok()
        .map(|index| KNOWN_UNIQUE_INDEXES[index])
}

/// Whether a database error aborted the transaction so that only a retry
/// of the whole transaction can succeed: [`RegistryError::Retry`].
fn is_retry(error: &dyn DatabaseError) -> bool {
    error
        .code()
        .is_some_and(|code| matches!(code.as_ref(), SERIALIZATION_FAILURE | DEADLOCK_DETECTED))
}

/// The typed error for a database error that is not [`is_retry`], or `None`
/// when it maps to [`RegistryError::Other`].
fn classify(error: &dyn DatabaseError) -> Option<RegistryError> {
    let named = || error.constraint().and_then(known_constraint);
    Some(match error.code()?.as_ref() {
        UNIQUE_VIOLATION => RegistryError::AlreadyExists {
            constraint: named().or_else(|| error.constraint().and_then(known_unique_index))?,
        },
        FOREIGN_KEY_VIOLATION => RegistryError::Invariant {
            kind: InvariantKind::ForeignKey,
            constraint: Some(named()?),
        },
        CHECK_VIOLATION => {
            let constraint = named()?;
            RegistryError::Invariant {
                kind: if ASSIGNMENT_ACTIVE.contains(&constraint)
                    || HUMAN_ASSIGNMENT_ACTIVE.contains(&constraint)
                {
                    InvariantKind::AssignmentActive
                } else if EGRESS_ENTRY_ENABLED.contains(&constraint) {
                    InvariantKind::EgressEntryEnabled
                } else if SAME_TENANT_OPERATION.contains(&constraint) {
                    InvariantKind::SameTenantOperation
                } else if DISTINCT_APPROVER.contains(&constraint) {
                    InvariantKind::DistinctApprover
                } else {
                    InvariantKind::Check
                },
                constraint: Some(constraint),
            }
        }
        NOT_NULL_VIOLATION => RegistryError::Invariant {
            kind: InvariantKind::NotNull,
            constraint: None,
        },
        GUARD => RegistryError::Guard,
        _ => return None,
    })
}

impl From<sqlx::Error> for RegistryError {
    fn from(error: sqlx::Error) -> Self {
        if let sqlx::Error::ColumnDecode { source, .. } = &error
            && let Some(unreadable) = source.downcast_ref::<UnreadableTimestamp>()
        {
            return Self::UnreadableTimestamp {
                table: unreadable.table,
                column: unreadable.column,
                id: unreadable.id.clone(),
            };
        }
        if error.as_database_error().is_some_and(is_retry) {
            return Self::Retry(error);
        }
        match error.as_database_error().and_then(classify) {
            Some(mapped) => mapped,
            None => Self::Other(error),
        }
    }
}

impl RegistryError {
    /// The SQLSTATE of the database error wrapped by
    /// [`RegistryError::Retry`] or [`RegistryError::Other`].
    pub(crate) fn sqlstate(&self) -> Option<Cow<'_, str>> {
        match self {
            Self::Retry(error) | Self::Other(error) => error.as_database_error()?.code(),
            _ => None,
        }
    }
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => write!(f, "registry row not found"),
            Self::StaleRevision => write!(
                f,
                "registry row is not at the expected revision; read it again"
            ),
            Self::AlreadyExists { constraint } => {
                write!(f, "registry row already exists (unique {constraint})")
            }
            Self::Invariant {
                kind,
                constraint: Some(constraint),
            } => write!(
                f,
                "registry write violates {} constraint {constraint}",
                kind.as_str()
            ),
            Self::Invariant {
                kind,
                constraint: None,
            } => write!(f, "registry write violates a {} constraint", kind.as_str()),
            Self::Guard => write!(f, "registry write rejected by a schema guard (SK001)"),
            Self::UnreadableTimestamp { table, column, .. } => write!(
                f,
                "registry row has a {table}.{column} outside the readable timestamp range"
            ),
            Self::Retry(_) => match self.sqlstate() {
                Some(code) => write!(
                    f,
                    "registry transaction aborted (SQLSTATE {code}); retry the whole transaction"
                ),
                None => write!(
                    f,
                    "registry transaction aborted; retry the whole transaction"
                ),
            },
            Self::Other(_) => match self.sqlstate() {
                Some(code) => write!(f, "registry database error (SQLSTATE {code})"),
                None => write!(f, "registry database error"),
            },
            Self::ReservedActorId => write!(
                f,
                "registry ID is reserved for an actor that is not an operator identity"
            ),
            Self::RequiredPredicate { claim, problem } => write!(
                f,
                "registry binding's required predicate {claim} is {problem}"
            ),
            Self::TemplateMisfit => {
                write!(
                    f,
                    "registry binding's profile does not fit its trust source"
                )
            }
        }
    }
}

/// Like `Display`, `Debug` leaves out the wrapped [`sqlx::Error`] of
/// `Retry` and `Other`, whose `Debug` includes the server's detail line
/// (the key values of a violation).
impl fmt::Debug for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("NotFound"),
            Self::StaleRevision => f.write_str("StaleRevision"),
            Self::AlreadyExists { constraint } => f
                .debug_struct("AlreadyExists")
                .field("constraint", constraint)
                .finish(),
            Self::Invariant { kind, constraint } => f
                .debug_struct("Invariant")
                .field("kind", kind)
                .field("constraint", constraint)
                .finish(),
            Self::Guard => f.write_str("Guard"),
            Self::UnreadableTimestamp { table, column, .. } => f
                .debug_struct("UnreadableTimestamp")
                .field("table", table)
                .field("column", column)
                .finish_non_exhaustive(),
            Self::Retry(_) => f
                .debug_struct("Retry")
                .field("sqlstate", &self.sqlstate())
                .finish_non_exhaustive(),
            Self::Other(_) => f
                .debug_struct("Other")
                .field("sqlstate", &self.sqlstate())
                .finish_non_exhaustive(),
            Self::ReservedActorId => f.write_str("ReservedActorId"),
            Self::RequiredPredicate { claim, problem } => f
                .debug_struct("RequiredPredicate")
                .field("claim", claim)
                .field("problem", problem)
                .finish(),
            Self::TemplateMisfit => f.write_str("TemplateMisfit"),
        }
    }
}

impl StdError for RegistryError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Retry(error) | Self::Other(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::error::ErrorKind;

    /// A database error with a chosen SQLSTATE and constraint, and a message
    /// and detail that stand for user-supplied values.
    #[derive(Debug)]
    struct FakeDbError {
        code: Option<&'static str>,
        constraint: Option<&'static str>,
    }

    const SECRET: &str = "user-value-ns_secret";

    impl fmt::Display for FakeDbError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "Key (secret_namespace)=({SECRET}) already exists")
        }
    }

    impl StdError for FakeDbError {}

    impl DatabaseError for FakeDbError {
        fn message(&self) -> &str {
            SECRET
        }
        fn code(&self) -> Option<Cow<'_, str>> {
            self.code.map(Cow::Borrowed)
        }
        fn constraint(&self) -> Option<&str> {
            self.constraint
        }
        fn as_error(&self) -> &(dyn StdError + Send + Sync + 'static) {
            self
        }
        fn as_error_mut(&mut self) -> &mut (dyn StdError + Send + Sync + 'static) {
            self
        }
        fn into_error(self: Box<Self>) -> Box<dyn StdError + Send + Sync + 'static> {
            self
        }
        fn kind(&self) -> ErrorKind {
            ErrorKind::Other
        }
    }

    fn map(code: Option<&'static str>, constraint: Option<&'static str>) -> RegistryError {
        RegistryError::from(sqlx::Error::database(FakeDbError { code, constraint }))
    }

    fn assert_redacted(error: &RegistryError) {
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains("user-value"), "{text}");
        }
    }

    #[test]
    fn known_constraints_are_sorted_and_unique() {
        assert!(KNOWN_CONSTRAINTS.windows(2).all(|w| w[0] < w[1]));
        for name in KNOWN_CONSTRAINTS {
            assert_eq!(known_constraint(name), Some(*name));
        }
        assert_eq!(known_constraint("tenant_pkey_x"), None);
        assert_eq!(known_constraint(""), None);
    }

    #[test]
    fn unique_violation_maps_to_already_exists_with_its_constraint() {
        let error = map(Some("23505"), Some("tenant_secret_namespace_key"));
        assert!(matches!(
            error,
            RegistryError::AlreadyExists {
                constraint: "tenant_secret_namespace_key"
            }
        ));
        assert_eq!(
            error.to_string(),
            "registry row already exists (unique tenant_secret_namespace_key)"
        );
        assert_redacted(&error);
    }

    #[test]
    fn foreign_key_violation_maps_to_invariant_with_its_constraint() {
        let error = map(
            Some("23503"),
            Some("resource_server_checker_tenant_assignment_fkey"),
        );
        assert!(matches!(
            error,
            RegistryError::Invariant {
                kind: InvariantKind::ForeignKey,
                constraint: Some("resource_server_checker_tenant_assignment_fkey")
            }
        ));
        assert_eq!(
            error.to_string(),
            "registry write violates foreign key constraint \
             resource_server_checker_tenant_assignment_fkey"
        );
        assert_redacted(&error);
    }

    #[test]
    fn check_violation_keeps_the_name_that_tells_bound_from_character_rule() {
        for name in [
            "resource_server_audience_octet_length_check",
            "resource_server_audience_no_space_check",
            "resource_server_audience_printable_check",
            "skyoauth_scope_list_check",
        ] {
            let error = map(Some("23514"), Some(name));
            match &error {
                RegistryError::Invariant {
                    kind: InvariantKind::Check,
                    constraint: Some(constraint),
                } => assert_eq!(*constraint, name),
                other => panic!("{other:?}"),
            }
            assert_redacted(&error);
        }
    }

    #[test]
    fn trust_binding_and_grant_constraints_map_by_name() {
        for name in [
            "trust_source_cluster_id_key",
            "service_grant_binding_pkey",
            "principal_binding_tenant_id_name_key",
        ] {
            let error = map(Some("23505"), Some(name));
            assert!(
                matches!(error, RegistryError::AlreadyExists { constraint } if constraint == name),
                "{error:?}"
            );
            assert_redacted(&error);
        }
        for (code, kind, name) in [
            (
                "23503",
                InvariantKind::ForeignKey,
                "service_grant_binding_binding_id_fkey",
            ),
            (
                "23503",
                InvariantKind::ForeignKey,
                "service_identity_resource_server_assignment_fkey",
            ),
            (
                "23514",
                InvariantKind::Check,
                "trust_source_token_review_fields_kind_check",
            ),
            (
                "23514",
                InvariantKind::Check,
                "service_grant_resource_server_server_id_octet_length_check",
            ),
            (
                "23514",
                InvariantKind::Check,
                "trust_keyset_version_validity_check",
            ),
        ] {
            let error = map(Some(code), Some(name));
            match &error {
                RegistryError::Invariant {
                    kind: actual,
                    constraint: Some(constraint),
                } => assert_eq!((*actual, *constraint), (kind, name)),
                other => panic!("{other:?}"),
            }
            assert_redacted(&error);
        }
        // The deferred binding-set check at commit is a guard like any other.
        assert!(matches!(map(Some("SK001"), None), RegistryError::Guard));
    }

    /// A principal name taken in its tenant and kind is `AlreadyExists`
    /// naming the `0002` key, as every other unique name; its bound and its
    /// control-character rule are named checks.
    #[test]
    fn principal_name_constraints_map_by_name() {
        let error = map(Some("23505"), Some("principal_tenant_id_kind_name_key"));
        assert!(
            matches!(
                error,
                RegistryError::AlreadyExists {
                    constraint: "principal_tenant_id_kind_name_key"
                }
            ),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "registry row already exists (unique principal_tenant_id_kind_name_key)"
        );
        assert_redacted(&error);
        for constraint in [
            "principal_name_octet_length_check",
            "principal_name_no_control_check",
        ] {
            let error = map(Some("23514"), Some(constraint));
            assert!(
                matches!(
                    error,
                    RegistryError::Invariant {
                        kind: InvariantKind::Check,
                        constraint: Some(name)
                    } if name == constraint
                ),
                "{error:?}"
            );
            assert_eq!(
                error.to_string(),
                format!("registry write violates check constraint {constraint}")
            );
            assert_redacted(&error);
        }
    }

    /// The `0011` egress guard's `23514` names a destination column and
    /// maps to `EgressEntryEnabled`, never `Check`; a `40001` or `40P01`
    /// naming it is still `Retry`, and the other checks of the destination
    /// columns keep `Check`.
    #[test]
    fn the_egress_guard_names_map_to_their_own_invariant_kind() {
        assert!(EGRESS_ENTRY_ENABLED.windows(2).all(|w| w[0] < w[1]));
        for name in EGRESS_ENTRY_ENABLED {
            assert_eq!(known_constraint(name), Some(name));
            let error = map(Some("23514"), Some(name));
            match &error {
                RegistryError::Invariant {
                    kind: InvariantKind::EgressEntryEnabled,
                    constraint: Some(constraint),
                } => assert_eq!(*constraint, name),
                other => panic!("{other:?}"),
            }
            assert_eq!(
                error.to_string(),
                format!("registry write violates enabled-egress-entry constraint {name}")
            );
            assert_eq!(
                format!("{error:?}"),
                format!("Invariant {{ kind: EgressEntryEnabled, constraint: Some({name:?}) }}")
            );
            assert_redacted(&error);
            for code in ["40001", "40P01"] {
                assert!(
                    matches!(map(Some(code), Some(name)), RegistryError::Retry(_)),
                    "{code}"
                );
            }
        }
        for name in [
            "trust_source_discovery_url_check",
            "trust_source_token_review_endpoint_no_space_check",
        ] {
            let error = map(Some("23514"), Some(name));
            assert!(
                matches!(
                    error,
                    RegistryError::Invariant {
                        kind: InvariantKind::Check,
                        constraint: Some(constraint)
                    } if constraint == name
                ),
                "{error:?}"
            );
        }
    }

    /// The `0005` approval, audit and revocation guards' `23514` names map to
    /// `SameTenantOperation` and `DistinctApprover`, never `Check`; a
    /// `40001` or `40P01` naming one is still `Retry`, and the foreign keys
    /// and the other checks of the same columns keep their kinds.
    #[test]
    fn the_operation_guard_names_map_to_their_own_invariant_kinds() {
        assert!(SAME_TENANT_OPERATION.windows(2).all(|w| w[0] < w[1]));
        for (names, kind, text, debug) in [
            (
                &SAME_TENANT_OPERATION[..],
                InvariantKind::SameTenantOperation,
                "same-tenant-operation",
                "SameTenantOperation",
            ),
            (
                &DISTINCT_APPROVER[..],
                InvariantKind::DistinctApprover,
                "distinct-approver",
                "DistinctApprover",
            ),
        ] {
            for &name in names {
                assert_eq!(known_constraint(name), Some(name));
                let error = map(Some("23514"), Some(name));
                match &error {
                    RegistryError::Invariant {
                        kind: mapped,
                        constraint: Some(constraint),
                    } => assert_eq!((*mapped, *constraint), (kind, name)),
                    other => panic!("{other:?}"),
                }
                assert_eq!(
                    error.to_string(),
                    format!("registry write violates {text} constraint {name}")
                );
                assert_eq!(
                    format!("{error:?}"),
                    format!("Invariant {{ kind: {debug}, constraint: Some({name:?}) }}")
                );
                assert_redacted(&error);
                for code in ["40001", "40P01"] {
                    assert!(
                        matches!(map(Some(code), Some(name)), RegistryError::Retry(_)),
                        "{code}"
                    );
                }
            }
        }
        for (code, name, kind) in [
            (
                "23503",
                "administrative_operation_approves_operation_id_fkey",
                InvariantKind::ForeignKey,
            ),
            (
                "23503",
                "administrative_operation_revocation_operation_id_fkey",
                InvariantKind::ForeignKey,
            ),
            (
                "23514",
                "administrative_operation_approves_self_check",
                InvariantKind::Check,
            ),
            (
                "23514",
                "administrative_operation_revokes_self_check",
                InvariantKind::Check,
            ),
        ] {
            let error = map(Some(code), Some(name));
            assert!(
                matches!(
                    error,
                    RegistryError::Invariant {
                        kind: mapped,
                        constraint: Some(constraint)
                    } if mapped == kind && constraint == name
                ),
                "{error:?}"
            );
        }
    }

    /// The `0010` guards' `23514` names their trigger and maps to
    /// `AssignmentActive`, never `Check`; a `23503` of the same table's
    /// assignment key stays `ForeignKey`, and a `40001` or `40P01` naming it
    /// is still `Retry`.
    #[test]
    fn an_inactive_assignment_maps_to_its_own_invariant_kind() {
        assert!(ASSIGNMENT_ACTIVE.windows(2).all(|w| w[0] < w[1]));
        assert!(HUMAN_ASSIGNMENT_ACTIVE.windows(2).all(|w| w[0] < w[1]));
        for name in ASSIGNMENT_ACTIVE.into_iter().chain(HUMAN_ASSIGNMENT_ACTIVE) {
            assert_eq!(known_constraint(name), Some(name));
            let error = map(Some("23514"), Some(name));
            match &error {
                RegistryError::Invariant {
                    kind: InvariantKind::AssignmentActive,
                    constraint: Some(constraint),
                } => assert_eq!(*constraint, name),
                other => panic!("{other:?}"),
            }
            assert_eq!(
                error.to_string(),
                format!("registry write violates active-assignment constraint {name}")
            );
            assert_eq!(
                format!("{error:?}"),
                format!("Invariant {{ kind: AssignmentActive, constraint: Some({name:?}) }}")
            );
            assert_redacted(&error);
            for code in ["40001", "40P01"] {
                assert!(
                    matches!(map(Some(code), Some(name)), RegistryError::Retry(_)),
                    "{code}"
                );
            }
        }
        for name in [
            "service_grant_resource_server_assignment_fkey",
            "service_identity_resource_server_assignment_fkey",
            "oauth_client_resource_server_assignment_fkey",
            "human_access_policy_assignment_fkey",
        ] {
            let error = map(Some("23503"), Some(name));
            assert!(
                matches!(
                    error,
                    RegistryError::Invariant {
                        kind: InvariantKind::ForeignKey,
                        constraint: Some(constraint)
                    } if constraint == name
                ),
                "{error:?}"
            );
        }
        // Other checks of the same tables keep `Check`.
        let error = map(
            Some("23514"),
            Some("service_grant_resource_server_server_id_octet_length_check"),
        );
        assert!(
            matches!(
                error,
                RegistryError::Invariant {
                    kind: InvariantKind::Check,
                    ..
                }
            ),
            "{error:?}"
        );
    }

    #[test]
    fn serialization_failure_and_deadlock_map_to_retry_with_the_raw_source() {
        for (code, constraint) in [
            ("40001", None),
            ("40P01", None),
            // A constraint name does not make it a constraint error.
            ("40001", Some("tenant_pkey")),
        ] {
            let error = map(Some(code), constraint);
            // Never StaleRevision: the caller retries the transaction.
            assert!(matches!(error, RegistryError::Retry(_)), "{error:?}");
            assert_eq!(
                error.to_string(),
                format!(
                    "registry transaction aborted (SQLSTATE {code}); retry the whole transaction"
                )
            );
            assert_eq!(
                format!("{error:?}"),
                format!(r#"Retry {{ sqlstate: Some("{code}"), .. }}"#)
            );
            assert_redacted(&error);
            let source = error
                .source()
                .and_then(|source| source.downcast_ref::<sqlx::Error>())
                .and_then(sqlx::Error::as_database_error)
                .expect("the raw database error");
            assert_eq!(source.code().as_deref(), Some(code));
            assert_eq!(source.message(), SECRET);
        }
        // Only those two: the other class 40 codes stay `Other`.
        for code in ["40000", "40002", "40003"] {
            assert!(
                matches!(map(Some(code), None), RegistryError::Other(_)),
                "{code}"
            );
        }
        let error = RegistryError::Retry(sqlx::Error::PoolTimedOut);
        assert_eq!(
            error.to_string(),
            "registry transaction aborted; retry the whole transaction"
        );
        assert_eq!(format!("{error:?}"), "Retry { sqlstate: None, .. }");
    }

    #[test]
    fn not_null_violation_maps_to_invariant_without_a_name() {
        let error = map(Some("23502"), None);
        assert!(matches!(
            error,
            RegistryError::Invariant {
                kind: InvariantKind::NotNull,
                constraint: None
            }
        ));
        assert_eq!(
            error.to_string(),
            "registry write violates a not-null constraint"
        );
    }

    #[test]
    fn guard_sqlstate_maps_to_guard() {
        let error = map(Some("SK001"), None);
        assert!(matches!(error, RegistryError::Guard));
        assert_eq!(
            error.to_string(),
            "registry write rejected by a schema guard (SK001)"
        );
        assert_redacted(&error);
    }

    #[test]
    fn unknown_constraints_and_codes_map_to_other_without_their_message() {
        for (code, constraint) in [
            (Some("23505"), Some("some_later_table_key")),
            (Some("23505"), None),
            (Some("23503"), Some("some_later_table_fkey")),
            (Some("23514"), None),
            (Some("54000"), None),
            (Some("P0001"), None),
            (None, Some("tenant_pkey")),
        ] {
            let error = map(code, constraint);
            assert!(matches!(error, RegistryError::Other(_)), "{error:?}");
            assert!(error.source().is_some());
            assert_redacted(&error);
        }
        let error = map(Some("54000"), None);
        assert_eq!(
            error.to_string(),
            "registry database error (SQLSTATE 54000)"
        );
        assert_eq!(
            format!("{error:?}"),
            r#"Other { sqlstate: Some("54000"), .. }"#
        );
    }

    #[test]
    fn non_database_errors_map_to_other() {
        let error = RegistryError::from(sqlx::Error::PoolTimedOut);
        assert!(matches!(error, RegistryError::Other(_)));
        assert_eq!(error.to_string(), "registry database error");
        assert_eq!(format!("{error:?}"), "Other { sqlstate: None, .. }");
    }

    #[test]
    fn an_unreadable_timestamp_names_table_and_column_but_not_the_row() {
        let error = RegistryError::from(sqlx::Error::ColumnDecode {
            index: "created_at_us".into(),
            source: Box::new(UnreadableTimestamp {
                table: "tenant",
                column: "created_at",
                id: "user-value-id".into(),
            }),
        });
        match &error {
            RegistryError::UnreadableTimestamp { table, column, id } => {
                assert_eq!(
                    (*table, *column, &id[..]),
                    ("tenant", "created_at", "user-value-id")
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            error.to_string(),
            "registry row has a tenant.created_at outside the readable timestamp range"
        );
        assert_eq!(
            format!("{error:?}"),
            r#"UnreadableTimestamp { table: "tenant", column: "created_at", .. }"#
        );
        assert_redacted(&error);
        assert!(error.source().is_none());
        // Any other decode error stays `Other`.
        let error = RegistryError::from(sqlx::Error::ColumnDecode {
            index: "created_at_us".into(),
            source: "timestamp out of range".into(),
        });
        assert!(matches!(error, RegistryError::Other(_)), "{error:?}");
    }

    #[test]
    fn the_decode_error_carrier_prints_no_row_id() {
        let carrier = UnreadableTimestamp {
            table: "tenant",
            column: "created_at",
            id: "user-value-id".into(),
        };
        assert_eq!(
            format!("{carrier:?}"),
            r#"UnreadableTimestamp { table: "tenant", column: "created_at", .. }"#
        );
        // Nor does the decode error that carries it.
        let error = sqlx::Error::ColumnDecode {
            index: "created_at_us".into(),
            source: Box::new(carrier),
        };
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains("user-value"), "{text}");
        }
    }

    #[test]
    fn plain_outcomes_display_without_values() {
        assert_eq!(
            RegistryError::NotFound.to_string(),
            "registry row not found"
        );
        assert_eq!(format!("{:?}", RegistryError::NotFound), "NotFound");
        assert_eq!(
            RegistryError::StaleRevision.to_string(),
            "registry row is not at the expected revision; read it again"
        );
        assert_eq!(
            format!("{:?}", RegistryError::StaleRevision),
            "StaleRevision"
        );
        assert!(RegistryError::Guard.source().is_none());
    }

    #[test]
    fn a_reserved_actor_id_displays_without_the_id() {
        let error = RegistryError::ReservedActorId;
        assert_eq!(
            error.to_string(),
            "registry ID is reserved for an actor that is not an operator identity"
        );
        assert_eq!(format!("{error:?}"), "ReservedActorId");
        assert!(error.source().is_none());
    }

    #[test]
    fn a_required_predicate_displays_the_claim_and_the_problem() {
        assert_eq!(PredicateProblem::Missing.to_string(), "missing");
        assert_eq!(PredicateProblem::Empty.to_string(), "empty");
        let error = RegistryError::RequiredPredicate {
            claim: "repository_owner_id",
            problem: PredicateProblem::Missing,
        };
        assert_eq!(
            error.to_string(),
            "registry binding's required predicate repository_owner_id is missing"
        );
        assert_eq!(
            format!("{error:?}"),
            "RequiredPredicate { claim: \"repository_owner_id\", problem: Missing }"
        );
        assert!(error.source().is_none());
        let error = RegistryError::RequiredPredicate {
            claim: "sub",
            problem: PredicateProblem::Empty,
        };
        assert_eq!(
            error.to_string(),
            "registry binding's required predicate sub is empty"
        );
        assert_eq!(
            format!("{error:?}"),
            "RequiredPredicate { claim: \"sub\", problem: Empty }"
        );
    }
}
