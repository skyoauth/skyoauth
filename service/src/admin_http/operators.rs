//! The operator routes (S5d): the enrollment, credential add (a rotation),
//! identity disable and credential revocation under `/admin/v1/operators`,
//! the role binding create, enable and disable under
//! `/admin/v1/operator-roles`, the three lists of those rows and the
//! single-object read of each (see the module docs of
//! [`crate::admin_http`], "Operators and role bindings").
//!
//! Every route is an instance `security_admin`'s. A write is the request
//! layer ([`AdminWrite`], [`parameter`], [`no_nul`]), then [`run_write`] with
//! no ID of its own: the [`crate::admin`] operator writes take theirs from
//! the state's generator, in the order their module docs give, and decide
//! everything else: the authorization, the gate (`acknowledge_widening`,
//! the policy row, the mode: applied at once with the toggle off or under
//! `single_actor_mode`, else a pending instance operation), the checks and
//! the audit events. A route adds no check of its own but the one of a
//! credential's path: the credential must be the path operator's.
//!
//! A list, and a single-object read, reads in one `REPEATABLE READ`,
//! `READ ONLY` transaction: the caller's instance `security_admin` binding,
//! then the page or the row, so both see one snapshot; a credential that
//! authenticates no one is 401, a usable one without the role 403, before
//! any row is read.

use std::str::FromStr;

use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, Unexpected},
};
use sqlx::{PgConnection, Postgres, Transaction};

use super::dry_run::{Preview, Target};
use super::keysets::{WireStatus, status};
use super::objects::{
    CredentialObject, CredentialSummaryObject, EnrolledObject, OperatorObject, RoleBindingObject,
};
use super::operations::{ListParams, OperationBody, end_read, list_query, next, read_as, store};
use super::write::{
    AdminWrite, Runner, WRITE_BODY_LIMIT, WriteCall, Written, acknowledgement, no_acknowledgement,
    no_nul, parameter, required,
};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::admin::{
    AdminRequest, AdminWriteError, Audited, Enrolled, OperatorKey, RoleBindingCreate,
    add_operator_credential, create_role_binding, disable_operator, disable_role_binding,
    enable_role_binding, enroll_operator, revoke_operator_credential,
};
use crate::ids::IdKind;
use crate::jwk::base64url;
use crate::operation::Gated;
use crate::persistence::registry::{
    AdminCredential, AdminRole, OperatorScope, RegistryError, Status, get_admin_credential,
    get_admin_identity, get_admin_role_binding, list_admin_credentials, list_admin_identities,
    list_admin_role_bindings,
};

/// The body of an enrollment and of a credential add: the key's DER
/// `SubjectPublicKeyInfo` as canonical unpadded base64url (the form an
/// operation's plan stores it in) and the trust anchor reference, both
/// required, and `acknowledge_widening`, which may be left out (false). No
/// ID: the server generates them; no identity string: the server derives it
/// from the key.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KeyBody {
    #[serde(deserialize_with = "der")]
    public_key_der: Vec<u8>,
    trust_anchor_ref: String,
    #[serde(default)]
    acknowledge_widening: bool,
}

impl KeyBody {
    fn into_key(self) -> (OperatorKey, bool) {
        let key = OperatorKey {
            public_key_der: self.public_key_der,
            trust_anchor_ref: self.trust_anchor_ref,
        };
        (key, self.acknowledge_widening)
    }
}

/// A key's bytes: canonical unpadded base64url, anything else a malformed
/// body (400). Whether they are a key the server accepts is the write's
/// check (also 400). Also a checker create's key (`checkers`).
pub(super) fn der<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    let text = String::deserialize(deserializer)?;
    base64url::decode(&text)
        .map_err(|_| de::Error::invalid_value(Unexpected::Str("..."), &"unpadded base64url"))
}

/// The body of an identity disable and of a credential revocation: exactly
/// `{"status":"disabled"}`. Neither row is enabled again by any route: no
/// identity re-enable exists (it would widen, putting the identity's
/// credentials and bindings live again, so it would be a gated write of its
/// own), and a revocation is permanent; so `"enabled"`, as any other value,
/// is a malformed body (400).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DisableBody {
    #[serde(deserialize_with = "disabled", rename = "status")]
    _status: (),
}

/// The `status` of a [`DisableBody`]: the JSON string `"disabled"`, as the
/// registry parses a stored status, and nothing else.
fn disabled<'de, D: Deserializer<'de>>(deserializer: D) -> Result<(), D::Error> {
    let text = String::deserialize(deserializer)?;
    match Status::from_str(&text) {
        Ok(Status::Disabled) => Ok(()),
        Ok(Status::Enabled) | Err(_) => Err(de::Error::invalid_value(
            Unexpected::Str(&text),
            &r#""disabled""#,
        )),
    }
}

/// The body of a role binding create: the operator, the role and the
/// scope (`tenant_id`, `null` for the instance; required), and
/// `acknowledge_widening`, which may be left out (false). No binding ID:
/// the server generates it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BindingBody {
    admin_id: String,
    #[serde(deserialize_with = "role")]
    role: AdminRole,
    #[serde(deserialize_with = "required")]
    tenant_id: Option<String>,
    #[serde(default)]
    acknowledge_widening: bool,
}

/// A `role`: one of the five role names as the registry stores them, and
/// nothing else (400).
fn role<'de, D: Deserializer<'de>>(deserializer: D) -> Result<AdminRole, D::Error> {
    let text = String::deserialize(deserializer)?;
    AdminRole::from_str(&text)
        .map_err(|_| de::Error::invalid_value(Unexpected::Str(&text), &"an operator role"))
}

/// The body of a role binding enable or disable: the new `status` and the
/// binding's `expected_revision`, both required, and
/// `acknowledge_widening`, which may be left out (false) and which only an
/// enable needs. A binding's operator, role and scope are immutable, so
/// `status` is its one mutable member.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BindingStatusBody {
    #[serde(deserialize_with = "status")]
    status: WireStatus,
    expected_revision: i64,
    #[serde(default)]
    acknowledge_widening: bool,
}

acknowledgement!(KeyBody, BindingBody, BindingStatusBody);
no_acknowledgement!(DisableBody);

/// One page of operators.
#[derive(Debug, Serialize)]
pub(super) struct OperatorsPage {
    operators: Vec<OperatorObject>,
    next: Option<String>,
}

/// One page of an operator's credentials, as summaries.
#[derive(Debug, Serialize)]
pub(super) struct CredentialsPage {
    credentials: Vec<CredentialSummaryObject>,
    next: Option<String>,
}

/// One page of role bindings.
#[derive(Debug, Serialize)]
pub(super) struct RolesPage {
    operator_roles: Vec<RoleBindingObject>,
    next: Option<String>,
}

/// The request of a [`crate::admin`] write: the authenticated identity,
/// the state's generator and the request's time (the egress routes'
/// too).
pub(super) fn admin_request<'a, const N: usize>(call: &WriteCall<'a, N>) -> AdminRequest<'a> {
    AdminRequest {
        public_identity: call.public_identity,
        ids: call.generator,
        now: call.now,
    }
}

/// No ID of the route's own (see the module docs).
const NO_IDS: [IdKind; 0] = [];

/// A gated write's answer: the applied row, as `applied` wraps it, or the
/// pending instance operation (202), read back in the write's transaction
/// (the egress routes' too).
pub(super) async fn gated<T, O>(
    transaction: &mut Transaction<'static, Postgres>,
    gated: Gated<T>,
    applied: impl FnOnce(T) -> Result<Written<O, OperationBody>, RegistryError>,
) -> Result<Written<O, OperationBody>, AdminWriteError> {
    gated_in(transaction, None, gated, applied).await
}

/// [`gated`] for a write whose pending operation is of the tenant
/// `tenant_id` (`Some`; the binding routes') or of the instance (`None`):
/// the operation is read back on its own path.
pub(super) async fn gated_in<T, O>(
    transaction: &mut Transaction<'static, Postgres>,
    tenant_id: Option<&str>,
    gated: Gated<T>,
    applied: impl FnOnce(T) -> Result<Written<O, OperationBody>, RegistryError>,
) -> Result<Written<O, OperationBody>, AdminWriteError> {
    match gated {
        Gated::Applied(row) => Ok(applied(row)?),
        Gated::Pending(operation) => Ok(Written::Pending(
            OperationBody::pending(transaction, tenant_id, &operation).await?,
        )),
    }
}

/// `POST /admin/v1/operators`: an enrollment, 201 with the operator and its
/// first credential when it applied, 202 with the pending
/// `operator_enroll` operation otherwise.
pub(super) async fn enroll<R: Runner>(
    State(state): State<AdminState>,
    write: AdminWrite<KeyBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<EnrolledObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let (key, acknowledge_widening) = body.into_key();
    // The key itself is in no read (the credential shows its fingerprint,
    // and its algorithm, which the row keeps, nowhere).
    let preview = Preview::create(|enrolled: &EnrolledObject| {
        let (admin, credential) = enrolled.ids();
        vec![
            Target::Operator {
                admin: admin.to_owned(),
            },
            Target::Credential {
                admin: admin.to_owned(),
                credential: credential.to_owned(),
            },
        ]
    })
    .not_shown(&["public_key_der"]);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let request = admin_request(&call);
            let written =
                enroll_operator(transaction, &request, &key, acknowledge_widening).await?;
            gated(transaction, written, |enrolled: Enrolled| {
                let object = EnrolledObject::new(enrolled.identity.row, enrolled.credential.row)?;
                Ok(Written::Created(object))
            })
            .await
        })
    })
    .await
}

/// `PATCH /admin/v1/operators/{admin}`: the identity's disable, never
/// gated, 200 with the operator.
pub(super) async fn disable<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<DisableBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<OperatorObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, .. } = write;
    let Path(admin_id) = parameter(path)?;
    no_nul([admin_id.as_str()])?;
    let preview = Preview::disable(Target::Operator {
        admin: admin_id.clone(),
    });
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let request = admin_request(&call);
            let Audited { row, .. } = disable_operator(transaction, &request, &admin_id).await?;
            let object = OperatorObject::try_from(row)?;
            Ok::<_, AdminWriteError>(Written::Updated(object))
        })
    })
    .await
}

/// `POST /admin/v1/operators/{admin}/credentials`: a credential add (a
/// rotation), 201 with the credential when it applied, 202 with the
/// pending `operator_credential_add` operation otherwise.
pub(super) async fn add_credential<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<KeyBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<CredentialObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path(admin_id) = parameter(path)?;
    no_nul([admin_id.as_str()])?;
    let (key, acknowledge_widening) = body.into_key();
    let admin = admin_id.clone();
    let preview = Preview::create(move |credential: &CredentialObject| {
        vec![Target::Credential {
            admin,
            credential: credential.id().to_owned(),
        }]
    })
    .not_shown(&["public_key_der"]);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let request = admin_request(&call);
            let written = add_operator_credential(
                transaction,
                &request,
                &admin_id,
                &key,
                acknowledge_widening,
            )
            .await?;
            gated(transaction, written, |audited| {
                Ok(Written::Created(CredentialObject::try_from(audited.row)?))
            })
            .await
        })
    })
    .await
}

/// Whether a revocation's `err` can only come after the library read the
/// credential, and so after it authorized the caller: an already revoked
/// one, and the last-`security_admin` check after the write. Every other
/// error can come before (a refused or retryable authorization) or says the
/// credential is missing; it is answered as it is.
fn after_the_credential_read(err: &AdminWriteError) -> bool {
    matches!(
        err,
        AdminWriteError::Registry(RegistryError::StaleRevision)
            | AdminWriteError::LastSecurityAdmin
    )
}

/// A revocation's `result`, held to the path's operator: on `Ok`, and on an
/// error [`after_the_credential_read`], a credential of another operator is
/// [`RegistryError::NotFound`] (404), the bytes of a missing one, and the
/// write is rolled back with it, so neither a success nor such an error
/// says which operator holds it.
async fn of_the_operator(
    transaction: &mut Transaction<'static, Postgres>,
    (admin_id, credential_id): (&str, &str),
    result: Result<Audited<AdminCredential>, AdminWriteError>,
) -> Result<Audited<AdminCredential>, AdminWriteError> {
    let holder = match &result {
        Ok(audited) => audited.row.admin_id.clone(),
        Err(err) if after_the_credential_read(err) => {
            get_admin_credential(&mut **transaction, credential_id)
                .await?
                .admin_id
        }
        Err(_) => return result,
    };
    if holder == admin_id {
        result
    } else {
        Err(RegistryError::NotFound.into())
    }
}

/// `PATCH /admin/v1/operators/{admin}/credentials/{credential}`: the
/// credential's revocation, never gated, 200 with the credential.
pub(super) async fn revoke<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<DisableBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<CredentialObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, .. } = write;
    let Path((admin_id, credential_id)) = parameter(path)?;
    no_nul([admin_id.as_str(), credential_id.as_str()])?;
    let preview = Preview::revoke(Target::Credential {
        admin: admin_id.clone(),
        credential: credential_id.clone(),
    });
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let request = admin_request(&call);
            let result = revoke_operator_credential(transaction, &request, &credential_id).await;
            let ids = (admin_id.as_str(), credential_id.as_str());
            let Audited { row, .. } = of_the_operator(transaction, ids, result).await?;
            let object = CredentialObject::try_from(row)?;
            Ok::<_, AdminWriteError>(Written::Updated(object))
        })
    })
    .await
}

/// `POST /admin/v1/operator-roles`: a role binding create, 201 with the
/// binding when it applied, 202 with the pending
/// `operator_role_binding_create` operation otherwise.
pub(super) async fn create_binding<R: Runner>(
    State(state): State<AdminState>,
    write: AdminWrite<BindingBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<RoleBindingObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let BindingBody {
        admin_id,
        role,
        tenant_id,
        acknowledge_widening,
    } = body;
    let new = RoleBindingCreate {
        admin_id,
        role,
        tenant_id,
    };
    let preview = Preview::create(|binding: &RoleBindingObject| {
        vec![Target::RoleBinding {
            binding: binding.id().to_owned(),
        }]
    });
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let request = admin_request(&call);
            let written =
                create_role_binding(transaction, &request, &new, acknowledge_widening).await?;
            gated(transaction, written, |audited| {
                Ok(Written::Created(RoleBindingObject::from(audited.row)))
            })
            .await
        })
    })
    .await
}

/// `PATCH /admin/v1/operator-roles/{binding}`: `"enabled"` is the gated
/// enable (200 applied, 202 pending `operator_role_binding_enable`),
/// `"disabled"` the disable, never gated (200).
pub(super) async fn update_binding<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<BindingStatusBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<RoleBindingObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path(binding_id) = parameter(path)?;
    no_nul([binding_id.as_str()])?;
    let BindingStatusBody {
        status,
        expected_revision,
        acknowledge_widening,
    } = body;
    let target = Target::RoleBinding {
        binding: binding_id.clone(),
    };
    let preview = Preview::update(target, expected_revision);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let request = admin_request(&call);
            match status {
                WireStatus::Enabled => {
                    let written = enable_role_binding(
                        transaction,
                        &request,
                        &binding_id,
                        expected_revision,
                        acknowledge_widening,
                    )
                    .await?;
                    gated(transaction, written, |audited| {
                        Ok(Written::Updated(RoleBindingObject::from(audited.row)))
                    })
                    .await
                }
                WireStatus::Disabled => {
                    let audited =
                        disable_role_binding(transaction, &request, &binding_id, expected_revision)
                            .await?;
                    Ok(Written::Updated(RoleBindingObject::from(audited.row)))
                }
            }
        })
    })
    .await
}

/// The transaction of a list (see the module docs), and of the instance
/// security policy's read (`policy`), once the caller is an instance
/// `security_admin` in it (401 or 403 before any row is read, as
/// [`read_as`] says): the toggle's role and scope.
pub(super) async fn security_admin_read(
    state: &AdminState,
    peer: &AdminPeer,
) -> Result<Transaction<'static, Postgres>, AdminHttpError> {
    let [(scope, role)] = security_admin();
    read_as(state, peer, scope, role).await
}

/// The read class of [`security_admin_read`]: an instance `security_admin`.
pub(super) fn security_admin() -> [(OperatorScope<'static>, AdminRole); 1] {
    [(OperatorScope::Instance, AdminRole::SecurityAdmin)]
}

/// `GET /admin/v1/operators`: one page of operators by ID.
pub(super) async fn list_operators(
    peer: AdminPeer,
    State(state): State<AdminState>,
    query: ListParams,
) -> Result<Json<OperatorsPage>, AdminHttpError> {
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = security_admin_read(&state, &peer).await?;
    let rows = list_admin_identities(&mut *transaction, page)
        .await
        .map_err(store)?;
    end_read(transaction).await?;
    let ids: Vec<&str> = rows.iter().map(|row| row.id.as_str()).collect();
    let next = next(page, &ids);
    let operators = rows
        .into_iter()
        .map(OperatorObject::try_from)
        .collect::<Result<_, _>>()
        .map_err(store)?;
    Ok(Json(OperatorsPage { operators, next }))
}

/// `GET /admin/v1/operators/{admin}`: the operator, as the list lists it
/// and as its disable answers it (the bare object, as an operation read
/// answers its operation); an operator that does not exist is 404.
pub(super) async fn read_operator(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<OperatorObject>, AdminHttpError> {
    let Path(admin_id) = parameter(path)?;
    no_nul([admin_id.as_str()])?;
    let mut transaction = security_admin_read(&state, &peer).await?;
    let operator = operator(&mut transaction, &admin_id).await?;
    end_read(transaction).await?;
    Ok(Json(operator))
}

/// The operator as [`read_operator`] answers it, read on `connection` (by
/// `read_operator`, and by a dry run).
pub(super) async fn operator(
    connection: &mut PgConnection,
    admin_id: &str,
) -> Result<OperatorObject, AdminHttpError> {
    let row = get_admin_identity(&mut *connection, admin_id)
        .await
        .map_err(store)?;
    OperatorObject::try_from(row).map_err(store)
}

/// `GET /admin/v1/operators/{admin}/credentials/{credential}`: the
/// credential, as its add and its revocation answer it (the bare object,
/// its public identity and trust anchor reference included, which the
/// list's summary leaves out); a credential that is not the path
/// operator's, another operator's included, is 404, the bytes of a missing
/// one.
pub(super) async fn read_credential(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<CredentialObject>, AdminHttpError> {
    let Path((admin_id, credential_id)) = parameter(path)?;
    no_nul([admin_id.as_str(), credential_id.as_str()])?;
    let mut transaction = security_admin_read(&state, &peer).await?;
    let credential = credential(&mut transaction, &admin_id, &credential_id).await?;
    end_read(transaction).await?;
    Ok(Json(credential))
}

/// The credential as [`read_credential`] answers it, read on `connection`
/// (by `read_credential`, and by a dry run): one of another operator is
/// 404.
pub(super) async fn credential(
    connection: &mut PgConnection,
    admin_id: &str,
    credential_id: &str,
) -> Result<CredentialObject, AdminHttpError> {
    let row = get_admin_credential(&mut *connection, credential_id)
        .await
        .map_err(store)?;
    if row.admin_id != admin_id {
        return Err(store(RegistryError::NotFound));
    }
    CredentialObject::try_from(row).map_err(store)
}

/// `GET /admin/v1/operator-roles/{binding}`: the role binding, as the list
/// lists it and as its create, enable and disable answer it (the bare
/// object); a binding that does not exist is 404.
pub(super) async fn read_binding(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<RoleBindingObject>, AdminHttpError> {
    let Path(binding_id) = parameter(path)?;
    no_nul([binding_id.as_str()])?;
    let mut transaction = security_admin_read(&state, &peer).await?;
    let binding = role_binding(&mut transaction, &binding_id).await?;
    end_read(transaction).await?;
    Ok(Json(binding))
}

/// The role binding as [`read_binding`] answers it, read on `connection`
/// (by `read_binding`, and by a dry run).
pub(super) async fn role_binding(
    connection: &mut PgConnection,
    binding_id: &str,
) -> Result<RoleBindingObject, AdminHttpError> {
    let row = get_admin_role_binding(&mut *connection, binding_id)
        .await
        .map_err(store)?;
    Ok(RoleBindingObject::from(row))
}

/// `GET /admin/v1/operators/{admin}/credentials`: one page of the
/// operator's credentials by ID, revoked ones included, as summaries; an
/// operator that does not exist is 404.
pub(super) async fn list_credentials(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    query: ListParams,
) -> Result<Json<CredentialsPage>, AdminHttpError> {
    let Path(admin_id) = parameter(path)?;
    no_nul([admin_id.as_str()])?;
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = security_admin_read(&state, &peer).await?;
    get_admin_identity(&mut *transaction, &admin_id)
        .await
        .map_err(store)?;
    let rows = list_admin_credentials(&mut *transaction, &admin_id, page)
        .await
        .map_err(store)?;
    end_read(transaction).await?;
    let ids: Vec<&str> = rows.iter().map(|row| row.id.as_str()).collect();
    let next = next(page, &ids);
    let credentials = rows
        .into_iter()
        .map(CredentialSummaryObject::try_from)
        .collect::<Result<_, _>>()
        .map_err(store)?;
    Ok(Json(CredentialsPage { credentials, next }))
}

/// `GET /admin/v1/operator-roles`: one page of role bindings by ID,
/// disabled ones included.
pub(super) async fn list_roles(
    peer: AdminPeer,
    State(state): State<AdminState>,
    query: ListParams,
) -> Result<Json<RolesPage>, AdminHttpError> {
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = security_admin_read(&state, &peer).await?;
    let rows = list_admin_role_bindings(&mut *transaction, page)
        .await
        .map_err(store)?;
    end_read(transaction).await?;
    let ids: Vec<&str> = rows.iter().map(|row| row.id.as_str()).collect();
    let next = next(page, &ids);
    let operator_roles = rows.into_iter().map(RoleBindingObject::from).collect();
    Ok(Json(RolesPage {
        operator_roles,
        next,
    }))
}

#[cfg(test)]
pub(super) mod tests {
    use axum::{
        http::{StatusCode, header},
        response::IntoResponse,
    };

    use super::*;

    /// The page of `operators` and `next`, as [`super::list_operators`]
    /// builds one (the shared bodies' test in `operations.rs`).
    pub(in crate::admin_http) fn operators_page(
        operators: Vec<OperatorObject>,
        next: Option<String>,
    ) -> OperatorsPage {
        OperatorsPage { operators, next }
    }

    /// The page of `credentials` and `next`, as
    /// [`super::list_credentials`] builds one.
    pub(in crate::admin_http) fn credentials_page(
        credentials: Vec<CredentialSummaryObject>,
        next: Option<String>,
    ) -> CredentialsPage {
        CredentialsPage { credentials, next }
    }

    /// The page of `operator_roles` and `next`, as [`super::list_roles`]
    /// builds one.
    pub(in crate::admin_http) fn roles_page(
        operator_roles: Vec<RoleBindingObject>,
        next: Option<String>,
    ) -> RolesPage {
        RolesPage {
            operator_roles,
            next,
        }
    }

    /// A list's store failure maps as on every other route: a
    /// [`RegistryError::Retry`] (`40001`, `40P01`) is 503 with
    /// `Retry-After: 1`, an unavailable store 503 without it, and a missing
    /// operator 404.
    #[test]
    fn a_list_maps_its_store_failures_as_every_route() {
        let cases = [
            (
                RegistryError::Retry(sqlx::Error::RowNotFound),
                StatusCode::SERVICE_UNAVAILABLE,
                Some("1"),
            ),
            (
                RegistryError::Other(sqlx::Error::PoolTimedOut),
                StatusCode::SERVICE_UNAVAILABLE,
                None,
            ),
            (RegistryError::NotFound, StatusCode::NOT_FOUND, None),
        ];
        for (err, status, retry_after) in cases {
            let response = store(err).into_response();
            assert_eq!(response.status(), status);
            assert_eq!(
                response
                    .headers()
                    .get(header::RETRY_AFTER)
                    .map(|value| value.to_str().unwrap()),
                retry_after
            );
        }
    }
}
