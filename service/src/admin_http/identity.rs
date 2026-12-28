//! The instance-identity read, `GET /admin/v1/instance-identity`
//! (public-api OQ-API-16; lead decision, 2026-12-03): the installation's
//! `instance_id` (identity-registry IR-057) and nothing else, for every
//! authenticated operator; see the module docs of [`crate::admin_http`],
//! "The instance identity".

use axum::{Json, extract::State};
use serde::Serialize;

use super::operations::{end_read, read_as_any_binding, store};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::persistence::registry::{
    RegistryError, get_instance_security_policy, is_lowercase_uuid_v7,
};

/// The body of the read: exactly `{"instance_id":"<UUIDv7>"}`, no other
/// member.
#[derive(Debug, Serialize)]
pub(super) struct InstanceIdentity {
    instance_id: String,
}

/// `GET /admin/v1/instance-identity`: the `instance_id` of the instance
/// security policy row, the one row of its table. Every authenticated
/// operator's, in one `REPEATABLE READ`, `READ ONLY` transaction
/// ([`read_as_any_binding`]): the anchored check and the caller's usable
/// credential with an enabled binding of any role, instance or tenant, a
/// binding on a disabled tenant not counting (401 for a credential that
/// authenticates no one, 403 for a usable one without such a binding), then
/// the row. It writes nothing and takes no query (one is ignored, as on the
/// policy's read). It has no 404: a stored `instance_id` that is not a
/// lowercase hyphenated UUIDv7 (the database checks only its length) is
/// 500 `server_error`, a data-integrity state that no retry clears. A
/// missing row never reaches this read with a real peer: the anchored
/// check reads the policy row first and fails closed, 503
/// `auth_unavailable` with `Retry-After: 1` (the lead's ruling,
/// 2026-12-28); past it (the test-only unchecked peer) it is 500 too.
/// Neither state is reachable through the service, whose start and
/// bootstrap write a UUIDv7 before any operator exists.
pub(super) async fn read(
    peer: AdminPeer,
    State(state): State<AdminState>,
) -> Result<Json<InstanceIdentity>, AdminHttpError> {
    let mut transaction = read_as_any_binding(&state, &peer).await?;
    let policy = get_instance_security_policy(&mut *transaction)
        .await
        .map_err(|err| match err {
            // No row after the authorization: the store's integrity, not a
            // path the caller named (a 404 would say the route or the
            // object is not there).
            RegistryError::NotFound => store(RegistryError::Other(sqlx::Error::RowNotFound)),
            other => store(other),
        })?;
    end_read(transaction).await?;
    if !is_lowercase_uuid_v7(&policy.instance_id) {
        return Err(store(RegistryError::Other(sqlx::Error::Decode(
            "the stored instance_id is not a lowercase UUIDv7".into(),
        ))));
    }
    Ok(Json(InstanceIdentity {
        instance_id: policy.instance_id,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The body is the one member, as written by the router's `Json`.
    #[test]
    fn the_body_is_exactly_the_instance_id() {
        let body = InstanceIdentity {
            instance_id: "019a9f3c-5b2e-7c41-9d8e-0123456789ab".into(),
        };
        assert_eq!(
            serde_json::to_string(&body).unwrap(),
            "{\"instance_id\":\"019a9f3c-5b2e-7c41-9d8e-0123456789ab\"}"
        );
    }
}
