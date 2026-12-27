//! The keyset routes: the create of a tenant's trust keyset, the parent of
//! its versions, its update, the page of a tenant's keysets and the read of
//! one (see the module docs of [`crate::admin_http`], "Keysets").
//!
//! The tenant is the path's, never the body's: the body names no tenant and
//! no keyset ID (the path names the first, the server generates the second,
//! [`IdKind::TrustKeyset`]), so a `tenant_id` or an `id` member is unknown
//! (400). A write is the request layer ([`AdminWrite`] with the default
//! bound, [`parameter`], [`no_nul`]), then [`run_write`] with
//! [`submit_create_keyset`] or [`submit_update_keyset`], which decide
//! everything else: the authorization (the tenant's `trust_admin`, before
//! any target is read), the class of an update (a re-enable or not, from the
//! stored row, never the caller), the gate (`acknowledge_widening`, the
//! policy row, the mode), the disabled tenant's rule, the `0004` checks of
//! the name and the audit event. A route adds no check of its own: an
//! update locks the keyset by the path's tenant and its ID, so a keyset of
//! another tenant is the 404 of a missing one, after the authorization. The
//! `PATCH` has no short form: a status-only body is the full replace with
//! `name` missing (400; public-api API-157's exception is not served for
//! keysets).
//!
//! The reads (`GET .../keysets`, [`list`], and `GET .../keysets/{keyset}`,
//! [`read`]) answer each keyset as the writes do ([`KeysetObject`]), in one
//! `REPEATABLE READ`, `READ ONLY` transaction ([`trust_admin_read`], as the
//! keyset versions reads): the caller's `trust_admin` binding on the path's
//! tenant (401 for a credential that authenticates no one, 403 for a usable
//! one without it, both before any row is read), then the keyset or the
//! page, so both see one snapshot. Neither reads the tenant's status: a
//! disabled tenant's keysets stay readable, as its versions do. A page holds
//! at most `limit` keysets and its body, as written, at most
//! [`KEYSETS_PAGE_BUDGET`] bytes except a page of one keyset, listed alone
//! whatever its size; its `next` is set exactly when a keyset follows.

use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Transaction};

use super::dry_run::{Preview, Target};
use super::keysets::{WireStatus, status, trust_admin_read};
use super::objects::KeysetObject;
use super::operations::{ListParams, OperationBody, end_read, list_query, store};
use super::page_body::{trim, unwritable};
use super::write::{
    AdminWrite, Runner, WRITE_BODY_LIMIT, Written, acknowledgement, no_nul, parameter,
};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::ids::IdKind;
use crate::operation::{Gated, Submission};
use crate::persistence::registry::{
    NewTrustKeyset, TrustKeyset, TrustKeysetChanges, TrustKeysetPage, get_trust_keyset,
    list_trust_keyset_page,
};
use crate::trust::{KeysetWriteError, submit_create_keyset, submit_update_keyset};

/// The body of a create: exactly the new keyset's `name` and `status`, both
/// required, and `acknowledge_widening`, which may be left out (false;
/// every create is widening, a disabled one included). The tenant is the
/// path's and the ID the server's: `tenant_id` and `id` are unknown
/// members (400), as are `revision` and `expected_revision`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateBody {
    name: String,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
    #[serde(default)]
    acknowledge_widening: bool,
}

impl CreateBody {
    /// The new keyset `id` of `tenant_id` (the path's), and the
    /// acknowledgement.
    fn into_new(self, id: &str, tenant_id: &str) -> (NewTrustKeyset, bool) {
        let new = NewTrustKeyset {
            id: id.to_owned(),
            tenant_id: tenant_id.to_owned(),
            name: self.name,
            status: self.status.into(),
        };
        (new, self.acknowledge_widening)
    }
}

/// The body of an update: the keyset's two mutable members, `name` and
/// `status`, both required (a `PATCH` replaces them all), its
/// `expected_revision`, required, and `acknowledge_widening`, which may be
/// left out (false) and which only a re-enable needs (any other update does
/// not read it). The ID and `tenant_id` (immutable) and `revision` are
/// unknown members here (400).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateBody {
    name: String,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
    expected_revision: i64,
    #[serde(default)]
    acknowledge_widening: bool,
}

acknowledgement!(CreateBody, UpdateBody);

impl UpdateBody {
    /// The changes, the expected revision and the acknowledgement.
    fn into_changes(self) -> (TrustKeysetChanges, i64, bool) {
        let changes = TrustKeysetChanges {
            name: self.name,
            status: self.status.into(),
        };
        (changes, self.expected_revision, self.acknowledge_widening)
    }
}

/// The answer of a gated write: the applied keyset, as `applied` wraps it
/// (201 for a create, 200 for an update), or the pending operation (202),
/// read back in the write's transaction. The keyset is the object an
/// approval of its operation answers too ([`KeysetObject`]).
async fn written(
    transaction: &mut Transaction<'static, Postgres>,
    tenant_id: &str,
    gated: Gated<TrustKeyset>,
    applied: fn(KeysetObject) -> Written<KeysetObject, OperationBody>,
) -> Result<Written<KeysetObject, OperationBody>, KeysetWriteError> {
    match gated {
        Gated::Applied(keyset) => Ok(applied(KeysetObject::from(keyset))),
        Gated::Pending(pending) => OperationBody::pending(transaction, Some(tenant_id), &pending)
            .await
            .map(Written::Pending)
            .map_err(KeysetWriteError::Registry),
    }
}

/// `POST /admin/v1/tenants/{tenant}/keysets`: 201 with the keyset when the
/// create applied, 202 with the pending `trust_keyset_create` operation when
/// it needs a second approver. Every create is widening, enabled or
/// disabled.
pub(super) async fn create<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<CreateBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<KeysetObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path(tenant_id) = parameter(path)?;
    no_nul([tenant_id.as_str()])?;
    let kinds = [
        IdKind::TrustKeyset,
        IdKind::AdministrativeOperation,
        IdKind::AuditEvent,
    ];
    let tenant = tenant_id.clone();
    let preview = Preview::create(move |keyset: &KeysetObject| {
        vec![Target::Keyset {
            tenant,
            keyset: keyset.id().to_owned(),
        }]
    });
    R::run(&state, &peer, kinds, preview, |transaction, call| {
        Box::pin(async move {
            let [keyset_id, operation_id, event_id] = &call.ids;
            let (new, acknowledge_widening) = body.into_new(keyset_id, &tenant_id);
            let submission = Submission {
                public_identity: call.public_identity,
                acknowledge_widening,
                operation_id,
                event_id,
                now: call.now,
            };
            let gated = submit_create_keyset(transaction, &submission, &new).await?;
            written(transaction, &tenant_id, gated, Written::Created).await
        })
    })
    .await
}

/// `PATCH /admin/v1/tenants/{tenant}/keysets/{keyset}`: a re-enable (a
/// disabled keyset made enabled, renamed or not) applies (200) or waits for
/// a second approver (202, a pending `trust_keyset_enable`), as a create;
/// every other update (a rename, a disable, both, an unchanged write)
/// applies at once (200) without the acknowledgement. In a disabled tenant
/// only a disable-only update (the status `disabled`, the name the stored
/// one) applies; any other is 409 `tenant_disabled`, after the revision
/// check.
pub(super) async fn update<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<UpdateBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<KeysetObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((tenant_id, keyset_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), keyset_id.as_str()])?;
    let (changes, expected_revision, acknowledge_widening) = body.into_changes();
    let kinds = [IdKind::AdministrativeOperation, IdKind::AuditEvent];
    let target = Target::Keyset {
        tenant: tenant_id.clone(),
        keyset: keyset_id.clone(),
    };
    let preview = Preview::update(target, expected_revision);
    R::run(&state, &peer, kinds, preview, |transaction, call| {
        Box::pin(async move {
            let [operation_id, event_id] = &call.ids;
            let submission = Submission {
                public_identity: call.public_identity,
                acknowledge_widening,
                operation_id,
                event_id,
                now: call.now,
            };
            let gated = submit_update_keyset(
                transaction,
                &submission,
                &tenant_id,
                &keyset_id,
                expected_revision,
                &changes,
            )
            .await?;
            written(transaction, &tenant_id, gated, Written::Updated).await
        })
    })
    .await
}

/// One page of a tenant's keysets: each the object a write answers, and the
/// cursor of the next page (the last ID) when a keyset follows the last one
/// listed, else `null`. As the other lists, a full page with nothing behind
/// it has `next` `null`, and a short page is not the last unless `next` is
/// `null` (the page is also cut by [`KEYSETS_PAGE_BUDGET`]).
#[derive(Debug, Serialize)]
pub(super) struct KeysetsPage {
    keysets: Vec<KeysetObject>,
    next: Option<String>,
}

/// The page budget of the keyset list: 1 MiB, the most bytes a page body
/// holds, measured as [`trimmed`] writes it, except a page of one keyset,
/// listed alone whatever its size (public-api API-163). The same number
/// bounds what [`list_trust_keyset_page`] fetches, by PostgreSQL's estimate
/// of each row. A keyset's row is bounded (an ID of at most 255 bytes and a
/// name of at most 2,048, `0004`), but a name's `"` or `\` is written as two
/// bytes, so 500 keysets, the most `limit` asks, can be a page of over
/// 2 MiB.
pub(super) const KEYSETS_PAGE_BUDGET: usize = 1_048_576;

/// The bytes of a page body besides its keysets, the commas between them
/// and its `next`: `{"keysets":[` (12), `],"next":` (9) and `}` (1).
const PAGE_ENVELOPE: usize = 22;

/// The page of `keysets`, the fetched keysets by ID, where `more` says
/// whether a keyset follows the last of them: the leading keysets whose page
/// body, `{"keysets":[<e1>,...],"next":<n>}` with each element and `<n>`
/// measured as written, is at most `budget` bytes, but always the first,
/// and `next` the last listed ID exactly when a keyset follows it
/// ([`trim`]).
fn trimmed(
    keysets: Vec<KeysetObject>,
    more: bool,
    budget: usize,
) -> Result<KeysetsPage, serde_json::Error> {
    let (keysets, next) = trim(keysets, more, (budget, PAGE_ENVELOPE), KeysetObject::id)?;
    Ok(KeysetsPage { keysets, next })
}

/// `GET /admin/v1/tenants/{tenant}/keysets`: one page of the tenant's
/// keysets by ID byte-wise, enabled and disabled alike, each as a write
/// answers it. The page is bounded by `limit` and by
/// [`KEYSETS_PAGE_BUDGET`]: [`list_trust_keyset_page`] fetches the keysets
/// that PostgreSQL's estimate fits in it, then [`trimmed`] leaves out the
/// trailing ones the page body as written does not fit; `next` is set
/// exactly when a keyset follows the page's last.
pub(super) async fn list(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    query: ListParams,
) -> Result<Json<KeysetsPage>, AdminHttpError> {
    let Path(tenant_id) = parameter(path)?;
    no_nul([tenant_id.as_str()])?;
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = trust_admin_read(&state, &peer, &tenant_id).await?;
    let fetch_budget = i64::try_from(KEYSETS_PAGE_BUDGET).unwrap_or(i64::MAX);
    let TrustKeysetPage { keysets, more } =
        list_trust_keyset_page(&mut transaction, &tenant_id, page, fetch_budget)
            .await
            .map_err(store)?;
    end_read(transaction).await?;
    let keysets = keysets.into_iter().map(KeysetObject::from).collect();
    let page = trimmed(keysets, more, KEYSETS_PAGE_BUDGET).map_err(unwritable)?;
    Ok(Json(page))
}

/// `GET /admin/v1/tenants/{tenant}/keysets/{keyset}`: the keyset, as the
/// list lists it and as its writes and the approve of its operations answer
/// it (the bare object, as an operation read answers its operation); a
/// keyset the path's tenant does not hold, another tenant's included, is
/// 404, the bytes of a missing one.
pub(super) async fn read(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<KeysetObject>, AdminHttpError> {
    let Path((tenant_id, keyset_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), keyset_id.as_str()])?;
    let mut transaction = trust_admin_read(&state, &peer, &tenant_id).await?;
    let keyset = object(&mut transaction, &tenant_id, &keyset_id).await?;
    end_read(transaction).await?;
    Ok(Json(keyset))
}

/// The keyset as [`read`] answers it, read on `connection` (by `read`, and
/// by a dry run).
pub(super) async fn object(
    connection: &mut PgConnection,
    tenant_id: &str,
    keyset_id: &str,
) -> Result<KeysetObject, AdminHttpError> {
    let keyset = get_trust_keyset(&mut *connection, tenant_id, keyset_id)
        .await
        .map_err(store)?;
    Ok(KeysetObject::from(keyset))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::admin_http::write::test_body::parse;
    use crate::persistence::registry::Status;

    fn create_value() -> Value {
        json!({"name": "partner-keys", "status": "enabled"})
    }

    fn update_value() -> Value {
        json!({"name": "partner-keys-2", "status": "disabled", "expected_revision": 4})
    }

    fn with(mut body: Value, name: &str, value: Value) -> String {
        body[name] = value;
        body.to_string()
    }

    fn without(mut body: Value, name: &str) -> String {
        body.as_object_mut().unwrap().remove(name);
        body.to_string()
    }

    /// A create takes the name, the status and the optional
    /// acknowledgement, with the path's tenant and the generated ID; an
    /// update the two mutable members, the revision and the optional
    /// acknowledgement.
    #[tokio::test]
    async fn the_bodies_take_exactly_their_members() {
        let body: CreateBody = parse(&create_value().to_string()).await.unwrap();
        assert_eq!(
            body.into_new("kset_1", "ten_a"),
            (
                NewTrustKeyset {
                    id: "kset_1".into(),
                    tenant_id: "ten_a".into(),
                    name: "partner-keys".into(),
                    status: Status::Enabled,
                },
                false
            )
        );
        let body: CreateBody = parse(&with(
            with(create_value(), "status", json!("disabled"))
                .parse()
                .unwrap(),
            "acknowledge_widening",
            json!(true),
        ))
        .await
        .unwrap();
        let (new, acknowledged) = body.into_new("kset_2", "ten_b");
        assert!(acknowledged);
        assert_eq!(
            (new.id.as_str(), new.tenant_id.as_str(), new.status),
            ("kset_2", "ten_b", Status::Disabled)
        );
        let body: UpdateBody = parse(&update_value().to_string()).await.unwrap();
        assert_eq!(
            body.into_changes(),
            (
                TrustKeysetChanges {
                    name: "partner-keys-2".into(),
                    status: Status::Disabled,
                },
                4,
                false
            )
        );
        let body: UpdateBody = parse(&with(
            with(update_value(), "status", json!("enabled"))
                .parse()
                .unwrap(),
            "acknowledge_widening",
            json!(true),
        ))
        .await
        .unwrap();
        let (changes, expected_revision, acknowledged) = body.into_changes();
        assert_eq!(
            (changes.status, expected_revision, acknowledged),
            (Status::Enabled, 4, true)
        );
    }

    /// Every member is required but the acknowledgement, any other member is
    /// refused (the tenant, the ID, the revision, a create's revision to
    /// expect), a status is one of its stored names as a JSON string, and
    /// the `PATCH` has no short form.
    #[tokio::test]
    async fn a_malformed_keyset_body_is_400() {
        let mut creates = Vec::new();
        for name in ["name", "status"] {
            creates.push(without(create_value(), name));
        }
        for (name, value) in [
            ("id", json!("kset_mine")),
            ("id", Value::Null),
            ("tenant_id", json!("ten_a")),
            ("revision", json!(1)),
            ("expected_revision", json!(0)),
            ("Name", json!("x")),
            ("name", Value::Null),
            ("name", json!(["partner-keys"])),
            ("status", json!("Enabled")),
            ("status", json!({"enabled": null})),
            ("status", Value::Null),
            ("acknowledge_widening", Value::Null),
            ("acknowledge_widening", json!("true")),
        ] {
            creates.push(with(create_value(), name, value));
        }
        creates.extend(
            [
                r#"{"name":"a","name":"b","status":"enabled"}"#,
                r#"{"name":"a\u0000b","status":"enabled"}"#,
                r#"["partner-keys","enabled"]"#,
                "null",
                "{}",
            ]
            .map(String::from),
        );
        for body in creates {
            assert_eq!(
                parse::<CreateBody>(&body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
        let mut updates = Vec::new();
        for name in ["name", "status", "expected_revision"] {
            updates.push(without(update_value(), name));
        }
        for (name, value) in [
            ("id", json!("kset_1")),
            ("tenant_id", json!("ten_a")),
            ("revision", json!(4)),
            ("expected_revision", json!("4")),
            ("expected_revision", json!(4.0)),
            ("expected_revision", Value::Null),
            ("name", Value::Null),
            ("status", json!("retired")),
            ("status", json!(false)),
            ("acknowledge_widening", Value::Null),
        ] {
            updates.push(with(update_value(), name, value));
        }
        // No short form: a status-only body lacks the name.
        updates.extend(
            [
                r#"{"status":"disabled","expected_revision":4}"#,
                r#"{"status":"enabled","expected_revision":4,"acknowledge_widening":true}"#,
                r#"{"name":"a","status":"disabled","expected_revision":4,"expected_revision":4}"#,
                "[]",
                "null",
            ]
            .map(String::from),
        );
        for body in updates {
            assert_eq!(
                parse::<UpdateBody>(&body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
    }

    /// The keyset `n`, whose ID has a character JSON escapes and grows with
    /// `n`, with a name of `name` bytes, each written as two.
    fn page_keyset(n: usize, name: usize) -> KeysetObject {
        KeysetObject::from(TrustKeyset {
            id: format!("kset_\\{}{n}", "a".repeat(n)),
            tenant_id: "ten_a".into(),
            name: "\"".repeat(name),
            status: if n.is_multiple_of(2) {
                Status::Enabled
            } else {
                Status::Disabled
            },
            revision: 1,
        })
    }

    /// A page holds the most leading keysets whose body, as written, is at
    /// most the budget, and at least the first: for every budget at, one
    /// byte below and one byte above each prefix's written body, the page is
    /// that prefix, written exactly as measured, and its `next` is its last
    /// ID exactly when one follows it (one left out, or `more`).
    #[test]
    fn a_page_holds_the_keysets_its_written_body_fits() {
        let names = [5, 0, 12, 3, 1, 7];
        let keysets = || -> Vec<KeysetObject> {
            (names.iter().enumerate())
                .map(|(n, name)| page_keyset(n, *name))
                .collect()
        };
        let count = keysets().len();
        let ids: Vec<String> = keysets().iter().map(|k| k.id().to_owned()).collect();
        for more in [false, true] {
            let written = |taken: usize| {
                let next = (more || taken < count).then(|| ids[taken - 1].clone());
                let keysets = keysets().into_iter().take(taken).collect();
                serde_json::to_vec(&KeysetsPage { keysets, next })
                    .unwrap()
                    .len()
            };
            let lens: Vec<usize> = (1..=count).map(written).collect();
            let budgets = lens.iter().flat_map(|len| [len - 1, *len, len + 1]);
            for budget in budgets.chain([0, PAGE_ENVELOPE, usize::MAX]) {
                let expected = (1..=count)
                    .filter(|taken| lens[taken - 1] <= budget)
                    .max()
                    .unwrap_or(1);
                let page = trimmed(keysets(), more, budget).unwrap();
                let body = serde_json::to_vec(&page).unwrap().len();
                assert_eq!(page.keysets.len(), expected, "{more} {budget}");
                assert_eq!(body, lens[expected - 1], "{more} {budget}");
                assert!(expected == 1 || body <= budget, "{more} {budget}");
                let next = (more || expected < count).then(|| ids[expected - 1].clone());
                assert_eq!(page.next, next, "{more} {budget}");
            }
        }
        let page = trimmed(Vec::new(), false, 0).unwrap();
        assert_eq!(
            serde_json::to_string(&page).unwrap(),
            r#"{"keysets":[],"next":null}"#
        );
        assert_eq!(PAGE_ENVELOPE, r#"{"keysets":[],"next":}"#.len());
        assert_eq!(KEYSETS_PAGE_BUDGET, 1_048_576);
    }

    /// The object is every column, in the model's order, the status by its
    /// stored name.
    #[test]
    fn the_object_is_every_member() {
        let keyset = TrustKeyset {
            id: "kset_1".into(),
            tenant_id: "ten_a".into(),
            name: "partner-keys".into(),
            status: Status::Disabled,
            revision: 3,
        };
        assert_eq!(
            serde_json::to_string(&KeysetObject::from(keyset)).unwrap(),
            r#"{"id":"kset_1","tenant_id":"ten_a","name":"partner-keys","status":"disabled","revision":3}"#
        );
    }
}
