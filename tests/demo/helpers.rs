//! The helpers several demo journeys share (docs/proposals/demo-walkthroughs.md
//! §2): a helper module of the `pg` target, not a scenario (no name matching
//! `a\d\d_`, no stage lists it). It holds only what several journeys each
//! had a copy of: a sequential ID, string lists and JSON objects, the fixed
//! clock in microseconds of `demo::m1a_3` and `demo::m1a_9`, unpadded
//! base64url, the "nothing written" line after a refusal, and an operator
//! written with the bare registry writers. What one journey alone uses, or
//! shows in text of its own, stays in that journey.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use skyoauth_service::ids::{IdGenerator, IdKind, test_support::SequentialIds};
use skyoauth_service::persistence::{
    PgPool,
    registry::{
        self, AdminRole, JsonObject, NewAdminCredential, NewAdminIdentity, NewAdminRoleBinding,
        Status,
    },
};

use super::runner::count;
use crate::security::ledger::{Ledger, assert_unchanged, ledger};
use crate::security::wire_fixture;

/// The trust anchor every operator credential of the journeys names.
pub(super) const TRUST_ANCHOR: &str = "deployment/operator-ca";

/// The fixed clock: `micros` after an origin in microseconds from the
/// Unix epoch. Never shown. (`demo::m1a_4` and `demo::m1a_6` use the wire
/// fixture's clock in seconds instead, `security::wire_fixture::at`.)
pub(super) fn at(micros: u64) -> SystemTime {
    const T0: u64 = 1_790_000_000_000_000;
    UNIX_EPOCH + Duration::from_micros(T0 + micros)
}

pub(super) fn new_id(ids: &SequentialIds, kind: IdKind) -> String {
    ids.new_id(kind).expect("a sequential ID")
}

pub(super) fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

pub(super) fn object(value: Value) -> JsonObject {
    match value {
        Value::Object(map) => map,
        other => panic!("not an object: {other}"),
    }
}

/// Unpadded base64url (RFC 4648 §5) of `bytes`: how the router writes a
/// request digest, and the parts of an ID-token-shaped JWT.
pub(super) fn base64url(bytes: &[u8]) -> String {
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

// ---------------------------------------------------------------------------
// No write left behind

/// The line a transcript shows after a refusal, once every table and the
/// audit chain are found as `before` left them ([`assert_unchanged`]).
/// Panics otherwise.
#[track_caller]
fn unchanged(what: &str, before: &Ledger, after: &Ledger) -> String {
    assert_unchanged(what, before, after);
    format!(
        "written: nothing (every table row for row as before; audit chain intact, last sequence {})",
        count(after.head)
    )
}

/// [`unchanged`] of the ledger read now from `pool`
/// ([`crate::security::ledger`]).
pub(super) async fn unchanged_line(pool: &PgPool, what: &str, before: &Ledger) -> String {
    let after = ledger(pool).await;
    unchanged(what, before, &after)
}

// ---------------------------------------------------------------------------
// Setup

/// One operator: an enabled identity `admin_id`, its enabled credential of
/// `wire_fixture::key(seed)` under [`TRUST_ANCHOR`], and its enabled
/// binding `binding_id` of `role` in `tenant` (`None`: the instance),
/// created at the wire fixture's bootstrap time. These are direct registry
/// writes, setup that omits audit events (audited enrolment and role writes
/// exist in `admin`, but this fixture does not use them), so the ledger
/// holds no event for them. Returns `(admin_id, binding_id)`.
pub(super) async fn operator(
    pool: &PgPool,
    ids: &SequentialIds,
    seed: u8,
    role: AdminRole,
    tenant: Option<&str>,
) -> (String, String) {
    let (admin_id, credential_id, binding_id) = (
        new_id(ids, IdKind::AdminIdentity),
        new_id(ids, IdKind::AdminCredential),
        new_id(ids, IdKind::AdminRoleBinding),
    );
    registry::test_support::create_admin_identity(
        pool,
        &NewAdminIdentity {
            id: admin_id.clone(),
            status: Status::Enabled,
            created_at: wire_fixture::at(0),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_credential(
        pool,
        &NewAdminCredential {
            id: credential_id,
            admin_id: admin_id.clone(),
            public_identity: wire_fixture::key(seed),
            trust_anchor_ref: TRUST_ANCHOR.into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: binding_id.clone(),
            admin_id: admin_id.clone(),
            role,
            tenant_id: tenant.map(Into::into),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    (admin_id, binding_id)
}
