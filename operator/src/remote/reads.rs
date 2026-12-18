//! The 200 bodies of the `list` and `get` reads
//! (`docs/proposals/operator-cli-remote.md`, "Commands" and "JSON: an
//! exact-shape codec"), checked against their route's shape before
//! anything of them is shown: the body is [`json`](super::json)'s compact
//! form, each object has exactly its members, in the service's order
//! (public-api §7.1, the operation and the trust source rows), each of its
//! type, and each value of a closed set one of the set.
//!
//! - An operation: `id`, `tenant_id` (`null` on the instance routes, the
//!   `--tenant` on the tenant's), `actor_id`, `kind`, `request_digest`,
//!   `expected_revision`, `expires_at`, `plan` (a string),
//!   `outcome` (`pending`, `applied`, `cancelled` or `rejected`) and
//!   `revision`.
//! - A trust source: its 21 members, `tenant_id` the `--tenant`.
//! - A page: `{"operations":[...],"next":...}` or
//!   `{"sources":[...],"next":...}`, each element as above, `next` `null`
//!   or an ID the client can send back as `--after` (a [`PathValue`] that
//!   does not start with `--`: such a `next` is refused for now, though
//!   `--after=<cursor>` could send it back, and the refusal is lifted in a
//!   follow-up PR, lead ruling 2026-12-18).
//! - A `get`'s object has the `id` asked for.
//!
//! A body that is not of its shape is [`ReadFailure::Shape`] of the request:
//! exit 6, nothing changed. Nothing of the body is shown in the error.

use super::{
    client::{ReadFailure, RemoteError},
    config::PathValue,
    json::{self, Value},
};

/// A member's type.
#[derive(Clone, Copy)]
enum Kind {
    /// A string.
    Text,
    /// A string or `null`.
    TextOrNull,
    /// One of these strings.
    OneOf(&'static [&'static str]),
    /// An integer that a 64-bit signed integer holds.
    Integer,
    /// An integer as [`Kind::Integer`], or `null`.
    IntegerOrNull,
    /// `true`, `false` or `null`.
    BoolOrNull,
    /// An array of strings.
    Texts,
    /// An array of strings, or `null`.
    TextsOrNull,
    /// An object of any members, or `null`.
    ObjectOrNull,
}

/// The operation object's members.
const OPERATION: [(&str, Kind); 10] = [
    ("id", Kind::Text),
    ("tenant_id", Kind::TextOrNull),
    ("actor_id", Kind::Text),
    ("kind", Kind::Text),
    ("request_digest", Kind::Text),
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

/// The name of the operations page's array.
const OPERATIONS: &str = "operations";
/// The name of the trust sources page's array.
const SOURCES: &str = "sources";
/// The name of a page's cursor.
const NEXT: &str = "next";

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
            .and_then(|value| checked(value, &OPERATION, &tenant_of(tenant)))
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
            .and_then(|value| checked(value, &TRUST_SOURCE, &Value::String(tenant.as_str().into())))
            .filter(|object| object.is(source))
            .ok_or(SHAPE)?;
        Ok(object)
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
        matches!(value, Value::Object(members) if fits(members, &TRUST_SOURCE, &tenant_of(tenant)))
    }

    /// Whether `value` is an operation object of the instance (no
    /// `tenant`) or of `tenant`, as a `get` reads one (a write's pending
    /// `operation`, [`super::source_write`]); checked borrowed.
    pub(crate) fn is_operation(value: &Value, tenant: Option<&PathValue>) -> bool {
        matches!(value, Value::Object(members) if fits(members, &OPERATION, &tenant_of(tenant)))
    }

    /// Whether the object's `id` (its first member) is `id`.
    fn is(&self, id: &PathValue) -> bool {
        self.0
            .first()
            .and_then(|(_, value)| value.as_str())
            .is_some_and(|value| value == id.as_str())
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
        page(body, OPERATIONS, &OPERATION, &tenant_of(tenant))
    }

    /// A page of the trust sources of `tenant`, from the body of
    /// `GET /admin/v1/tenants/{tenant}/trust-sources`.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: the body
    /// is not such a page.
    pub fn trust_sources(body: &[u8], tenant: &PathValue) -> Result<Self, RemoteError> {
        let tenant = Value::String(tenant.as_str().into());
        page(body, SOURCES, &TRUST_SOURCE, &tenant)
    }

    /// The name of the page's array: `operations` or `sources`.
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
    tenant.map_or(Value::Null, |tenant| Value::String(tenant.as_str().into()))
}

/// The page named `name` of `body`, its elements objects of `shape` whose
/// `tenant_id` is `tenant`.
fn page(
    body: &[u8],
    name: &'static str,
    shape: &[(&str, Kind)],
    tenant: &Value,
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
        .map(|element| checked(element, shape, tenant).ok_or(SHAPE))
        .collect::<Result<_, _>>()?;
    Ok(Page {
        name,
        objects,
        next,
    })
}

/// `value` as an object of exactly the members of `shape`, in its order,
/// each of its kind, and its `tenant_id` `tenant`.
fn checked(value: Value, shape: &[(&str, Kind)], tenant: &Value) -> Option<Object> {
    let Value::Object(members) = value else {
        return None;
    };
    fits(&members, shape, tenant).then_some(Object(members))
}

/// Whether `members` are exactly those of `shape`, in its order, each of
/// its kind, with a `tenant_id` of `tenant`; borrowed, nothing copied.
fn fits(members: &[(String, Value)], shape: &[(&str, Kind)], tenant: &Value) -> bool {
    members.len() == shape.len()
        && members
            .iter()
            .zip(shape)
            .all(|((name, value), (expected, kind))| name == expected && is(value, *kind))
        && members
            .iter()
            .any(|(name, value)| name == "tenant_id" && value == tenant)
}

/// Whether `value` is of `kind`.
fn is(value: &Value, kind: Kind) -> bool {
    match (kind, value) {
        (Kind::Text | Kind::TextOrNull, Value::String(_))
        | (
            Kind::TextOrNull
            | Kind::IntegerOrNull
            | Kind::BoolOrNull
            | Kind::TextsOrNull
            | Kind::ObjectOrNull,
            Value::Null,
        )
        | (Kind::BoolOrNull, Value::Bool(_))
        | (Kind::ObjectOrNull, Value::Object(_)) => true,
        (Kind::OneOf(set), Value::String(text)) => set.contains(&text.as_str()),
        (Kind::Integer | Kind::IntegerOrNull, Value::Number(text)) => is_integer(text),
        (Kind::Texts | Kind::TextsOrNull, Value::Array(elements)) => elements
            .iter()
            .all(|element| matches!(element, Value::String(_))),
        _ => false,
    }
}

/// Whether `text` is an integer in its shortest form (no fraction, no
/// exponent, no `-0`) that a 64-bit signed integer holds.
fn is_integer(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    let shortest = match digits.as_bytes() {
        [b'0'] => text == "0",
        [b'1'..=b'9', rest @ ..] => rest.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    shortest && text.parse::<i64>().is_ok()
}

#[cfg(test)]
mod tests;
