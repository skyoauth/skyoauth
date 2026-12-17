//! The routes of the S9b reads (`docs/proposals/operator-cli-remote.md`,
//! "Commands" and "HTTP"; public-api §7.1): each a [`Request`] built from
//! the client's constants and checked [`PathValue`]s, with its 2xx cap.
//!
//! - the operations: `GET /admin/v1/operations` and
//!   `/admin/v1/operations/{operation}` without a tenant, their twins
//!   under `/admin/v1/tenants/{tenant}` with one;
//! - the trust sources, which exist only under a tenant:
//!   `GET /admin/v1/tenants/{tenant}/trust-sources` and
//!   `.../trust-sources/{source}`.
//!
//! A list sends no `limit` (the lead's ruling of 2026-12-17: the server's
//! default page): its query is `after=<cursor>` when a cursor is given,
//! else none. Its page is at most [`MAX_PAGE_BODY_BYTES`], a single object
//! at most [`MAX_OBJECT_BODY_BYTES`].

use super::{
    config::PathValue,
    http::{MAX_OBJECT_BODY_BYTES, MAX_PAGE_BODY_BYTES, Request, Segment},
};

const TENANTS: &str = "tenants";
const OPERATIONS: &str = "operations";
const TRUST_SOURCES: &str = "trust-sources";
/// The cursor's query parameter, the one a list sends.
const AFTER: &str = "after";

impl Request {
    /// One page of the open operations: the instance's without `tenant`,
    /// the tenant's with it; after the cursor `after`, if given.
    #[must_use]
    pub fn operations_list(tenant: Option<&PathValue>, after: Option<&PathValue>) -> Self {
        let mut segments = scope(tenant);
        segments.push(Segment::Fixed(OPERATIONS));
        Self::get(&segments, &cursor(after), MAX_PAGE_BODY_BYTES)
    }

    /// One operation: the instance's without `tenant`, the tenant's with
    /// it.
    #[must_use]
    pub fn operation(tenant: Option<&PathValue>, operation: &PathValue) -> Self {
        let mut segments = scope(tenant);
        segments.extend([Segment::Fixed(OPERATIONS), Segment::Value(operation)]);
        Self::get(&segments, &[], MAX_OBJECT_BODY_BYTES)
    }

    /// One page of the trust sources of `tenant`, after the cursor
    /// `after`, if given.
    #[must_use]
    pub fn trust_sources_list(tenant: &PathValue, after: Option<&PathValue>) -> Self {
        let mut segments = scope(Some(tenant));
        segments.push(Segment::Fixed(TRUST_SOURCES));
        Self::get(&segments, &cursor(after), MAX_PAGE_BODY_BYTES)
    }

    /// One trust source of `tenant`.
    #[must_use]
    pub fn trust_source(tenant: &PathValue, source: &PathValue) -> Self {
        let mut segments = scope(Some(tenant));
        segments.extend([Segment::Fixed(TRUST_SOURCES), Segment::Value(source)]);
        Self::get(&segments, &[], MAX_OBJECT_BODY_BYTES)
    }
}

/// The segments of the route's scope: none for the instance's,
/// `tenants/{tenant}` for a tenant's.
fn scope(tenant: Option<&PathValue>) -> Vec<Segment<'_>> {
    tenant.map_or_else(Vec::new, |tenant| {
        vec![Segment::Fixed(TENANTS), Segment::Value(tenant)]
    })
}

/// A list's query: the cursor alone, or nothing.
fn cursor(after: Option<&PathValue>) -> Vec<(&'static str, &PathValue)> {
    after.map(|after| (AFTER, after)).into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(text: &str) -> PathValue {
        PathValue::parse(text).unwrap()
    }

    /// The request line of `request`, as the last request of a
    /// connection to `h:1`.
    fn line(request: &Request) -> String {
        let bytes = request.bytes("h:1", true);
        let text = String::from_utf8(bytes).unwrap();
        text.split("\r\n").next().unwrap().to_owned()
    }

    // Mutants: the tenant's scope dropped or always added; a segment out
    // of order or misspelled; the cursor not sent, sent under another
    // name, or with a `limit`; the query's `?` or `&` wrong; the caps
    // swapped.
    #[test]
    fn each_route_is_its_path_and_cursor_alone() {
        let tenant = value("ten_a");
        let op = value("op_1");
        let source = value("tsrc_1");
        let after = value("op_0-x");
        for (request, expected, cap) in [
            (
                Request::operations_list(None, None),
                "GET /admin/v1/operations HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::operations_list(None, Some(&after)),
                "GET /admin/v1/operations?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::operations_list(Some(&tenant), None),
                "GET /admin/v1/tenants/ten_a/operations HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::operations_list(Some(&tenant), Some(&after)),
                "GET /admin/v1/tenants/ten_a/operations?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::operation(None, &op),
                "GET /admin/v1/operations/op_1 HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::operation(Some(&tenant), &op),
                "GET /admin/v1/tenants/ten_a/operations/op_1 HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
            (
                Request::trust_sources_list(&tenant, None),
                "GET /admin/v1/tenants/ten_a/trust-sources HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::trust_sources_list(&tenant, Some(&after)),
                "GET /admin/v1/tenants/ten_a/trust-sources?after=op_0-x HTTP/1.1",
                MAX_PAGE_BODY_BYTES,
            ),
            (
                Request::trust_source(&tenant, &source),
                "GET /admin/v1/tenants/ten_a/trust-sources/tsrc_1 HTTP/1.1",
                MAX_OBJECT_BODY_BYTES,
            ),
        ] {
            assert_eq!(line(&request), expected);
            assert_eq!(request.success_cap(), cap, "{expected}");
            assert!(!expected.contains("limit"));
            assert_eq!(format!("{request:?}"), "Request(Get ..)");
        }
        assert_eq!(MAX_PAGE_BODY_BYTES, 1_048_576);
        assert_eq!(MAX_OBJECT_BODY_BYTES, 1_048_576);
    }
}
