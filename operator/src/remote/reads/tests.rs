use super::{Object, Page};
use crate::remote::{PathValue, ReadFailure, RemoteError, Value};

const SHAPE: RemoteError = RemoteError::RequestFailed(ReadFailure::Shape);

fn id(value: &str) -> PathValue {
    PathValue::parse(value).unwrap()
}

/// An operation object, `tenant_id` as given (JSON).
fn operation(id: &str, tenant: &str) -> String {
    format!(
        r#"{{"id":"{id}","tenant_id":{tenant},"actor_id":"op_actor","kind":"operator_enroll","request_digest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","expected_revision":3,"expires_at":1767225600000000,"plan":"{{\"a\":1}}","outcome":"pending","revision":1}}"#
    )
}

/// The `proof_bounds` of [`source`]: numbers as the service reads them
/// back, with a fraction and with an exponent.
const BOUNDS: &str = r#"{"max_age":1000000000000000.0,"big":1.8446744073709552e+19,"n":[{},null]}"#;

/// A trust source object of `ten_a`.
fn source(id: &str) -> String {
    format!(
        r#"{{"id":"{id}","tenant_id":"ten_a","name":"ci","kind":"oidc_discovery","exact_issuer":"https://issuer.example","discovery_url":"https://issuer.example/.well-known/openid-configuration","jwks_keyset_id":null,"cluster_id":null,"token_review_endpoint":null,"ca_bundle_ref":null,"ca_fingerprint":null,"reviewer_credential_ref":null,"review_timeout_ms":null,"audiences":["skyoauth"],"algorithms":["ES256","EdDSA"],"proof_bounds":{BOUNDS},"assertion_profile":"on_demand_jwt","stale_revocation_acknowledged":null,"replay_mode":"single_use","status":"enabled","revision":2}}"#
    )
}

/// The `provenance` of [`version`]: an object of any members.
const PROVENANCE: &str = r#"{"by":"ci","n":[1.5,null,{}]}"#;

/// A keyset version object of `ten_a`'s keyset `kset_1`, as the service's
/// `KeysetVersionObject` writes it.
fn version(id: &str) -> String {
    format!(
        r#"{{"id":"{id}","tenant_id":"ten_a","keyset_id":"kset_1","fingerprint":"KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI","effective_at":1767225600000000,"expires_at":null,"status":"enabled","provenance":{PROVENANCE},"revision":1}}"#
    )
}

/// `body` with its first `from` replaced by `to`.
fn with(body: &str, from: &str, to: &str) -> String {
    assert!(body.contains(from), "{from}");
    body.replacen(from, to, 1)
}

/// The keyset version `body` (of [`version`]'s window) with the window
/// `effective_at` to `expires_at` (JSON).
fn windowed(body: &str, effective_at: &str, expires_at: &str) -> String {
    with(
        body,
        r#""effective_at":1767225600000000,"expires_at":null"#,
        &format!(r#""effective_at":{effective_at},"expires_at":{expires_at}"#),
    )
}

/// An operation is read on its route: `tenant_id` `null` on the instance
/// routes and the `--tenant` on the tenant's, the `id` the one asked for.
// Mutant: the `tenant_id` or the `id` not compared.
#[test]
fn an_operation_is_the_one_asked_for() {
    let instance = operation("op_1", "null");
    let tenant = operation("op_1", r#""ten_a""#);
    let object = Object::operation(instance.as_bytes(), None, &id("op_1")).unwrap();
    assert_eq!(object.members().len(), 10);
    assert_eq!(
        object.members()[0],
        ("id".to_owned(), Value::String("op_1".to_owned()))
    );
    assert_eq!(object.members()[1], ("tenant_id".to_owned(), Value::Null));
    assert_eq!(object.members()[7].1, Value::String("{\"a\":1}".to_owned()));
    assert!(Object::operation(tenant.as_bytes(), Some(&id("ten_a")), &id("op_1")).is_ok());
    for (body, tenant, operation) in [
        (&instance, Some("ten_a"), "op_1"),
        (&tenant, None, "op_1"),
        (&tenant, Some("ten_b"), "op_1"),
        (&instance, None, "op_2"),
        (&tenant, Some("ten_a"), "op_10"),
    ] {
        assert_eq!(
            Object::operation(body.as_bytes(), tenant.map(id).as_ref(), &id(operation))
                .unwrap_err(),
            SHAPE
        );
    }
    assert_eq!(format!("{object:?}"), "Object(..)");
}

/// Each member of the operation object is checked: its name, its place and
/// its type; `outcome` one of its four values; the integers whole and in
/// a 64-bit signed integer.
// Mutant: a member's type or name not checked; the order not checked; an
// extra or a missing member taken; `outcome` not checked.
#[test]
fn an_operation_is_exactly_its_shape() {
    let good = operation("op_1", "null");
    for outcome in ["applied", "cancelled", "rejected"] {
        let body = with(&good, r#""pending""#, &format!(r#""{outcome}""#));
        assert!(Object::operation(body.as_bytes(), None, &id("op_1")).is_ok());
    }
    for revision in ["0", "-1", "9223372036854775807", "-9223372036854775808"] {
        let body = with(
            &good,
            r#""revision":1"#,
            &format!(r#""revision":{revision}"#),
        );
        assert!(
            Object::operation(body.as_bytes(), None, &id("op_1")).is_ok(),
            "{revision}"
        );
    }
    let bad = [
        with(&good, r#""pending""#, r#""expired""#),
        with(&good, r#""pending""#, r#""Pending""#),
        with(&good, r#""pending""#, "null"),
        with(&good, r#""revision":1"#, r#""revision":1.0"#),
        with(&good, r#""revision":1"#, r#""revision":1e0"#),
        with(&good, r#""revision":1"#, r#""revision":-0"#),
        with(
            &good,
            r#""revision":1"#,
            r#""revision":9223372036854775808"#,
        ),
        with(&good, r#""revision":1"#, r#""revision":"1""#),
        with(&good, r#""revision":1"#, r#""revision":null"#),
        with(
            &good,
            r#""expected_revision":3"#,
            r#""expected_revision":true"#,
        ),
        with(
            &good,
            r#""expires_at":1767225600000000"#,
            r#""expires_at":"1767225600000000""#,
        ),
        with(&good, r#""plan":"{\"a\":1}""#, r#""plan":{"a":1}"#),
        with(&good, r#""actor_id":"op_actor""#, r#""actor_id":null"#),
        with(&good, r#""kind":"operator_enroll""#, r#""kind":7"#),
        with(
            &good,
            r#""request_digest":"#,
            r#""request_digest":null,"x":"#,
        ),
        with(&good, r#""tenant_id":null"#, r#""tenant_id":7"#),
        with(&good, r#","revision":1}"#, "}"),
        with(&good, r#","revision":1}"#, r#","revision":1,"extra":1}"#),
        with(&good, r#""revision":1"#, r#""revision":1,"revision":1"#),
        with(
            &good,
            r#""actor_id":"op_actor","kind":"operator_enroll""#,
            r#""kind":"operator_enroll","actor_id":"op_actor""#,
        ),
        with(&good, r#""actor_id""#, r#""actor""#),
        format!("[{good}]"),
        format!("{good} "),
        format!(r#"{{"operation":{good}}}"#),
        String::new(),
    ];
    for body in &bad {
        assert_eq!(
            Object::operation(body.as_bytes(), None, &id("op_1")).unwrap_err(),
            SHAPE,
            "{body}"
        );
    }
}

/// An operation's `request_digest` is the text the service writes there:
/// canonical unpadded base64url of 32 bytes (43 characters of the
/// base64url alphabet, the last one's two low bits zero), in a `get` and
/// in a page alike; anything else is a shape failure (exit 6).
// Mutant: the digest taken as any string (an empty one included); its
// length, its alphabet or its last character not checked.
#[test]
fn an_operation_digest_is_the_services_text() {
    let good = operation("op_1", "null");
    let page = |object: &str| format!(r#"{{"operations":[{object}],"next":null}}"#);
    for last in "AEIMQUYcgkosw048".chars() {
        let digest = format!("{}{last}", "Az09-_".repeat(7));
        let body = with(&good, &"A".repeat(43), &digest);
        assert!(
            Object::operation(body.as_bytes(), None, &id("op_1")).is_ok(),
            "{digest}"
        );
        assert!(Page::operations(page(&body).as_bytes(), None).is_ok());
    }
    let bad = super::off_digests(&good);
    assert_eq!(bad.len(), 9);
    for body in &bad {
        assert_eq!(
            Object::operation(body.as_bytes(), None, &id("op_1")).unwrap_err(),
            SHAPE,
            "{body}"
        );
        assert_eq!(
            Page::operations(page(body).as_bytes(), None).unwrap_err(),
            SHAPE,
            "{body}"
        );
    }
}

/// A trust source is exactly its 21 members: its closed sets, its arrays
/// of strings and its `proof_bounds` of any members (numbers with a
/// fraction or an exponent included), of the `--tenant` and the `--source`.
// Mutant: a closed set not checked; an array's elements not checked;
// `proof_bounds` refused as a number; the `tenant_id` or the `id` not
// compared.
#[test]
fn a_trust_source_is_exactly_its_shape() {
    let good = source("src_1");
    let object = Object::trust_source(good.as_bytes(), &id("ten_a"), &id("src_1")).unwrap();
    assert_eq!(object.members().len(), 21);
    assert_eq!(object.members()[20].0, "revision");
    let also_good = [
        with(&good, "oidc_discovery", "uploaded_jwks"),
        with(&good, "oidc_discovery", "kubernetes_token_review"),
        with(&good, "on_demand_jwt", "reusable_jwt"),
        with(&good, "on_demand_jwt", "projected_service_account"),
        with(&good, "single_use", "reusable"),
        with(&good, r#""enabled""#, r#""disabled""#),
        with(
            &good,
            r#""algorithms":["ES256","EdDSA"]"#,
            r#""algorithms":null"#,
        ),
        with(&good, r#""audiences":["skyoauth"]"#, r#""audiences":[]"#),
        with(
            &good,
            r#""review_timeout_ms":null"#,
            r#""review_timeout_ms":5000"#,
        ),
        with(
            &good,
            r#""stale_revocation_acknowledged":null"#,
            r#""stale_revocation_acknowledged":false"#,
        ),
        with(
            &good,
            r#""jwks_keyset_id":null"#,
            r#""jwks_keyset_id":"ks_1""#,
        ),
        with(&good, BOUNDS, "null"),
        with(&good, BOUNDS, "{}"),
    ];
    for body in &also_good {
        assert!(
            Object::trust_source(body.as_bytes(), &id("ten_a"), &id("src_1")).is_ok(),
            "{body}"
        );
    }
    let bad = [
        with(&good, "oidc_discovery", "oidc"),
        with(&good, "on_demand_jwt", "jwt"),
        with(&good, "single_use", "once"),
        with(&good, r#""enabled""#, r#""Enabled""#),
        with(&good, r#""audiences":["skyoauth"]"#, r#""audiences":null"#),
        with(
            &good,
            r#""audiences":["skyoauth"]"#,
            r#""audiences":["skyoauth",1]"#,
        ),
        with(
            &good,
            r#""algorithms":["ES256","EdDSA"]"#,
            r#""algorithms":"ES256""#,
        ),
        with(&good, BOUNDS, "[{}]"),
        with(&good, BOUNDS, "1"),
        with(
            &good,
            r#""review_timeout_ms":null"#,
            r#""review_timeout_ms":5e3"#,
        ),
        with(
            &good,
            r#""stale_revocation_acknowledged":null"#,
            r#""stale_revocation_acknowledged":"no""#,
        ),
        with(&good, r#""discovery_url":"#, r#""discovery":"#),
        with(&good, r#""name":"ci""#, r#""name":null"#),
        with(&good, r#""tenant_id":"ten_a""#, r#""tenant_id":null"#),
        with(&good, r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
        with(&good, r#","revision":2}"#, "}"),
    ];
    for body in &bad {
        assert_eq!(
            Object::trust_source(body.as_bytes(), &id("ten_a"), &id("src_1")).unwrap_err(),
            SHAPE,
            "{body}"
        );
    }
    assert_eq!(
        Object::trust_source(good.as_bytes(), &id("ten_a"), &id("src_2")).unwrap_err(),
        SHAPE
    );
    assert_eq!(
        Object::trust_source(good.as_bytes(), &id("ten_b"), &id("src_1")).unwrap_err(),
        SHAPE
    );
}

/// A page is its array and `next`, in that order and nothing else; each
/// element of its shape and of the routes' tenant; `next` `null` or an ID
/// the client can send back (a path value the command line takes as
/// `--after`'s value: not starting with `--`). An empty page may have a
/// `next`.
// Mutant: `next` taken whatever it holds, or one starting with `--` taken;
// an element not checked; the array's name or the members' order not
// checked.
#[test]
fn a_page_is_its_objects_and_its_cursor() {
    let instance = operation("op_1", "null");
    let tenant = operation("op_2", r#""ten_a""#);
    let page = |objects: &str, next: &str| format!(r#"{{"operations":[{objects}],"next":{next}}}"#);

    let read = Page::operations(page(&instance, "null").as_bytes(), None).unwrap();
    assert_eq!(read.name(), "operations");
    assert_eq!(read.objects().len(), 1);
    assert!(read.next().is_none());
    assert_eq!(format!("{read:?}"), "Page(..)");

    let two = format!("{tenant},{}", operation("op_3", r#""ten_a""#));
    let read = Page::operations(page(&two, r#""op_3""#).as_bytes(), Some(&id("ten_a"))).unwrap();
    assert_eq!(read.objects().len(), 2);
    assert_eq!(read.next().map(PathValue::as_str), Some("op_3"));

    let empty = Page::operations(page("", r#""op_9""#).as_bytes(), None).unwrap();
    assert!(empty.objects().is_empty());
    assert_eq!(empty.next().map(PathValue::as_str), Some("op_9"));
    assert!(Page::operations(page("", "null").as_bytes(), Some(&id("ten_a"))).is_ok());

    let long = format!(r#""{}""#, "a".repeat(128));
    assert!(Page::operations(page("", &long).as_bytes(), None).is_ok());
    // One leading `-`, or `--` past the start, is a value the command line
    // takes.
    for next in ["-x", "-", "a--", "x--y"] {
        let read = Page::operations(page("", &format!(r#""{next}""#)).as_bytes(), None).unwrap();
        assert_eq!(read.next().map(PathValue::as_str), Some(next));
    }
    let too_long = format!(r#""{}""#, "a".repeat(129));
    // An operation's ID is a stored one: 1 to 255 bytes, no NUL.
    let longest = operation(&"o".repeat(255), "null");
    assert!(Page::operations(page(&longest, "null").as_bytes(), None).is_ok());
    let bad = [
        page(&operation("", "null"), "null"),
        page(&operation(&"o".repeat(256), "null"), "null"),
        page(&operation("op\\u0000", "null"), "null"),
        page(&instance, r#""Op_1""#),
        page(&instance, r#""op 1""#),
        page(&instance, r#""op/1""#),
        page(&instance, r#""""#),
        page(&instance, r#""--x""#),
        page(&instance, r#""--""#),
        page(&instance, r#""---""#),
        page("", r#""--after""#),
        page(&instance, &too_long),
        page(&instance, "1"),
        page(&instance, "false"),
        page(&instance, "[]"),
        page(&tenant, "null"),
        page(&format!("{instance},{tenant}"), "null"),
        page(&format!("{instance},7"), "null"),
        format!(r#"{{"next":null,"operations":[{instance}]}}"#),
        format!(r#"{{"operations":[{instance}]}}"#),
        format!(r#"{{"operations":[{instance}],"next":null,"x":1}}"#),
        format!(r#"{{"sources":[{instance}],"next":null}}"#),
        format!(r#"{{"operations":{instance},"next":null}}"#),
        format!("[{instance}]"),
    ];
    for body in &bad {
        assert_eq!(
            Page::operations(body.as_bytes(), None).unwrap_err(),
            SHAPE,
            "{body}"
        );
    }
    assert_eq!(
        Page::operations(page(&instance, "null").as_bytes(), Some(&id("ten_a"))).unwrap_err(),
        SHAPE
    );
}

/// The trust sources page: `sources`, each of the `--tenant`.
#[test]
fn a_trust_sources_page_is_of_its_tenant() {
    let page = format!(
        r#"{{"sources":[{},{}],"next":"src_2"}}"#,
        source("src_1"),
        source("src_2")
    );
    let read = Page::trust_sources(page.as_bytes(), &id("ten_a")).unwrap();
    assert_eq!(read.name(), "sources");
    assert_eq!(read.objects().len(), 2);
    assert_eq!(
        read.objects()[1].members()[0].1,
        Value::String("src_2".to_owned())
    );
    assert_eq!(read.next().map(PathValue::as_str), Some("src_2"));
    assert_eq!(
        Page::trust_sources(page.as_bytes(), &id("ten_b")).unwrap_err(),
        SHAPE
    );
    let operations = page.replacen("sources", "operations", 1);
    assert_eq!(
        Page::trust_sources(operations.as_bytes(), &id("ten_a")).unwrap_err(),
        SHAPE
    );
    assert!(Page::trust_sources(br#"{"sources":[],"next":null}"#, &id("ten_a")).is_ok());
}

/// The keyset version `version` of `ten_a`'s `kset_1`, read from `body`.
fn read_version(body: &str, version: &str) -> Result<Object, RemoteError> {
    Object::keyset_version(body.as_bytes(), &id("ten_a"), &id("kset_1"), &id(version))
}

/// A keyset version is exactly its nine members, in the service's order:
/// `effective_at` an integer, `expires_at` an integer or `null`, `status`
/// `enabled` or `disabled`, `provenance` an object (never `null`), and
/// `revision` an integer of at least 1; of the `--tenant`, the `--keyset`
/// and the `--version`.
// Mutants: a member's name, place or type not checked, or the count (one
// more, one fewer); `status` not checked against its two values;
// `revision` taken at 0 or below (the `Positive` check dropped, or its
// `-`/`0` test inverted); `provenance` taken as `null` or another type;
// `expires_at` refusing `null` or taking another type; the `tenant_id`,
// the `keyset_id` or the `id` not compared.
#[test]
fn a_keyset_version_is_exactly_its_shape() {
    let good = version("kver_1");
    let object = read_version(&good, "kver_1").unwrap();
    assert_eq!(object.members().len(), 9);
    let names: Vec<&str> = object.members().iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "id",
            "tenant_id",
            "keyset_id",
            "fingerprint",
            "effective_at",
            "expires_at",
            "status",
            "provenance",
            "revision"
        ]
    );
    let also_good = [
        with(&good, r#""enabled""#, r#""disabled""#),
        windowed(&good, "1767225600000000", "1767225600000001"),
        windowed(&good, "1767225600000000", "9223372036854775806"),
        // Before the epoch, in the registry's range.
        windowed(&good, "-5", "7"),
        windowed(&good, "-210866803200000000", "-210866803199999999"),
        windowed(&good, "-210866803200000000", "null"),
        windowed(&good, "9223372036854775806", "null"),
        with(&good, PROVENANCE, "{}"),
        with(&good, r#""revision":1"#, r#""revision":2"#),
        with(
            &good,
            r#""revision":1"#,
            r#""revision":9223372036854775807"#,
        ),
    ];
    for body in &also_good {
        assert!(read_version(body, "kver_1").is_ok(), "{body}");
    }
    let bad = [
        // The closed set and the types.
        with(&good, r#""enabled""#, r#""Enabled""#),
        with(&good, r#""enabled""#, r#""pending""#),
        with(&good, r#""enabled""#, "null"),
        with(&good, r#""revision":1"#, r#""revision":0"#),
        with(&good, r#""revision":1"#, r#""revision":-1"#),
        with(
            &good,
            r#""revision":1"#,
            r#""revision":-9223372036854775808"#,
        ),
        with(&good, r#""revision":1"#, r#""revision":-0"#),
        with(&good, r#""revision":1"#, r#""revision":1.0"#),
        with(&good, r#""revision":1"#, r#""revision":"1""#),
        with(&good, r#""revision":1"#, r#""revision":null"#),
        with(
            &good,
            r#""revision":1"#,
            r#""revision":9223372036854775808"#,
        ),
        with(&good, PROVENANCE, "null"),
        with(&good, PROVENANCE, "[]"),
        with(&good, PROVENANCE, r#""{}""#),
        with(&good, PROVENANCE, "1"),
        with(&good, r#""expires_at":null"#, r#""expires_at":"1""#),
        with(&good, r#""expires_at":null"#, r#""expires_at":1.5"#),
        with(&good, r#""expires_at":null"#, r#""expires_at":false"#),
        with(
            &good,
            r#""effective_at":1767225600000000"#,
            r#""effective_at":null"#,
        ),
        with(
            &good,
            r#""effective_at":1767225600000000"#,
            r#""effective_at":1e15"#,
        ),
        with(&good, r#""fingerprint":"#, r#""fingerprint":null,"x":"#),
        with(
            &good,
            r#""fingerprint":"KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI""#,
            r#""fingerprint":7"#,
        ),
        // The names, the order and the count.
        with(&good, r#""keyset_id""#, r#""keyset""#),
        with(&good, r#""fingerprint""#, r#""public_jwks""#),
        with(
            &good,
            r#""effective_at":1767225600000000,"expires_at":null"#,
            r#""expires_at":null,"effective_at":1767225600000000"#,
        ),
        with(&good, r#","revision":1}"#, "}"),
        with(
            &good,
            r#","revision":1}"#,
            r#","revision":1,"public_jwks":{}}"#,
        ),
        with(&good, r#""status":"enabled","#, ""),
        // The tenant, the keyset.
        with(&good, r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
        with(&good, r#""tenant_id":"ten_a""#, r#""tenant_id":null"#),
        with(&good, r#""keyset_id":"kset_1""#, r#""keyset_id":"kset_2""#),
        with(&good, r#""keyset_id":"kset_1""#, r#""keyset_id":null"#),
        format!("[{good}]"),
        format!(r#"{{"version":{good}}}"#),
        // The window: `expires_at` after `effective_at`, both in the
        // registry's range.
        windowed(&good, "1767225600000000", "1767225600000000"),
        windowed(&good, "1767225600000000", "1767225599999999"),
        windowed(&good, "1767225600000000", "-1"),
        windowed(&good, "7", "-5"),
        windowed(&good, "-9223372036854775808", "null"),
        windowed(&good, "-210866803200000001", "null"),
        windowed(&good, "-210866803200000001", "7"),
        windowed(&good, "9223372036854775807", "null"),
        windowed(&good, "1767225600000000", "9223372036854775807"),
    ];
    for body in &bad {
        assert_eq!(read_version(body, "kver_1").unwrap_err(), SHAPE, "{body}");
    }
    assert_eq!(read_version(&good, "kver_2").unwrap_err(), SHAPE);
    for (tenant, keyset) in [("ten_b", "kset_1"), ("ten_a", "kset_2")] {
        assert_eq!(
            Object::keyset_version(good.as_bytes(), &id(tenant), &id(keyset), &id("kver_1"))
                .unwrap_err(),
            SHAPE,
            "{tenant} {keyset}"
        );
    }
}

/// A keyset's versions page: `versions`, each element of the `--tenant`
/// and the `--keyset`, and `next` `null` or the page's last ID (the service
/// sets it to that ID exactly when a version follows).
// Mutants: an element of another keyset or tenant taken; the array's name
// not checked; `next` not compared with the last element's ID (another
// element's ID, an ID of no element, or a `next` on an empty page taken);
// a `next` equal to the last ID refused.
#[test]
fn a_keyset_versions_page_is_of_its_keyset_and_ends_at_next() {
    let page = |objects: &str, next: &str| format!(r#"{{"versions":[{objects}],"next":{next}}}"#);
    let read =
        |body: &str| Page::keyset_versions(body.as_bytes(), &id("ten_a"), &id("kset_1"), None);
    let two = format!("{},{}", version("kver_1"), version("kver_2"));

    let listed = read(&page(&two, r#""kver_2""#)).unwrap();
    assert_eq!(listed.name(), "versions");
    assert_eq!(listed.objects().len(), 2);
    assert_eq!(listed.next().map(PathValue::as_str), Some("kver_2"));
    let last = read(&page(&two, "null")).unwrap();
    assert!(last.next().is_none());
    assert!(read(&page("", "null")).unwrap().objects().is_empty());
    // One version alone, followed or not.
    assert!(read(&page(&version("kver_1"), r#""kver_1""#)).is_ok());

    let other_keyset = version("kver_3").replacen("kset_1", "kset_2", 1);
    let other_tenant = version("kver_3").replacen("ten_a", "ten_b", 1);
    let bad = [
        // `next` not the page's last ID.
        page(&two, r#""kver_1""#),
        page(&two, r#""kver_3""#),
        page("", r#""kver_1""#),
        page(&version("kver_1"), r#""kver_0""#),
        // An element of another keyset, or another tenant.
        page(&format!("{two},{other_keyset}"), "null"),
        page(&other_tenant, "null"),
        // An element of another shape, or out of its window.
        page(
            &version("kver_1").replacen(r#""revision":1"#, r#""revision":0"#, 1),
            "null",
        ),
        page(
            &windowed(&version("kver_1"), "1767225600000000", "-1"),
            "null",
        ),
        // The page's own shape.
        format!(r#"{{"sources":[{two}],"next":null}}"#),
        format!(r#"{{"next":null,"versions":[{two}]}}"#),
        format!(r#"{{"versions":[{two}],"next":null,"limit":100}}"#),
        page(&two, r#""--x""#),
        // An empty ID (since S9b PR 4b, as an egress entry's): first, alone
        // or before a cursor-less `null`.
        page(&version(""), "null"),
        page(&format!("{},{}", version(""), version("kver_1")), "null"),
    ];
    for body in &bad {
        assert_eq!(read(body).unwrap_err(), SHAPE, "{body}");
    }
    // Nor is one an approve's object, nor a version read.
    let empty = crate::remote::json::parse(version("").as_bytes()).unwrap();
    assert!(!Object::is_keyset_version(&empty, Some(&id("ten_a"))));
    let named = crate::remote::json::parse(version("kver_1").as_bytes()).unwrap();
    assert!(Object::is_keyset_version(&named, Some(&id("ten_a"))));
    // An ID of 255 bytes, the column's bound, and none of 256: in a page,
    // and in a get's shape (a get's `--version` is at most 128 bytes, so
    // the shape is checked as a write's answer checks it).
    let longest = format!("kver_{}", "a".repeat(250));
    let longer = format!("{longest}a");
    assert_eq!((longest.len(), longer.len()), (255, 256));
    let two_long = format!("{},{}", version("kver_1"), version(&longest));
    assert_eq!(read(&page(&two_long, "null")).unwrap().objects().len(), 2);
    let two_longer = format!("{},{}", version("kver_1"), version(&longer));
    assert_eq!(read(&page(&two_longer, "null")).unwrap_err(), SHAPE);
    for (name, fits) in [(&longest, true), (&longer, false)] {
        let object = crate::remote::json::parse(version(name).as_bytes()).unwrap();
        assert_eq!(
            Object::is_keyset_version_in(&object, &id("ten_a"), &id("kset_1")),
            fits
        );
        assert_eq!(Object::is_keyset_version(&object, Some(&id("ten_a"))), fits);
    }
    // The tenant and the keyset are the request's.
    let good = page(&two, "null");
    assert_eq!(
        Page::keyset_versions(good.as_bytes(), &id("ten_a"), &id("kset_2"), None).unwrap_err(),
        SHAPE
    );
    assert_eq!(
        Page::keyset_versions(good.as_bytes(), &id("ten_b"), &id("kset_1"), None).unwrap_err(),
        SHAPE
    );
}

/// A versions page advances: its IDs strictly increasing, byte-wise, each
/// above the `--after` cursor (the service lists `id > after` by ID), so
/// a page that repeats the cursor, or ends at it with the same `next`, is
/// not the service's.
// Mutants: the cursor not compared (a page at or below it taken), compared
// with `>=` (the cursor's own ID taken); the IDs' order not checked (equal
// or decreasing IDs taken); the cursor not passed on (no cursor taken for
// the first element's bound).
#[test]
fn a_keyset_versions_page_advances_past_its_cursor() {
    let page = |ids: &[&str], next: &str| {
        let objects: Vec<String> = ids.iter().map(|id| version(id)).collect();
        format!(r#"{{"versions":[{}],"next":{next}}}"#, objects.join(","))
    };
    let read = |body: &str, after: Option<&str>| {
        Page::keyset_versions(
            body.as_bytes(),
            &id("ten_a"),
            &id("kset_1"),
            after.map(id).as_ref(),
        )
        .map(|page| page.objects().len())
    };
    // Above the cursor, increasing: taken, the last page or not, and an
    // empty page after a cursor with `next` `null`.
    for (body, after) in [
        (page(&["kver_2", "kver_3"], r#""kver_3""#), Some("kver_1")),
        (page(&["kver_2", "kver_3"], "null"), Some("kver_1")),
        (page(&["kver_10", "kver_2"], "null"), Some("kver_1")),
        (page(&["kver_2"], "null"), Some("kver_1-")),
        (page(&["kver_1", "kver_2"], "null"), None),
        (page(&[], "null"), Some("kver_9")),
    ] {
        assert!(read(&body, after).is_ok(), "{body} {after:?}");
    }
    for (body, after) in [
        // The page repeated at its cursor: the same page, the same `next`.
        (page(&["kver_2", "kver_3"], r#""kver_3""#), Some("kver_3")),
        // The first ID the cursor's, or below it.
        (page(&["kver_1", "kver_2"], "null"), Some("kver_1")),
        (page(&["kver_1", "kver_2"], "null"), Some("kver_10")),
        (page(&["kver_2"], "null"), Some("kver_3")),
        // The IDs not strictly increasing.
        (page(&["kver_3", "kver_2"], "null"), Some("kver_1")),
        (page(&["kver_2", "kver_2"], "null"), Some("kver_1")),
        (page(&["kver_2", "kver_10"], "null"), Some("kver_1")),
        (page(&["kver_2", "kver_1"], "null"), None),
        (page(&["kver_1", "kver_1"], "null"), None),
        // An empty page after a cursor still carries `next` `null` only.
        (page(&[], r#""kver_9""#), Some("kver_9")),
    ] {
        assert_eq!(read(&body, after), Err(SHAPE), "{body} {after:?}");
    }
}

/// An egress allowlist entry, as the service's `EgressEntryObject` writes
/// it, its `exact_destination` as given (JSON text).
fn entry(id: &str, destination: &str) -> String {
    format!(
        r#"{{"id":"{id}","purpose":"jwks","exact_destination":"{destination}","status":"enabled","revision":1}}"#
    )
}

/// The entry `entry`, read from `body`.
fn read_entry(body: &str, entry: &str) -> Result<Object, RemoteError> {
    Object::egress_entry(body.as_bytes(), &id(entry))
}

/// An egress allowlist entry is exactly its five members, in the service's
/// order: `id` a non-empty string, `purpose` one of its three values,
/// `exact_destination` a string of 1 to 2048 bytes (counted in bytes, read
/// as received, its escapes undone) with no ASCII whitespace and no control
/// character (`service/migrations/0002_foundation.sql` l.321-323),
/// `status` `enabled` or `disabled`, `revision` an integer of at least 1;
/// a get's `id` the `--entry`.
// Mutants: a member's name, place or type not checked, or the count (one
// more, one fewer); `purpose` or `status` not checked against its values;
// `revision` taken at 0 or below; the destination's bound dropped, off by
// one, or counted in characters; an empty destination taken; ASCII
// whitespace or a control character taken, or whitespace beyond ASCII
// refused; the destination refused when it holds an escape or a non-ASCII
// character; an empty `id` taken; the `id` not compared with `--entry`.
#[test]
fn an_egress_entry_is_exactly_its_shape() {
    let good = entry("egr_1", "https://jwks.example/keys");
    let object = read_entry(&good, "egr_1").unwrap();
    let names: Vec<&str> = object.members().iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        ["id", "purpose", "exact_destination", "status", "revision"]
    );
    // The destination as received: its escapes undone, nothing else; an
    // escape the service's writer never writes (`\u00e9`) is refused.
    let escaped = entry("egr_1", r#"https://h.example/\"q\"\\\u00e9"#);
    assert!(read_entry(&escaped, "egr_1").is_err());
    let escaped = entry("egr_1", "https://h.example/\\\"q\\\"\\\\\u{e9}");
    let object = read_entry(&escaped, "egr_1").unwrap();
    assert_eq!(
        object.members()[2].1,
        Value::String("https://h.example/\"q\"\\\u{e9}".to_owned())
    );
    // 2048 bytes: 1024 two-byte characters, or ASCII alone; 1 byte.
    let at_bound = "\u{e9}".repeat(1024);
    let ascii_bound = "a".repeat(2048);
    let also_good = [
        with(&good, r#""jwks""#, r#""oidc_discovery""#),
        with(&good, r#""jwks""#, r#""token_review""#),
        with(&good, r#""enabled""#, r#""disabled""#),
        with(&good, r#""revision":1"#, r#""revision":2"#),
        with(
            &good,
            r#""revision":1"#,
            r#""revision":9223372036854775807"#,
        ),
        entry("egr_1", "a"),
        entry("egr_1", &at_bound),
        entry("egr_1", &ascii_bound),
        // Whitespace beyond ASCII is not the column's `[:space:]`, nor a
        // control character: a no-break space, a line separator.
        entry("egr_1", "a\u{a0}b\u{2028}c"),
    ];
    for body in &also_good {
        assert!(read_entry(body, "egr_1").is_ok(), "{body}");
    }
    let bad = [
        // The closed sets.
        with(&good, r#""jwks""#, r#""JWKS""#),
        with(&good, r#""jwks""#, r#""uploaded_jwks""#),
        with(&good, r#""jwks""#, r#""kubernetes_token_review""#),
        with(&good, r#""jwks""#, "null"),
        with(&good, r#""enabled""#, r#""Enabled""#),
        with(&good, r#""enabled""#, r#""pending""#),
        with(&good, r#""enabled""#, "true"),
        // The revision.
        with(&good, r#""revision":1"#, r#""revision":0"#),
        with(&good, r#""revision":1"#, r#""revision":-1"#),
        with(&good, r#""revision":1"#, r#""revision":-0"#),
        with(&good, r#""revision":1"#, r#""revision":1.0"#),
        with(&good, r#""revision":1"#, r#""revision":1e0"#),
        with(&good, r#""revision":1"#, r#""revision":"1""#),
        with(&good, r#""revision":1"#, r#""revision":null"#),
        with(
            &good,
            r#""revision":1"#,
            r#""revision":9223372036854775808"#,
        ),
        // The destination: empty, one byte over, or not a string.
        entry("egr_1", ""),
        entry("egr_1", &format!("{at_bound}a")),
        entry("egr_1", &"a".repeat(2049)),
        // ASCII whitespace or a control character anywhere (C0, DEL, C1).
        entry("egr_1", "https://a.example/ b"),
        entry("egr_1", " https://a.example/"),
        entry("egr_1", "https://a.example/\\t"),
        entry("egr_1", "https://a.example/\\n"),
        entry("egr_1", "https://a.example/\\r"),
        entry("egr_1", "https://a.example/\\f"),
        entry("egr_1", "https://a.example/\\u000b"),
        entry("egr_1", "https://a.example/\\u0000"),
        entry("egr_1", "https://a.example/\\u001f"),
        entry("egr_1", "https://a.example/\u{7f}"),
        entry("egr_1", "https://a.example/\u{80}"),
        entry("egr_1", "https://a.example/\u{85}"),
        entry("egr_1", "https://a.example/\u{9f}"),
        with(
            &good,
            r#""https://jwks.example/keys""#,
            r#"["https://jwks.example/keys"]"#,
        ),
        with(&good, r#""https://jwks.example/keys""#, "null"),
        with(&good, r#""https://jwks.example/keys""#, "7"),
        // The id: empty, or not a string.
        with(&good, r#""id":"egr_1""#, r#""id":"""#),
        with(&good, r#""id":"egr_1""#, r#""id":1"#),
        with(&good, r#""id":"egr_1""#, r#""id":null"#),
        // The names, the order and the count.
        with(&good, r#""purpose""#, r#""kind""#),
        with(&good, r#""exact_destination""#, r#""destination""#),
        with(
            &good,
            r#""status":"enabled","revision":1"#,
            r#""revision":1,"status":"enabled""#,
        ),
        with(&good, r#","revision":1}"#, "}"),
        with(&good, r#""status":"enabled","#, ""),
        with(&good, r#""purpose":"jwks","#, ""),
        with(&good, r#""id":"egr_1","#, ""),
        with(&good, r#","revision":1}"#, r#","revision":1,"x":1}"#),
        with(
            &good,
            r#","revision":1}"#,
            r#","revision":1,"tenant_id":null}"#,
        ),
        with(&good, r#""revision":1"#, r#""revision":1,"revision":1"#),
        format!("[{good}]"),
        format!(r#"{{"entry":{good}}}"#),
        format!("{good} "),
        String::new(),
    ];
    for body in &bad {
        assert_eq!(read_entry(body, "egr_1").unwrap_err(), SHAPE, "{body}");
    }
    // The entry asked for, and no other.
    for asked in ["egr_2", "egr_10", "egr_"] {
        assert_eq!(read_entry(&good, asked).unwrap_err(), SHAPE, "{asked}");
    }
    assert_eq!(format!("{object:?}"), "Object(..)");
}

/// The egress allowlist page after `after`, read from `body`: its length.
fn read_entries(body: &str, after: Option<&str>) -> Result<usize, RemoteError> {
    Page::egress_allowlist(body.as_bytes(), after.map(id).as_ref()).map(|page| page.objects().len())
}

/// An egress allowlist page: `egress_allowlist` then `next`, nothing else;
/// each element an entry; its IDs strictly increasing byte-wise, each
/// above `--after`; `next` `null` or the last element's ID (so never on an
/// empty page), not starting with `--`; each ID of 1 to 255 bytes
/// (`service/migrations/0005_operator.sql` l.65-66).
// Mutants: the array's name or the members' order not checked, or an
// extra member taken; an element not checked; an empty ID taken, or the
// ID's bound dropped or off by one; the IDs' order not checked
// (equal or decreasing IDs taken); the cursor not compared, or compared
// with `>=`; `next` not compared with the last ID (another element's, one
// of no element, one on an empty page); a `next` equal to the last ID
// refused.
#[test]
fn an_egress_allowlist_page_advances_and_ends_at_next() {
    let page = |ids: &[&str], next: &str| {
        let objects: Vec<String> = ids
            .iter()
            .map(|id| entry(id, "https://a.example/"))
            .collect();
        format!(
            r#"{{"egress_allowlist":[{}],"next":{next}}}"#,
            objects.join(",")
        )
    };
    let body = page(&["egr_1", "egr_2"], r#""egr_2""#);
    let read = Page::egress_allowlist(body.as_bytes(), None).unwrap();
    assert_eq!(read.name(), "egress_allowlist");
    assert_eq!(read.objects().len(), 2);
    assert_eq!(read.next().map(PathValue::as_str), Some("egr_2"));
    assert_eq!(
        read.objects()[1].members()[0].1,
        Value::String("egr_2".to_owned())
    );
    assert_eq!(format!("{read:?}"), "Page(..)");
    let longest = format!("egr_{}", "a".repeat(251));
    let longer = format!("{longest}a");
    assert_eq!((longest.len(), longer.len()), (255, 256));
    for (body, after, length) in [
        (page(&["egr_1", "egr_2"], "null"), None, 2),
        (page(&["egr_1"], r#""egr_1""#), None, 1),
        (page(&["egr_2", "egr_3"], r#""egr_3""#), Some("egr_1"), 2),
        (page(&["egr_10", "egr_2"], "null"), Some("egr_1"), 2),
        (page(&["egr_2"], "null"), Some("egr_1-"), 1),
        (page(&[], "null"), None, 0),
        (page(&[], "null"), Some("egr_9"), 0),
        // An `id` of 255 bytes, the column's bound.
        (page(&["egr_1", &longest], "null"), None, 2),
    ] {
        assert_eq!(read_entries(&body, after), Ok(length), "{body} {after:?}");
    }
    let good = entry("egr_1", "https://a.example/");
    for (body, after) in [
        // An `id` empty or of 256 bytes.
        (page(&[""], "null"), None),
        (page(&["egr_1", &longer], "null"), None),
        // A `next` past a cursor's 128 bytes cannot be sent back.
        (page(&[&longest], &format!("\"{longest}\"")), None),
        // `next` not the page's last ID.
        (page(&["egr_1", "egr_2"], r#""egr_1""#), None),
        (page(&["egr_1", "egr_2"], r#""egr_3""#), None),
        (page(&["egr_1"], r#""egr_0""#), None),
        (page(&[], r#""egr_1""#), None),
        (page(&[], r#""egr_9""#), Some("egr_9")),
        (page(&["egr_1"], r#""--x""#), None),
        (page(&["egr_1"], "1"), None),
        // The page repeated at its cursor; an ID at or below it.
        (page(&["egr_2", "egr_3"], r#""egr_3""#), Some("egr_3")),
        (page(&["egr_1", "egr_2"], "null"), Some("egr_1")),
        (page(&["egr_1", "egr_2"], "null"), Some("egr_10")),
        (page(&["egr_2"], "null"), Some("egr_3")),
        // The IDs not strictly increasing.
        (page(&["egr_2", "egr_2"], "null"), None),
        (page(&["egr_3", "egr_2"], "null"), None),
        (page(&["egr_2", "egr_10"], "null"), Some("egr_1")),
        // An element not an entry.
        (
            page(&["egr_1"], "null").replacen(r#""revision":1"#, r#""revision":0"#, 1),
            None,
        ),
        (
            page(&["egr_1"], "null").replacen(r#""jwks""#, r#""jwk""#, 1),
            None,
        ),
        (
            format!(r#"{{"egress_allowlist":[{good},7],"next":null}}"#),
            None,
        ),
        // The page's own shape.
        (
            format!(r#"{{"egress_allowlist":[{good}],"next":null,"limit":100}}"#),
            None,
        ),
        (
            format!(r#"{{"next":null,"egress_allowlist":[{good}]}}"#),
            None,
        ),
        (format!(r#"{{"egress_allowlist":[{good}]}}"#), None),
        (format!(r#"{{"entries":[{good}],"next":null}}"#), None),
        (format!(r#"{{"versions":[{good}],"next":null}}"#), None),
        (
            format!(r#"{{"egress_allowlist":{good},"next":null}}"#),
            None,
        ),
        (format!("[{good}]"), None),
    ] {
        assert_eq!(read_entries(&body, after), Err(SHAPE), "{body} {after:?}");
    }
}

/// The tenant view's page after `after`, read from `body`: its length.
fn read_view(body: &str, after: Option<&str>) -> Result<usize, RemoteError> {
    Page::tenant_egress_allowlist(body.as_bytes(), after.map(id).as_ref())
        .map(|page| page.objects().len())
}

/// The tenant view's page: `egress_allowlist` then `next`, each element an
/// entry's four members without `revision` (an instance entry, or one that
/// names a tenant, refused), with the instance page's rule (its IDs
/// strictly increasing, each above `--after`; `next` `null` or the last
/// element's ID).
// Mutants: the instance entry's shape taken (a `revision` taken, or
// required); an extra member taken; the members' order not checked; the
// paging rule dropped.
#[test]
fn a_tenant_egress_allowlist_page_is_the_view_without_revisions() {
    let view = |id: &str| {
        format!(
            r#"{{"id":"{id}","purpose":"token_review","exact_destination":"https://k.example/r","status":"disabled"}}"#
        )
    };
    let page = |objects: &[String], next: &str| {
        format!(
            r#"{{"egress_allowlist":[{}],"next":{next}}}"#,
            objects.join(",")
        )
    };
    let two = [view("egr_1"), view("egr_2")];
    let read = Page::tenant_egress_allowlist(page(&two, r#""egr_2""#).as_bytes(), None).unwrap();
    assert_eq!(read.name(), "egress_allowlist");
    assert_eq!(read.objects().len(), 2);
    assert_eq!(read.next().map(PathValue::as_str), Some("egr_2"));
    assert_eq!(read.objects()[0].members().len(), 4);
    for (body, after, length) in [
        (page(&two, "null"), None, 2),
        (page(&two[1..], "null"), Some("egr_1"), 1),
        (page(&[], "null"), None, 0),
    ] {
        assert_eq!(read_view(&body, after), Ok(length), "{body} {after:?}");
    }
    let good = view("egr_1");
    for (body, after) in [
        // The instance's entry, with its revision.
        (page(&[entry("egr_1", "https://a.example/")], "null"), None),
        // Another member, or the members out of order.
        (
            page(&[good.replacen('}', r#","tenant_id":"ten_a"}"#, 1)], "null"),
            None,
        ),
        (
            page(
                &[good
                    .replacen(r#""purpose":"token_review","#, "", 1)
                    .replacen('}', r#","purpose":"token_review"}"#, 1)],
                "null",
            ),
            None,
        ),
        (page(&[good.replacen("disabled", "off", 1)], "null"), None),
        // The paging rule.
        (page(&two, r#""egr_1""#), None),
        (page(&two, "null"), Some("egr_2")),
        (page(&[view("egr_2"), view("egr_1")], "null"), None),
    ] {
        assert_eq!(read_view(&body, after), Err(SHAPE), "{body} {after:?}");
    }
    // The instance page's reader refuses the view's elements.
    assert_eq!(read_entries(&page(&two, "null"), None), Err(SHAPE));
}

/// The earliest stored time and one before it, the latest and one after
/// it (`service/migrations/0007_registry_shape.sql` l.99-107).
const EARLIEST: &str = "-210866803200000000";
const BEFORE_EARLIEST: &str = "-210866803200000001";
const LATEST: &str = "9223372036854775806";
const AFTER_LATEST: &str = "9223372036854775807";

/// A credential's public identity as the service derives one.
const IDENTITY: &str =
    "spki-sha256:280292eab9838fde657039d990410c3525af3bcf2882b2cbee438d905d6e877f";

/// An operator, as the service's `OperatorObject` writes it.
fn operator(id: &str) -> String {
    format!(r#"{{"id":"{id}","status":"enabled","created_at":1790000000123456}}"#)
}

/// A credential `crd_1` of `adm_1`, whole, of `status` and `revoked_at`
/// (JSON).
fn credential(status: &str, revoked_at: &str) -> String {
    format!(
        r#"{{"id":"crd_1","admin_id":"adm_1","public_identity":"{IDENTITY}","trust_anchor_ref":"deployment/operator-ca","status":"{status}","revoked_at":{revoked_at}}}"#
    )
}

/// A credential summary `id` of `adm_1`, of `status` and `revoked_at`.
fn summary(id: &str, status: &str, revoked_at: &str) -> String {
    format!(r#"{{"id":"{id}","admin_id":"adm_1","status":"{status}","revoked_at":{revoked_at}}}"#)
}

/// A role binding `arb_1` of `adm_1`, of `role` and `tenant` (JSON).
fn binding(role: &str, tenant: &str) -> String {
    format!(
        r#"{{"id":"arb_1","admin_id":"adm_1","role":"{role}","tenant_id":{tenant},"status":"enabled","revision":1}}"#
    )
}

/// The names of `object`'s members.
fn names(object: &Object) -> Vec<&str> {
    object.members().iter().map(|(n, _)| n.as_str()).collect()
}

/// An operator is exactly its three members, in the service's order: `id`
/// a string of 1 to 255 bytes, `status` `enabled` or `disabled`,
/// `created_at` an integer in the store's range of times; a get's `id`
/// the `--operator`.
// Mutants: a member's name, place or type not checked, or the count (one
// more, one fewer); `status` not checked against its values; the time's
// range dropped or off by one at either end, or a time not an integer in
// its shortest form taken; an empty `id` taken; the `id` not compared with
// `--operator`.
#[test]
fn an_operator_is_exactly_its_shape() {
    let read = |body: &str, asked: &str| Object::operator(body.as_bytes(), &id(asked));
    let good = operator("adm_1");
    let object = read(&good, "adm_1").unwrap();
    assert_eq!(names(&object), ["id", "status", "created_at"]);
    assert_eq!(format!("{object:?}"), "Object(..)");
    let created = r#""created_at":1790000000123456"#;
    let at = |time: &str| with(&good, created, &format!(r#""created_at":{time}"#));
    for body in [
        with(&good, r#""enabled""#, r#""disabled""#),
        at(EARLIEST),
        at(LATEST),
        at("0"),
        at("-1"),
    ] {
        assert!(read(&body, "adm_1").is_ok(), "{body}");
    }
    let bad = [
        with(&good, r#""enabled""#, r#""Enabled""#),
        with(&good, r#""enabled""#, r#""revoked""#),
        with(&good, r#""enabled""#, "null"),
        at(BEFORE_EARLIEST),
        at(AFTER_LATEST),
        at("9223372036854775808"),
        at("-0"),
        at("1.0"),
        at("1e3"),
        at(r#""1""#),
        at("null"),
        with(&good, r#""id":"adm_1""#, r#""id":"""#),
        with(&good, r#""id":"adm_1""#, r#""id":1"#),
        with(&good, r#""status""#, r#""state""#),
        with(&good, r#""created_at""#, r#""created""#),
        with(&good, r#""status":"enabled","#, ""),
        with(&good, &format!(",{created}"), ""),
        with(&good, "}", r#","revision":1}"#),
        with(
            &good,
            r#""id":"adm_1","status":"enabled""#,
            r#""status":"enabled","id":"adm_1""#,
        ),
        format!("[{good}]"),
        String::new(),
    ];
    for body in &bad {
        assert_eq!(read(body, "adm_1").unwrap_err(), SHAPE, "{body}");
    }
    for asked in ["adm_2", "adm_", "adm_10"] {
        assert_eq!(read(&good, asked).unwrap_err(), SHAPE, "{asked}");
    }
}

/// A credential read whole is exactly its six members, in the service's
/// order: `id` and `admin_id` strings of 1 to 255 bytes, the `admin_id`
/// the `--operator`; `public_identity` `spki-sha256:` and 64 lowercase
/// hexadecimal digits; `trust_anchor_ref` a string the column holds (1 to
/// 2048 bytes, no space, no control character) as received; `status`;
/// `revoked_at` `null` or a stored time, set only when `disabled`
/// (`service/migrations/0005_operator.sql` l.154-155); a get's `id` the
/// `--credential`.
// Mutants: a member's name, place or type not checked, or the count; the
// summary's shape taken for a get; the public identity's prefix, length
// (63, 65) or lowercase hexadecimal not checked; the reference's bound
// dropped or off by one, an empty one, a space or a control character
// taken, or a non-ASCII space refused; the pairing dropped, inverted, or
// a disabled credential with no time refused; the time's range dropped;
// the `admin_id` or the `id` not compared with the flags.
#[test]
fn a_credential_is_exactly_its_shape_and_revoked_only_if_disabled() {
    let read = |body: &str, operator: &str, asked: &str| {
        Object::credential(body.as_bytes(), &id(operator), &id(asked))
    };
    let good = credential("enabled", "null");
    let object = read(&good, "adm_1", "crd_1").unwrap();
    assert_eq!(
        names(&object),
        [
            "id",
            "admin_id",
            "public_identity",
            "trust_anchor_ref",
            "status",
            "revoked_at"
        ]
    );
    let anchor = r#""deployment/operator-ca""#;
    let identity = |text: &str| with(&good, IDENTITY, text);
    let reference = |text: &str| with(&good, anchor, &format!("\"{text}\""));
    let digest = &IDENTITY["spki-sha256:".len()..];
    let also_good = [
        credential("disabled", "null"),
        credential("disabled", "1790000000654321"),
        credential("disabled", EARLIEST),
        credential("disabled", LATEST),
        identity(&format!("spki-sha256:{}", "f".repeat(64))),
        identity(&format!("spki-sha256:{}", "0".repeat(64))),
        reference("a"),
        reference(&"a".repeat(2048)),
        reference(&"\u{e9}".repeat(1024)),
        reference("ca\u{a0}b\u{2028}c"),
        reference(r#"ca/\"q\"\\x"#),
    ];
    for body in &also_good {
        assert!(read(body, "adm_1", "crd_1").is_ok(), "{body}");
    }
    let bad = [
        // Revoked, yet enabled; a time out of the store's range or not one.
        credential("enabled", "1790000000654321"),
        credential("enabled", "0"),
        credential("disabled", BEFORE_EARLIEST),
        credential("disabled", AFTER_LATEST),
        credential("disabled", "-0"),
        credential("disabled", "1.5"),
        credential("disabled", r#""1""#),
        credential("revoked", "null"),
        credential("Disabled", "1"),
        // The public identity: its prefix, its length, its digits.
        identity(&format!("spki-sha256:{}", &digest[1..])),
        identity(&format!("spki-sha256:{digest}0")),
        identity(&format!("spki-sha256:{}A", &digest[1..])),
        identity(&format!("spki-sha256:{}g", &digest[1..])),
        identity(&format!("spki-sha256:{}\u{e9}", &digest[2..])),
        identity(&format!("SPKI-SHA256:{digest}")),
        identity(&format!("spki-sha384:{digest}")),
        identity(&format!("spki-sha256{digest}")),
        identity(&format!(" spki-sha256:{digest}")),
        identity(digest),
        identity("spki-sha256:"),
        identity(""),
        with(&good, &format!("\"{IDENTITY}\""), "null"),
        // The reference: empty, one byte over, a space, a control
        // character, not a string.
        reference(""),
        reference(&"a".repeat(2049)),
        reference(&format!("{}a", "\u{e9}".repeat(1024))),
        reference("operator ca"),
        reference("ca\\t"),
        reference("ca\\n"),
        reference("ca\u{7f}"),
        reference("ca\u{85}"),
        reference("ca\\u0000"),
        with(&good, anchor, "null"),
        with(&good, anchor, "7"),
        // The IDs.
        with(&good, r#""id":"crd_1""#, r#""id":"""#),
        with(&good, r#""admin_id":"adm_1""#, r#""admin_id":"""#),
        with(&good, r#""admin_id":"adm_1""#, r#""admin_id":null"#),
        // The names, the order and the count.
        with(&good, r#""public_identity""#, r#""identity""#),
        with(&good, r#""trust_anchor_ref""#, r#""trust_anchor""#),
        with(&good, &format!(r#""public_identity":"{IDENTITY}","#), ""),
        with(&good, &format!(r#""trust_anchor_ref":{anchor},"#), ""),
        with(&good, r#","revoked_at":null"#, ""),
        with(&good, "}", r#","key_algorithm":"ed25519"}"#),
        summary("crd_1", "enabled", "null"),
        format!("[{good}]"),
    ];
    for body in &bad {
        assert_eq!(read(body, "adm_1", "crd_1").unwrap_err(), SHAPE, "{body}");
    }
    // The credential asked for, of the operator asked for.
    for (operator, asked) in [("adm_2", "crd_1"), ("adm_", "crd_1"), ("adm_1", "crd_2")] {
        assert_eq!(
            read(&good, operator, asked).unwrap_err(),
            SHAPE,
            "{operator} {asked}"
        );
    }
}

/// A role binding is exactly its six members, in the service's order: `id`
/// and `admin_id` strings of 1 to 255 bytes, `role` one of the five stored
/// names, `tenant_id` `null` or a string of 1 to 255 bytes, `status`,
/// `revision` an integer of at least 1; its scope one its role takes
/// (`service/migrations/0005_operator.sql` l.183-184): `security_admin`
/// the instance's only, the three tenant roles a tenant's only, `auditor`
/// either; a get's `id` the `--binding`.
// Mutants: a member's name, place or type not checked, or the count; a
// role name dropped, added or compared loosely; the scope check dropped,
// inverted, or `auditor` held to one scope; an empty `tenant_id` taken or
// its bound dropped or off by one; an empty `admin_id` taken or its bound
// dropped; `revision` taken at 0; the `id` not compared with `--binding`.
#[test]
fn a_role_binding_is_exactly_its_shape_and_scope() {
    let read = |body: &str, asked: &str| Object::operator_role(body.as_bytes(), &id(asked));
    let good = binding("auditor", "null");
    let object = read(&good, "arb_1").unwrap();
    assert_eq!(
        names(&object),
        ["id", "admin_id", "role", "tenant_id", "status", "revision"]
    );
    let tenant = r#""ten_a""#;
    for (role, instance, tenant_scope) in [
        ("security_admin", true, false),
        ("trust_admin", false, true),
        ("client_admin", false, true),
        ("provider_admin", false, true),
        ("auditor", true, true),
    ] {
        assert_eq!(
            read(&binding(role, "null"), "arb_1").is_ok(),
            instance,
            "{role}"
        );
        assert_eq!(
            read(&binding(role, tenant), "arb_1").is_ok(),
            tenant_scope,
            "{role}"
        );
    }
    for role in [
        "Security_admin",
        "security-admin",
        "admin",
        "operator",
        "auditors",
        "",
    ] {
        for scope in ["null", tenant] {
            let body = binding(role, scope);
            assert_eq!(read(&body, "arb_1").unwrap_err(), SHAPE, "{body}");
        }
    }
    let at = |member: &str, from: &str, to: &str| {
        with(
            &good,
            &format!(r#""{member}":{from}"#),
            &format!(r#""{member}":{to}"#),
        )
    };
    let longest = format!("\"{}\"", "a".repeat(255));
    let longer = format!("\"{}\"", "a".repeat(256));
    for body in [
        at("tenant_id", "null", &longest),
        at("tenant_id", "null", r#""t""#),
        at("admin_id", r#""adm_1""#, &longest),
        at("status", r#""enabled""#, r#""disabled""#),
        at("revision", "1", "9223372036854775807"),
    ] {
        assert!(read(&body, "arb_1").is_ok(), "{body}");
    }
    let bad = [
        at("tenant_id", "null", r#""""#),
        at("tenant_id", "null", &longer),
        at("tenant_id", "null", "1"),
        at("tenant_id", "null", r#"["ten_a"]"#),
        at("admin_id", r#""adm_1""#, r#""""#),
        at("admin_id", r#""adm_1""#, &longer),
        at("admin_id", r#""adm_1""#, "null"),
        at("role", r#""auditor""#, "null"),
        at("status", r#""enabled""#, r#""Disabled""#),
        at("revision", "1", "0"),
        at("revision", "1", "-1"),
        at("revision", "1", r#""1""#),
        at("revision", "1", "null"),
        at("id", r#""arb_1""#, r#""""#),
        with(&good, r#""role""#, r#""roles""#),
        with(&good, r#""tenant_id""#, r#""tenant""#),
        with(&good, r#","tenant_id":null"#, ""),
        with(&good, r#","revision":1"#, ""),
        with(&good, "}", r#","x":1}"#),
        with(
            &good,
            r#""role":"auditor","tenant_id":null"#,
            r#""tenant_id":null,"role":"auditor""#,
        ),
        format!("[{good}]"),
    ];
    for body in &bad {
        assert_eq!(read(body, "arb_1").unwrap_err(), SHAPE, "{body}");
    }
    for asked in ["arb_2", "arb_", "arb_10"] {
        assert_eq!(read(&good, asked).unwrap_err(), SHAPE, "{asked}");
    }
}

/// An operator's ID, wherever a read takes one (an operator's `id`, a
/// credential's and a binding's `admin_id`), is never an actor ID the
/// store reserves (`service/migrations/0009_reserved_ids_and_dormant_grants.sql`
/// l.14-31): exactly `deployment_operator`, or one that begins with
/// `recovery_key:`, byte-wise; a near match (`recovery_key`, another case,
/// a trailing space) is an operator's ID.
// Mutants: the reserved check dropped from `is_operator_id`, or either of
// its two forms; the prefix's colon dropped (`recovery_key` refused) or
// compared with case folding; an `admin_id` or an operator `id` read as a
// plain stored ID.
#[test]
fn an_operator_id_is_never_a_reserved_actor_id() {
    let reserved = ["deployment_operator", "recovery_key:", "recovery_key:1"];
    let near = [
        "recovery_key",
        "recovery_key_1",
        "Recovery_Key:1",
        "deployment_operator ",
        "deployment_operators",
        "a_deployment_operator",
    ];
    let operators = |id: &str| {
        let body = format!(r#"{{"operators":[{}],"next":null}}"#, operator(id));
        Page::operators(body.as_bytes(), None).map(|page| page.objects().len())
    };
    let roles = |admin: &str| {
        let element = with(&binding("auditor", "null"), "adm_1", admin);
        let body = format!(r#"{{"operator_roles":[{element}],"next":null}}"#);
        let page = Page::operator_roles(body.as_bytes(), None).map(|page| page.objects().len());
        (
            Object::operator_role(element.as_bytes(), &id("arb_1")),
            page,
        )
    };
    for admin in reserved {
        assert_eq!(operators(admin), Err(SHAPE), "{admin}");
        let (object, page) = roles(admin);
        assert_eq!(object.unwrap_err(), SHAPE, "{admin}");
        assert_eq!(page, Err(SHAPE), "{admin}");
    }
    for admin in near {
        assert_eq!(operators(admin), Ok(1), "{admin}");
        let (object, page) = roles(admin);
        assert!(object.is_ok(), "{admin}");
        assert_eq!(page, Ok(1), "{admin}");
    }
    // The get of an operator, and an operator's credentials: the reserved
    // ID that is a path value is refused, the near one taken.
    for (admin, taken) in [("deployment_operator", false), ("recovery_key", true)] {
        let asked = id(admin);
        let operator_got = Object::operator(operator(admin).as_bytes(), &asked);
        assert_eq!(operator_got.is_ok(), taken, "{admin}");
        let whole = with(&credential("enabled", "null"), "adm_1", admin);
        let credential_got = Object::credential(whole.as_bytes(), &asked, &id("crd_1"));
        assert_eq!(credential_got.is_ok(), taken, "{admin}");
        let element = with(&summary("crd_1", "enabled", "null"), "adm_1", admin);
        let body = format!(r#"{{"credentials":[{element}],"next":null}}"#);
        let page = Page::credentials(body.as_bytes(), &asked, None);
        assert_eq!(page.is_ok(), taken, "{admin}");
    }
}

/// A stored ID holds no NUL: a column of `text` cannot hold one, though
/// JSON can escape one (`\u0000`). An operator's `id`, a binding's
/// `tenant_id` and `admin_id` and a credential summary's `id` with one are
/// each refused; another escaped control character is not this rule's.
// Mutants: the NUL check dropped from `is_stored_id`, or from the
// operator ID's check.
#[test]
fn a_stored_id_holds_no_nul() {
    let nul = r"\u0000";
    let tenant = binding("trust_admin", &format!(r#""ten{nul}a""#));
    assert_eq!(
        Object::operator_role(tenant.as_bytes(), &id("arb_1")).unwrap_err(),
        SHAPE
    );
    let admin = with(&binding("auditor", "null"), "adm_1", &format!("adm{nul}1"));
    assert_eq!(
        Object::operator_role(admin.as_bytes(), &id("arb_1")).unwrap_err(),
        SHAPE
    );
    let operators = format!(
        r#"{{"operators":[{}],"next":null}}"#,
        operator(&format!("adm{nul}1"))
    );
    assert_eq!(
        Page::operators(operators.as_bytes(), None).unwrap_err(),
        SHAPE
    );
    let credentials = format!(
        r#"{{"credentials":[{}],"next":null}}"#,
        summary(&format!("crd{nul}1"), "enabled", "null")
    );
    assert_eq!(
        Page::credentials(credentials.as_bytes(), &id("adm_1"), None).unwrap_err(),
        SHAPE
    );
    // The same bodies with another escaped character are taken.
    let other = r"\u0001";
    let tenant = binding("trust_admin", &format!(r#""ten{other}a""#));
    assert!(Object::operator_role(tenant.as_bytes(), &id("arb_1")).is_ok());
    let operators = format!(
        r#"{{"operators":[{}],"next":null}}"#,
        operator(&format!("adm{other}1"))
    );
    assert!(Page::operators(operators.as_bytes(), None).is_ok());
}

/// A page's read of a body after its cursor: the page's length.
type PageRead<'a> = &'a dyn Fn(&str, Option<&str>) -> Result<usize, RemoteError>;

/// The rule of a page of `name`, its element of ID `id` from `element`,
/// read by `read` after its cursor (its length): as an egress allowlist
/// page's ([`an_egress_allowlist_page_advances_and_ends_at_next`]).
fn advances_and_ends_at_next(name: &str, element: &dyn Fn(&str) -> String, read: PageRead<'_>) {
    let page = |ids: &[&str], next: &str| {
        let objects: Vec<String> = ids.iter().map(|id| element(id)).collect();
        format!(r#"{{"{name}":[{}],"next":{next}}}"#, objects.join(","))
    };
    let longest = format!("x_{}", "a".repeat(253));
    let longer = format!("{longest}a");
    assert_eq!((longest.len(), longer.len()), (255, 256));
    for (body, after, length) in [
        (page(&["x_1", "x_2"], r#""x_2""#), None, 2),
        (page(&["x_1", "x_2"], "null"), None, 2),
        (page(&["x_2", "x_3"], r#""x_3""#), Some("x_1"), 2),
        (page(&["x_10", "x_2"], "null"), Some("x_1"), 2),
        (page(&[], "null"), None, 0),
        (page(&[], "null"), Some("x_9"), 0),
        (page(&["x_1", &longest], "null"), None, 2),
    ] {
        assert_eq!(read(&body, after), Ok(length), "{body} {after:?}");
    }
    let good = element("x_1");
    for (body, after) in [
        (page(&[""], "null"), None),
        (page(&["x_1", &longer], "null"), None),
        (page(&[&longest], &format!("\"{longest}\"")), None),
        (page(&["x_1", "x_2"], r#""x_1""#), None),
        (page(&["x_1", "x_2"], r#""x_3""#), None),
        (page(&[], r#""x_1""#), None),
        (page(&["x_1"], r#""--x""#), None),
        (page(&["x_1"], "1"), None),
        (page(&["x_1", "x_2"], "null"), Some("x_1")),
        (page(&["x_2"], "null"), Some("x_3")),
        (page(&["x_2", "x_2"], "null"), None),
        (page(&["x_3", "x_2"], "null"), None),
        (format!(r#"{{"{name}":[{good},7],"next":null}}"#), None),
        (
            format!(r#"{{"{name}":[{good}],"next":null,"limit":1}}"#),
            None,
        ),
        (format!(r#"{{"next":null,"{name}":[{good}]}}"#), None),
        (format!(r#"{{"{name}":[{good}]}}"#), None),
        (
            format!(r#"{{"egress_allowlist":[{good}],"next":null}}"#),
            None,
        ),
        (format!(r#"{{"{name}":{good},"next":null}}"#), None),
    ] {
        assert_eq!(read(&body, after), Err(SHAPE), "{body} {after:?}");
    }
}

/// An operators page: `operators` then `next`, each element an operator,
/// the page rule of an egress allowlist page.
// Mutants: the array's name; an element not checked (a time out of range);
// the page rule not applied (`advances`).
#[test]
fn an_operators_page_advances_and_ends_at_next() {
    let read = |body: &str, after: Option<&str>| {
        Page::operators(body.as_bytes(), after.map(id).as_ref()).map(|page| page.objects().len())
    };
    advances_and_ends_at_next("operators", &operator, &read);
    let body = format!(r#"{{"operators":[{}],"next":null}}"#, operator("adm_1"));
    let page = Page::operators(body.as_bytes(), None).unwrap();
    assert_eq!(page.name(), "operators");
    let bad = with(&body, "1790000000123456", AFTER_LATEST);
    assert_eq!(read(&bad, None), Err(SHAPE));
}

/// A credentials page: `credentials` then `next`, each element a summary
/// of the `--operator`, revoked only if disabled, the page rule of an
/// egress allowlist page.
// Mutants: the array's name; the summary's shape not checked (a whole
// credential taken); the `admin_id` not compared with `--operator`; the
// pairing not applied to an element; the page rule not applied.
#[test]
fn a_credentials_page_is_of_its_operator_and_advances() {
    let read_of = |operator: &str, body: &str, after: Option<&str>| {
        Page::credentials(body.as_bytes(), &id(operator), after.map(id).as_ref())
            .map(|page| page.objects().len())
    };
    let read = |body: &str, after: Option<&str>| read_of("adm_1", body, after);
    let element = |id: &str| summary(id, "disabled", "1790000000654321");
    advances_and_ends_at_next("credentials", &element, &read);
    let page =
        |elements: &[String]| format!(r#"{{"credentials":[{}],"next":null}}"#, elements.join(","));
    let good = page(&[
        summary("crd_1", "disabled", "1"),
        summary("crd_2", "enabled", "null"),
        summary("crd_3", "disabled", "null"),
    ]);
    assert_eq!(read(&good, None), Ok(3));
    let named = Page::credentials(good.as_bytes(), &id("adm_1"), None).unwrap();
    assert_eq!(named.name(), "credentials");
    assert_eq!(read_of("adm_2", &good, None), Err(SHAPE));
    for bad in [
        page(&[summary("crd_1", "enabled", "1")]),
        page(&[summary("crd_1", "disabled", AFTER_LATEST)]),
        page(&[credential("disabled", "1")]),
        page(&[with(&summary("crd_1", "enabled", "null"), "adm_1", "adm_2")]),
    ] {
        assert_eq!(read(&bad, None), Err(SHAPE), "{bad}");
    }
}

/// A role bindings page: `operator_roles` then `next`, each element a
/// binding of a scope its role takes, the page rule of an egress allowlist
/// page.
// Mutants: the array's name; the scope not checked on an element; the
// page rule not applied.
#[test]
fn an_operator_roles_page_advances_and_ends_at_next() {
    let read = |body: &str, after: Option<&str>| {
        Page::operator_roles(body.as_bytes(), after.map(id).as_ref())
            .map(|page| page.objects().len())
    };
    let element = |id: &str| with(&binding("trust_admin", r#""ten_a""#), "arb_1", id);
    advances_and_ends_at_next("operator_roles", &element, &read);
    let body = format!(
        r#"{{"operator_roles":[{},{}],"next":null}}"#,
        binding("security_admin", "null"),
        with(&binding("auditor", r#""ten_a""#), "arb_1", "arb_2")
    );
    let page = Page::operator_roles(body.as_bytes(), None).unwrap();
    assert_eq!(page.name(), "operator_roles");
    assert_eq!(page.objects().len(), 2);
    let bad = format!(
        r#"{{"operator_roles":[{}],"next":null}}"#,
        binding("security_admin", r#""ten_a""#)
    );
    assert_eq!(read(&bad, None), Err(SHAPE));
}

/// The role names a binding read takes are [`OperatorRole`]'s, one list
/// (S9b PR 5c): the five stored names, in the service's order, each the
/// name of the role of its place.
// Mutants: the read's list not `OperatorRole::NAMES` (a name dropped,
// added, misspelled or out of order); `NAMES` not the names of `ALL`.
#[test]
fn the_role_names_read_are_the_operator_roles() {
    use crate::remote::OperatorRole;
    let names = [
        "security_admin",
        "trust_admin",
        "client_admin",
        "provider_admin",
        "auditor",
    ];
    assert_eq!(super::ROLES, names);
    assert_eq!(OperatorRole::NAMES, names);
    assert_eq!(OperatorRole::ALL.map(OperatorRole::as_str), names);
    for role in OperatorRole::ALL {
        let scope = if role == OperatorRole::SecurityAdmin {
            "null"
        } else {
            r#""ten_a""#
        };
        let body = binding(role.as_str(), scope);
        assert!(
            Object::operator_role(body.as_bytes(), &id("arb_1")).is_ok(),
            "{body}"
        );
    }
}

/// A resource server, as the service's `ResourceServerObject` writes it
/// (`service/src/admin_http/objects.rs`).
fn resource_server(id: &str) -> String {
    format!(
        r#"{{"id":"{id}","audience":"https://api.example.com","name":"api","allowed_profiles":["human_session","wif"],"scopes":["read"],"constraint_versions":[{{"v":1}}],"status":"disabled","revision":3}}"#
    )
}

/// The resource server `server`, read from `body`.
fn read_server(body: &str, server: &str) -> Result<Object, RemoteError> {
    Object::resource_server(body.as_bytes(), &id(server))
}

/// A resource server is exactly its eight members, in the service's order:
/// `id` 1 to 255 bytes, `audience` an egress destination's column rule,
/// `name` non-empty, `allowed_profiles` the stored profile names, `scopes`
/// the scope tokens the column takes (`^[]!#-[^-~]+$`),
/// `constraint_versions` an array of any values or `null`, `status`
/// `enabled` or `disabled`, `revision` an integer of at least 1; a get's `id`
/// the `--resource-server`.
// Mutants: a member's name, place or type not checked, or the count; a
// profile outside the three taken, or one of them refused; a scope with a
// space, a `"`, a `\`, a control or a non-ASCII character taken, an empty
// one taken, or the edge characters (`!`, `#`, `[`, `]`, `~`) refused;
// `constraint_versions` an object taken, or `null` refused; an empty name
// or audience taken; the audience's rule not applied; the `id` not
// compared with the one asked for.
#[test]
fn a_resource_server_is_exactly_its_shape() {
    let good = resource_server("rsrv_1");
    let object = read_server(&good, "rsrv_1").unwrap();
    assert_eq!(
        names(&object),
        [
            "id",
            "audience",
            "name",
            "allowed_profiles",
            "scopes",
            "constraint_versions",
            "status",
            "revision",
        ]
    );
    for body in [
        with(&good, r#"["human_session","wif"]"#, "[]"),
        with(
            &good,
            r#"["human_session","wif"]"#,
            r#"["wif","human_cli","human_session","wif"]"#,
        ),
        with(&good, r#"["read"]"#, "[]"),
        with(&good, r#"["read"]"#, r#"["!#[]~","a:b/c","x"]"#),
        with(&good, r#"[{"v":1}]"#, "null"),
        with(&good, r#"[{"v":1}]"#, "[]"),
        with(&good, r#"[{"v":1}]"#, r#"[1,"a",null,[],true]"#),
        with(&good, r#""disabled""#, r#""enabled""#),
        with(&good, r#""name":"api""#, r#""name":" ""#),
        with(
            &good,
            r#""revision":3"#,
            r#""revision":9223372036854775807"#,
        ),
    ] {
        assert!(read_server(&body, "rsrv_1").is_ok(), "{body}");
    }
    for body in [
        // The profiles: the three stored names only.
        with(&good, r#""wif""#, r#""WIF""#),
        with(&good, r#""wif""#, r#""human""#),
        with(&good, r#""wif""#, "null"),
        with(&good, r#"["human_session","wif"]"#, "null"),
        with(&good, r#"["human_session","wif"]"#, r#""wif""#),
        // The scopes: the column's tokens only.
        with(&good, r#""read""#, r#""""#),
        with(&good, r#""read""#, r#""a b""#),
        with(&good, r#""read""#, r#""a\"b""#),
        with(&good, r#""read""#, r#""a\\b""#),
        with(&good, r#""read""#, r#""a\tb""#),
        with(&good, r#""read""#, "\"a\u{7f}b\""),
        with(&good, r#""read""#, "\"\u{e9}\""),
        with(&good, r#""read""#, "1"),
        with(&good, r#"["read"]"#, "null"),
        // The versions: an array or `null`.
        with(&good, r#"[{"v":1}]"#, r#"{"v":1}"#),
        with(&good, r#"[{"v":1}]"#, "1"),
        // The audience: a destination the column holds.
        with(&good, "https://api.example.com", ""),
        with(
            &good,
            "https://api.example.com",
            "https://api.example.com/ x",
        ),
        with(&good, r#""https://api.example.com""#, "null"),
        // The name: non-empty.
        with(&good, r#""name":"api""#, r#""name":"""#),
        with(&good, r#""name":"api""#, r#""name":null"#),
        // The status, the revision, the id.
        with(&good, r#""disabled""#, r#""retired""#),
        with(&good, r#""revision":3"#, r#""revision":0"#),
        with(&good, r#""id":"rsrv_1""#, r#""id":"""#),
        // The names, the order and the count.
        with(&good, r#""scopes""#, r#""allowed_scopes""#),
        with(&good, r#","revision":3}"#, "}"),
        with(
            &good,
            r#","revision":3}"#,
            r#","revision":3,"tenant_id":null}"#,
        ),
        with(
            &good,
            r#""status":"disabled","revision":3"#,
            r#""revision":3,"status":"disabled""#,
        ),
        format!(r#"{{"resource_server":{good}}}"#),
    ] {
        assert_eq!(read_server(&body, "rsrv_1").unwrap_err(), SHAPE, "{body}");
    }
    // An `id` of 255 bytes, the column's bound, read on a page (a get's
    // ID is a path value); one of 256 bytes refused.
    let longest = format!("r{}", "a".repeat(254));
    let longer = format!("{longest}a");
    for (server, fits) in [(&longest, true), (&longer, false)] {
        let body = format!(
            r#"{{"resource_servers":[{}],"next":null}}"#,
            resource_server(server)
        );
        let read = Page::resource_servers(body.as_bytes(), None);
        assert_eq!(read.is_ok(), fits, "{}", server.len());
    }
    assert_eq!(
        read_server(&good, "rsrv_2").unwrap_err(),
        SHAPE,
        "the id asked for"
    );
}

/// A resource servers page: `resource_servers` then `next`, each element a
/// resource server, the page rule of a keyset versions page (the service
/// sets `next` exactly when one follows the page's last).
// Mutants: the array's name; an element not checked; the page rule not
// applied (`advances`).
#[test]
fn a_resource_servers_page_advances_and_ends_at_next() {
    let read = |body: &str, after: Option<&str>| {
        Page::resource_servers(body.as_bytes(), after.map(id).as_ref())
            .map(|page| page.objects().len())
    };
    advances_and_ends_at_next("resource_servers", &resource_server, &read);
    let body = format!(
        r#"{{"resource_servers":[{}],"next":null}}"#,
        resource_server("rsrv_1")
    );
    let page = Page::resource_servers(body.as_bytes(), None).unwrap();
    assert_eq!(page.name(), "resource_servers");
    let bad = with(&body, r#""wif""#, r#""x""#);
    assert_eq!(read(&bad, None), Err(SHAPE));
}

/// A tenant assignment of `rsrv_1`, as the service's `AssignmentObject`
/// writes it (`service/src/admin_http/objects.rs`).
fn tenant_assignment(id: &str) -> String {
    format!(
        r#"{{"id":"{id}","resource_server_id":"rsrv_1","tenant_id":"ten_a","allowed_profiles":["human_session","wif"],"allowed_scopes":["read"],"constraint_versions":[{{"v":1}}],"status":"disabled","revision":3}}"#
    )
}

/// The tenant assignment `assignment` of `server`, read from `body`.
fn read_assignment(body: &str, server: &str, assignment: &str) -> Result<Object, RemoteError> {
    Object::tenant_assignment(body.as_bytes(), &id(server), &id(assignment))
}

/// A tenant assignment is exactly its eight members, in the service's
/// order: `id`, `resource_server_id` and `tenant_id` each 1 to 255 bytes,
/// `allowed_profiles` the stored profile names, `allowed_scopes` the scope
/// tokens the column takes, `constraint_versions` an array of any values or
/// `null`, `status` `enabled` or `disabled`, `revision` an integer of at
/// least 1; a get's `id` the `--assignment` and its `resource_server_id`
/// the `--resource-server`.
// Mutants: a member's name, place or type not checked, or the count (a
// resource server's `scopes` taken); a profile or a scope the column
// refuses taken; `constraint_versions` an object taken, or `null` refused;
// an empty or overlong `tenant_id` or `resource_server_id` taken; the `id`
// or the `resource_server_id` not compared with the one asked for.
#[test]
fn a_tenant_assignment_is_exactly_its_shape() {
    let good = tenant_assignment("ata_1");
    let object = read_assignment(&good, "rsrv_1", "ata_1").unwrap();
    assert_eq!(
        names(&object),
        [
            "id",
            "resource_server_id",
            "tenant_id",
            "allowed_profiles",
            "allowed_scopes",
            "constraint_versions",
            "status",
            "revision",
        ]
    );
    let longest = format!("t{}", "a".repeat(254));
    for body in [
        with(&good, r#"["human_session","wif"]"#, r#"["wif","wif"]"#),
        with(&good, r#"["read"]"#, r#"["!#[]~","read"]"#),
        with(&good, r#"["read"]"#, "[]"),
        with(&good, r#"[{"v":1}]"#, "null"),
        with(&good, r#"[{"v":1}]"#, r#"[1,null,[]]"#),
        with(&good, r#""disabled""#, r#""enabled""#),
        with(&good, "ten_a", &longest),
    ] {
        assert!(read_assignment(&body, "rsrv_1", "ata_1").is_ok(), "{body}");
    }
    for body in [
        with(&good, r#""wif""#, r#""human""#),
        with(&good, r#""read""#, r#""a b""#),
        with(&good, r#""read""#, r#""""#),
        with(&good, r#"[{"v":1}]"#, r#"{"v":1}"#),
        with(&good, r#""tenant_id":"ten_a""#, r#""tenant_id":"""#),
        with(&good, r#""tenant_id":"ten_a""#, r#""tenant_id":null"#),
        with(&good, "ten_a", &format!("{longest}a")),
        with(
            &good,
            r#""resource_server_id":"rsrv_1""#,
            r#""resource_server_id":null"#,
        ),
        with(&good, r#""disabled""#, r#""retired""#),
        with(&good, r#""revision":3"#, r#""revision":0"#),
        with(&good, r#""allowed_scopes""#, r#""scopes""#),
        with(&good, r#","revision":3}"#, "}"),
        with(
            &good,
            r#""id":"ata_1","resource_server_id":"rsrv_1""#,
            r#""resource_server_id":"rsrv_1","id":"ata_1""#,
        ),
        format!(r#"{{"tenant_assignment":{good}}}"#),
        resource_server("ata_1"),
    ] {
        assert_eq!(
            read_assignment(&body, "rsrv_1", "ata_1").unwrap_err(),
            SHAPE,
            "{body}"
        );
    }
    assert_eq!(
        read_assignment(&good, "rsrv_1", "ata_2").unwrap_err(),
        SHAPE,
        "the id asked for"
    );
    assert_eq!(
        read_assignment(&good, "rsrv_2", "ata_1").unwrap_err(),
        SHAPE,
        "the resource server asked for"
    );
    let value = crate::remote::json::parse(good.as_bytes()).unwrap();
    assert!(Object::is_tenant_assignment(&value, &id("rsrv_1")));
    assert!(!Object::is_tenant_assignment(&value, &id("rsrv_2")));
    assert!(!Object::is_resource_server(&value));
}

/// A tenant assignments page: `tenant_assignments` then `next`, each
/// element an assignment of the `--resource-server`, the page rule of a
/// resource servers page.
// Mutants: the array's name; an element not checked, or its
// `resource_server_id` not compared; the page rule not applied.
#[test]
fn a_tenant_assignments_page_is_of_its_server_and_advances() {
    let read_of = |server: &str, body: &str, after: Option<&str>| {
        Page::tenant_assignments(body.as_bytes(), &id(server), after.map(id).as_ref())
            .map(|page| page.objects().len())
    };
    let read = |body: &str, after: Option<&str>| read_of("rsrv_1", body, after);
    advances_and_ends_at_next("tenant_assignments", &tenant_assignment, &read);
    let body = format!(
        r#"{{"tenant_assignments":[{},{}],"next":null}}"#,
        tenant_assignment("ata_1"),
        tenant_assignment("ata_2")
    );
    let page = Page::tenant_assignments(body.as_bytes(), &id("rsrv_1"), None).unwrap();
    assert_eq!(page.name(), "tenant_assignments");
    assert_eq!(page.objects().len(), 2);
    assert_eq!(read_of("rsrv_2", &body, None), Err(SHAPE));
    let other = format!(
        r#"{{"tenant_assignments":[{},{}],"next":null}}"#,
        tenant_assignment("ata_1"),
        with(&tenant_assignment("ata_2"), "rsrv_1", "rsrv_2")
    );
    assert_eq!(read(&other, None), Err(SHAPE));
    let bad = with(&body, r#""wif""#, r#""x""#);
    assert_eq!(read(&bad, None), Err(SHAPE));
}

/// An action of `rsrv_1`, as the service's `ActionObject` writes it
/// (`service/src/admin_http/objects.rs`).
fn action(id: &str) -> String {
    format!(
        r#"{{"id":"{id}","resource_server_id":"rsrv_1","action_name":"orders.read","required_scopes":["read"],"accepted_profiles":["human_session","wif"],"required_resource_dimensions":["region"],"live_check_required":true,"stream_capable":true,"max_stream_duration_seconds":600,"max_session_lease_seconds":15,"status":"disabled","revision":3}}"#
    )
}

/// The action `action` of `server`, read from `body`.
fn read_action(body: &str, server: &str, action: &str) -> Result<Object, RemoteError> {
    Object::action(body.as_bytes(), &id(server), &id(action))
}

/// An action is exactly its twelve members, in the service's order: `id` and
/// `resource_server_id` each 1 to 255 bytes, `action_name` an egress
/// destination's column checks (not empty, at most 2048 bytes, no
/// whitespace or control character), `required_scopes` the scope tokens the
/// column takes, `accepted_profiles` the stored profile names,
/// `required_resource_dimensions` non-empty strings without a NUL (which no
/// `jsonb` string holds), `live_check_required` and `stream_capable`
/// booleans, `max_stream_duration_seconds` an integer of 1 to 3600 or
/// `null`, `max_session_lease_seconds` an integer of 1 to 15, `status`
/// `enabled` or `disabled`, `revision` an integer of at least 1, no other
/// member `null`; a get's `id` the `--action` and its `resource_server_id`
/// the `--resource-server`.
// Mutants: a member's name, place or type not checked, or the count (a
// tenant assignment's members taken); a scope, a profile or a dimension
// the column refuses taken (a dimension with a NUL among them);
// `live_check_required` or `stream_capable` other than a boolean taken; a
// duration or a lease out of its column's range taken (either bound off by
// one, or the other's range checked), in another form than an integer
// taken (a fraction, an exponent, a string), or a `null` lease taken; a
// `null` duration refused; a duration taken on an action that is not
// stream-capable; an `action_name` the column refuses taken; any
// other member `null` taken; the `id` or the `resource_server_id` not
// compared with the one asked for.
#[test]
fn an_action_is_exactly_its_shape() {
    let good = action("act_1");
    let object = read_action(&good, "rsrv_1", "act_1").unwrap();
    assert_eq!(
        names(&object),
        [
            "id",
            "resource_server_id",
            "action_name",
            "required_scopes",
            "accepted_profiles",
            "required_resource_dimensions",
            "live_check_required",
            "stream_capable",
            "max_stream_duration_seconds",
            "max_session_lease_seconds",
            "status",
            "revision",
        ]
    );
    let longest = "a".repeat(2048);
    let capable = r#""stream_capable":true"#;
    let duration = r#""max_stream_duration_seconds":600"#;
    let lease = r#""max_session_lease_seconds":15"#;
    let durations = |value: &str| with(&good, duration, &duration.replace("600", value));
    let leases = |value: &str| with(&good, lease, &lease.replace("15", value));
    for body in [
        with(&good, r#"["human_session","wif"]"#, r#"["wif","wif"]"#),
        with(&good, r#"["read"]"#, r#"["!#[]~","read","read"]"#),
        with(&good, r#"["read"]"#, "[]"),
        with(&good, r#"["region"]"#, r#"["region","a b","é"]"#),
        with(&good, r#"["region"]"#, "[]"),
        with(&good, "true", "false"),
        with(&durations("null"), capable, r#""stream_capable":false"#),
        durations("null"),
        durations("1"),
        durations("3600"),
        leases("1"),
        with(&good, r#""disabled""#, r#""enabled""#),
        with(&good, "orders.read", &longest),
        with(&good, "orders.read", "orders/é"),
    ] {
        assert!(read_action(&body, "rsrv_1", "act_1").is_ok(), "{body}");
    }
    for body in [
        // A duration on an action that admits no stream.
        with(&good, capable, r#""stream_capable":false"#),
        with(&good, capable, r#""stream_capable":null"#),
        with(&good, capable, r#""stream_capable":1"#),
        with(&good, capable, r#""stream_capable":"true""#),
        durations("0"),
        durations("3601"),
        durations("-1"),
        durations("600.0"),
        durations("6e2"),
        durations(r#""600""#),
        durations("4294967896"),
        durations("true"),
        leases("0"),
        leases("16"),
        leases("3600"),
        leases("-15"),
        leases("null"),
        leases("15.0"),
        leases(r#""15""#),
        leases("4294967311"),
        with(&good, &format!(",{lease}"), ""),
        with(&good, &format!(",{duration}"), ""),
        with(&good, &format!(",{capable}"), ""),
        with(
            &good,
            &format!("{duration},{lease}"),
            &format!("{lease},{duration}"),
        ),
        with(&good, r#""wif""#, r#""human""#),
        with(&good, r#""read""#, r#""a b""#),
        with(&good, r#""read""#, r#""""#),
        with(&good, r#"["region"]"#, r#"["region",""]"#),
        // A NUL, which no `jsonb` string holds, escaped as JSON writes it.
        with(&good, r#"["region"]"#, r#"["region","a\u0000b"]"#),
        with(&good, r#"["region"]"#, r#"["\u0000"]"#),
        with(&good, r#"["region"]"#, r#"["region",1]"#),
        with(&good, r#"["region"]"#, "null"),
        with(&good, r#"["read"]"#, "null"),
        with(&good, r#"["human_session","wif"]"#, "null"),
        with(&good, "true", "null"),
        with(&good, "true", r#""true""#),
        with(&good, "true", "1"),
        with(&good, "orders.read", ""),
        with(&good, "orders.read", "orders read"),
        with(&good, "orders.read", "orders\\tread"),
        with(&good, "orders.read", &format!("{longest}a")),
        with(
            &good,
            r#""action_name":"orders.read""#,
            r#""action_name":null"#,
        ),
        with(
            &good,
            r#""resource_server_id":"rsrv_1""#,
            r#""resource_server_id":null"#,
        ),
        with(&good, r#""disabled""#, r#""retired""#),
        with(&good, r#""revision":3"#, r#""revision":0"#),
        with(&good, r#""required_scopes""#, r#""scopes""#),
        with(&good, r#","revision":3}"#, "}"),
        with(
            &good,
            r#""id":"act_1","resource_server_id":"rsrv_1""#,
            r#""resource_server_id":"rsrv_1","id":"act_1""#,
        ),
        format!(r#"{{"action":{good}}}"#),
        tenant_assignment("act_1"),
    ] {
        assert_eq!(
            read_action(&body, "rsrv_1", "act_1").unwrap_err(),
            SHAPE,
            "{body}"
        );
    }
    assert_eq!(
        read_action(&good, "rsrv_1", "act_2").unwrap_err(),
        SHAPE,
        "the id asked for"
    );
    assert_eq!(
        read_action(&good, "rsrv_2", "act_1").unwrap_err(),
        SHAPE,
        "the resource server asked for"
    );
    let value = crate::remote::json::parse(good.as_bytes()).unwrap();
    assert!(Object::is_action(&value, &id("rsrv_1")));
    assert!(!Object::is_action(&value, &id("rsrv_2")));
    assert!(!Object::is_tenant_assignment(&value, &id("rsrv_1")));
}

/// An actions page: `actions` then `next`, each element an action of the
/// `--resource-server`, the page rule of a tenant assignments page.
// Mutants: the array's name; an element not checked, or its
// `resource_server_id` not compared; the page rule not applied.
#[test]
fn an_actions_page_is_of_its_server_and_advances() {
    let read_of = |server: &str, body: &str, after: Option<&str>| {
        Page::actions(body.as_bytes(), &id(server), after.map(id).as_ref())
            .map(|page| page.objects().len())
    };
    let read = |body: &str, after: Option<&str>| read_of("rsrv_1", body, after);
    advances_and_ends_at_next("actions", &action, &read);
    let body = format!(
        r#"{{"actions":[{},{}],"next":null}}"#,
        action("act_1"),
        action("act_2")
    );
    let page = Page::actions(body.as_bytes(), &id("rsrv_1"), None).unwrap();
    assert_eq!(page.name(), "actions");
    assert_eq!(page.objects().len(), 2);
    assert_eq!(read_of("rsrv_2", &body, None), Err(SHAPE));
    let other = format!(
        r#"{{"actions":[{},{}],"next":null}}"#,
        action("act_1"),
        with(&action("act_2"), "rsrv_1", "rsrv_2")
    );
    assert_eq!(read(&other, None), Err(SHAPE));
    let bad = with(&body, r#""wif""#, r#""x""#);
    assert_eq!(read(&bad, None), Err(SHAPE));
    let another_name = with(&body, r#"{"actions""#, r#"{"tenant_assignments""#);
    assert_eq!(read(&another_name, None), Err(SHAPE));
}

/// A checker of `rsrv_1`, as the service's `CheckerObject` writes it
/// (`service/src/admin_http/objects.rs`).
fn checker(id: &str) -> String {
    format!(
        r#"{{"id":"{id}","resource_server_id":"rsrv_1","public_mtls_identity":"spki-sha256:06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9","key_algorithm":"ed25519","allowed_tenant_ids":["ten_a","ten_b"],"status":"disabled","revision":3}}"#
    )
}

/// The checker `checker` of `server`, read from `body`.
fn read_checker(body: &str, server: &str, checker: &str) -> Result<Object, RemoteError> {
    Object::checker(body.as_bytes(), &id(server), &id(checker))
}

/// A checker is exactly its seven members, in the service's order: `id`
/// and `resource_server_id` each 1 to 255 bytes, `public_mtls_identity` a
/// credential's `public_identity` form, `key_algorithm` `ed25519` or
/// `p256`, `allowed_tenant_ids` stored tenant IDs (1 to 255 bytes, no NUL)
/// strictly increasing byte-wise, `status` `enabled` or `disabled`,
/// `revision` an integer of at least 1, no member `null`; a get's `id` the
/// `--checker` and its `resource_server_id` the `--resource-server`.
// Mutants: a member's name, place or type not checked, or the count (an
// action's members taken); an identity of another form taken; an
// algorithm the column refuses taken; a tenant set out of byte order, with
// a repeat, an empty, a NUL or an over-long ID, or `null` taken; the `id`
// or the `resource_server_id` not compared with the one asked for.
#[test]
fn a_checker_is_exactly_its_shape() {
    let good = checker("rsck_1");
    let object = read_checker(&good, "rsrv_1", "rsck_1").unwrap();
    assert_eq!(
        names(&object),
        [
            "id",
            "resource_server_id",
            "public_mtls_identity",
            "key_algorithm",
            "allowed_tenant_ids",
            "status",
            "revision",
        ]
    );
    let longest = "t".repeat(255);
    let tenants = r#"["ten_a","ten_b"]"#;
    // A set written outside the service can hold more than its 1,024.
    let larger = (0..1_025)
        .map(|at| format!("\"ten_{at:04}\""))
        .collect::<Vec<_>>()
        .join(",");
    for body in [
        with(&good, tenants, &format!("[{larger}]")),
        with(&good, "ed25519", "p256"),
        with(&good, tenants, "[]"),
        with(&good, tenants, r#"["ten_a"]"#),
        // Byte order: an uppercase letter sorts before a lowercase one, and
        // a prefix before its extensions.
        with(&good, tenants, r#"["Z","a","ab","é"]"#),
        with(&good, tenants, &format!(r#"["{longest}"]"#)),
        with(&good, r#""disabled""#, r#""enabled""#),
    ] {
        assert!(read_checker(&body, "rsrv_1", "rsck_1").is_ok(), "{body}");
    }
    for body in [
        with(&good, tenants, r#"["ten_b","ten_a"]"#),
        with(&good, tenants, r#"["ten_a","ten_a"]"#),
        with(&good, tenants, r#"["a","Z"]"#),
        with(&good, tenants, r#"["ten_a",""]"#),
        with(&good, tenants, r#"["ten_a\u0000"]"#),
        with(&good, tenants, &format!(r#"["{longest}t"]"#)),
        with(&good, tenants, r#"["ten_a",1]"#),
        with(&good, tenants, "null"),
        with(&good, "ed25519", "rsa"),
        with(&good, "ed25519", "Ed25519"),
        with(&good, "spki-sha256:06e3", "spki-sha256:06E3"),
        with(&good, "spki-sha256:", "sha256:"),
        with(&good, "792fa9", "792fa"),
        with(
            &good,
            r#""public_mtls_identity":"spki-sha256:06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9""#,
            r#""public_mtls_identity":null"#,
        ),
        with(&good, r#""disabled""#, r#""retired""#),
        with(&good, r#""revision":3"#, r#""revision":0"#),
        with(&good, r#""allowed_tenant_ids""#, r#""tenant_ids""#),
        with(&good, r#","revision":3}"#, "}"),
        with(
            &good,
            r#""id":"rsck_1","resource_server_id":"rsrv_1""#,
            r#""resource_server_id":"rsrv_1","id":"rsck_1""#,
        ),
        format!(r#"{{"checker":{good}}}"#),
        action("rsck_1"),
    ] {
        assert_eq!(
            read_checker(&body, "rsrv_1", "rsck_1").unwrap_err(),
            SHAPE,
            "{body}"
        );
    }
    assert_eq!(
        read_checker(&good, "rsrv_1", "rsck_2").unwrap_err(),
        SHAPE,
        "the id asked for"
    );
    assert_eq!(
        read_checker(&good, "rsrv_2", "rsck_1").unwrap_err(),
        SHAPE,
        "the resource server asked for"
    );
    let value = crate::remote::json::parse(good.as_bytes()).unwrap();
    assert!(Object::is_checker(&value, &id("rsrv_1")));
    assert!(!Object::is_checker(&value, &id("rsrv_2")));
    assert!(!Object::is_action(&value, &id("rsrv_1")));
}

/// A checkers page: `checker_identities` then `next`, each element a
/// checker of the `--resource-server`, the page rule of an actions page.
// Mutants: the array's name; an element not checked, or its
// `resource_server_id` not compared; the page rule not applied.
#[test]
fn a_checkers_page_is_of_its_server_and_advances() {
    let read_of = |server: &str, body: &str, after: Option<&str>| {
        Page::checkers(body.as_bytes(), &id(server), after.map(id).as_ref())
            .map(|page| page.objects().len())
    };
    let read = |body: &str, after: Option<&str>| read_of("rsrv_1", body, after);
    advances_and_ends_at_next("checker_identities", &checker, &read);
    let body = format!(
        r#"{{"checker_identities":[{},{}],"next":null}}"#,
        checker("rsck_1"),
        checker("rsck_2")
    );
    let page = Page::checkers(body.as_bytes(), &id("rsrv_1"), None).unwrap();
    assert_eq!(page.name(), "checker_identities");
    assert_eq!(page.objects().len(), 2);
    assert_eq!(read_of("rsrv_2", &body, None), Err(SHAPE));
    let other = format!(
        r#"{{"checker_identities":[{},{}],"next":null}}"#,
        checker("rsck_1"),
        with(&checker("rsck_2"), "rsrv_1", "rsrv_2")
    );
    assert_eq!(read(&other, None), Err(SHAPE));
    let bad = with(&body, r#""ten_b""#, r#""ten_0""#);
    assert_eq!(read(&bad, None), Err(SHAPE));
    let another_name = with(&body, r#"{"checker_identities""#, r#"{"actions""#);
    assert_eq!(read(&another_name, None), Err(SHAPE));
}

/// A tenant, as the service's `TenantObject` writes it
/// (`service/src/admin_http/objects.rs`).
fn tenant(id: &str) -> String {
    format!(
        r#"{{"id":"{id}","name":"Tenant A","secret_namespace":"tns-0123456789abcdefghjkmnpqrs","status":"disabled","created_at":1767225600000000,"revision":3,"single_actor_mode":false,"widening_second_approver":true}}"#
    )
}

/// The tenant `tenant`, read from `body`.
fn read_tenant(body: &str, tenant: &str) -> Result<Object, RemoteError> {
    Object::tenant(body.as_bytes(), &id(tenant))
}

/// A tenant is exactly its eight members, in the service's order: `id` and
/// `secret_namespace` each 1 to 255 bytes with no NUL (the namespace's form
/// not read), `name` non-empty with no NUL and no bound, `status` `enabled`
/// or `disabled`, `created_at` a stored time, `revision` an integer of at
/// least 1, `single_actor_mode` and `widening_second_approver` each `true`
/// or `false`, no member `null`; a get's `id` the `--tenant`.
// Mutants: a member's name, place or type not checked, or the count (a
// resource server's members taken); an empty, a NUL or an over-long ID or
// namespace taken, or a namespace of another form refused; an empty name or
// one with a NUL taken, or a long one refused; a time out of range or not
// an integer taken; a mirror `null` taken; the `id` not compared with the
// one asked for.
#[test]
fn a_tenant_is_exactly_its_shape() {
    let good = tenant("ten_a");
    let object = read_tenant(&good, "ten_a").unwrap();
    assert_eq!(
        names(&object),
        [
            "id",
            "name",
            "secret_namespace",
            "status",
            "created_at",
            "revision",
            "single_actor_mode",
            "widening_second_approver",
        ]
    );
    let namespace = "tns-0123456789abcdefghjkmnpqrs";
    let longest = "n".repeat(255);
    let long_name = "x".repeat(70_000);
    for body in [
        with(&good, r#""disabled""#, r#""enabled""#),
        with(&good, r#""name":"Tenant A""#, r#""name":" ""#),
        with(&good, "Tenant A", "\\u0007 \u{e9}\u{7f}"),
        with(&good, "Tenant A", &long_name),
        with(&good, namespace, "ns_a"),
        with(&good, namespace, &longest),
        with(&good, "1767225600000000", "-210866803200000000"),
        with(&good, "1767225600000000", "9223372036854775806"),
        with(
            &good,
            r#""single_actor_mode":false"#,
            r#""single_actor_mode":true"#,
        ),
        with(
            &good,
            r#""widening_second_approver":true"#,
            r#""widening_second_approver":false"#,
        ),
        with(
            &good,
            r#""revision":3"#,
            r#""revision":9223372036854775807"#,
        ),
    ] {
        assert!(read_tenant(&body, "ten_a").is_ok(), "{body}");
    }
    for body in [
        // The name: non-empty, no NUL.
        with(&good, r#""name":"Tenant A""#, r#""name":"""#),
        with(&good, "Tenant A", r"Tenant\u0000A"),
        with(&good, r#""name":"Tenant A""#, r#""name":null"#),
        with(&good, r#""name":"Tenant A""#, r#""name":1"#),
        // The namespace: a stored value of 1 to 255 bytes.
        with(&good, namespace, ""),
        with(&good, namespace, &format!("{longest}n")),
        with(&good, namespace, r"tns\u0000"),
        with(
            &good,
            &format!(r#""secret_namespace":"{namespace}""#),
            r#""secret_namespace":null"#,
        ),
        // The time: an integer in the stored range.
        with(&good, "1767225600000000", "-210866803200000001"),
        with(&good, "1767225600000000", "9223372036854775807"),
        with(&good, "1767225600000000", "1767225600000000.5"),
        with(&good, "1767225600000000", r#""1767225600000000""#),
        with(&good, "1767225600000000", "null"),
        // The mirrors: `true` or `false`.
        with(
            &good,
            r#""single_actor_mode":false"#,
            r#""single_actor_mode":null"#,
        ),
        with(
            &good,
            r#""widening_second_approver":true"#,
            r#""widening_second_approver":"true""#,
        ),
        // The status, the revision, the id.
        with(&good, r#""disabled""#, r#""retired""#),
        with(&good, r#""disabled""#, r#""Disabled""#),
        with(&good, r#""revision":3"#, r#""revision":0"#),
        with(&good, r#""id":"ten_a""#, r#""id":"""#),
        // The names, the order and the count.
        with(&good, r#""secret_namespace""#, r#""namespace""#),
        with(&good, r#","widening_second_approver":true}"#, "}"),
        with(&good, "true}", r#"true,"tenant_id":"ten_a"}"#),
        with(
            &good,
            r#""status":"disabled","created_at":1767225600000000"#,
            r#""created_at":1767225600000000,"status":"disabled""#,
        ),
        with(
            &good,
            r#""id":"ten_a","name":"Tenant A""#,
            r#""name":"Tenant A","id":"ten_a""#,
        ),
        format!(r#"{{"tenant":{good}}}"#),
        resource_server("ten_a"),
    ] {
        assert_eq!(read_tenant(&body, "ten_a").unwrap_err(), SHAPE, "{body}");
    }
    // An `id` of 255 bytes, the column's bound, read on a page (a get's ID
    // is a path value); one of 256 bytes refused.
    let longer = format!("{longest}n");
    for (tenant_id, fits) in [(&longest, true), (&longer, false)] {
        let body = format!(r#"{{"tenants":[{}],"next":null}}"#, tenant(tenant_id));
        let read = Page::tenants(body.as_bytes(), None);
        assert_eq!(read.is_ok(), fits, "{}", tenant_id.len());
    }
    assert_eq!(
        read_tenant(&good, "ten_b").unwrap_err(),
        SHAPE,
        "the id asked for"
    );
    let value = crate::remote::json::parse(good.as_bytes()).unwrap();
    assert!(Object::is_tenant(&value));
    let server = crate::remote::json::parse(resource_server("ten_a").as_bytes()).unwrap();
    assert!(!Object::is_tenant(&server));
}

/// A tenants page: `tenants` then `next`, each element a tenant, the page
/// rule of a resource servers page (the service sets `next` exactly when a
/// tenant follows the page's last).
// Mutants: the array's name; an element not checked; the page rule not
// applied (`advances`).
#[test]
fn a_tenants_page_advances_and_ends_at_next() {
    let read = |body: &str, after: Option<&str>| {
        Page::tenants(body.as_bytes(), after.map(id).as_ref()).map(|page| page.objects().len())
    };
    advances_and_ends_at_next("tenants", &tenant, &read);
    let body = format!(
        r#"{{"tenants":[{},{}],"next":null}}"#,
        tenant("ten_a"),
        tenant("ten_b")
    );
    let page = Page::tenants(body.as_bytes(), None).unwrap();
    assert_eq!(page.name(), "tenants");
    assert_eq!(page.objects().len(), 2);
    let bad = with(
        &body,
        r#""single_actor_mode":false"#,
        r#""single_actor_mode":0"#,
    );
    assert_eq!(read(&bad, None), Err(SHAPE));
    let another_name = with(&body, r#"{"tenants""#, r#"{"resource_servers""#);
    assert_eq!(read(&another_name, None), Err(SHAPE));
}

/// A workload principal of `ten_a`, as the service's `PrincipalObject`
/// writes it (`service/src/admin_http/objects.rs`).
fn principal(id: &str) -> String {
    format!(
        r#"{{"id":"{id}","tenant_id":"ten_a","kind":"workload","name":"deployer","status":"enabled","created_at":1767225600000000,"revision":2}}"#
    )
}

/// The principal `principal` of `tenant`, read from `body`.
fn read_principal(body: &str, tenant: &str, principal: &str) -> Result<Object, RemoteError> {
    Object::principal(body.as_bytes(), &id(tenant), &id(principal))
}

/// A principal is exactly its seven members, in the service's order: `id`
/// and `tenant_id` each 1 to 255 bytes with no NUL, `kind` `workload` or
/// `service` (never `human`), `name` as its column stores one (1 to 2048
/// bytes, no control character), `status` `enabled` or `disabled`,
/// `created_at` a stored time, `revision` an integer of at least 1, no
/// member `null`; a get's `id` the `--principal`, its `tenant_id` the
/// `--tenant`.
// Mutants: a member's name, place or type not checked, or the count; a
// human principal taken; an empty name, one with a control character (C0,
// DEL or C1) or one of 2049 bytes taken, or one with a space, an escaped
// quote or 2048 bytes refused; a time out of range taken; the `id` or the
// `tenant_id` not compared with the one asked for.
#[test]
fn a_principal_is_exactly_its_shape() {
    let good = principal("wld_1");
    let object = read_principal(&good, "ten_a", "wld_1").unwrap();
    assert_eq!(
        names(&object),
        [
            "id",
            "tenant_id",
            "kind",
            "name",
            "status",
            "created_at",
            "revision",
        ]
    );
    let longest = format!("zq{}", "\u{20ac}".repeat(682));
    assert_eq!(longest.len(), 2048);
    for body in [
        with(&good, r#""enabled""#, r#""disabled""#),
        with(&good, r#""workload""#, r#""service""#),
        with(&good, "deployer", " deployer \\\"A\\\" \u{e9}\u{a0}\\\\"),
        with(&good, "deployer", "\u{202e}\u{200b}"),
        with(&good, "deployer", &longest),
        with(&good, "1767225600000000", "-210866803200000000"),
        with(&good, "1767225600000000", "9223372036854775806"),
        with(
            &good,
            r#""revision":2"#,
            r#""revision":9223372036854775807"#,
        ),
    ] {
        assert!(read_principal(&body, "ten_a", "wld_1").is_ok(), "{body}");
    }
    for body in [
        // The kind: a workload or a service principal, never a human one.
        with(&good, r#""workload""#, r#""human""#),
        with(&good, r#""workload""#, r#""Workload""#),
        with(&good, r#""kind":"workload""#, r#""kind":null"#),
        // The name: as the column stores one.
        with(&good, r#""name":"deployer""#, r#""name":"""#),
        with(&good, "deployer", r"deploy\u0000er"),
        with(&good, "deployer", r"deploy\ner"),
        with(&good, "deployer", r"deploy\u001ber"),
        // DEL and C1 as the service writes them, unescaped (the reader
        // takes no `\u` escape above U+001F).
        with(&good, "deployer", "deploy\u{7f}er"),
        with(&good, "deployer", "deploy\u{85}er"),
        with(&good, "deployer", "deploy\u{9f}er"),
        with(&good, "deployer", &format!("{longest}a")),
        with(&good, r#""name":"deployer""#, r#""name":null"#),
        with(&good, r#""name":"deployer""#, r#""name":1"#),
        // The time: an integer in the stored range.
        with(&good, "1767225600000000", "-210866803200000001"),
        with(&good, "1767225600000000", "9223372036854775807"),
        with(&good, "1767225600000000", r#""1767225600000000""#),
        // The status, the revision, the IDs.
        with(&good, r#""enabled""#, r#""retired""#),
        with(&good, r#""revision":2"#, r#""revision":0"#),
        with(&good, r#""revision":2"#, r#""revision":null"#),
        with(&good, r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
        with(&good, r#""tenant_id":"ten_a""#, r#""tenant_id":null"#),
        // The names, the order and the count.
        with(&good, r#""kind""#, r#""type""#),
        with(&good, r#","revision":2}"#, "}"),
        with(&good, "2}", r#"2,"secret_namespace":"tns-a"}"#),
        with(
            &good,
            r#""kind":"workload","name":"deployer""#,
            r#""name":"deployer","kind":"workload""#,
        ),
        format!(r#"{{"principal":{good}}}"#),
        tenant("wld_1"),
    ] {
        assert_eq!(
            read_principal(&body, "ten_a", "wld_1").unwrap_err(),
            SHAPE,
            "{body}"
        );
    }
    // An `id` of 255 bytes, the column's bound, read on a page (a get's ID
    // is a path value); one of 256 bytes refused.
    let longest_id = "p".repeat(255);
    let longer_id = format!("{longest_id}p");
    for (principal_id, fits) in [(&longest_id, true), (&longer_id, false)] {
        let body = format!(
            r#"{{"principals":[{}],"next":null}}"#,
            principal(principal_id)
        );
        let read = Page::principals(body.as_bytes(), &id("ten_a"), None);
        assert_eq!(read.is_ok(), fits, "{}", principal_id.len());
    }
    assert_eq!(
        read_principal(&good, "ten_a", "wld_2").unwrap_err(),
        SHAPE,
        "the id asked for"
    );
    assert_eq!(
        read_principal(&good, "ten_b", "wld_1").unwrap_err(),
        SHAPE,
        "the tenant asked for"
    );
    let value = crate::remote::json::parse(good.as_bytes()).unwrap();
    assert!(Object::is_principal(&value, &id("ten_a")));
    assert!(!Object::is_principal(&value, &id("ten_b")));
    let human = crate::remote::json::parse(with(&good, "workload", "human").as_bytes()).unwrap();
    assert!(!Object::is_principal(&human, &id("ten_a")));
}

/// A principals page: `principals` then `next`, each element a principal
/// of the `--tenant`, the page rule of a tenants page.
// Mutants: the array's name; an element not checked, or its `tenant_id`
// not compared; the page rule not applied (`advances`).
#[test]
fn a_principals_page_is_of_its_tenant_and_advances() {
    let read_of = |tenant: &str, body: &str, after: Option<&str>| {
        Page::principals(body.as_bytes(), &id(tenant), after.map(id).as_ref())
            .map(|page| page.objects().len())
    };
    let read = |body: &str, after: Option<&str>| read_of("ten_a", body, after);
    // Each workload principal named after its ID: two of a tenant never
    // share a name.
    let named = |id: &str| with(&principal(id), "deployer", &format!("deployer-{id}"));
    advances_and_ends_at_next("principals", &named, &read);
    // A service and a workload principal may share a name.
    let body = format!(
        r#"{{"principals":[{},{}],"next":null}}"#,
        with(&principal("svc_1"), "workload", "service"),
        principal("wld_1")
    );
    let page = Page::principals(body.as_bytes(), &id("ten_a"), None).unwrap();
    assert_eq!(page.name(), "principals");
    assert_eq!(page.objects().len(), 2);
    assert_eq!(read_of("ten_b", &body, None), Err(SHAPE));
    let other = format!(
        r#"{{"principals":[{},{}],"next":null}}"#,
        principal("svc_1"),
        with(&principal("wld_1"), "ten_a", "ten_b")
    );
    assert_eq!(read(&other, None), Err(SHAPE));
    let human = format!(
        r#"{{"principals":[{},{}],"next":null}}"#,
        principal("svc_1"),
        with(&principal("usr_1"), "workload", "human")
    );
    assert_eq!(read(&human, None), Err(SHAPE));
    let another_name = with(&body, r#"{"principals""#, r#"{"tenants""#);
    assert_eq!(read(&another_name, None), Err(SHAPE));
}

/// A service identity of `ten_a`, as the service's `ServiceObject` writes
/// it (`service/src/admin_http/objects.rs`), named after its ID: two of a
/// tenant never share a name.
fn service_identity(id: &str) -> String {
    format!(
        r#"{{"id":"{id}","tenant_id":"ten_a","name":"billing-{id}","max_scopes":["read","orders:write"],"max_resource_constraints":{{"region":["eu"],"n":1.5}},"resource_server_ids":["rsrv_a","rsrv_b"],"status":"enabled","revision":3}}"#
    )
}

/// The service identity `service` of `tenant`, read from `body`.
fn read_service(body: &str, tenant: &str, service: &str) -> Result<Object, RemoteError> {
    Object::service(body.as_bytes(), &id(tenant), &id(service))
}

/// A service identity is exactly its eight members, in the service's
/// order: `id` and `tenant_id` each 1 to 255 bytes, `name` as its column
/// stores one, `max_scopes` scope tokens, `max_resource_constraints` an
/// object or `null` (a stored value the service cannot render),
/// `resource_server_ids` stored IDs strictly increasing byte-wise, `status`
/// `enabled` or `disabled`, `revision` an integer of at least 1; a get's
/// `id` the `--service`, its `tenant_id` the `--tenant`.
// Mutants: a member's name, place or type not checked, or the count (a
// principal's members taken); a name with a space or a control character,
// or empty, taken; a scope that is no token taken; constraints of another
// kind taken, or `null` refused; audiences out of byte order, repeated,
// empty or over-long taken; the `id` or the `tenant_id` not compared with
// the one asked for.
#[test]
fn a_service_identity_is_exactly_its_shape() {
    let good = service_identity("svc_1");
    let object = read_service(&good, "ten_a", "svc_1").unwrap();
    assert_eq!(
        names(&object),
        [
            "id",
            "tenant_id",
            "name",
            "max_scopes",
            "max_resource_constraints",
            "resource_server_ids",
            "status",
            "revision",
        ]
    );
    let constraints = r#"{"region":["eu"],"n":1.5}"#;
    let audiences = r#"["rsrv_a","rsrv_b"]"#;
    let longest_id = "z".repeat(255);
    for body in [
        with(&good, r#""enabled""#, r#""disabled""#),
        with(&good, constraints, "null"),
        with(&good, constraints, "{}"),
        with(&good, r#"["read","orders:write"]"#, "[]"),
        with(&good, r#"["read","orders:write"]"#, r#"["read","read"]"#),
        with(&good, audiences, "[]"),
        with(&good, audiences, &format!(r#"["rsrv_a","{longest_id}"]"#)),
        with(&good, "billing-svc_1", "\u{e9}"),
        with(
            &good,
            r#""revision":3"#,
            r#""revision":9223372036854775807"#,
        ),
    ] {
        assert!(read_service(&body, "ten_a", "svc_1").is_ok(), "{body}");
    }
    for body in [
        with(&good, "billing-svc_1", ""),
        with(&good, "billing-svc_1", "billing svc"),
        with(&good, "billing-svc_1", r"billing\tsvc"),
        with(&good, "billing-svc_1", "billing\u{7f}"),
        with(&good, r#""name":"billing-svc_1""#, r#""name":null"#),
        with(&good, r#"["read","orders:write"]"#, r#"["a b"]"#),
        with(&good, r#"["read","orders:write"]"#, "null"),
        with(&good, constraints, "[]"),
        with(&good, constraints, r#""{}""#),
        with(&good, audiences, r#"["rsrv_b","rsrv_a"]"#),
        with(&good, audiences, r#"["rsrv_a","rsrv_a"]"#),
        with(&good, audiences, r#"[""]"#),
        with(&good, audiences, &format!(r#"["{longest_id}z"]"#)),
        with(&good, audiences, "null"),
        with(&good, r#""enabled""#, r#""retired""#),
        with(&good, r#""revision":3"#, r#""revision":0"#),
        with(&good, r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
        with(&good, r#","revision":3}"#, "}"),
        with(&good, "3}", r#"3,"kind":"service"}"#),
        with(
            &good,
            r#""status":"enabled","revision":3"#,
            r#""revision":3,"status":"enabled""#,
        ),
        format!(r#"{{"service":{good}}}"#),
        principal("svc_1"),
    ] {
        assert_eq!(
            read_service(&body, "ten_a", "svc_1").unwrap_err(),
            SHAPE,
            "{body}"
        );
    }
    assert_eq!(read_service(&good, "ten_a", "svc_2").unwrap_err(), SHAPE);
    assert_eq!(read_service(&good, "ten_b", "svc_1").unwrap_err(), SHAPE);
    let value = crate::remote::json::parse(good.as_bytes()).unwrap();
    assert!(Object::is_service(&value, &id("ten_a")));
    assert!(!Object::is_service(&value, &id("ten_b")));
}

/// A services page: `services` then `next`, each element a service
/// identity of the `--tenant`, the page rule of a tenants page.
// Mutants: the array's name; an element not checked, or its `tenant_id`
// not compared; the page rule not applied (`advances`).
#[test]
fn a_services_page_is_of_its_tenant_and_advances() {
    let read_of = |tenant: &str, body: &str, after: Option<&str>| {
        Page::services(body.as_bytes(), &id(tenant), after.map(id).as_ref())
            .map(|page| page.objects().len())
    };
    let read = |body: &str, after: Option<&str>| read_of("ten_a", body, after);
    advances_and_ends_at_next("services", &service_identity, &read);
    let body = format!(
        r#"{{"services":[{},{}],"next":null}}"#,
        service_identity("svc_1"),
        with(
            &service_identity("svc_2"),
            r#"{"region":["eu"],"n":1.5}"#,
            "null"
        )
    );
    let page = Page::services(body.as_bytes(), &id("ten_a"), None).unwrap();
    assert_eq!(page.name(), "services");
    assert_eq!(page.objects().len(), 2);
    assert_eq!(read_of("ten_b", &body, None), Err(SHAPE));
    let other = format!(
        r#"{{"services":[{},{}],"next":null}}"#,
        service_identity("svc_1"),
        with(&service_identity("svc_2"), "ten_a", "ten_b")
    );
    assert_eq!(read(&other, None), Err(SHAPE));
    let another_name = with(&body, r#"{"services""#, r#"{"principals""#);
    assert_eq!(read(&another_name, None), Err(SHAPE));
}

/// A `github_production` principal binding of `ten_a`, as the service's
/// `PrincipalBindingObject` writes it (`service/src/admin_http/objects.rs`),
/// named after its ID (two of a tenant never share a name), its policy
/// every claim the profile requires, sorted as the stored map is.
fn principal_binding(id: &str) -> String {
    format!(
        r#"{{"id":"{id}","tenant_id":"ten_a","name":"deploy-{id}","trust_source_id":"tsrc_1","profile":"github_production","claim_match_policy":{GITHUB_POLICY},"workload_principal_id":"wp_1","status":"enabled","revision":3}}"#
    )
}

/// A `github_production` policy: each claim the profile requires, sorted.
const GITHUB_POLICY: &str = r#"{"environment":"prod","event_name":"push","ref":"refs/heads/main","repository_id":"42","repository_owner_id":"7","workflow_ref":"o/r/.github/workflows/d.yml@refs/heads/main"}"#;

/// The binding `binding` of `tenant`, read from `body`.
fn read_binding(body: &str, tenant: &str, binding: &str) -> Result<Object, RemoteError> {
    Object::binding(body.as_bytes(), &id(tenant), &id(binding))
}

/// A principal binding is exactly its nine members, in the service's
/// order: `id`, `tenant_id`, `trust_source_id` and `workload_principal_id`
/// each 1 to 255 bytes, `name` as its column stores one, `profile` a stored
/// profile, `claim_match_policy` a non-empty object of strings, its claims
/// strictly increasing byte-wise, holding every claim the profile requires
/// with a value, `status` `enabled` or `disabled`, `revision` an integer of
/// at least 1; a get's `id` the `--binding`, its `tenant_id` the
/// `--tenant`.
// Mutants: a member's name, place or type not checked, or the count; a
// name the column refuses taken; a profile not stored taken; a policy of
// another kind, empty, out of order, holding a value that is no string, or
// lacking a required claim (or holding it empty) taken; the `id` or the
// `tenant_id` not compared with the one asked for.
#[test]
fn a_principal_binding_is_exactly_its_shape() {
    let good = principal_binding("bnd_1");
    let object = read_binding(&good, "ten_a", "bnd_1").unwrap();
    assert_eq!(
        names(&object),
        [
            "id",
            "tenant_id",
            "name",
            "trust_source_id",
            "profile",
            "claim_match_policy",
            "workload_principal_id",
            "status",
            "revision",
        ]
    );
    let policy_start = r#"{"environment":"prod","#;
    let generic = with(
        &with(&good, "github_production", "generic_production"),
        GITHUB_POLICY,
        r#"{"sub":"repo:o/r"}"#,
    );
    let kubernetes = with(
        &with(&good, "github_production", "kubernetes_production"),
        GITHUB_POLICY,
        r#"{"kubernetes.io/serviceaccount/namespace":"ns","kubernetes.io/serviceaccount/service-account.name":"sa","kubernetes.io/serviceaccount/service-account.uid":"u"}"#,
    );
    for body in [
        with(&good, r#""enabled""#, r#""disabled""#),
        with(&good, policy_start, r#"{"aud":"x","environment":"prod","#),
        generic.clone(),
        kubernetes,
        with(&good, "deploy-bnd_1", "\u{e9}"),
        with(
            &good,
            r#""revision":3"#,
            r#""revision":9223372036854775807"#,
        ),
    ] {
        assert!(read_binding(&body, "ten_a", "bnd_1").is_ok(), "{body}");
    }
    for body in [
        with(&good, "deploy-bnd_1", ""),
        with(&good, "deploy-bnd_1", "deploy bnd"),
        with(&good, "deploy-bnd_1", r"deploy\tbnd"),
        with(&good, r#""name":"deploy-bnd_1""#, r#""name":null"#),
        with(&good, "github_production", "other_production"),
        with(&generic, "generic_production", "github_production"),
        with(&generic, r#"{"sub":"repo:o/r"}"#, "{}"),
        with(&generic, r#"{"sub":"repo:o/r"}"#, r#"{"sub":""}"#),
        with(&generic, r#"{"sub":"repo:o/r"}"#, r#"{"sub":1}"#),
        with(
            &generic,
            r#"{"sub":"repo:o/r"}"#,
            r#"{"sub":"a","aud":"x"}"#,
        ),
        with(&generic, r#"{"sub":"repo:o/r"}"#, r#"{"aud":"x"}"#),
        with(&generic, r#"{"sub":"repo:o/r"}"#, r#""{\"sub\":\"s\"}""#),
        with(&good, r#""environment":"prod","#, ""),
        with(&good, r#""tsrc_1""#, r#""""#),
        with(&good, r#""wp_1""#, r#"null"#),
        with(&good, r#""enabled""#, r#""retired""#),
        with(&good, r#""revision":3"#, r#""revision":0"#),
        with(&good, r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
        with(&good, r#","revision":3}"#, "}"),
        with(&good, "3}", r#"3,"kind":"workload"}"#),
        with(
            &good,
            r#""status":"enabled","revision":3"#,
            r#""revision":3,"status":"enabled""#,
        ),
        format!(r#"{{"binding":{good}}}"#),
        service_identity("bnd_1"),
    ] {
        assert_eq!(
            read_binding(&body, "ten_a", "bnd_1").unwrap_err(),
            SHAPE,
            "{body}"
        );
    }
    assert_eq!(read_binding(&good, "ten_a", "bnd_2").unwrap_err(), SHAPE);
    assert_eq!(read_binding(&good, "ten_b", "bnd_1").unwrap_err(), SHAPE);
    let value = crate::remote::json::parse(good.as_bytes()).unwrap();
    assert!(Object::is_binding(&value, Some(&id("ten_a"))));
    assert!(Object::is_binding(&value, None));
    assert!(!Object::is_binding(&value, Some(&id("ten_b"))));
}

// Mutants: a required claim of a profile left out, added, misspelt or
// moved; a profile the column refuses given a list.
#[test]
fn the_required_claims_are_the_services() {
    // The service's table (`service/src/persistence/registry/predicate.rs`,
    // `required_claims`), in its order.
    assert_eq!(
        super::required_claims("github_production"),
        Some(
            &[
                "repository_owner_id",
                "repository_id",
                "event_name",
                "ref",
                "environment",
                "workflow_ref",
            ][..]
        )
    );
    assert_eq!(
        super::required_claims("kubernetes_production"),
        Some(
            &[
                "kubernetes.io/serviceaccount/namespace",
                "kubernetes.io/serviceaccount/service-account.name",
                "kubernetes.io/serviceaccount/service-account.uid",
            ][..]
        )
    );
    assert_eq!(
        super::required_claims("generic_production"),
        Some(&["sub"][..])
    );
    for profile in ["", "other", "Generic_production", "job_workflow_ref"] {
        assert_eq!(super::required_claims(profile), None, "{profile}");
    }
}

/// A bindings page: `bindings` then `next`, each element a principal
/// binding of the `--tenant`, the page rule of a tenants page.
// Mutants: the array's name; an element not checked, or its `tenant_id`
// not compared; the page rule not applied (`advances`).
#[test]
fn a_bindings_page_is_of_its_tenant_and_advances() {
    let read_of = |tenant: &str, body: &str, after: Option<&str>| {
        Page::bindings(body.as_bytes(), &id(tenant), after.map(id).as_ref())
            .map(|page| page.objects().len())
    };
    let read = |body: &str, after: Option<&str>| read_of("ten_a", body, after);
    advances_and_ends_at_next("bindings", &principal_binding, &read);
    let body = format!(
        r#"{{"bindings":[{},{}],"next":null}}"#,
        principal_binding("bnd_1"),
        with(&principal_binding("bnd_2"), r#""enabled""#, r#""disabled""#)
    );
    let page = Page::bindings(body.as_bytes(), &id("ten_a"), None).unwrap();
    assert_eq!(page.name(), "bindings");
    assert_eq!(page.objects().len(), 2);
    assert_eq!(read_of("ten_b", &body, None), Err(SHAPE));
    let other = format!(
        r#"{{"bindings":[{},{}],"next":null}}"#,
        principal_binding("bnd_1"),
        with(&principal_binding("bnd_2"), "ten_a", "ten_b")
    );
    assert_eq!(read(&other, None), Err(SHAPE));
    let unbound = format!(
        r#"{{"bindings":[{},{}],"next":null}}"#,
        principal_binding("bnd_1"),
        with(&principal_binding("bnd_2"), r#""environment":"prod","#, "")
    );
    assert_eq!(read(&unbound, None), Err(SHAPE));
    let another_name = with(&body, r#"{"bindings""#, r#"{"services""#);
    assert_eq!(read(&another_name, None), Err(SHAPE));
}

/// A delegation service grant of `ten_a`, as the service's
/// `ServiceGrantObject` writes it (`service/src/admin_http/objects.rs`),
/// named after its ID: two of a tenant never share a name.
fn service_grant(id: &str) -> String {
    format!(
        r#"{{"id":"{id}","tenant_id":"ten_a","name":"grant-{id}","actor_principal_id":"wld_1","target_service_id":"svc_1","mode":"delegation","scopes":["read","orders:write"],"default_scopes":["read"],"resource_constraints":{GRANT_CONSTRAINTS},"max_ttl":300,"valid_until":1798761600123456,"status":"enabled","activation_state":"not_required","allowed_binding_ids":["bnd_1","bnd_9"],"resource_server_ids":["rsrv_a","rsrv_b"],"revision":3}}"#
    )
}

/// The `resource_constraints` of [`service_grant`]: an object of any
/// members.
const GRANT_CONSTRAINTS: &str = r#"{"n":1.5,"region":["eu"]}"#;

/// The grant `grant` of `tenant`, read from `body`.
fn read_grant(body: &str, tenant: &str, grant: &str) -> Result<Object, RemoteError> {
    Object::grant(body.as_bytes(), &id(tenant), &id(grant))
}

/// The grant of `body` (of [`service_grant`]'s) with its mode `mode`, its
/// target `target`, its status `status` and its activation state
/// `activation` (JSON).
fn moded(body: &str, mode: &str, target: &str, status: &str, activation: &str) -> String {
    let body = with(
        body,
        r#""target_service_id":"svc_1","mode":"delegation""#,
        &format!(r#""target_service_id":{target},"mode":"{mode}""#),
    );
    with(
        &body,
        r#""status":"enabled","activation_state":"not_required""#,
        &format!(r#""status":{status},"activation_state":{activation}"#),
    )
}

/// A service grant is exactly its sixteen members, in the service's order:
/// `id`, `tenant_id` and `actor_principal_id` each 1 to 255 bytes,
/// `target_service_id` one too or `null`, `name` as its column stores one,
/// `mode` a stored mode, `scopes` scope tokens, `default_scopes` scope tokens
/// or `null`, `resource_constraints` an object `jsonb` stores or `null`,
/// `max_ttl` 1 to 300, `valid_until` a stored time or `null`, `status` and
/// `activation_state` stored ones, its bindings and audiences stored IDs
/// strictly increasing byte-wise, `revision` an integer of at least 1; the
/// checks across members the table's; a get's `id` the `--grant`, its
/// `tenant_id` the `--tenant`.
// Mutants: a member's name, place or type not checked, or the count (a
// service identity's members taken); a name the column refuses taken; a
// mode, status or activation state not stored taken; a scope that is no
// token taken; defaults empty, or not among the scopes, taken, or `null`
// refused; constraints of another kind, or holding a NUL, taken, or `null`
// refused; a TTL of 0, 301, a fraction or past `i32` taken; a time out of
// the registry's range taken; a target without its mode (or the other way
// round), reapproval without impersonation (or the other way round), an
// enabled impersonation or no binding taken; IDs out of byte order taken;
// the `id` or the `tenant_id` not compared with the one asked for.
#[test]
fn a_service_grant_is_exactly_its_shape() {
    let good = service_grant("grnt_1");
    let object = read_grant(&good, "ten_a", "grnt_1").unwrap();
    assert_eq!(
        names(&object),
        [
            "id",
            "tenant_id",
            "name",
            "actor_principal_id",
            "target_service_id",
            "mode",
            "scopes",
            "default_scopes",
            "resource_constraints",
            "max_ttl",
            "valid_until",
            "status",
            "activation_state",
            "allowed_binding_ids",
            "resource_server_ids",
            "revision",
        ]
    );
    let scopes = r#""scopes":["read","orders:write"]"#;
    let defaults = r#""default_scopes":["read"]"#;
    let bindings = r#"["bnd_1","bnd_9"]"#;
    let audiences = r#"["rsrv_a","rsrv_b"]"#;
    let valid_until = r#""valid_until":1798761600123456"#;
    let longest_id = "z".repeat(255);
    let at = |time: &str| with(&good, valid_until, &format!(r#""valid_until":{time}"#));
    let ttl = |seconds: &str| {
        with(
            &good,
            r#""max_ttl":300"#,
            &format!(r#""max_ttl":{seconds}"#),
        )
    };
    for body in [
        with(&good, r#""enabled""#, r#""disabled""#),
        moded(&good, "direct", "null", r#""enabled""#, r#""not_required""#),
        moded(
            &good,
            "impersonation",
            r#""svc_1""#,
            r#""disabled""#,
            r#""requires_reapproval""#,
        ),
        with(&good, defaults, r#""default_scopes":null"#),
        with(
            &good,
            defaults,
            r#""default_scopes":["orders:write","read"]"#,
        ),
        with(&good, scopes, r#""scopes":["read","read"]"#),
        with(&good, GRANT_CONSTRAINTS, "null"),
        with(&good, GRANT_CONSTRAINTS, "{}"),
        with(
            &good,
            GRANT_CONSTRAINTS,
            &format!(r#"{{"a":"\u0001","b{}":[{{}}]}}"#, '\u{e9}'),
        ),
        ttl("1"),
        at("null"),
        at(EARLIEST),
        at(LATEST),
        at("-5"),
        with(&good, bindings, r#"["bnd_9"]"#),
        with(&good, bindings, &format!(r#"["bnd_1","{longest_id}"]"#)),
        with(&good, audiences, "[]"),
        with(&good, "grant-grnt_1", "\u{e9}"),
        with(
            &good,
            r#""revision":3"#,
            r#""revision":9223372036854775807"#,
        ),
    ] {
        assert!(read_grant(&body, "ten_a", "grnt_1").is_ok(), "{body}");
    }
    for body in [
        with(&good, "grant-grnt_1", ""),
        with(&good, "grant-grnt_1", "grant grnt"),
        with(&good, "grant-grnt_1", r"grant\tgrnt"),
        with(&good, "grant-grnt_1", &"g".repeat(2049)),
        with(&good, r#""name":"grant-grnt_1""#, r#""name":null"#),
        with(&good, r#""wld_1""#, r#""""#),
        with(&good, r#""wld_1""#, "null"),
        with(&good, r#""svc_1""#, r#""""#),
        with(&good, r#""svc_1""#, &format!(r#""{longest_id}z""#)),
        with(&good, r#""delegation""#, r#""Delegation""#),
        with(&good, r#""delegation""#, "null"),
        moded(
            &good,
            "direct",
            r#""svc_1""#,
            r#""enabled""#,
            r#""not_required""#,
        ),
        moded(
            &good,
            "delegation",
            "null",
            r#""enabled""#,
            r#""not_required""#,
        ),
        moded(
            &good,
            "impersonation",
            "null",
            r#""disabled""#,
            r#""requires_reapproval""#,
        ),
        moded(
            &good,
            "impersonation",
            r#""svc_1""#,
            r#""enabled""#,
            r#""requires_reapproval""#,
        ),
        moded(
            &good,
            "impersonation",
            r#""svc_1""#,
            r#""disabled""#,
            r#""not_required""#,
        ),
        moded(
            &good,
            "delegation",
            r#""svc_1""#,
            r#""disabled""#,
            r#""requires_reapproval""#,
        ),
        with(&good, r#""not_required""#, r#""required""#),
        with(&good, scopes, r#""scopes":["a b"]"#),
        with(&good, scopes, r#""scopes":null"#),
        with(&good, defaults, r#""default_scopes":[]"#),
        with(&good, defaults, r#""default_scopes":["write"]"#),
        with(&good, defaults, r#""default_scopes":["a\"b"]"#),
        with(&good, defaults, r#""default_scopes":"read""#),
        with(&good, GRANT_CONSTRAINTS, "[]"),
        with(&good, GRANT_CONSTRAINTS, r#""{}""#),
        with(&good, GRANT_CONSTRAINTS, r#"{"a":"x\u0000"}"#),
        with(&good, GRANT_CONSTRAINTS, r#"{"a\u0000":1}"#),
        with(&good, GRANT_CONSTRAINTS, r#"{"a":[{"b":["\u0000"]}]}"#),
        ttl("0"),
        ttl("301"),
        ttl("-1"),
        ttl("1.5"),
        ttl("3e2"),
        ttl("4294967596"),
        ttl("null"),
        ttl(r#""300""#),
        at(BEFORE_EARLIEST),
        at(AFTER_LATEST),
        at("1.5"),
        at(r#""1798761600123456""#),
        with(&good, bindings, "[]"),
        with(&good, bindings, r#"["bnd_9","bnd_1"]"#),
        with(&good, bindings, r#"["bnd_1","bnd_1"]"#),
        with(&good, bindings, r#"[""]"#),
        with(&good, bindings, "null"),
        with(&good, audiences, r#"["rsrv_b","rsrv_a"]"#),
        with(&good, audiences, &format!(r#"["{longest_id}z"]"#)),
        with(&good, audiences, "null"),
        with(&good, r#""enabled""#, r#""retired""#),
        with(&good, r#""revision":3"#, r#""revision":0"#),
        with(&good, r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
        with(&good, r#","revision":3}"#, "}"),
        with(&good, "3}", r#"3,"kind":"grant"}"#),
        with(
            &good,
            r#""max_ttl":300,"valid_until":1798761600123456"#,
            r#""valid_until":1798761600123456,"max_ttl":300"#,
        ),
        format!(r#"{{"grant":{good}}}"#),
        service_identity("grnt_1"),
    ] {
        assert_eq!(
            read_grant(&body, "ten_a", "grnt_1").unwrap_err(),
            SHAPE,
            "{body}"
        );
    }
    assert_eq!(read_grant(&good, "ten_a", "grnt_2").unwrap_err(), SHAPE);
    assert_eq!(read_grant(&good, "ten_b", "grnt_1").unwrap_err(), SHAPE);
}

/// A grants page: `grants` then `next`, each element a service grant of
/// the `--tenant`, the page rule of a tenants page, and no two of its
/// grants of one name.
// Mutants: the array's name; an element not checked, or its `tenant_id`
// not compared; the page rule not applied (`advances`); two grants of one
// name taken.
#[test]
fn a_grants_page_is_of_its_tenant_and_advances() {
    let read_of = |tenant: &str, body: &str, after: Option<&str>| {
        Page::grants(body.as_bytes(), &id(tenant), after.map(id).as_ref())
            .map(|page| page.objects().len())
    };
    let read = |body: &str, after: Option<&str>| read_of("ten_a", body, after);
    advances_and_ends_at_next("grants", &service_grant, &read);
    let body = format!(
        r#"{{"grants":[{},{}],"next":null}}"#,
        service_grant("grnt_1"),
        moded(
            &service_grant("grnt_2"),
            "direct",
            "null",
            r#""disabled""#,
            r#""not_required""#,
        )
    );
    let page = Page::grants(body.as_bytes(), &id("ten_a"), None).unwrap();
    assert_eq!(page.name(), "grants");
    assert_eq!(page.objects().len(), 2);
    assert_eq!(read_of("ten_b", &body, None), Err(SHAPE));
    let other = format!(
        r#"{{"grants":[{},{}],"next":null}}"#,
        service_grant("grnt_1"),
        with(&service_grant("grnt_2"), "ten_a", "ten_b")
    );
    assert_eq!(read(&other, None), Err(SHAPE));
    let unstored = format!(
        r#"{{"grants":[{},{}],"next":null}}"#,
        service_grant("grnt_1"),
        with(&service_grant("grnt_2"), r#"["bnd_1","bnd_9"]"#, "[]")
    );
    assert_eq!(read(&unstored, None), Err(SHAPE));
    // The same name twice: the table's `UNIQUE (tenant_id, name)` stores
    // no such page; other names are taken.
    let named = |id: &str, name: &str| with(&service_grant(id), &format!("grant-{id}"), name);
    for (first, second, read_as) in [
        ("billing", "billing", Err(SHAPE)),
        ("billing", "Billing", Ok(2)),
        ("billing", "billing2", Ok(2)),
    ] {
        let body = format!(
            r#"{{"grants":[{},{}],"next":null}}"#,
            named("grnt_1", first),
            named("grnt_2", second)
        );
        assert_eq!(read(&body, None), read_as, "{body}");
    }
    let another_name = with(&body, r#"{"grants""#, r#"{"services""#);
    assert_eq!(read(&another_name, None), Err(SHAPE));
}

/// A trust keyset of `ten_a`, as the service's `KeysetObject` writes it
/// (`service/src/admin_http/objects.rs`), named after its ID: two of a
/// tenant never share a name.
fn trust_keyset(id: &str) -> String {
    format!(
        r#"{{"id":"{id}","tenant_id":"ten_a","name":"jwks-{id}","status":"enabled","revision":2}}"#
    )
}

/// The keyset `keyset` of `tenant`, read from `body`.
fn read_keyset(body: &str, tenant: &str, keyset: &str) -> Result<Object, RemoteError> {
    Object::keyset(body.as_bytes(), &id(tenant), &id(keyset))
}

/// A trust keyset is exactly its five members, in the service's order: `id`
/// and `tenant_id` each 1 to 255 bytes with no NUL, `name` as its column
/// stores one (1 to 2048 bytes, no space and no control character),
/// `status` `enabled` or `disabled`, `revision` an integer of at least 1, no
/// member `null`; a get's `id` the `--keyset`, its `tenant_id` the
/// `--tenant`.
// Mutants: a member's name, place or type not checked, or the count; an
// empty name, one with a space, a control character (C0, DEL or C1) or of
// 2049 bytes taken, or one with a no-break space, an escaped quote or 2048
// bytes refused; the `id` or the `tenant_id` not compared with the one
// asked for; `is_keyset` not pinning the tenant.
#[test]
fn a_trust_keyset_is_exactly_its_shape() {
    let good = trust_keyset("tks_1");
    let object = read_keyset(&good, "ten_a", "tks_1").unwrap();
    assert_eq!(
        names(&object),
        ["id", "tenant_id", "name", "status", "revision"]
    );
    let longest = format!("zq{}", "\u{20ac}".repeat(682));
    assert_eq!(longest.len(), 2048);
    for body in [
        with(&good, r#""enabled""#, r#""disabled""#),
        with(&good, "jwks-tks_1", "jwks-\\\"A\\\"-\u{e9}\u{a0}\\\\"),
        with(&good, "jwks-tks_1", "\u{202e}\u{200b}"),
        with(&good, "jwks-tks_1", &longest),
        with(
            &good,
            r#""revision":2"#,
            r#""revision":9223372036854775807"#,
        ),
    ] {
        assert!(read_keyset(&body, "ten_a", "tks_1").is_ok(), "{body}");
    }
    for body in [
        // The name: as the column stores one.
        with(&good, r#""name":"jwks-tks_1""#, r#""name":"""#),
        with(&good, "jwks-tks_1", "jwks tks_1"),
        with(&good, "jwks-tks_1", r"jwks\ttks_1"),
        with(&good, "jwks-tks_1", r"jwks\u0000tks_1"),
        with(&good, "jwks-tks_1", r"jwks\ntks_1"),
        with(&good, "jwks-tks_1", r"jwks\u000btks_1"),
        // DEL and C1 as the service writes them, unescaped (the reader
        // takes no `\u` escape above U+001F).
        with(&good, "jwks-tks_1", "jwks\u{7f}tks_1"),
        with(&good, "jwks-tks_1", "jwks\u{85}tks_1"),
        with(&good, "jwks-tks_1", "jwks\u{9f}tks_1"),
        with(&good, "jwks-tks_1", &format!("{longest}a")),
        with(&good, r#""name":"jwks-tks_1""#, r#""name":null"#),
        with(&good, r#""name":"jwks-tks_1""#, r#""name":1"#),
        // The status, the revision, the IDs.
        with(&good, r#""enabled""#, r#""retired""#),
        with(&good, r#""enabled""#, "true"),
        with(&good, r#""revision":2"#, r#""revision":0"#),
        with(&good, r#""revision":2"#, r#""revision":-1"#),
        with(&good, r#""revision":2"#, r#""revision":null"#),
        with(&good, r#""revision":2"#, r#""revision":2.0"#),
        with(&good, r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
        with(&good, r#""tenant_id":"ten_a""#, r#""tenant_id":null"#),
        with(&good, r#""tenant_id":"ten_a""#, r#""tenant_id":"""#),
        // The names, the order and the count.
        with(&good, r#""name""#, r#""keyset_name""#),
        with(&good, r#","revision":2}"#, "}"),
        with(&good, "2}", r#"2,"keyset_id":"tks_1"}"#),
        with(
            &good,
            r#""name":"jwks-tks_1","status":"enabled""#,
            r#""status":"enabled","name":"jwks-tks_1""#,
        ),
        format!(r#"{{"keyset":{good}}}"#),
        principal("tks_1"),
    ] {
        assert_eq!(
            read_keyset(&body, "ten_a", "tks_1").unwrap_err(),
            SHAPE,
            "{body}"
        );
    }
    // An `id` of 255 bytes, the column's bound, read on a page (a get's ID
    // is a path value); one of 256 bytes refused.
    let longest_id = "k".repeat(255);
    let longer_id = format!("{longest_id}k");
    for (keyset_id, fits) in [(&longest_id, true), (&longer_id, false)] {
        let body = format!(r#"{{"keysets":[{}],"next":null}}"#, trust_keyset(keyset_id));
        let read = Page::keysets(body.as_bytes(), &id("ten_a"), None);
        assert_eq!(read.is_ok(), fits, "{}", keyset_id.len());
    }
    assert_eq!(
        read_keyset(&good, "ten_a", "tks_2").unwrap_err(),
        SHAPE,
        "the id asked for"
    );
    assert_eq!(
        read_keyset(&good, "ten_b", "tks_1").unwrap_err(),
        SHAPE,
        "the tenant asked for"
    );
    let value = crate::remote::json::parse(good.as_bytes()).unwrap();
    assert!(Object::is_keyset(&value, &id("ten_a")));
    assert!(!Object::is_keyset(&value, &id("ten_b")));
    let spaced = crate::remote::json::parse(with(&good, "jwks-", "jwks ").as_bytes()).unwrap();
    assert!(!Object::is_keyset(&spaced, &id("ten_a")));
}

/// A keysets page: `keysets` then `next`, each element a keyset of the
/// `--tenant`, no two of one name, the page rule of a principals page.
// Mutants: the array's name; an element not checked, or its `tenant_id`
// not compared; the page rule not applied (`advances`); two keysets of one
// name taken.
#[test]
fn a_keysets_page_is_of_its_tenant_and_advances() {
    let read_of = |tenant: &str, body: &str, after: Option<&str>| {
        Page::keysets(body.as_bytes(), &id(tenant), after.map(id).as_ref())
            .map(|page| page.objects().len())
    };
    let read = |body: &str, after: Option<&str>| read_of("ten_a", body, after);
    advances_and_ends_at_next("keysets", &trust_keyset, &read);
    let body = format!(
        r#"{{"keysets":[{},{}],"next":null}}"#,
        trust_keyset("tks_1"),
        with(&trust_keyset("tks_2"), r#""enabled""#, r#""disabled""#)
    );
    let page = Page::keysets(body.as_bytes(), &id("ten_a"), None).unwrap();
    assert_eq!(page.name(), "keysets");
    assert_eq!(page.objects().len(), 2);
    assert_eq!(read_of("ten_b", &body, None), Err(SHAPE));
    let other = format!(
        r#"{{"keysets":[{},{}],"next":null}}"#,
        trust_keyset("tks_1"),
        with(&trust_keyset("tks_2"), "ten_a", "ten_b")
    );
    assert_eq!(read(&other, None), Err(SHAPE));
    let spaced = format!(
        r#"{{"keysets":[{},{}],"next":null}}"#,
        trust_keyset("tks_1"),
        with(&trust_keyset("tks_2"), "jwks-", "jwks ")
    );
    assert_eq!(read(&spaced, None), Err(SHAPE));
    // The same name twice: the table's `UNIQUE (tenant_id, name)` stores
    // no such page; other names are taken.
    let named = |id: &str, name: &str| with(&trust_keyset(id), &format!("jwks-{id}"), name);
    for (first, second, read_as) in [
        ("jwks", "jwks", Err(SHAPE)),
        ("jwks", "JWKS", Ok(2)),
        ("jwks", "jwks2", Ok(2)),
    ] {
        let body = format!(
            r#"{{"keysets":[{},{}],"next":null}}"#,
            named("tks_1", first),
            named("tks_2", second)
        );
        assert_eq!(read(&body, None), read_as, "{body}");
    }
    let another_name = with(&body, r#"{"keysets""#, r#"{"versions""#);
    assert_eq!(read(&another_name, None), Err(SHAPE));
}
