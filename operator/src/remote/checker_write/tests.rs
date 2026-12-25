use super::*;
use crate::identity::public_identity_of_spki;
use crate::remote::http::{MAX_WRITE_BODY_BYTES, Method};

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

/// The Ed25519 key of RFC 8032 section 7.1, test 1, as a
/// `SubjectPublicKeyInfo` (RFC 8410): a key the service's check accepts.
const ED25519: [u8; 44] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0xd7, 0x5a, 0x98, 0x01,
    0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3,
    0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

/// [`ED25519`] as canonical unpadded base64url.
const ED25519_TEXT: &str = "MCowBQYDK2VwAyEA11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

/// The identity the service derives from [`ED25519`].
const ED25519_IDENTITY: &str =
    "spki-sha256:06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9";

/// The P-256 key of RFC 6979 appendix A.2.5 as the 91-byte
/// `SubjectPublicKeyInfo` the service accepts (`service/src/identity.rs`,
/// its tests' `P256`).
const P256: [u8; 91] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x60, 0xfe, 0xd4, 0xba, 0x25,
    0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d, 0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b,
    0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2, 0x9f, 0xb6, 0x79, 0x03, 0xfe, 0x10, 0x08,
    0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28, 0xbc, 0x64, 0xf2, 0xf1, 0xb2, 0x0c, 0x2d,
    0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22, 0x99,
];

fn key(der: &[u8]) -> PublicKey {
    PublicKey::of_der(der)
}

/// A checker of `rsrv_1` as a `get` reads one.
fn checker(
    id: &str,
    identity: &str,
    algorithm: &str,
    tenants: &str,
    status: &str,
    revision: u32,
) -> String {
    format!(
        r#"{{"id":"{id}","resource_server_id":"rsrv_1","public_mtls_identity":"{identity}","key_algorithm":"{algorithm}","allowed_tenant_ids":[{tenants}],"status":"{status}","revision":{revision}}}"#
    )
}

fn applied(object: &str) -> Vec<u8> {
    format!(r#"{{"result":"applied","object":{object}}}"#).into_bytes()
}

fn is_applied(write: &CheckerWrite, status: u16, object: &str) -> bool {
    matches!(
        write.answer(status, &applied(object)),
        Ok(Written::Applied(_))
    )
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);
const UNACCEPTED: RemoteError = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);

/// The other identity of a key: the same digits but one.
const OTHER_IDENTITY: &str =
    "spki-sha256:06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa8";

// Mutants: a write's method or path wrong (a tenant removal not a
// `DELETE`, or without its tenant; an add's tenant in the path); a body's
// member renamed, reordered, dropped or added (a create's revision, an
// update's key not `null` without `--public-key`); the key not canonical
// unpadded base64url; a verb swapped; `Debug` showing a value.
#[test]
fn each_write_sends_its_route_and_body() {
    let p256_text = base64url(&P256);
    for (write, method, target, body, verb) in [
        (
            CheckerWrite::create(value("rsrv_1"), &key(&ED25519), true),
            Method::Post,
            "POST /admin/v1/resource-servers/rsrv_1/checker-identities HTTP/1.1\r\n",
            format!(r#"{{"public_key_der":"{ED25519_TEXT}","status":"enabled"}}"#),
            CheckerVerb::Create,
        ),
        (
            CheckerWrite::create(value("rsrv_1"), &key(&P256), false),
            Method::Post,
            "POST /admin/v1/resource-servers/rsrv_1/checker-identities HTTP/1.1\r\n",
            format!(r#"{{"public_key_der":"{p256_text}","status":"disabled"}}"#),
            CheckerVerb::Create,
        ),
        (
            CheckerWrite::update(
                value("rsrv_1"),
                value("rsck_2"),
                Some(&key(&ED25519)),
                false,
                revision("4"),
            ),
            Method::Patch,
            "PATCH /admin/v1/resource-servers/rsrv_1/checker-identities/rsck_2 HTTP/1.1\r\n",
            format!(
                r#"{{"public_key_der":"{ED25519_TEXT}","status":"disabled","expected_revision":4}}"#
            ),
            CheckerVerb::Update,
        ),
        (
            CheckerWrite::update(value("rsrv_1"), value("rsck_2"), None, true, revision("1")),
            Method::Patch,
            "PATCH /admin/v1/resource-servers/rsrv_1/checker-identities/rsck_2 HTTP/1.1\r\n",
            r#"{"public_key_der":null,"status":"enabled","expected_revision":1}"#.to_owned(),
            CheckerVerb::Update,
        ),
        (
            CheckerWrite::tenant(
                value("rsrv_1"),
                value("rsck_2"),
                value("ten_a"),
                true,
                revision("9223372036854775807"),
            ),
            Method::Post,
            "POST /admin/v1/resource-servers/rsrv_1/checker-identities/rsck_2/tenants HTTP/1.1\r\n",
            r#"{"tenant_id":"ten_a","expected_revision":9223372036854775807}"#.to_owned(),
            CheckerVerb::TenantAdd,
        ),
        (
            CheckerWrite::tenant(
                value("rsrv_1"),
                value("rsck_2"),
                value("ten_a"),
                false,
                revision("3"),
            ),
            Method::Delete,
            "DELETE /admin/v1/resource-servers/rsrv_1/checker-identities/rsck_2/tenants/ten_a \
             HTTP/1.1\r\n",
            r#"{"expected_revision":3}"#.to_owned(),
            CheckerVerb::TenantRemove,
        ),
    ] {
        let request = write.request();
        assert_eq!(request.method(), method);
        assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        let text = String::from_utf8(request.bytes("h:1", true)).unwrap();
        assert!(text.starts_with(target), "{text}");
        assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{text}");
        assert_eq!(write.verb(), verb);
        assert_eq!(format!("{write:?}"), "CheckerWrite(..)");
        assert!(!write.sends_unaccepted_body());
    }
}

// Mutants: the create's applied status not 201; its identity or algorithm
// not the key's (the algorithm not read from the key's layout); its status
// not the one sent; its tenant set not checked empty; its server not the
// `--resource-server`; its revision not 1; the shape not checked (a member
// more, out of order, an unsorted or repeated tenant set, an identity of
// another form).
#[test]
fn an_applied_create_is_the_checker_sent() {
    let write = CheckerWrite::create(value("rsrv_1"), &key(&ED25519), true);
    let good = checker("rsck_9", ED25519_IDENTITY, "ed25519", "", "enabled", 1);
    assert!(is_applied(&write, 201, &good));
    let p256_identity = public_identity_of_spki(&P256).unwrap();
    let p256 = CheckerWrite::create(value("rsrv_1"), &key(&P256), false);
    assert!(is_applied(
        &p256,
        201,
        &checker("rsck_9", &p256_identity, "p256", "", "disabled", 1)
    ));
    for object in [
        checker("rsck_9", OTHER_IDENTITY, "ed25519", "", "enabled", 1),
        checker("rsck_9", ED25519_IDENTITY, "p256", "", "enabled", 1),
        checker("rsck_9", ED25519_IDENTITY, "ed25519", "", "disabled", 1),
        checker(
            "rsck_9",
            ED25519_IDENTITY,
            "ed25519",
            r#""ten_a""#,
            "enabled",
            1,
        ),
        checker("rsck_9", ED25519_IDENTITY, "ed25519", "", "enabled", 2),
        good.replace(r#""rsrv_1""#, r#""rsrv_2""#),
        good.replace(r#","revision":1"#, r#","revision":1,"x":1"#),
        good.replace("spki-sha256:", "spki-sha512:"),
        good.replace(r#""key_algorithm":"ed25519""#, r#""key_algorithm":"rsa""#),
    ] {
        assert_eq!(
            write.answer(201, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    assert_eq!(
        p256.answer(201, &applied(&good.replace("enabled", "disabled")))
            .err(),
        Some(SHAPE)
    );
    assert_eq!(write.answer(200, &applied(&good)).err(), Some(SHAPE));
    assert_eq!(write.answer(202, &applied(&good)).err(), Some(PENDING));
}

// Mutants: an update's applied status not 200; its ID not the `--checker`;
// its revision not the successor; its status not the one sent; a rotation's
// identity or algorithm not compared; a kept key's identity compared with
// nothing (any identity taken); its tenant set required empty.
#[test]
fn an_applied_update_is_the_checker_at_its_next_revision() {
    let kept = CheckerWrite::update(value("rsrv_1"), value("rsck_2"), None, false, revision("4"));
    let good = checker(
        "rsck_2",
        OTHER_IDENTITY,
        "p256",
        r#""ten_a","ten_b""#,
        "disabled",
        5,
    );
    assert!(is_applied(&kept, 200, &good));
    for object in [
        checker("rsck_3", OTHER_IDENTITY, "p256", "", "disabled", 5),
        checker("rsck_2", OTHER_IDENTITY, "p256", "", "disabled", 4),
        checker("rsck_2", OTHER_IDENTITY, "p256", "", "enabled", 5),
    ] {
        assert_eq!(kept.answer(200, &applied(&object)).err(), Some(SHAPE));
    }
    assert_eq!(kept.answer(201, &applied(&good)).err(), Some(SHAPE));
    let rotated = CheckerWrite::update(
        value("rsrv_1"),
        value("rsck_2"),
        Some(&key(&ED25519)),
        true,
        revision("1"),
    );
    let good = checker(
        "rsck_2",
        ED25519_IDENTITY,
        "ed25519",
        r#""ten_a""#,
        "enabled",
        2,
    );
    assert!(is_applied(&rotated, 200, &good));
    for object in [
        checker("rsck_2", OTHER_IDENTITY, "ed25519", "", "enabled", 2),
        checker("rsck_2", ED25519_IDENTITY, "p256", "", "enabled", 2),
    ] {
        assert_eq!(rotated.answer(200, &applied(&object)).err(), Some(SHAPE));
    }
    // A revision no stored checker has: no answer is applied.
    let zero = CheckerWrite::update(value("rsrv_1"), value("rsck_2"), None, true, revision("0"));
    let object = checker("rsck_2", OTHER_IDENTITY, "p256", "", "enabled", 1);
    assert_eq!(zero.answer(200, &applied(&object)).err(), Some(SHAPE));
}

// Mutants: a tenant add taken without the tenant in the set, or a removal
// with it; a tenant matched by its prefix; the ID or the revision not
// checked; the status not 200.
#[test]
fn an_applied_tenant_write_holds_or_lacks_the_tenant() {
    let add = CheckerWrite::tenant(
        value("rsrv_1"),
        value("rsck_2"),
        value("ten_b"),
        true,
        revision("2"),
    );
    let remove = CheckerWrite::tenant(
        value("rsrv_1"),
        value("rsck_2"),
        value("ten_b"),
        false,
        revision("2"),
    );
    let with = checker(
        "rsck_2",
        OTHER_IDENTITY,
        "ed25519",
        r#""ten_a","ten_b""#,
        "disabled",
        3,
    );
    let without = checker(
        "rsck_2",
        OTHER_IDENTITY,
        "ed25519",
        r#""ten_a","ten_bb""#,
        "enabled",
        3,
    );
    assert!(is_applied(&add, 200, &with));
    assert!(is_applied(&remove, 200, &without));
    assert_eq!(add.answer(200, &applied(&without)).err(), Some(SHAPE));
    assert_eq!(remove.answer(200, &applied(&with)).err(), Some(SHAPE));
    for object in [
        with.replace(r#""revision":3"#, r#""revision":2"#),
        with.replace(r#""id":"rsck_2""#, r#""id":"rsck_3""#),
    ] {
        assert_eq!(add.answer(200, &applied(&object)).err(), Some(SHAPE));
    }
    assert_eq!(add.answer(201, &applied(&with)).err(), Some(SHAPE));
    assert_eq!(remove.answer(202, &applied(&without)).err(), Some(PENDING));
}

// Mutants: a key of another layout, over the service's bound or with an
// Ed25519 point it refuses classed as one it takes (its 2xx taken as
// applied, or its 202 as never pending); a key of the accepted layouts
// classed as refused; the classification dropped from an update.
#[test]
fn a_key_the_service_refuses_is_sent_and_no_success_is_taken() {
    let mut small_order = ED25519;
    small_order[12..].copy_from_slice(&[0; 32]);
    small_order[12] = 1;
    let mut compressed = P256.to_vec();
    compressed[26] = 0x02;
    let mut longer = ED25519.to_vec();
    longer.push(0);
    let oversized = [&ED25519[..], &vec![0; 4096]].concat();
    for der in [
        &small_order[..],
        &compressed,
        &longer,
        &ED25519[..43],
        &oversized,
        // An RSA-like outline: another algorithm.
        &[
            0x30, 0x0d, 0x30, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x04, 0x03, 0x04, 0x00, 0x01, 0x02,
            0x03,
        ],
    ] {
        for write in [
            CheckerWrite::create(value("rsrv_1"), &key(der), true),
            CheckerWrite::update(
                value("rsrv_1"),
                value("rsck_2"),
                Some(&key(der)),
                true,
                revision("1"),
            ),
        ] {
            assert!(write.sends_unaccepted_body());
            let object = checker("rsck_2", ED25519_IDENTITY, "ed25519", "", "enabled", 1);
            for status in [200, 201, 202] {
                assert_eq!(
                    write.answer(status, &applied(&object)).err(),
                    Some(UNACCEPTED)
                );
            }
            assert_eq!(write.failed(SHAPE, Seen::Success), UNACCEPTED);
            assert_eq!(write.failed(SHAPE, Seen::Pending), UNACCEPTED);
            // Its refusal, or a failure with no 2xx seen, stays as it is.
            let refused = RemoteError::Refused("invalid_request");
            assert_eq!(write.failed(refused, Seen::Other), refused);
        }
    }
    // An update that keeps its key, or a tenant write, sends no key.
    let kept = CheckerWrite::update(value("rsrv_1"), value("rsck_2"), None, true, revision("1"));
    assert!(!kept.sends_unaccepted_body());
    assert_eq!(kept.failed(SHAPE, Seen::Pending), PENDING);
    assert_eq!(kept.failed(SHAPE, Seen::Success), SHAPE);
}
