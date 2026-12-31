use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _,
};

use super::*;
use crate::remote::http::{MAX_WRITE_BODY_BYTES, Method};

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

fn reference(text: &str) -> KeyReference {
    KeyReference::parse(text).unwrap()
}

fn key(der: &[u8]) -> PublicKey {
    PublicKey::of_der(der)
}

/// A fresh key's `SubjectPublicKeyInfo` on `algorithm`'s curve, in the
/// layout the service takes: its prefix and the uncompressed point.
fn spki(algorithm: IssuerAlgorithm) -> Vec<u8> {
    let (prefix, signing): (&[u8], _) = match algorithm {
        IssuerAlgorithm::Es256 => (&P256_PREFIX[..], &ECDSA_P256_SHA256_FIXED_SIGNING),
        IssuerAlgorithm::Es384 => (&P384_PREFIX[..], &ECDSA_P384_SHA384_FIXED_SIGNING),
    };
    let pair = EcdsaKeyPair::generate(signing).unwrap();
    let point = pair.public_key().as_ref();
    assert_eq!(point.first(), prefix.last());
    [&prefix[..prefix.len() - 1], point].concat()
}

/// An issuer key as a `get` reads one, its `public_key_der` `der`, its
/// reference `issuer.pem`, published at 1 and activated 450 seconds later.
fn issuer_key(
    id: &str,
    der: &str,
    valid_until: &str,
    state: &str,
    status: &str,
    revision: u32,
) -> String {
    format!(
        r#"{{"id":"{id}","algorithm":"ES256","public_key_der":"{der}","signing_key_reference":"issuer.pem","published_at":1,"activate_after":450000001,"valid_until":{valid_until},"signing_state":"{state}","status":"{status}","revision":{revision}}}"#
    )
}

fn applied(object: &str) -> Vec<u8> {
    format!(r#"{{"result":"applied","object":{object}}}"#).into_bytes()
}

fn is_applied(write: &IssuerKeyWrite, status: u16, object: &str) -> bool {
    matches!(
        write.answer(status, &applied(object)),
        Ok(Written::Applied(_))
    )
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);
const UNACCEPTED: RemoteError = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);

/// The enrollment of a fresh P-256 key as `issuer.pem`, valid until
/// `valid_until`, and its key's text.
fn enrollment(valid_until: Option<i64>) -> (IssuerKeyWrite, String) {
    let der = spki(IssuerAlgorithm::Es256);
    let write = IssuerKeyWrite::enroll(
        IssuerAlgorithm::Es256,
        &key(&der),
        reference("issuer.pem"),
        valid_until,
    );
    (write, base64url(&der))
}

// Mutants: a write's method or path wrong; a body's member renamed,
// reordered, dropped or added (an enrollment's `valid_until` without the
// flag, a change's second member); the reference not escaped as a JSON
// string; the key not canonical unpadded base64url; a verb swapped;
// `Debug` showing a value.
#[test]
fn each_write_sends_its_route_and_body() {
    let der = spki(IssuerAlgorithm::Es384);
    let text = base64url(&der);
    for (write, method, target, body, verb) in [
        (
            IssuerKeyWrite::enroll(
                IssuerAlgorithm::Es384,
                &key(&der),
                reference("a\"b\u{1}.pem"),
                None,
            ),
            Method::Post,
            "POST /admin/v1/issuer-keys HTTP/1.1\r\n",
            format!(
                r#"{{"algorithm":"ES384","public_key_der":"{text}","signing_key_reference":"a\"b\u0001.pem"}}"#
            ),
            IssuerKeyVerb::Enroll,
        ),
        (
            IssuerKeyWrite::enroll(
                IssuerAlgorithm::Es384,
                &key(&der),
                reference("issuer.pem"),
                Some(-5),
            ),
            Method::Post,
            "POST /admin/v1/issuer-keys HTTP/1.1\r\n",
            format!(
                r#"{{"algorithm":"ES384","public_key_der":"{text}","signing_key_reference":"issuer.pem","valid_until":-5}}"#
            ),
            IssuerKeyVerb::Enroll,
        ),
        (
            IssuerKeyWrite::promote(value("ikey_2"), revision("4")),
            Method::Patch,
            "PATCH /admin/v1/issuer-keys/ikey_2 HTTP/1.1\r\n",
            r#"{"signing_state":"active","expected_revision":4}"#.to_owned(),
            IssuerKeyVerb::Promote,
        ),
        (
            IssuerKeyWrite::retire(value("ikey_2"), revision("1")),
            Method::Patch,
            "PATCH /admin/v1/issuer-keys/ikey_2 HTTP/1.1\r\n",
            r#"{"signing_state":"retired","expected_revision":1}"#.to_owned(),
            IssuerKeyVerb::Retire,
        ),
        (
            IssuerKeyWrite::disable(value("ikey_2"), revision("9223372036854775807")),
            Method::Patch,
            "PATCH /admin/v1/issuer-keys/ikey_2 HTTP/1.1\r\n",
            r#"{"status":"disabled","expected_revision":9223372036854775807}"#.to_owned(),
            IssuerKeyVerb::Disable,
        ),
    ] {
        let request = write.request();
        assert_eq!(request.method(), method);
        assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        let sent = String::from_utf8(request.bytes("h:1", true)).unwrap();
        assert!(sent.starts_with(target), "{sent}");
        assert!(sent.ends_with(&format!("\r\n\r\n{body}")), "{sent}");
        assert_eq!(write.verb(), verb);
        assert_eq!(format!("{write:?}"), "IssuerKeyWrite(..)");
        assert!(!write.sends_unaccepted_body());
    }
}

// Mutants: the enrollment's applied status not 201; its algorithm, key,
// reference or end not the ones sent (an end taken without the flag, or
// none with it); its state not an enabled standby; its revision not 1; the
// shape or the stored key's rules not checked; a 202 taken.
#[test]
fn an_applied_enrollment_is_the_key_sent() {
    let (write, der) = enrollment(None);
    let good = issuer_key("ikey_9", &der, "null", "standby", "enabled", 1);
    assert!(is_applied(&write, 201, &good));
    assert_eq!(write.answer(200, &applied(&good)).err(), Some(SHAPE));
    assert_eq!(write.answer(202, &applied(&good)).err(), Some(PENDING));
    let (other, _) = enrollment(None);
    for bad in [
        good.replace("\"ES256\"", "\"ES384\""),
        good.replace("issuer.pem", "issuer-2.pem"),
        good.replace("\"valid_until\":null", "\"valid_until\":900000000"),
        good.replace("standby", "active"),
        good.replace("\"enabled\"", "\"disabled\""),
        good.replace("\"revision\":1", "\"revision\":2"),
        good.replace("450000001", "420000000"),
        good.replace("\"id\":\"ikey_9\",", ""),
        good.replace("}", ",\"x\":1}"),
    ] {
        assert!(!is_applied(&write, 201, &bad), "{bad}");
    }
    let shown = issuer_key("ikey_9", &der, "null", "standby", "enabled", 1);
    assert!(!is_applied(&other, 201, &shown));

    let (until, der) = enrollment(Some(900_000_000));
    let ends = issuer_key("ikey_9", &der, "900000000", "standby", "enabled", 1);
    assert!(is_applied(&until, 201, &ends));
    for bad in [
        ends.replace("900000000", "900000001"),
        ends.replace("900000000", "null"),
        ends.replace("900000000", "450000001"),
    ] {
        assert!(!is_applied(&until, 201, &bad), "{bad}");
    }
}

// Mutants: a change's applied status not 200; its `id` not the `--kid`;
// its revision not the next one, or taken for 0; a promotion taken for a
// standby, a retired or a disabled key; a retirement for a key not
// retired; a disable for an enabled key; a 202 taken.
#[test]
fn an_applied_change_is_the_key_at_its_next_revision() {
    let der = "AQ";
    let promote = IssuerKeyWrite::promote(value("ikey_2"), revision("4"));
    let active = issuer_key("ikey_2", der, "null", "active", "enabled", 5);
    assert!(is_applied(&promote, 200, &active));
    assert_eq!(promote.answer(201, &applied(&active)).err(), Some(SHAPE));
    assert_eq!(promote.answer(202, &applied(&active)).err(), Some(PENDING));
    for bad in [
        active.replace("ikey_2", "ikey_3"),
        active.replace("\"revision\":5", "\"revision\":4"),
        active.replace("active", "standby"),
        active.replace("active", "retired"),
        active.replace("\"enabled\"", "\"disabled\""),
    ] {
        assert!(!is_applied(&promote, 200, &bad), "{bad}");
    }

    let retire = IssuerKeyWrite::retire(value("ikey_2"), revision("4"));
    let retired = issuer_key("ikey_2", der, "null", "retired", "enabled", 5);
    assert!(is_applied(&retire, 200, &retired));
    for bad in [
        retired.replace("retired", "standby"),
        retired.replace("retired", "active"),
        retired.replace("\"revision\":5", "\"revision\":6"),
    ] {
        assert!(!is_applied(&retire, 200, &bad), "{bad}");
    }

    let disable = IssuerKeyWrite::disable(value("ikey_2"), revision("4"));
    for state in ["active", "standby", "retired"] {
        let disabled = issuer_key("ikey_2", der, "null", state, "disabled", 5);
        assert!(is_applied(&disable, 200, &disabled), "{state}");
        let enabled = issuer_key("ikey_2", der, "null", state, "enabled", 5);
        assert!(!is_applied(&disable, 200, &enabled), "{state}");
    }

    // No stored key is at revision 0, so its successor is never applied.
    let unstored = IssuerKeyWrite::disable(value("ikey_2"), revision("0"));
    let first = issuer_key("ikey_2", der, "null", "standby", "disabled", 1);
    assert_eq!(unstored.answer(200, &applied(&first)).err(), Some(SHAPE));
}

// Mutants: a key of another layout or curve, a point off its curve, a
// compressed point or a time out of the registry's range classed as one
// the service takes (its 2xx taken as applied, or its 202 as never
// pending); a key of the accepted layout classed as refused; the curves
// swapped.
#[test]
fn an_enrollment_the_service_refuses_is_sent_and_no_success_is_taken() {
    let p256 = spki(IssuerAlgorithm::Es256);
    let p384 = spki(IssuerAlgorithm::Es384);
    let mut off_curve = p256.clone();
    let last = off_curve.len() - 1;
    off_curve[last] ^= 1;
    let mut compressed = p256.clone();
    compressed[26] = 0x02;
    let mut longer = p256.clone();
    longer.push(0);
    let shorter = &p256[..p256.len() - 1];
    let refused: [(IssuerAlgorithm, &[u8], Option<i64>); 9] = [
        (IssuerAlgorithm::Es384, &p256, None),
        (IssuerAlgorithm::Es256, &p384, None),
        (IssuerAlgorithm::Es256, &off_curve, None),
        (IssuerAlgorithm::Es256, &compressed, None),
        (IssuerAlgorithm::Es256, &longer, None),
        (IssuerAlgorithm::Es256, shorter, None),
        (IssuerAlgorithm::Es256, &P256_PREFIX, None),
        (IssuerAlgorithm::Es256, &p256, Some(i64::MAX)),
        (
            IssuerAlgorithm::Es256,
            &p256,
            Some(-210_866_803_200_000_001),
        ),
    ];
    for (algorithm, der, valid_until) in refused {
        let write =
            IssuerKeyWrite::enroll(algorithm, &key(der), reference("issuer.pem"), valid_until);
        assert!(
            write.sends_unaccepted_body(),
            "{algorithm:?} {valid_until:?}"
        );
        let good = issuer_key("ikey_9", &base64url(der), "null", "standby", "enabled", 1);
        for status in [200, 201, 202, 204] {
            assert_eq!(
                write.answer(status, &applied(&good)).err(),
                Some(UNACCEPTED),
                "{status}"
            );
        }
        // A status seen, whatever failed after it.
        assert_eq!(
            write.failed(RemoteError::RequestFailed(ReadFailure::Shape), Seen::Other),
            RemoteError::RequestFailed(ReadFailure::Shape)
        );
        assert_eq!(
            write.failed(
                RemoteError::RequestFailed(ReadFailure::Shape),
                Seen::Success
            ),
            UNACCEPTED
        );
    }
    for (algorithm, der, valid_until) in [
        (IssuerAlgorithm::Es256, &p256, None),
        (IssuerAlgorithm::Es384, &p384, None),
        (IssuerAlgorithm::Es256, &p256, Some(i64::MAX - 1)),
        (
            IssuerAlgorithm::Es256,
            &p256,
            Some(-210_866_803_200_000_000),
        ),
    ] {
        let write =
            IssuerKeyWrite::enroll(algorithm, &key(der), reference("issuer.pem"), valid_until);
        assert!(
            !write.sends_unaccepted_body(),
            "{algorithm:?} {valid_until:?}"
        );
        assert_eq!(
            write.failed(
                RemoteError::RequestFailed(ReadFailure::Shape),
                Seen::Pending
            ),
            PENDING
        );
    }
}

// Mutants: the dry run of an enrollment not a create of the key's table;
// a change's not an update of the `--kid`; a promotion's leading
// retirement refused, or taken for a retirement or a disable.
#[test]
fn each_dry_run_is_the_writes_change() {
    let (enroll, _) = enrollment(None);
    let instance =
        crate::remote::InstanceId::parse("019a9f3c-5b2e-7c41-9d8e-0000000c1001").unwrap();
    let created = r#"{"dry_run":true,"mode":"success","acknowledgement_required":false,"events":["issuer_key_version.create"],"changes":[{"after":{"id":null,"revision":1},"before":null,"id":null,"kind":"issuer_key_version"}],"not_shown":[],"generated":["changes.0.after.id","changes.0.id"]}"#;
    assert!(
        enroll
            .expected()
            .answer(200, created.as_bytes(), &instance)
            .is_ok()
    );
    let own = r#"{"after":{"revision":5},"before":{"revision":4},"id":"ikey_2","kind":"issuer_key_version"}"#;
    let old = r#"{"after":{"revision":8},"before":{"revision":7},"id":"ikey_1","kind":"issuer_key_version"}"#;
    let preview = |changes: &str| {
        format!(
            r#"{{"dry_run":true,"mode":"success","acknowledgement_required":false,"events":["issuer_key_version.update"],"changes":[{changes}],"not_shown":[],"generated":[]}}"#
        )
    };
    let alone = preview(own);
    let led = preview(&format!("{old},{own}"));
    let promote = IssuerKeyWrite::promote(value("ikey_2"), revision("4"));
    let retire = IssuerKeyWrite::retire(value("ikey_2"), revision("4"));
    let disable = IssuerKeyWrite::disable(value("ikey_2"), revision("4"));
    for write in [&promote, &retire, &disable] {
        let answer = |body: &str| write.expected().answer(200, body.as_bytes(), &instance);
        assert!(answer(&alone).is_ok(), "{:?}", write.verb());
        assert_eq!(
            answer(&led).is_ok(),
            write.verb() == IssuerKeyVerb::Promote,
            "{:?}",
            write.verb()
        );
        assert!(answer(created).is_err());
    }
    let other = IssuerKeyWrite::disable(value("ikey_3"), revision("4"));
    assert!(
        other
            .expected()
            .answer(200, alone.as_bytes(), &instance)
            .is_err()
    );
}
