//! The challenge format v2: its encoder and strict reader, the format
//! checks of its plan, and the verification of a response by the stored
//! key's algorithm, against Ed25519 keys and pairs made here (the service
//! holds no private key: these are test keys only).

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{
        ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, ML_DSA_87_SIGNING,
        PqdsaKeyPair,
    },
};
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::json;

use super::*;
use crate::hex::lowercase;
use crate::operation::DIGEST_PREFIX;
use crate::persistence::registry::{
    ED25519_ALGORITHM, MLDSA87_SIGNATURE_LENGTH, PAIR_ALGORITHM, PAIR_ENCODING_VERSION,
    PAIR_PUBLIC_KEY_LENGTH, PAIR_SIGNATURE_LENGTH, PAIR_SUITE,
};

/// The expiry of every challenge here.
const EXPIRES: i64 = 1_790_000_300_000_000;

/// RFC 8032 section 7.1, test 1: the public key.
const RFC_PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

/// A valid Ed25519 key, the key fixture's `valid_all_0x11`.
const ALL_0X11: &str = "1111111111111111111111111111111111111111111111111111111111111111";

/// The smallest small-order point, canonically encoded (the identity).
const SMALL_ORDER: &str = "0100000000000000000000000000000000000000000000000000000000000000";

/// The seed of the Ed25519 key that signs here.
const SIGNING_SEED: [u8; 32] = [7; 32];

/// The pinned `C` of op_1, revision 1, with the plan from [`ALL_0X11`] to
/// [`RFC_PUBLIC`]: the eleven plan members in byte-wise order. The
/// workstation's tests (`skyoauth-operator`, `recovery::challenge_v2`) pin
/// the same text.
const PINNED_C: &str = concat!(
    r#"{"actor_id":"deployment_operator","expected_revision":1,"#,
    r#""expires_at":1790000300000000,"id":"op_1","kind":"operator_restoration","#,
    r#""plan":{"admin_id":"adm_new","binding_id":"rb_new","credential_id":"crd_new","#,
    r#""instance_id":"01936f4e-8a2b-7c3d-9e4f-0123456789ab","#,
    r#""new_recovery_key_algorithm":"ed25519","#,
    r#""new_recovery_public_key":"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a","#,
    r#""public_identity":"spki-sha256:new","recovery_key_algorithm":"ed25519","#,
    r#""recovery_key_epoch":1,"#,
    r#""recovery_public_key":"1111111111111111111111111111111111111111111111111111111111111111","#,
    r#""trust_anchor_ref":"deployment/operator-ca"},"tenant_id":null}"#,
);

fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn ed25519(hex: &str) -> RecoveryKey {
    RecoveryKey::from_bytes(RecoveryKeyAlgorithm::Ed25519, &unhex(hex)).unwrap()
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&SIGNING_SEED)
}

fn signer_key() -> RecoveryKey {
    RecoveryKey::Ed25519(signing_key().verifying_key().to_bytes())
}

/// A key pair made with the provider, and its key.
struct TestPair {
    mldsa: PqdsaKeyPair,
    p384: EcdsaKeyPair,
    key: PairPublicKey,
}

impl TestPair {
    fn generate() -> Self {
        let mldsa = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        let p384 = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
        // Section 2: version, suite, length 2592, ML-DSA-87, length 97,
        // the uncompressed P-384 point.
        let encoding = [
            &[PAIR_ENCODING_VERSION, PAIR_SUITE, 0x0a, 0x20][..],
            mldsa.public_key().as_ref(),
            &[0x00, 0x61],
            p384.public_key().as_ref(),
        ]
        .concat();
        let key = PairPublicKey::from_bytes(&encoding).unwrap();
        Self { mldsa, p384, key }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let mut mldsa = vec![0_u8; MLDSA87_SIGNATURE_LENGTH];
        assert_eq!(
            self.mldsa.sign(message, &mut mldsa).unwrap(),
            MLDSA87_SIGNATURE_LENGTH
        );
        let p384 = self.p384.sign(&SystemRandom::new(), message).unwrap();
        // Section 3: version, suite, length 4627, ML-DSA-87, length 96,
        // the fixed `r || s`.
        let signature = [
            &[PAIR_ENCODING_VERSION, PAIR_SUITE, 0x12, 0x13][..],
            &mldsa,
            &[0x00, 0x60],
            p384.as_ref(),
        ]
        .concat();
        assert_eq!(signature.len(), PAIR_SIGNATURE_LENGTH);
        signature
    }

    fn recovery_key(&self) -> RecoveryKey {
        RecoveryKey::Pair(self.key.clone())
    }
}

/// The plan of op_1 from `recovery` to `new`, as JSON.
fn plan(recovery: &RecoveryKey, new: &RecoveryKey) -> JsonObject {
    let Value::Object(plan) = json!({
        "admin_id": "adm_new",
        "binding_id": "rb_new",
        "credential_id": "crd_new",
        "instance_id": "01936f4e-8a2b-7c3d-9e4f-0123456789ab",
        "new_recovery_key_algorithm": new.algorithm().name(),
        "new_recovery_public_key": lowercase(new.encoding()),
        "public_identity": "spki-sha256:new",
        "recovery_key_algorithm": recovery.algorithm().name(),
        "recovery_key_epoch": 1,
        "recovery_public_key": lowercase(recovery.encoding()),
        "trust_anchor_ref": "deployment/operator-ca",
    }) else {
        unreachable!()
    };
    plan
}

fn pinned_plan() -> JsonObject {
    plan(&ed25519(ALL_0X11), &ed25519(RFC_PUBLIC))
}

/// The challenge of op_1 with `plan`.
fn encoded(plan: &JsonObject) -> RecoveryChallengeV2 {
    encode_challenge_v2("op_1", 1, EXPIRES, plan).unwrap()
}

/// `M` of the format v2 with `c` as `C`.
fn v2(c: &str) -> Vec<u8> {
    [CHALLENGE_PREFIX_V2, c.as_bytes()].concat()
}

/// The error of `C` text `c` under the v2 prefix.
fn refused(c: &str) -> ChallengeV2Error {
    parse_challenge_v2(&v2(c)).unwrap_err()
}

/// `text` with `from` replaced by `to`, which must occur in it.
fn edited(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from} is not in the text");
    text.replacen(from, to, 1)
}

/// `plan` with the member `name` set to `value`, or removed for `None`.
fn with(plan: &JsonObject, name: &str, value: Option<Value>) -> JsonObject {
    let mut plan = plan.clone();
    match value {
        Some(value) => plan.insert(name.to_owned(), value),
        None => plan.remove(name),
    };
    plan
}

/// The error of [`parse_plan_v2`] and [`encode_challenge_v2`] for `plan`,
/// which must be the same.
fn plan_refused(plan: &JsonObject) -> ChallengeV2Error {
    let error = parse_plan_v2(plan).unwrap_err();
    assert_eq!(
        encode_challenge_v2("op_1", 1, EXPIRES, plan).unwrap_err(),
        error
    );
    error
}

#[test]
fn a_recovery_key_debug_prints_no_byte_of_the_key() {
    let key = signer_key();
    assert_eq!(format!("{key:?}"), "Ed25519(..)");
    assert_eq!(format!("{key:#?}"), "Ed25519(..)");
}

#[test]
fn the_message_is_pinned() {
    let challenge = encoded(&pinned_plan());
    assert_eq!(challenge.message(), v2(PINNED_C));
    assert_eq!(challenge.operation_id(), "op_1");
    assert_eq!(challenge.expected_revision(), 1);
    assert_eq!(challenge.expires_at_us(), EXPIRES);
    // The request digest keeps its own prefix, over the same `C`.
    let digest: [u8; 32] = Sha256::digest([DIGEST_PREFIX, PINNED_C.as_bytes()].concat()).into();
    assert_eq!(challenge.request_digest(), &digest);
    let hash: [u8; 32] = Sha256::digest(v2(PINNED_C)).into();
    assert_eq!(challenge.challenge_hash(), &hash);
    let plan = challenge.plan();
    assert_eq!(plan.recovery_public_key, ed25519(ALL_0X11));
    assert_eq!(plan.new_recovery_public_key, ed25519(RFC_PUBLIC));
    assert_eq!(plan.recovery_key_epoch, 1);
    assert_eq!(
        (
            plan.instance_id.as_str(),
            plan.admin_id.as_str(),
            plan.credential_id.as_str(),
            plan.binding_id.as_str(),
            plan.public_identity.as_str(),
            plan.trust_anchor_ref.as_str(),
        ),
        (
            "01936f4e-8a2b-7c3d-9e4f-0123456789ab",
            "adm_new",
            "crd_new",
            "rb_new",
            "spki-sha256:new",
            "deployment/operator-ca",
        )
    );
    // The reader reads back exactly what the encoder wrote.
    assert_eq!(parse_challenge_v2(&v2(PINNED_C)).unwrap(), challenge);
    assert_eq!(CHALLENGE_PREFIX_V2, b"skyoauth.recovery_challenge.v2\n");
    assert_eq!(
        (
            PLAN_RECOVERY_KEY_ALGORITHM,
            PLAN_RECOVERY_PUBLIC_KEY,
            PLAN_NEW_RECOVERY_KEY_ALGORITHM,
        ),
        (
            "recovery_key_algorithm",
            "recovery_public_key",
            "new_recovery_key_algorithm",
        )
    );
}

#[test]
fn every_pair_of_algorithms_is_written_and_read_back() {
    let (first, second) = (TestPair::generate(), TestPair::generate());
    let cases = [
        (ed25519(ALL_0X11), ed25519(RFC_PUBLIC)),
        (ed25519(ALL_0X11), first.recovery_key()),
        (first.recovery_key(), second.recovery_key()),
        (first.recovery_key(), ed25519(RFC_PUBLIC)),
    ];
    for (recovery, new) in cases {
        let plan = plan(&recovery, &new);
        let challenge = encoded(&plan);
        let text = std::str::from_utf8(challenge.message()).unwrap();
        for key in [&recovery, &new] {
            let digits = match key {
                RecoveryKey::Ed25519(_) => 64,
                RecoveryKey::Pair(_) => 2 * PAIR_PUBLIC_KEY_LENGTH,
            };
            assert_eq!(digits, lowercase(key.encoding()).len());
            assert!(text.contains(&format!(":\"{}\"", lowercase(key.encoding()))));
        }
        assert!(challenge.message().len() <= MAX_CHALLENGE_V2_BYTES);
        let read = parse_challenge_v2(challenge.message()).unwrap();
        assert_eq!(read, challenge);
        assert_eq!(read.plan().recovery_public_key, recovery);
        assert_eq!(read.plan().new_recovery_public_key, new);
        assert_eq!(parse_plan_v2(&plan).unwrap(), *read.plan());
    }
    // Two pair members: 5390 digits each, well under 64 KiB.
    assert_eq!(2 * PAIR_PUBLIC_KEY_LENGTH, 5390);
}

#[test]
fn a_challenge_of_the_format_v1_is_refused() {
    let v1 = [
        b"skyoauth.recovery_challenge.v1\n".as_slice(),
        PINNED_C.as_bytes(),
    ]
    .concat();
    assert_eq!(
        parse_challenge_v2(&v1).unwrap_err(),
        ChallengeV2Error::Prefix
    );
    // The prefix's newline is part of it.
    let no_newline = [
        b"skyoauth.recovery_challenge.v2".as_slice(),
        PINNED_C.as_bytes(),
    ]
    .concat();
    assert_eq!(
        parse_challenge_v2(&no_newline).unwrap_err(),
        ChallengeV2Error::Prefix
    );
    assert_eq!(
        parse_challenge_v2(PINNED_C.as_bytes()).unwrap_err(),
        ChallengeV2Error::Prefix
    );
}

#[test]
fn the_challenge_is_read_strictly() {
    use ChallengeV2Error::*;
    let cases: Vec<(String, ChallengeV2Error)> = vec![
        // Not the canonical text.
        (format!(" {PINNED_C}"), NotCanonical),
        (format!("{PINNED_C}\n"), NotCanonical),
        (
            edited(PINNED_C, r#""id":"op_1""#, r#""id" : "op_1""#),
            NotCanonical,
        ),
        (
            edited(PINNED_C, r#""id":"op_1""#, r#""id":"op_\u0031""#),
            NotCanonical,
        ),
        (
            edited(PINNED_C, r#""op_1""#, r#""op_1","id":"op_1""#),
            NotCanonical,
        ),
        (
            edited(
                PINNED_C,
                r#""expected_revision":1,"expires_at":1790000300000000,"#,
                r#""expires_at":1790000300000000,"expected_revision":1,"#,
            ),
            NotCanonical,
        ),
        // Not one JSON value.
        (format!("{PINNED_C}{{}}"), Syntax),
        (
            edited(
                PINNED_C,
                r#""expected_revision":1"#,
                r#""expected_revision":01"#,
            ),
            Syntax,
        ),
        (edited(PINNED_C, r#""op_1""#, r#""op_1"#), Syntax),
        (String::new(), Syntax),
        // A number that is not an `i64`.
        (
            edited(
                PINNED_C,
                r#""expected_revision":1"#,
                r#""expected_revision":1.0"#,
            ),
            Number,
        ),
        (
            edited(
                PINNED_C,
                r#""expected_revision":1"#,
                r#""expected_revision":1e0"#,
            ),
            Number,
        ),
        (
            edited(
                PINNED_C,
                r#""expected_revision":1"#,
                r#""expected_revision":-0"#,
            ),
            Number,
        ),
        (
            edited(
                PINNED_C,
                r#""expected_revision":1"#,
                r#""expected_revision":9223372036854775808"#,
            ),
            Number,
        ),
        (
            edited(
                PINNED_C,
                r#""recovery_key_epoch":1"#,
                r#""recovery_key_epoch":2.5"#,
            ),
            Number,
        ),
        // Of the wrong type.
        ("[]".to_owned(), WrongType),
        ("\"op_1\"".to_owned(), WrongType),
        (edited(PINNED_C, r#""id":"op_1""#, r#""id":1"#), WrongType),
        (
            edited(
                PINNED_C,
                r#""expected_revision":1"#,
                r#""expected_revision":"1""#,
            ),
            WrongType,
        ),
        (
            edited(
                PINNED_C,
                r#""expires_at":1790000300000000"#,
                r#""expires_at":true"#,
            ),
            WrongType,
        ),
        (
            edited(
                PINNED_C,
                r#""actor_id":"deployment_operator""#,
                r#""actor_id":null"#,
            ),
            WrongType,
        ),
        (
            edited(
                PINNED_C,
                r#""recovery_key_epoch":1"#,
                r#""recovery_key_epoch":"1""#,
            ),
            WrongType,
        ),
        (
            edited(
                PINNED_C,
                r#""admin_id":"adm_new""#,
                r#""admin_id":["adm_new"]"#,
            ),
            WrongType,
        ),
        // Members.
        (
            edited(PINNED_C, r#""tenant_id":null"#, r#""tenant_id":null,"x":1"#),
            UnknownMember,
        ),
        (
            edited(PINNED_C, r#""actor_id""#, r#""Actor_id""#),
            UnknownMember,
        ),
        (edited(PINNED_C, r#","id":"op_1""#, ""), MissingMember),
        (edited(PINNED_C, r#","tenant_id":null"#, ""), MissingMember),
        // Fixed values.
        (
            edited(
                PINNED_C,
                r#""actor_id":"deployment_operator""#,
                r#""actor_id":"adm_new""#,
            ),
            FixedValue,
        ),
        (
            edited(
                PINNED_C,
                r#""kind":"operator_restoration""#,
                r#""kind":"cancel""#,
            ),
            FixedValue,
        ),
        (
            edited(PINNED_C, r#""tenant_id":null"#, r#""tenant_id":"tn_1""#),
            FixedValue,
        ),
    ];
    for (c, error) in cases {
        assert_eq!(refused(&c), error, "{c}");
    }

    // The plan is not an object.
    let plan_start = PINNED_C.find(r#""plan":"#).unwrap() + r#""plan":"#.len();
    let plan_end = PINNED_C.find(r#","tenant_id""#).unwrap();
    let no_plan = format!(
        "{}\"plan\"{}",
        &PINNED_C[..plan_start],
        &PINNED_C[plan_end..]
    );
    assert_eq!(refused(&no_plan), WrongType);

    // Not UTF-8, too large.
    let mut not_utf8 = v2(PINNED_C);
    let at = not_utf8.len() - 20;
    not_utf8[at] = 0xff;
    assert_eq!(parse_challenge_v2(&not_utf8).unwrap_err(), NotUtf8);
    let mut large = v2(PINNED_C);
    large.resize(MAX_CHALLENGE_V2_BYTES + 1, b' ');
    assert_eq!(parse_challenge_v2(&large).unwrap_err(), TooLarge);
    // At the bound, it is read (and refused only as not canonical).
    large.truncate(MAX_CHALLENGE_V2_BYTES);
    assert_eq!(parse_challenge_v2(&large).unwrap_err(), NotCanonical);
}

#[test]
fn the_plans_members_are_checked_in_byte_wise_order() {
    use ChallengeV2Error::*;
    let good = pinned_plan();
    // One defect at a time.
    let cases: Vec<(JsonObject, ChallengeV2Error)> = vec![
        (with(&good, "x", Some(json!("x"))), UnknownMember),
        (
            with(&good, PLAN_RECOVERY_KEY_ALGORITHM, None),
            MissingMember,
        ),
        (with(&good, PLAN_RECOVERY_PUBLIC_KEY, None), MissingMember),
        (
            with(&good, PLAN_NEW_RECOVERY_KEY_ALGORITHM, None),
            MissingMember,
        ),
        (with(&good, PLAN_ADMIN_ID, Some(json!(1))), WrongType),
        (
            with(&good, PLAN_RECOVERY_KEY_ALGORITHM, Some(json!(null))),
            WrongType,
        ),
        (
            with(&good, PLAN_RECOVERY_PUBLIC_KEY, Some(json!(1))),
            WrongType,
        ),
        (
            with(&good, PLAN_RECOVERY_KEY_EPOCH, Some(json!(1.5))),
            Number,
        ),
        (
            with(&good, PLAN_RECOVERY_KEY_EPOCH, Some(json!(u64::MAX))),
            Number,
        ),
        (
            with(&good, PLAN_RECOVERY_KEY_ALGORITHM, Some(json!("Ed25519"))),
            Algorithm,
        ),
        (
            with(&good, PLAN_NEW_RECOVERY_KEY_ALGORITHM, Some(json!("p256"))),
            Algorithm,
        ),
        (
            with(&good, PLAN_RECOVERY_KEY_ALGORITHM, Some(json!(""))),
            Algorithm,
        ),
        (
            with(&good, PLAN_PUBLIC_IDENTITY, Some(json!(""))),
            TextBounds,
        ),
        (
            with(&good, PLAN_TRUST_ANCHOR_REF, Some(json!("a".repeat(2049)))),
            TextBounds,
        ),
        (
            with(
                &good,
                PLAN_RECOVERY_PUBLIC_KEY,
                Some(json!(RFC_PUBLIC.to_uppercase())),
            ),
            RecoveryKey,
        ),
        (
            with(&good, PLAN_RECOVERY_PUBLIC_KEY, Some(json!(SMALL_ORDER))),
            RecoveryKey,
        ),
        (
            with(&good, PLAN_RECOVERY_PUBLIC_KEY, Some(json!(&ALL_0X11[1..]))),
            RecoveryKey,
        ),
        (
            with(&good, PLAN_RECOVERY_PUBLIC_KEY, Some(json!(""))),
            RecoveryKey,
        ),
        // A key of the other algorithm's length.
        (
            with(
                &good,
                PLAN_RECOVERY_KEY_ALGORITHM,
                Some(json!(PAIR_ALGORITHM)),
            ),
            RecoveryKey,
        ),
        (
            with(
                &good,
                PLAN_NEW_RECOVERY_KEY_ALGORITHM,
                Some(json!(PAIR_ALGORITHM)),
            ),
            NewRecoveryKey,
        ),
        (
            with(
                &good,
                PLAN_NEW_RECOVERY_PUBLIC_KEY,
                Some(json!(SMALL_ORDER)),
            ),
            NewRecoveryKey,
        ),
        (
            with(
                &good,
                PLAN_NEW_RECOVERY_PUBLIC_KEY,
                Some(json!(format!("{RFC_PUBLIC}00"))),
            ),
            NewRecoveryKey,
        ),
    ];
    for (plan, error) in cases {
        assert_eq!(plan_refused(&plan), error, "{plan:?}");
    }

    // The bounds are inclusive.
    let longest = with(&good, PLAN_PUBLIC_IDENTITY, Some(json!("a".repeat(2048))));
    assert!(parse_plan_v2(&longest).is_ok());

    // Several defects: the first member in byte-wise order wins, an
    // unknown member before all.
    let mut plan = good.clone();
    let defects = [
        (PLAN_TRUST_ANCHOR_REF, json!(""), TextBounds),
        (PLAN_RECOVERY_PUBLIC_KEY, json!(SMALL_ORDER), RecoveryKey),
        (PLAN_RECOVERY_KEY_EPOCH, json!("1"), WrongType),
        (PLAN_RECOVERY_KEY_ALGORITHM, json!("rsa"), Algorithm),
        (PLAN_PUBLIC_IDENTITY, json!(""), TextBounds),
        (
            PLAN_NEW_RECOVERY_PUBLIC_KEY,
            json!(SMALL_ORDER),
            NewRecoveryKey,
        ),
        (PLAN_NEW_RECOVERY_KEY_ALGORITHM, json!("rsa"), Algorithm),
        (PLAN_INSTANCE_ID, json!(1), WrongType),
        (PLAN_CREDENTIAL_ID, json!(1), WrongType),
        (PLAN_BINDING_ID, json!(1), WrongType),
        (PLAN_ADMIN_ID, json!(1), WrongType),
    ];
    for (name, value, error) in defects {
        plan = with(&plan, name, Some(value));
        assert_eq!(plan_refused(&plan), error, "{name}");
    }
    plan.insert("x".to_owned(), json!(1));
    assert_eq!(plan_refused(&plan), UnknownMember);
    plan.remove("x");
    plan.remove(PLAN_ADMIN_ID);
    assert_eq!(plan_refused(&plan), MissingMember);

    // A key is read by its own algorithm member: a pair's encoding is a
    // pair, not an Ed25519 key, and the other way round.
    let pair = TestPair::generate();
    let digits = json!(lowercase(pair.key.as_bytes()));
    let as_ed25519 = with(&good, PLAN_RECOVERY_PUBLIC_KEY, Some(digits.clone()));
    assert_eq!(plan_refused(&as_ed25519), RecoveryKey);
    let as_pair = with(
        &with(
            &as_ed25519,
            PLAN_RECOVERY_KEY_ALGORITHM,
            Some(json!(PAIR_ALGORITHM)),
        ),
        PLAN_NEW_RECOVERY_PUBLIC_KEY,
        Some(digits),
    );
    assert_eq!(plan_refused(&as_pair), NewRecoveryKey);
    let uppercase = with(
        &with(
            &good,
            PLAN_RECOVERY_KEY_ALGORITHM,
            Some(json!(PAIR_ALGORITHM)),
        ),
        PLAN_RECOVERY_PUBLIC_KEY,
        Some(json!(lowercase(pair.key.as_bytes()).to_uppercase())),
    );
    assert_eq!(plan_refused(&uppercase), RecoveryKey);
}

#[test]
fn an_ed25519_response_verifies_with_the_stored_key_only() {
    let signer = signing_key();
    let stored = signer_key();
    let challenge = encoded(&plan(&stored, &ed25519(RFC_PUBLIC)));
    let signature = signer.sign(challenge.message()).to_bytes();
    let verify = |algorithm, key: &[u8], signature: &[u8]| {
        verify_recovery_response_v2(algorithm, key, &challenge, signature)
    };
    let ed = RecoveryKeyAlgorithm::Ed25519;
    assert_eq!(verify(ed, stored.encoding(), &signature), Ok(()));

    // The stored key is checked first, then bound to the plan's.
    assert_eq!(
        verify(ed, &unhex(SMALL_ORDER), &signature),
        Err(NotRestorableReason::WeakKey)
    );
    assert_eq!(
        verify(ed, &stored.encoding()[1..], &signature),
        Err(NotRestorableReason::WeakKey)
    );
    assert_eq!(
        verify(
            RecoveryKeyAlgorithm::MlDsa87P384,
            stored.encoding(),
            &signature
        ),
        Err(NotRestorableReason::WeakKey)
    );
    assert_eq!(
        verify(ed, &unhex(ALL_0X11), &signature),
        Err(NotRestorableReason::NotBound)
    );

    // The signature.
    let mut tampered = signature;
    tampered[0] ^= 1;
    assert_eq!(
        verify(ed, stored.encoding(), &tampered),
        Err(NotRestorableReason::BadSignature)
    );
    assert_eq!(
        verify(ed, stored.encoding(), &signature[..63]),
        Err(NotRestorableReason::BadSignature)
    );
    assert_eq!(
        verify(ed, stored.encoding(), &[]),
        Err(NotRestorableReason::BadSignature)
    );
    // A signature over `C`, or over the same `C` under the v1 prefix, is
    // not one over `M`.
    let c = &challenge.message()[CHALLENGE_PREFIX_V2.len()..];
    let over_c = signer.sign(c).to_bytes();
    let over_v1 = signer
        .sign(&[b"skyoauth.recovery_challenge.v1\n".as_slice(), c].concat())
        .to_bytes();
    for other in [over_c, over_v1] {
        assert_eq!(
            verify(ed, stored.encoding(), &other),
            Err(NotRestorableReason::BadSignature)
        );
    }
    // A signature of another challenge.
    let other = encoded(&plan(&stored, &ed25519(ALL_0X11)));
    let over_other = signer.sign(other.message()).to_bytes();
    assert_eq!(
        verify(ed, stored.encoding(), &over_other),
        Err(NotRestorableReason::BadSignature)
    );
}

#[test]
fn a_pair_response_verifies_with_both_halves_of_the_stored_pair() {
    let (pair, other_pair) = (TestPair::generate(), TestPair::generate());
    let challenge = encoded(&plan(&pair.recovery_key(), &other_pair.recovery_key()));
    let signature = pair.sign(challenge.message());
    let mldsa87 = RecoveryKeyAlgorithm::MlDsa87P384;
    let stored = pair.key.as_bytes();
    let verify = |algorithm, key: &[u8], signature: &[u8]| {
        verify_recovery_response_v2(algorithm, key, &challenge, signature)
    };
    assert_eq!(verify(mldsa87, stored, &signature), Ok(()));

    assert_eq!(
        verify(RecoveryKeyAlgorithm::Ed25519, stored, &signature),
        Err(NotRestorableReason::WeakKey)
    );
    assert_eq!(
        verify(mldsa87, &stored[..PAIR_PUBLIC_KEY_LENGTH - 1], &signature),
        Err(NotRestorableReason::WeakKey)
    );
    assert_eq!(
        verify(mldsa87, other_pair.key.as_bytes(), &signature),
        Err(NotRestorableReason::NotBound)
    );

    // Each half is verified: a tampered ML-DSA-87 or P-384 half, a
    // signature of another pair, a truncated one.
    for at in [10, PAIR_SIGNATURE_LENGTH - 10] {
        let mut tampered = signature.clone();
        tampered[at] ^= 1;
        assert_eq!(
            verify(mldsa87, stored, &tampered),
            Err(NotRestorableReason::BadSignature),
            "{at}"
        );
    }
    let by_other = other_pair.sign(challenge.message());
    assert_eq!(
        verify(mldsa87, stored, &by_other),
        Err(NotRestorableReason::BadSignature)
    );
    assert_eq!(
        verify(mldsa87, stored, &signature[..PAIR_SIGNATURE_LENGTH - 1]),
        Err(NotRestorableReason::BadSignature)
    );
    // An Ed25519 signature is not a pair's.
    let ed = signing_key().sign(challenge.message()).to_bytes();
    assert_eq!(
        verify(mldsa87, stored, &ed),
        Err(NotRestorableReason::BadSignature)
    );
    // An Ed25519 signer cannot answer a challenge naming a pair.
    assert_eq!(
        verify_recovery_response_v2(
            RecoveryKeyAlgorithm::Ed25519,
            signer_key().encoding(),
            &challenge,
            &ed
        ),
        Err(NotRestorableReason::NotBound)
    );
}

#[test]
fn a_key_is_read_by_its_algorithm_and_named_by_its_identity() {
    let pair = TestPair::generate();
    for key in [ed25519(ALL_0X11), pair.recovery_key()] {
        let algorithm = key.algorithm();
        assert_eq!(
            RecoveryKey::from_bytes(algorithm, key.encoding()),
            Some(key.clone())
        );
        assert_eq!(
            key.identity(),
            recovery_key_identity(algorithm, key.encoding())
        );
    }
    assert_eq!(ed25519(ALL_0X11).algorithm().name(), ED25519_ALGORITHM);
    assert_eq!(pair.recovery_key().algorithm().name(), PAIR_ALGORITHM);
    assert_eq!(pair.recovery_key().identity(), pair.key.identity());
    assert_eq!(
        RecoveryKey::from_bytes(RecoveryKeyAlgorithm::Ed25519, pair.key.as_bytes()),
        None
    );
    assert_eq!(
        RecoveryKey::from_bytes(RecoveryKeyAlgorithm::MlDsa87P384, &unhex(ALL_0X11)),
        None
    );
    assert_eq!(
        RecoveryKey::from_bytes(RecoveryKeyAlgorithm::Ed25519, &unhex(SMALL_ORDER)),
        None
    );
}

#[test]
fn the_errors_carry_no_detail() {
    use ChallengeV2Error::*;
    for error in [
        TooLarge,
        Prefix,
        NotUtf8,
        Syntax,
        Number,
        WrongType,
        UnknownMember,
        MissingMember,
        FixedValue,
        Algorithm,
        TextBounds,
        RecoveryKey,
        NewRecoveryKey,
        NotCanonical,
    ] {
        let shown = format!("{error} {error:?} {error:#?}");
        for value in ["op_1", "adm_new", "1111", "d75a", "deployment/", "spki"] {
            assert!(!shown.contains(value), "{shown}");
        }
        assert!(!error.to_string().is_empty());
    }
}
