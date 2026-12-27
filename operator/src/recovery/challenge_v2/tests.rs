//! The challenge format v2: its writer and strict reader, the checks
//! against the operator's expectations, and Ed25519 signing and
//! verification over its `M` (and the pair's verification), beside the
//! format v1, whose `M` each format's reader refuses for the other.

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{
        ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, ML_DSA_87_SIGNING,
        PqdsaKeyPair,
    },
};
use ed25519_dalek::{Signer as _, SigningKey};

use super::*;
use crate::recovery::{
    CHALLENGE_PREFIX_V1 as CHALLENGE_PREFIX, Expectations, KeyError, PairKeyError, PairSigner,
    RecoverySigner as _, RestorationPlan, SignError, SoftwareSigner, VerifyError,
    challenge_message, challenge_message_v2, check_challenge, pair::encode_signature,
    parse_challenge, sign_challenge, sign_challenge_v2, verify_response, verify_response_v2,
};

/// The expiry of every challenge here, and the operator's time.
const EXPIRES: i64 = 1_790_000_300_000_000;
const NOW: i64 = 1_790_000_000_000_000;

/// RFC 8032 section 7.1, test 1: the public key.
const RFC_PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

/// A valid Ed25519 key, the key fixture's `valid_all_0x11`.
const ALL_0X11: &str = "1111111111111111111111111111111111111111111111111111111111111111";

/// The smallest small-order point, canonically encoded (the identity).
const SMALL_ORDER: &str = "0100000000000000000000000000000000000000000000000000000000000000";

/// The seed of the Ed25519 key that signs here.
const SIGNING_SEED: [u8; 32] = [7; 32];

/// The pinned `C` of [`pinned_plan`] (op_1, revision 1): the eleven plan
/// members in byte-wise order, the three new ones among them.
const PINNED_C: &str = r#"{"actor_id":"deployment_operator","expected_revision":1,"expires_at":1790000300000000,"id":"op_1","kind":"operator_restoration","plan":{"admin_id":"adm_new","binding_id":"rb_new","credential_id":"crd_new","instance_id":"01936f4e-8a2b-7c3d-9e4f-0123456789ab","new_recovery_key_algorithm":"ed25519","new_recovery_public_key":"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a","public_identity":"spki-sha256:new","recovery_key_algorithm":"ed25519","recovery_key_epoch":1,"recovery_public_key":"1111111111111111111111111111111111111111111111111111111111111111","trust_anchor_ref":"deployment/operator-ca"},"tenant_id":null}"#;

fn ed25519(hex: &str) -> RecoveryKey {
    RecoveryKey::Ed25519(RecoveryPublicKey::from_hex(hex).unwrap())
}

fn signing_key() -> RecoveryKey {
    let mut seed = SIGNING_SEED;
    RecoveryKey::Ed25519(SoftwareSigner::from_seed(&mut seed).unwrap().public_key())
}

fn software_signer() -> SoftwareSigner {
    let mut seed = SIGNING_SEED;
    SoftwareSigner::from_seed(&mut seed).unwrap()
}

/// A key pair made with the provider, which can sign any bytes (unlike a
/// `PairSigner`, which signs a `SigningRequestV2` only).
struct TestPair {
    mldsa: PqdsaKeyPair,
    p384: EcdsaKeyPair,
    key: PairPublicKey,
}

impl TestPair {
    fn generate() -> Self {
        let mldsa = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        let p384 = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
        let key = PairPublicKey::from_bytes(&super::super::pair::encode_public_key(
            mldsa.public_key().as_ref().try_into().unwrap(),
            p384.public_key().as_ref().try_into().unwrap(),
        ))
        .unwrap();
        Self { mldsa, p384, key }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let mut mldsa = [0_u8; crate::recovery::MLDSA87_SIGNATURE_LENGTH];
        assert_eq!(self.mldsa.sign(message, &mut mldsa).unwrap(), mldsa.len());
        let p384 = self.p384.sign(&SystemRandom::new(), message).unwrap();
        encode_signature(&mldsa, p384.as_ref().try_into().unwrap()).to_vec()
    }
}

/// The fixed pair of the `PairSigner` tests, from its secrets.
fn fixed_pair() -> PairPublicKey {
    let mut seed = *b"skyoauth pair test mldsa87 seed!";
    let mut scalar = *b"skyoauth pair test p384 scalar, 48 bytes long!!!";
    PairSigner::from_seeds(&mut seed, &mut scalar)
        .unwrap()
        .public_key()
        .clone()
}

fn plan(recovery: RecoveryKey, new: RecoveryKey) -> RestorationPlanV2 {
    RestorationPlanV2 {
        instance_id: "01936f4e-8a2b-7c3d-9e4f-0123456789ab".into(),
        recovery_key_epoch: 1,
        admin_id: "adm_new".into(),
        credential_id: "crd_new".into(),
        binding_id: "rb_new".into(),
        public_identity: "spki-sha256:new".into(),
        trust_anchor_ref: "deployment/operator-ca".into(),
        recovery_public_key: recovery,
        new_recovery_public_key: new,
    }
}

fn pinned_plan() -> RestorationPlanV2 {
    plan(ed25519(ALL_0X11), ed25519(RFC_PUBLIC))
}

/// `M` of op_1 with `plan`.
fn message(plan: &RestorationPlanV2) -> Vec<u8> {
    challenge_message_v2("op_1", 1, EXPIRES, plan)
}

/// `M` of the format v2 with `c` as `C`.
fn v2(c: &str) -> Vec<u8> {
    [CHALLENGE_PREFIX_V2, c.as_bytes()].concat()
}

/// The error of `C` text `c` under the v2 prefix.
fn refused(c: &str) -> ChallengeError {
    parse_challenge_v2(&v2(c)).unwrap_err()
}

/// `text` with `from` replaced by `to`, which must occur in it.
fn edited(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from} is not in the text");
    text.replacen(from, to, 1)
}

fn expectations<'a>(new: &'a RecoveryKey) -> ExpectationsV2<'a> {
    ExpectationsV2 {
        instance_id: "01936f4e-8a2b-7c3d-9e4f-0123456789ab",
        now_micros: NOW,
        recovery_key_epoch: Some(1),
        replacement_public_identity: Some("spki-sha256:new"),
        trust_anchor_ref: Some("deployment/operator-ca"),
        new_recovery_public_key: Some(new),
    }
}

#[test]
fn the_message_is_pinned() {
    assert_eq!(CHALLENGE_PREFIX_V2, b"skyoauth.recovery_challenge.v2\n");
    assert_eq!(
        canonical_json_v2("op_1", 1, EXPIRES, &pinned_plan()),
        PINNED_C
    );
    assert_eq!(message(&pinned_plan()), v2(PINNED_C));
    let challenge = parse_challenge_v2(&v2(PINNED_C)).unwrap();
    assert_eq!(challenge.message(), v2(PINNED_C));
    assert_eq!(challenge.operation_id(), "op_1");
    assert_eq!(challenge.expected_revision(), 1);
    assert_eq!(challenge.expires_at_micros(), EXPIRES);
    assert_eq!(*challenge.plan(), pinned_plan());
    // The members are the plan's member names, in byte-wise order.
    let mut sorted = PLAN_MEMBERS_V2;
    sorted.sort_unstable();
    assert_eq!(sorted, PLAN_MEMBERS_V2);
    let mut at = 0;
    for name in PLAN_MEMBERS_V2 {
        let found = PINNED_C[at..].find(&format!("\"{name}\":")).unwrap();
        at += found + 1;
    }
}

#[test]
fn every_pair_of_algorithms_is_written_and_read_back() {
    let pair = fixed_pair();
    for (recovery, new) in [
        (ed25519(ALL_0X11), ed25519(RFC_PUBLIC)),
        (ed25519(ALL_0X11), RecoveryKey::Pair(pair.clone())),
        (RecoveryKey::Pair(pair.clone()), ed25519(RFC_PUBLIC)),
        (
            RecoveryKey::Pair(pair.clone()),
            RecoveryKey::Pair(TestPair::generate().key),
        ),
    ] {
        let plan = plan(recovery.clone(), new.clone());
        let message = message(&plan);
        let text = std::str::from_utf8(&message).unwrap();
        for (algorithm_member, key_member, key) in [
            ("recovery_key_algorithm", "recovery_public_key", &recovery),
            (
                "new_recovery_key_algorithm",
                "new_recovery_public_key",
                &new,
            ),
        ] {
            assert!(text.contains(&format!(
                "\"{algorithm_member}\":\"{}\"",
                key.algorithm().name()
            )));
            assert!(text.contains(&format!("\"{key_member}\":\"{}\"", key.to_hex())));
        }
        let challenge = parse_challenge_v2(&message).unwrap();
        assert_eq!(*challenge.plan(), plan);
        assert_eq!(challenge.message(), message);
    }
    let key = RecoveryKey::Pair(pair.clone());
    assert_eq!(key.algorithm(), RecoveryKeyAlgorithm::MlDsa87P384);
    assert_eq!(key.to_hex().len(), 5390);
    assert!(key.to_hex().starts_with("0101"));
    assert_eq!(key.identity(), pair.identity());
    let key = ed25519(RFC_PUBLIC);
    assert_eq!(key.algorithm(), RecoveryKeyAlgorithm::Ed25519);
    assert_eq!(key.to_hex(), RFC_PUBLIC);
    assert_eq!(
        key.identity(),
        RecoveryPublicKey::from_hex(RFC_PUBLIC).unwrap().identity()
    );
    // Keys of two algorithms are never equal.
    assert_ne!(ed25519(RFC_PUBLIC), RecoveryKey::Pair(pair));
}

#[test]
fn each_format_refuses_the_others_message() {
    let v1_plan = RestorationPlan {
        instance_id: "01936f4e-8a2b-7c3d-9e4f-0123456789ab".into(),
        recovery_key_epoch: 1,
        admin_id: "adm_new".into(),
        credential_id: "crd_new".into(),
        binding_id: "rb_new".into(),
        public_identity: "spki-sha256:new".into(),
        trust_anchor_ref: "deployment/operator-ca".into(),
        new_recovery_public_key: RecoveryPublicKey::from_hex(RFC_PUBLIC).unwrap(),
    };
    let v1 = challenge_message("op_1", 1, EXPIRES, &v1_plan);
    assert!(parse_challenge(&v1).is_ok());
    assert_eq!(parse_challenge_v2(&v1), Err(ChallengeError::Prefix));
    let v2_message = message(&pinned_plan());
    assert_eq!(parse_challenge(&v2_message), Err(ChallengeError::Prefix));
    // Under the other's prefix, each `C` lacks or has extra plan members.
    let v1_c = &v1[CHALLENGE_PREFIX.len()..];
    assert_eq!(
        parse_challenge_v2(&[CHALLENGE_PREFIX_V2, v1_c].concat()),
        Err(ChallengeError::MissingMember)
    );
    let v2_c = &v2_message[CHALLENGE_PREFIX_V2.len()..];
    assert_eq!(
        parse_challenge(&[CHALLENGE_PREFIX, v2_c].concat()),
        Err(ChallengeError::UnknownMember)
    );
}

#[test]
fn the_plan_is_read_strictly() {
    let pair = fixed_pair().to_hex();
    let mut version = pair.clone();
    version.replace_range(..2, "02");
    let quoted = |text: &str| format!("\"{text}\"");
    let recovery_algorithm = "\"recovery_key_algorithm\":\"ed25519\"";
    let new_algorithm = "\"new_recovery_key_algorithm\":\"ed25519\"";
    for (from, to, expected) in [
        (
            recovery_algorithm.to_owned(),
            "\"recovery_key_algorithm\":\"ed448\"".to_owned(),
            ChallengeError::Algorithm,
        ),
        (
            new_algorithm.to_owned(),
            "\"new_recovery_key_algorithm\":\"Ed25519\"".to_owned(),
            ChallengeError::Algorithm,
        ),
        (
            recovery_algorithm.to_owned(),
            "\"recovery_key_algorithm\":\"\"".to_owned(),
            ChallengeError::Algorithm,
        ),
        (
            recovery_algorithm.to_owned(),
            "\"recovery_key_algorithm\":1".to_owned(),
            ChallengeError::WrongType,
        ),
        // The algorithm and the key disagree.
        (
            recovery_algorithm.to_owned(),
            "\"recovery_key_algorithm\":\"mldsa87+p384\"".to_owned(),
            ChallengeError::RecoveryKeyPair(PairKeyError::NotHex),
        ),
        (
            new_algorithm.to_owned(),
            "\"new_recovery_key_algorithm\":\"mldsa87+p384\"".to_owned(),
            ChallengeError::NewRecoveryKeyPair(PairKeyError::NotHex),
        ),
        (
            quoted(ALL_0X11),
            quoted(&pair),
            ChallengeError::RecoveryKey(KeyError::NotHex),
        ),
        (
            quoted(RFC_PUBLIC),
            quoted(&pair),
            ChallengeError::NewRecoveryKey(KeyError::NotHex),
        ),
        // Keys their algorithm refuses.
        (
            quoted(ALL_0X11),
            quoted(SMALL_ORDER),
            ChallengeError::RecoveryKey(KeyError::SmallOrder),
        ),
        (
            quoted(RFC_PUBLIC),
            quoted(SMALL_ORDER),
            ChallengeError::NewRecoveryKey(KeyError::SmallOrder),
        ),
        (
            quoted(ALL_0X11),
            quoted(&ALL_0X11.to_uppercase().replace('1', "A")),
            ChallengeError::RecoveryKey(KeyError::NotHex),
        ),
        (quoted(ALL_0X11), "1".to_owned(), ChallengeError::WrongType),
        // Members missing, unknown, out of order or not canonical.
        (
            format!(",\"recovery_public_key\":{}", quoted(ALL_0X11)),
            String::new(),
            ChallengeError::MissingMember,
        ),
        (
            new_algorithm.to_owned(),
            String::new(),
            ChallengeError::Syntax,
        ),
        (
            format!("{new_algorithm},"),
            String::new(),
            ChallengeError::MissingMember,
        ),
        (
            "\"deployment/operator-ca\"}".to_owned(),
            "\"deployment/operator-ca\",\"zz\":null}".to_owned(),
            ChallengeError::UnknownMember,
        ),
        (
            "\"recovery_key_algorithm\":\"ed25519\",\"recovery_key_epoch\":1".to_owned(),
            "\"recovery_key_epoch\":1,\"recovery_key_algorithm\":\"ed25519\"".to_owned(),
            ChallengeError::UnsortedMembers,
        ),
        (
            recovery_algorithm.to_owned(),
            "\"recovery_key_algorithm\": \"ed25519\"".to_owned(),
            ChallengeError::NotCanonical,
        ),
        (
            recovery_algorithm.to_owned(),
            "\"recovery_key_algorithm\":\"ed2551\\u0039\"".to_owned(),
            ChallengeError::NotCanonical,
        ),
        (
            "\"kind\":\"operator_restoration\"".to_owned(),
            "\"kind\":\"operator_restoration_v2\"".to_owned(),
            ChallengeError::FixedValue,
        ),
    ] {
        assert_eq!(refused(&edited(PINNED_C, &from, &to)), expected, "{to}");
    }
    // A pair key whose version byte is not 0x01.
    let pair_plan = plan(RecoveryKey::Pair(fixed_pair()), ed25519(RFC_PUBLIC));
    let pair_c = canonical_json_v2("op_1", 1, EXPIRES, &pair_plan);
    assert_eq!(
        refused(&edited(&pair_c, &quoted(&pair), &quoted(&version))),
        ChallengeError::RecoveryKeyPair(PairKeyError::Version)
    );
    // An Ed25519 algorithm with the pair's key is refused as an Ed25519 key.
    assert_eq!(
        refused(&edited(
            &pair_c,
            "\"recovery_key_algorithm\":\"mldsa87+p384\"",
            recovery_algorithm
        )),
        ChallengeError::RecoveryKey(KeyError::NotHex)
    );
}

#[test]
fn the_plans_members_are_checked_in_byte_wise_order() {
    let empty_identity = edited(PINNED_C, "\"spki-sha256:new\"", "\"\"");
    // `new_recovery_public_key` comes before `public_identity`.
    assert_eq!(
        refused(&edited(&empty_identity, RFC_PUBLIC, SMALL_ORDER)),
        ChallengeError::NewRecoveryKey(KeyError::SmallOrder)
    );
    // `public_identity` comes before `recovery_key_algorithm`.
    assert_eq!(
        refused(&edited(
            &empty_identity,
            "\"recovery_key_algorithm\":\"ed25519\"",
            "\"recovery_key_algorithm\":\"x\""
        )),
        ChallengeError::TextBounds
    );
    // `recovery_public_key` comes before `trust_anchor_ref`.
    let empty_anchor = edited(PINNED_C, "\"deployment/operator-ca\"", "\"\"");
    assert_eq!(refused(&empty_anchor), ChallengeError::TextBounds);
    assert_eq!(
        refused(&edited(&empty_anchor, ALL_0X11, SMALL_ORDER)),
        ChallengeError::RecoveryKey(KeyError::SmallOrder)
    );
    // An unknown member is found before a missing one.
    assert_eq!(
        refused(&edited(PINNED_C, "\"admin_id\":\"adm_new\"", "\"a\":null")),
        ChallengeError::UnknownMember
    );
}

#[test]
fn the_new_key_is_checked_by_algorithm_and_encoding() {
    let pair = RecoveryKey::Pair(fixed_pair());
    let challenge = parse_challenge_v2(&message(&plan(ed25519(ALL_0X11), pair.clone()))).unwrap();
    let verified = check_challenge_v2(&challenge, &expectations(&pair)).unwrap();
    assert!(verified.replacement_confirmed());
    assert_eq!(verified.message(), challenge.message());
    assert_eq!(verified.challenge(), &challenge);
    for other in [
        ed25519(RFC_PUBLIC),
        RecoveryKey::Pair(TestPair::generate().key),
    ] {
        assert_eq!(
            check_challenge_v2(&challenge, &expectations(&other)).unwrap_err(),
            Refusal::OtherNewRecoveryKey
        );
    }
    let unconfirmed = ExpectationsV2 {
        new_recovery_public_key: None,
        ..expectations(&pair)
    };
    assert!(
        !check_challenge_v2(&challenge, &unconfirmed)
            .unwrap()
            .replacement_confirmed()
    );
    for (changed, refusal) in [
        (
            ExpectationsV2 {
                instance_id: "other",
                ..expectations(&pair)
            },
            Refusal::OtherInstance,
        ),
        (
            ExpectationsV2 {
                now_micros: EXPIRES,
                ..expectations(&pair)
            },
            Refusal::Expired,
        ),
        (
            ExpectationsV2 {
                now_micros: EXPIRES - 15 * 60 * 1_000_000 - 1,
                ..expectations(&pair)
            },
            Refusal::ExpiresTooLate,
        ),
        (
            ExpectationsV2 {
                recovery_key_epoch: Some(2),
                ..expectations(&pair)
            },
            Refusal::OtherEpoch,
        ),
        (
            ExpectationsV2 {
                replacement_public_identity: Some("spki-sha256:other"),
                ..expectations(&pair)
            },
            Refusal::OtherReplacementIdentity,
        ),
        (
            ExpectationsV2 {
                trust_anchor_ref: Some("other"),
                ..expectations(&pair)
            },
            Refusal::OtherTrustAnchor,
        ),
    ] {
        assert_eq!(
            check_challenge_v2(&challenge, &changed).unwrap_err(),
            refusal
        );
    }
    assert_eq!(
        check_challenge_v2(
            &challenge,
            &ExpectationsV2 {
                now_micros: EXPIRES - 15 * 60 * 1_000_000,
                ..expectations(&pair)
            }
        )
        .map(|verified| verified.replacement_confirmed()),
        Ok(true)
    );
}

#[test]
fn ed25519_signs_the_v2_message_itself_with_the_plans_key_only() {
    let signer = software_signer();
    let new = RecoveryKey::Pair(fixed_pair());
    let challenge = parse_challenge_v2(&message(&plan(signing_key(), new.clone()))).unwrap();
    let verified = check_challenge_v2(&challenge, &expectations(&new)).unwrap();
    let response = sign_challenge_v2(&verified, &signer).unwrap();
    assert_eq!(response.operation_id(), "op_1");
    // Pure Ed25519 over `M` itself, deterministic.
    assert_eq!(
        *response.signature(),
        SigningKey::from_bytes(&SIGNING_SEED)
            .sign(challenge.message())
            .to_bytes()
    );
    assert_eq!(
        verify_response_v2(&signing_key(), &challenge, response.signature()),
        Ok(())
    );

    // Not confirmed.
    let unconfirmed = check_challenge_v2(
        &challenge,
        &ExpectationsV2 {
            trust_anchor_ref: None,
            ..expectations(&new)
        },
    )
    .unwrap();
    assert_eq!(
        sign_challenge_v2(&unconfirmed, &signer),
        Err(SignError::ReplacementNotConfirmed)
    );
    // The plan names another key, of either algorithm.
    for other in [ed25519(ALL_0X11), RecoveryKey::Pair(fixed_pair())] {
        let challenge = parse_challenge_v2(&message(&plan(other, new.clone()))).unwrap();
        let verified = check_challenge_v2(&challenge, &expectations(&new)).unwrap();
        assert_eq!(
            sign_challenge_v2(&verified, &signer),
            Err(SignError::OtherSigningKey)
        );
    }
    // The new key is the signer's.
    let challenge = parse_challenge_v2(&message(&plan(signing_key(), signing_key()))).unwrap();
    let same = signing_key();
    let verified = check_challenge_v2(&challenge, &expectations(&same)).unwrap();
    assert_eq!(
        sign_challenge_v2(&verified, &signer),
        Err(SignError::RecoveryKeyUnchanged)
    );
}

#[test]
fn a_signature_verifies_over_its_own_format_and_key_only() {
    let signer = software_signer();
    let new_key = RecoveryPublicKey::from_hex(RFC_PUBLIC).unwrap();
    let new = RecoveryKey::Ed25519(new_key);
    let challenge = parse_challenge_v2(&message(&plan(signing_key(), new.clone()))).unwrap();
    let verified = check_challenge_v2(&challenge, &expectations(&new)).unwrap();
    let v2_signature = *sign_challenge_v2(&verified, &signer).unwrap().signature();

    // The same challenge in the format v1, signed with the same key.
    let v1_plan = RestorationPlan {
        instance_id: "01936f4e-8a2b-7c3d-9e4f-0123456789ab".into(),
        recovery_key_epoch: 1,
        admin_id: "adm_new".into(),
        credential_id: "crd_new".into(),
        binding_id: "rb_new".into(),
        public_identity: "spki-sha256:new".into(),
        trust_anchor_ref: "deployment/operator-ca".into(),
        new_recovery_public_key: new_key,
    };
    let v1 = parse_challenge(&challenge_message("op_1", 1, EXPIRES, &v1_plan)).unwrap();
    let v1_verified = check_challenge(
        &v1,
        &Expectations {
            instance_id: "01936f4e-8a2b-7c3d-9e4f-0123456789ab",
            now_micros: NOW,
            recovery_key_epoch: Some(1),
            replacement_public_identity: Some("spki-sha256:new"),
            trust_anchor_ref: Some("deployment/operator-ca"),
            new_recovery_public_key: Some(&new_key),
        },
    )
    .unwrap();
    let v1_signature = *sign_challenge(&v1_verified, &signer).unwrap().signature();
    assert_ne!(v1_signature, v2_signature);
    let ed25519_key = signer.public_key();
    assert_eq!(verify_response(&ed25519_key, &v1, &v1_signature), Ok(()));
    // Neither format's signature verifies over the other's `M`.
    assert_eq!(
        verify_response(&ed25519_key, &v1, &v2_signature),
        Err(VerifyError::NotVerified)
    );
    assert_eq!(
        verify_response_v2(&signing_key(), &challenge, &v1_signature),
        Err(VerifyError::NotVerified)
    );
    // Another key, of either algorithm, is not the plan's.
    for other in [ed25519(ALL_0X11), RecoveryKey::Pair(fixed_pair())] {
        assert_eq!(
            verify_response_v2(&other, &challenge, &v2_signature),
            Err(VerifyError::OtherKey)
        );
    }
    let mut tampered = v2_signature;
    tampered[0] ^= 1;
    assert_eq!(
        verify_response_v2(&signing_key(), &challenge, &tampered),
        Err(VerifyError::NotVerified)
    );
    assert_eq!(
        verify_response_v2(&signing_key(), &challenge, &v2_signature[..63]),
        Err(VerifyError::Length)
    );
}

#[test]
fn a_pair_signature_verifies_over_a_v2_message_naming_the_pair() {
    let pair = TestPair::generate();
    let key = RecoveryKey::Pair(pair.key.clone());
    let challenge = parse_challenge_v2(&message(&plan(key.clone(), ed25519(RFC_PUBLIC)))).unwrap();
    let signature = pair.sign(challenge.message());
    assert_eq!(verify_response_v2(&key, &challenge, &signature), Ok(()));
    // One refusal for a tampered half, a wrong length or an Ed25519
    // signature.
    let mut tampered = signature.clone();
    tampered[10] ^= 1;
    for refused in [
        tampered,
        signature[..signature.len() - 1].to_vec(),
        vec![0; 64],
    ] {
        assert_eq!(
            verify_response_v2(&key, &challenge, &refused),
            Err(VerifyError::NotVerified)
        );
    }
    // The pair's signature over another challenge's `M`.
    let other =
        parse_challenge_v2(&challenge_message_v2("op_2", 1, EXPIRES, challenge.plan())).unwrap();
    assert_eq!(
        verify_response_v2(&key, &other, &signature),
        Err(VerifyError::NotVerified)
    );
    // An Ed25519 key that is not the plan's cannot verify it.
    assert_eq!(
        verify_response_v2(&signing_key(), &challenge, &signature),
        Err(VerifyError::OtherKey)
    );
}

#[test]
fn nothing_shows_a_value() {
    let pair = fixed_pair();
    let challenge = parse_challenge_v2(&message(&plan(
        RecoveryKey::Pair(pair.clone()),
        ed25519(RFC_PUBLIC),
    )))
    .unwrap();
    let new = ed25519(RFC_PUBLIC);
    let expectations = expectations(&new);
    let verified = check_challenge_v2(&challenge, &expectations).unwrap();
    let shown = [
        format!("{challenge:?}"),
        format!("{:?}", challenge.plan()),
        format!("{expectations:?}"),
        format!("{verified:?}"),
        format!("{:?}", RecoveryKey::Pair(pair.clone())),
        format!("{new:?}"),
        format!(
            "{:?}",
            ChallengeError::RecoveryKeyPair(PairKeyError::WeakKey)
        ),
        ChallengeError::Algorithm.to_string(),
        ChallengeError::RecoveryKey(KeyError::SmallOrder).to_string(),
        ChallengeError::NewRecoveryKeyPair(PairKeyError::Version).to_string(),
    ];
    assert_eq!(shown[0], "ChallengeV2(..)");
    assert_eq!(shown[1], "RestorationPlanV2(..)");
    assert_eq!(shown[2], "ExpectationsV2(..)");
    assert_eq!(shown[3], "VerifiedChallengeV2(..)");
    for text in &shown {
        for needle in [
            &RFC_PUBLIC[..16],
            &pair.to_hex()[8..24],
            "adm_new",
            "01936f4e",
            "spki-sha256",
        ] {
            assert!(!text.contains(needle), "{needle} in {text}");
        }
    }
}
