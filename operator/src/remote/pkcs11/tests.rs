//! The PKCS#11 key source's own encodings, with no token: the DER of a
//! token's ECDSA signature, the canonical public key of a `CKA_EC_POINT`,
//! the kind of a key object's attributes, the handshake's errors of a
//! signing failure and of a late signature, the bounded wait for a
//! signature, and the refusal of a module path that is not absolute. The
//! token itself is the `pkcs11` test target's (SoftHSM2). Each test names,
//! in a comment, the mutants it kills.

use super::*;

// Mutants: a leading zero kept or a pad byte dropped (a negative INTEGER);
// the halves swapped; a signature of another length taken.
#[test]
fn a_token_signature_is_encoded_as_der() {
    let mut raw = [0_u8; 64];
    raw[..32].copy_from_slice(&[0x11; 32]);
    raw[32..].copy_from_slice(&[0x22; 32]);
    let mut expected = vec![0x30, 68, 0x02, 32];
    expected.extend([0x11; 32]);
    expected.extend([0x02, 32]);
    expected.extend([0x22; 32]);
    assert_eq!(ecdsa_der(&raw), Some(expected));

    // A high first bit is padded; leading zeros are dropped.
    let mut raw = [0_u8; 64];
    raw[0] = 0x80;
    raw[32..34].copy_from_slice(&[0x00, 0x01]);
    let der = ecdsa_der(&raw).unwrap();
    assert_eq!(&der[..5], &[0x30, 35 + 33, 0x02, 33, 0x00]);
    assert_eq!(der[5], 0x80);
    assert_eq!(&der[37..40], &[0x02, 31, 0x01]);
    assert_eq!(der.len(), 2 + 35 + 33);

    // A zero is one zero byte.
    assert_eq!(der_integer(&[0; 32]), vec![0x02, 1, 0]);
    for length in [0, 63, 65, 128] {
        assert_eq!(ecdsa_der(&vec![1; length]), None, "{length}");
    }
}

// Mutants: the OCTET STRING kept in the key, or a bare key refused; a key
// of the other kind's length taken.
#[test]
fn the_public_key_is_built_from_the_point() {
    let key = [0x5a; 32];
    let mut ed25519 = ED25519_SPKI_PREFIX.to_vec();
    ed25519.extend(key);
    assert_eq!(spki_of(KeyKind::Ed25519, &key), Some(ed25519.clone()));
    let wrapped = [&[0x04, 32][..], &key].concat();
    assert_eq!(spki_of(KeyKind::Ed25519, &wrapped), Some(ed25519.clone()));
    assert_eq!(canonical_kind(&ed25519), Some(KeyKind::Ed25519));

    let mut point = vec![0x04];
    point.extend([0x6b; 64]);
    let mut p256 = P256_SPKI_PREFIX.to_vec();
    p256.extend(&point);
    assert_eq!(spki_of(KeyKind::EcdsaP256, &point), Some(p256.clone()));
    let wrapped = [&[0x04, 65][..], &point].concat();
    assert_eq!(spki_of(KeyKind::EcdsaP256, &wrapped), Some(p256.clone()));
    assert_eq!(canonical_kind(&p256), Some(KeyKind::EcdsaP256));

    for (kind, point) in [
        (KeyKind::Ed25519, &point[..]),
        (KeyKind::Ed25519, &key[..31]),
        (KeyKind::EcdsaP256, &key[..]),
        (KeyKind::EcdsaP256, &wrapped[..66]),
    ] {
        assert_eq!(spki_of(kind, point), None, "{kind:?} {}", point.len());
    }
    // A bare point whose first coordinate begins with the wrapper's length
    // byte is still bare.
    let mut bare = vec![0x04, 65];
    bare.extend([0x6b; 63]);
    let mut spki = P256_SPKI_PREFIX.to_vec();
    spki.extend(&bare);
    assert_eq!(spki_of(KeyKind::EcdsaP256, &bare), Some(spki));
    // A compressed P-256 point has the right length for nothing.
    let mut compressed = vec![0x02];
    compressed.extend([0x6b; 32]);
    assert_eq!(spki_of(KeyKind::EcdsaP256, &compressed), None);
}

// Mutants: another curve's parameters taken for a kind, or the key type not
// compared; the printable-string form of edwards25519 refused.
#[test]
fn a_key_object_is_ed25519_or_p256() {
    let object = |key_type, params: &[u8]| {
        [
            Attribute::KeyType(key_type),
            Attribute::EcParams(params.to_vec()),
        ]
    };
    let p384 = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
    let ed448 = [0x06, 0x03, 0x2b, 0x65, 0x71];
    for (attributes, kind) in [
        (
            object(KeyType::EC_EDWARDS, &ED25519_OID),
            Some(KeyKind::Ed25519),
        ),
        (
            object(KeyType::EC_EDWARDS, &ED25519_NAME),
            Some(KeyKind::Ed25519),
        ),
        (object(KeyType::EC, &P256_OID), Some(KeyKind::EcdsaP256)),
        (object(KeyType::EC, &ED25519_OID), None),
        (object(KeyType::EC_EDWARDS, &P256_OID), None),
        (object(KeyType::EC, &p384), None),
        (object(KeyType::EC_EDWARDS, &ed448), None),
        (object(KeyType::RSA, &P256_OID), None),
    ] {
        assert_eq!(kind_of(&attributes), kind, "{attributes:?}");
    }
    assert_eq!(kind_of(&[Attribute::KeyType(KeyType::EC)]), None);
    assert_eq!(
        kind_problem(&[Attribute::KeyType(KeyType::EC)]),
        refused(
            CredentialFlag::Pkcs11Object,
            ContentProblem::ObjectUnreadable
        )
    );
    assert_eq!(
        kind_problem(&[Attribute::EcParams(P256_OID.to_vec())]),
        refused(
            CredentialFlag::Pkcs11Object,
            ContentProblem::ObjectUnreadable
        )
    );
    for attributes in [
        object(KeyType::EC, &p384).to_vec(),
        vec![Attribute::KeyType(KeyType::RSA)],
    ] {
        assert_eq!(
            kind_problem(&attributes),
            refused(CredentialFlag::Pkcs11Object, ContentProblem::ObjectKind),
            "{attributes:?}"
        );
    }
}

// Mutants: the probe's verification always true, or with the other kind's
// algorithm, the key taken with its SPKI prefix, or the raw ECDSA form
// verified instead of the DER the token's answer is encoded to.
#[test]
fn the_probe_verifies_with_the_pair_alone() {
    use aws_lc_rs::{
        rand::SystemRandom,
        signature::{
            ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair,
            Ed25519KeyPair, KeyPair as _,
        },
    };
    let spki = |prefix: &[u8], key: &[u8]| [prefix, key].concat();
    let ed = Ed25519KeyPair::generate().unwrap();
    let ed_other = Ed25519KeyPair::generate().unwrap();
    let ed_spki = spki(&ED25519_SPKI_PREFIX, ed.public_key().as_ref());
    let ed_other_spki = spki(&ED25519_SPKI_PREFIX, ed_other.public_key().as_ref());
    let ed_probe = ed.sign(PROBE).as_ref().to_vec();
    let random = SystemRandom::new();
    let p256_pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random).unwrap();
    let p256 =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, p256_pkcs8.as_ref()).unwrap();
    let p256_other = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
    let p256_spki = spki(&P256_SPKI_PREFIX, p256.public_key().as_ref());
    let p256_other_spki = spki(&P256_SPKI_PREFIX, p256_other.public_key().as_ref());
    let p256_probe = p256.sign(&random, PROBE).unwrap().as_ref().to_vec();

    assert!(verifies(KeyKind::Ed25519, &ed_spki, PROBE, &ed_probe));
    assert!(verifies(KeyKind::EcdsaP256, &p256_spki, PROBE, &p256_probe));
    for (kind, spki, message, signature) in [
        (KeyKind::Ed25519, &ed_other_spki, PROBE, &ed_probe),
        (
            KeyKind::Ed25519,
            &ed_spki,
            &b"another message"[..],
            &ed_probe,
        ),
        (KeyKind::EcdsaP256, &ed_spki, PROBE, &ed_probe),
        (KeyKind::EcdsaP256, &p256_other_spki, PROBE, &p256_probe),
        (
            KeyKind::EcdsaP256,
            &p256_spki,
            &b"another message"[..],
            &p256_probe,
        ),
        (KeyKind::Ed25519, &p256_spki, PROBE, &p256_probe),
    ] {
        assert!(
            !verifies(kind, spki, message, signature),
            "{kind:?} {}",
            spki.len()
        );
    }
    assert!(!verifies(
        KeyKind::Ed25519,
        &ed_spki[..10],
        PROBE,
        &ed_probe
    ));
    assert!(!verifies(KeyKind::Ed25519, &[], PROBE, &ed_probe));
    // A token's answer is the raw `r || s`: it verifies once encoded as
    // DER, as for the handshake, and not as it is.
    let fixed =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, p256_pkcs8.as_ref()).unwrap();
    let raw = fixed.sign(&random, PROBE).unwrap().as_ref().to_vec();
    assert_eq!(raw.len(), 64);
    assert!(!verifies(KeyKind::EcdsaP256, &p256_spki, PROBE, &raw));
    let der = ecdsa_der(&raw).unwrap();
    assert!(verifies(KeyKind::EcdsaP256, &p256_spki, PROBE, &der));
    // The probe is no TLS 1.3 signed content, which begins with 64 spaces.
    assert!(!PROBE.starts_with(b" "));
}

// Mutants: an empty `CKA_ID` taken as an ID (two objects with none would
// differ from one with one), or the first attribute taken whatever its
// type.
#[test]
fn a_key_object_id_is_one_that_is_not_empty() {
    assert_eq!(
        id_of(&[
            Attribute::Sign(true),
            Attribute::Id(vec![1, 2]),
            Attribute::Id(vec![3]),
        ]),
        Some(&[1_u8, 2][..])
    );
    assert_eq!(id_of(&[Attribute::Id(Vec::new())]), None);
    assert_eq!(id_of(&[Attribute::Sign(true)]), None);
    assert_eq!(id_of(&[]), None);
}

// Mutants: `CKA_ALWAYS_AUTHENTICATE` not read, or read as its opposite (a
// key that needs the PIN for each signature taken, every other refused);
// a token that does not give it taken as one that does. The open's refusal
// of such a key is this check's: `softhsm2-util` cannot import such a
// key, and the `pkcs11` target cannot make one in its own process (the
// module's configuration is in the child's environment only).
#[test]
fn a_key_that_needs_the_pin_for_each_signature_is_found() {
    assert!(always_authenticates(&[
        Attribute::Sign(true),
        Attribute::AlwaysAuthenticate(true),
    ]));
    assert!(!always_authenticates(&[
        Attribute::Sign(true),
        Attribute::AlwaysAuthenticate(false),
    ]));
    assert!(!always_authenticates(&[Attribute::Sign(true)]));
    assert_eq!(
        refused(
            CredentialFlag::Pkcs11Object,
            ContentProblem::AlwaysAuthenticate
        )
        .to_string(),
        "--pkcs11-object: the private key object needs the PIN again for each signature \
         (CKA_ALWAYS_AUTHENTICATE), which the client never gives: it logs in once and wipes the \
         PIN"
    );
}

// Mutant: a signing failure that names no flag, or shows the token's
// answer.
#[test]
fn a_signing_failure_names_its_flag() {
    let rustls::Error::Other(other) = SignerFailed::error() else {
        panic!("not an other error");
    };
    assert!(other.0.is::<SignerFailed>());
    assert_eq!(
        other.0.to_string(),
        "--pkcs11-object: the token did not sign the handshake"
    );
}

// Mutants: a late signature not told apart from a failed one (the
// handshake's class, so its message, would be the failure's); the class
// arms swapped.
#[test]
fn a_late_signature_is_its_own_handshake_failure() {
    let rustls::Error::Other(other) = SignerTimedOut::error() else {
        panic!("not an other error");
    };
    assert!(other.0.is::<SignerTimedOut>());
    assert!(!other.0.is::<SignerFailed>());
    assert_eq!(
        other.0.to_string(),
        "--pkcs11-object: the token did not sign the handshake within --total-wait"
    );
}

// Mutants: no deadline taken as none left, or a deadline passed taken as
// time left (a zero wait would give up at once, or never).
#[test]
fn the_time_left_is_until_the_deadline() {
    assert_eq!(time_left(None), Some(Duration::MAX));
    let now = Instant::now();
    assert_eq!(time_left(Some(now)), None);
    assert_eq!(time_left(now.checked_sub(Duration::from_secs(1))), None);
    let left = time_left(now.checked_add(Duration::from_secs(60))).unwrap();
    assert!(left > Duration::from_secs(50) && left <= Duration::from_secs(60));
}

// A caller held up after the thread started, or while the thread waited to
// hand its result over, is stood for by the time left it reads.
//
// Mutants: the time left not read again (a deadline passed before the wait,
// or a result taken after it, counted as in time); a result taken too late
// dropped, so that a key opened too late would be closed and finalized.
#[test]
fn a_result_taken_after_the_deadline_is_late_and_forgotten() {
    let result = Arc::new(());
    for (times, expected) in [
        (vec![None], Waited::Late),
        (vec![Some(Duration::from_secs(60)), None], Waited::Late),
    ] {
        let (sender, receiver) = mpsc::sync_channel(0);
        let sent = Arc::clone(&result);
        let worker = thread::spawn(move || sender.send(Some(sent)).map_err(mem::forget));
        let mut times = times.into_iter();
        let waited = handed_over(&receiver, || times.next().unwrap());
        assert_eq!(waited, expected);
        assert_eq!(times.next(), None, "every read made");
        drop(receiver);
        let _ = worker.join().unwrap();
    }
    // Neither handed-over nor refused value was dropped.
    assert_eq!(Arc::strong_count(&result), 3);
    // Both reads within the deadline: the result is taken.
    let (sender, receiver) = mpsc::sync_channel(0);
    let worker = thread::spawn(move || sender.send(Some(7_u8)));
    assert_eq!(
        handed_over(&receiver, || Some(Duration::from_secs(60))),
        Waited::Done(Some(7))
    );
    worker.join().unwrap().unwrap();
}

/// The deadline `wait` from now.
fn after(wait: Duration) -> Option<Instant> {
    Instant::now().checked_add(wait)
}

/// A session whose close does not return until released.
struct BlockedClose {
    closing: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
}

impl Drop for BlockedClose {
    fn drop(&mut self) {
        self.closing.send(()).unwrap();
        self.release.recv().unwrap();
    }
}

// Mutants: `abandoned` read once only, so that a wait running out during the
// close still starts the finalize; the module's handle not leaked then; the
// finalize skipped with nobody having given up.
#[test]
fn no_finalize_starts_once_the_close_outlasts_the_wait() {
    for give_up in [true, false] {
        let abandoned = Arc::new(AtomicBool::new(false));
        let context = Arc::new(());
        let (closing, close_started) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let worker = {
            let abandoned = Arc::clone(&abandoned);
            let context = Arc::clone(&context);
            thread::spawn(move || {
                let mut session = Some(BlockedClose {
                    closing,
                    release: released,
                });
                let mut finalized = false;
                tear_down(&abandoned, &mut session, true, &context, |_| {
                    finalized = true
                });
                finalized
            })
        };
        close_started.recv_timeout(Duration::from_secs(10)).unwrap();
        abandoned.store(give_up, Ordering::SeqCst);
        release.send(()).unwrap();
        assert_eq!(worker.join().unwrap(), !give_up);
        // Given up on, one handle is leaked: the module stays loaded.
        assert_eq!(Arc::strong_count(&context), if give_up { 2 } else { 1 });
    }
}

// The waiting seam of the handshake's signature, with a call standing for
// the module's (a test cannot make a token answer late on demand; the
// `pkcs11` target's late token is a SoftHSM2 file the call blocks on).
//
// Mutants: the wait not bounded (a call that never returns would hold the
// handshake past the deadline); a late result waited for anyway; a call
// that panicked taken as a signature; the call's captures kept on its
// thread after its result is back (the token's last clone could then be
// dropped there, as the process ends).
#[test]
fn a_signature_is_waited_for_until_the_deadline_at_most() {
    let held = Arc::new(());
    let captured = Arc::clone(&held);
    assert_eq!(
        within(None, move || {
            let _held = &captured;
            Some(7_u8)
        }),
        Waited::Done(Some(7))
    );
    // The closure, so its clone, was dropped before the result was sent.
    assert_eq!(Arc::strong_count(&held), 1);
    assert_eq!(
        within(after(Duration::from_secs(60)), || None::<u8>),
        Waited::Done(None)
    );
    assert_eq!(
        within(after(Duration::from_secs(60)), || -> Option<u8> {
            panic!("the module's call failed")
        }),
        Waited::Done(None)
    );

    // A call that does not return until released: given up on once the
    // wait ran out, not after.
    let (release, released) = mpsc::channel::<()>();
    let captured = Arc::clone(&held);
    let result = Arc::new(());
    let returned = Arc::clone(&result);
    let started = Instant::now();
    let waited = within(after(Duration::from_millis(200)), move || {
        let _held = &captured;
        released.recv().ok().map(|()| returned)
    });
    let took = started.elapsed();
    assert_eq!(waited, Waited::Late);
    assert!(took >= Duration::from_millis(200), "{took:?}");
    assert!(took < Duration::from_secs(10), "{took:?}");
    // The late call still holds its captures, until it returns on its own;
    // its result then goes nowhere.
    assert_eq!(Arc::strong_count(&held), 2);
    release.send(()).unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    while Arc::strong_count(&held) != 1 {
        assert!(Instant::now() < until, "the late call kept its captures");
        thread::sleep(Duration::from_millis(10));
    }
    // The late result is forgotten, never dropped on either thread: a key
    // opened too late is not closed or finalized.
    thread::sleep(Duration::from_millis(200));
    assert_eq!(Arc::strong_count(&result), 2);
}

// Mutant: the module's path taken relative to the working directory, or
// searched for, by the library's own entry (the command line refuses it
// first): refused before the module or the PIN file is looked at.
#[test]
fn a_module_path_that_is_not_absolute_is_refused_by_the_open() {
    for module in ["Cargo.toml", "./Cargo.toml", "libsofthsm2.so", ""] {
        let refused = Pkcs11Key::open(
            Path::new(module),
            "token",
            "object",
            Path::new("/nonexistent/pin"),
            None,
        )
        .map(drop);
        assert_eq!(
            refused,
            Err(CredentialError::Io {
                flag: CredentialFlag::Pkcs11Module,
                problem: credential::FileProblem::NotAbsolute,
            }),
            "{module:?}"
        );
    }
}
