//! "Key export into the pod" (A64), its data half: the private seeds of
//! the TEST-ONLY recovery keys never reach the service's side. The dumped
//! database (every table the emit job's registry wrote, as pg_dump writes
//! it), each artifact the chain handed on, and the served binary's log
//! (`real_time`) hold no seed of any of the three test keys, raw, as
//! lowercase or uppercase hexadecimal, or as base64 (standard and URL-safe,
//! padded and not), alone or in its PKCS #8 DER; nor any ML-DSA-87 seed or
//! P-384 scalar of the four TEST-ONLY pairs (`recovery_pair.test-key.json`),
//! in the same encodings, except a secret that is one byte repeated: the
//! ML-DSA-87 seeds of the pairs `c` (all zeros) and `d` (all ones), edge
//! cases the chain never signs with, which a run of equal bytes in other
//! data (the zero padding of a signature) can match. Their P-384 scalars
//! are scanned for. The hybrid pair's chain (`pair/` of each
//! artifact, its dump included) is scanned the same way. The generated
//! pair's secret is not scanned for: it never left the emit job, whose
//! `keygen` wrote its key file to a private directory and removed it. The
//! scan is shown to find a secret planted in the dump's own text in each
//! encoding, so a scan that reads nothing, or an encoding it misses,
//! fails. Each dump is shown to hold the public halves (the recovery key as
//! PostgreSQL's `\x` hexadecimal of a `bytea`, the plan's new recovery
//! key), so it is the registry's data that was scanned.
//!
//! The request bytes the operator sends (a remote enrollment and the
//! deployment-local requests) are checked by `cli::a64` of the `operator`
//! target.

use super::{
    PAIR_SIGNER, PAIR_TEST_KEYS, TEST_KEYS, artifact, from_hex, pair_key,
    secret_scan::{encodings, found, holds, seed_and_pkcs8},
    test_key,
};

/// The secrets of the TEST-ONLY pair `name`: its ML-DSA-87 seed and its
/// P-384 scalar.
fn pair_secrets(name: &str) -> [(String, Vec<u8>); 2] {
    let [seed, scalar, _, _] = pair_key(name);
    [
        (format!("{name} ML-DSA-87 seed"), from_hex(&seed)),
        (format!("{name} P-384 scalar"), from_hex(&scalar)),
    ]
}

/// Every secret of the test keys and pairs: (its name, its bytes).
fn test_secrets() -> Vec<(String, Vec<u8>)> {
    let mut seeds: Vec<(String, Vec<u8>)> = (TEST_KEYS.iter())
        .flat_map(|name| seed_and_pkcs8(name, &from_hex(&test_key(name).0)))
        .collect();
    seeds.extend(PAIR_TEST_KEYS.iter().flat_map(|name| pair_secrets(name)));
    seeds
}

/// Whether `secret` is one byte repeated: finding it says nothing, as other
/// data holds such runs (the zero padding of a signature holds the pair
/// `c`'s all-zero seed), so it is not scanned for.
fn is_one_repeated_byte(secret: &[u8]) -> bool {
    secret.windows(2).all(|pair| pair[0] == pair[1])
}

/// The secret encodings `bytes` holds: "<key> as <encoding>" each. A
/// secret that is one byte repeated is not looked for
/// ([`is_one_repeated_byte`]).
pub(super) fn seeds_in(bytes: &[u8]) -> Vec<String> {
    let mut seeds = test_secrets();
    seeds.retain(|(_, secret)| !is_one_repeated_byte(secret));
    found(bytes, &seeds)
}

/// The public key of the public key file `bytes`, in lowercase
/// hexadecimal: its second line.
fn public_key_file_hex(bytes: &[u8]) -> String {
    let text = std::str::from_utf8(bytes).unwrap();
    text.lines().nth(1).expect("a public key line").to_owned()
}

// The secrets the scan leaves out, through `seeds_in` itself: exactly the
// seeds of `c` and `d`, so the list cannot grow unseen, and a run of equal
// bytes, as a signature's padding is, is no finding.
#[test]
fn the_scan_leaves_out_only_the_one_byte_seeds_of_c_and_d() {
    let secrets = test_secrets();
    let planted: Vec<u8> = (secrets.iter())
        .flat_map(|(_, secret)| secret.clone())
        .collect();
    let found = seeds_in(&planted);
    let unscanned: Vec<&str> = (secrets.iter())
        .map(|(name, _)| name.as_str())
        .filter(|name| !found.contains(&format!("{name} as raw")))
        .collect();
    assert_eq!(unscanned, ["c ML-DSA-87 seed", "d ML-DSA-87 seed"]);
    // What failed CI: 64 `0` characters of a hexadecimal signature. Also
    // the raw and the all-ones runs.
    for run in [[b'0'; 64], [0; 64], [b'f'; 64], [0xff; 64]] {
        assert_eq!(seeds_in(&run), Vec::<String>::new(), "{run:?}");
    }
}

#[test]
fn a64_neg_the_chains_dump_and_artifacts_hold_no_private_seed() {
    let dump = std::fs::read(artifact("emit", "database.sql")).unwrap();
    // The registry's rows: the recovery key of epoch 1, a `bytea` in
    // hexadecimal, and the challenge's plan with its new recovery key.
    for public in [
        format!("\\\\x{}", test_key("recovery").1),
        format!("\"new_recovery_public_key\": \"{}\"", test_key("other").1),
    ] {
        assert!(
            holds(&dump, public.as_bytes()),
            "the dump holds no {public}: it is not the registry's"
        );
    }
    // The pair's dump: the recovery key of epoch 1 is the pair `a`, and the
    // plan's new recovery key the generated pair's public key file's.
    let pair_dump = std::fs::read(artifact("emit", "pair/database.sql")).unwrap();
    let generated = std::fs::read(artifact("emit", "pair/new-recovery.pub")).unwrap();
    for public in [
        format!("\\\\x{}", pair_key(PAIR_SIGNER)[2]),
        format!(
            "\"new_recovery_public_key\": \"{}\"",
            public_key_file_hex(&generated)
        ),
    ] {
        assert!(
            holds(&pair_dump, public.as_bytes()),
            "the pair's dump holds no {public}: it is not the registry's"
        );
    }
    let mut files = vec![("emit", "database.sql")];
    files.extend(["challenge", "instance", "clock"].map(|f| ("emit", f)));
    files.extend(["response", "clock"].map(|f| ("sign", f)));
    // The hybrid pair's chain.
    files.push(("emit", "pair/database.sql"));
    files.extend(["pair/challenge", "pair/instance", "pair/clock"].map(|f| ("emit", f)));
    files.extend(["pair/keygen", "pair/new-recovery.pub"].map(|f| ("emit", f)));
    files.extend(["pair/response", "pair/clock"].map(|f| ("sign", f)));
    for (job, name) in files {
        let bytes = std::fs::read(artifact(job, name)).unwrap();
        assert_eq!(seeds_in(&bytes), Vec::<String>::new(), "{job}/{name}");
    }

    // The control: each encoding of a seed planted in the dump's middle is
    // found, and nothing else; likewise each secret of the pair `a`.
    let middle = dump.len() / 2;
    let planted_secrets = (seed_and_pkcs8("recovery", &from_hex(&test_key("recovery").0))
        .into_iter())
    .chain(pair_secrets(PAIR_SIGNER));
    for (name, secret) in planted_secrets {
        for (encoding, needle) in encodings(&secret) {
            let planted = [&dump[..middle], &needle, &dump[middle..]].concat();
            let found = seeds_in(&planted);
            assert!(
                found.contains(&format!("{name} as {encoding}")),
                "{name} as {encoding}: {found:?}"
            );
        }
    }
}
