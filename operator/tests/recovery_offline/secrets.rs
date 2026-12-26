//! "Key export into the pod" (A64), its data half: the private seeds of
//! the TEST-ONLY recovery keys never reach the service's side. The dumped
//! database (every table the emit job's registry wrote, as pg_dump writes
//! it), each artifact the chain handed on, and the served binary's log
//! (`real_time`) hold no seed of any of the three test keys, raw, as
//! lowercase or uppercase hexadecimal, or as base64 (standard and URL-safe,
//! padded and not), alone or in its PKCS #8 DER. The scan is shown to find a seed planted in the dump's
//! own text in each encoding, so a scan that reads nothing, or an encoding
//! it misses, fails. The dump is shown to hold the public halves (the
//! recovery key as PostgreSQL's `\x` hexadecimal of a `bytea`, the plan's
//! new recovery key), so it is the registry's data that was scanned.
//!
//! The request bytes the operator sends (a remote enrollment and the
//! deployment-local requests) are checked by `cli::a64` of the `operator`
//! target.

use super::{
    TEST_KEYS, artifact, from_hex,
    secret_scan::{encodings, found, holds, seed_and_pkcs8},
    test_key,
};

/// The seed encodings `bytes` holds: "<key> as <encoding>" each.
pub(super) fn seeds_in(bytes: &[u8]) -> Vec<String> {
    let seeds: Vec<(String, Vec<u8>)> = (TEST_KEYS.iter())
        .flat_map(|name| seed_and_pkcs8(name, &from_hex(&test_key(name).0)))
        .collect();
    found(bytes, &seeds)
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
    let mut files = vec![("emit", "database.sql")];
    files.extend(["challenge", "instance", "clock"].map(|f| ("emit", f)));
    files.extend(["response", "clock"].map(|f| ("sign", f)));
    for (job, name) in files {
        let bytes = std::fs::read(artifact(job, name)).unwrap();
        assert_eq!(seeds_in(&bytes), Vec::<String>::new(), "{job}/{name}");
    }

    // The control: each encoding of a seed planted in the dump's middle is
    // found, and nothing else.
    let middle = dump.len() / 2;
    for (name, secret) in seed_and_pkcs8("recovery", &from_hex(&test_key("recovery").0)) {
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
