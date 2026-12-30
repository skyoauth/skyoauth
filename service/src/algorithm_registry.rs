//! The algorithm registry (M2 WP16; `docs/proposals/crypto-agility.md`,
//! option O4): one row for each policy key, with the JWS names its keys
//! verify, the surfaces that admit such a key and the form of the public
//! key. The rows are in the policy's canonical order.
//!
//! [`PolicyKey::name`] and the policy's "no identity algorithm usable" rule
//! read the table; the key parsers keep their own matches, which the tests
//! here hold to it.
//!
//! # Released rows are append-only
//!
//! A released key's JWS names and form never change, split or merge, and it
//! keeps every surface it had. A new key names only a form that no released
//! key accepts, so that a stored key never moves to another policy key. The
//! tests compare the table with a snapshot of the released one. No release
//! is tagged yet, so until the first one the snapshot changes with the
//! table. The issuer's signing surface is added with the `blocked` state of
//! issuer keys (WP17); until then the signer ([`crate::signer`]) admits
//! `ES256` and `ES384` itself.

use crate::algorithm_policy::{PolicyKey, RSA2048_MODULUS_BITS};
use crate::jwk::{Algorithm, EcCurve, OkpCurve, RSA_MAX_MODULUS_BITS};

/// Where a public key of an algorithm is admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    /// An operator credential's identity key.
    OperatorCredential,
    /// A resource server checker's identity key.
    Checker,
    /// A key of a trust keyset version.
    Keyset,
}

/// The public keys a row accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyForm {
    /// An octet key pair on this curve.
    Okp(OkpCurve),
    /// A point on this curve.
    Ec(EcCurve),
    /// An RSA key whose modulus has `min_bits` to `max_bits` bits.
    Rsa { min_bits: usize, max_bits: usize },
}

/// One policy key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgorithmRow {
    pub key: PolicyKey,
    /// The key's name in the policy texts.
    pub name: &'static str,
    /// The JWS algorithms a key of this row verifies.
    pub jws: &'static [Algorithm],
    pub surfaces: &'static [Surface],
    pub form: KeyForm,
}

const IDENTITY_AND_KEYSET: &[Surface] = &[
    Surface::OperatorCredential,
    Surface::Checker,
    Surface::Keyset,
];
const KEYSET: &[Surface] = &[Surface::Keyset];
const RSA_JWS: &[Algorithm] = &[Algorithm::Rs256, Algorithm::Ps256];

/// Every policy key's row, in the canonical order.
pub const ALGORITHM_REGISTRY: [AlgorithmRow; 6] = [
    AlgorithmRow {
        key: PolicyKey::Ed25519,
        name: "ed25519",
        jws: &[Algorithm::EdDsa],
        surfaces: IDENTITY_AND_KEYSET,
        form: KeyForm::Okp(OkpCurve::Ed25519),
    },
    AlgorithmRow {
        key: PolicyKey::P256,
        name: "p256",
        jws: &[Algorithm::Es256],
        surfaces: IDENTITY_AND_KEYSET,
        form: KeyForm::Ec(EcCurve::P256),
    },
    AlgorithmRow {
        key: PolicyKey::P384,
        name: "p384",
        jws: &[Algorithm::Es384],
        surfaces: KEYSET,
        form: KeyForm::Ec(EcCurve::P384),
    },
    AlgorithmRow {
        key: PolicyKey::P521,
        name: "p521",
        jws: &[Algorithm::Es512],
        surfaces: KEYSET,
        form: KeyForm::Ec(EcCurve::P521),
    },
    AlgorithmRow {
        key: PolicyKey::Rsa,
        name: "rsa",
        jws: RSA_JWS,
        surfaces: KEYSET,
        form: KeyForm::Rsa {
            min_bits: RSA2048_MODULUS_BITS + 1,
            max_bits: RSA_MAX_MODULUS_BITS,
        },
    },
    AlgorithmRow {
        key: PolicyKey::Rsa2048,
        name: "rsa2048",
        jws: RSA_JWS,
        surfaces: KEYSET,
        form: KeyForm::Rsa {
            min_bits: RSA2048_MODULUS_BITS,
            max_bits: RSA2048_MODULUS_BITS,
        },
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algorithm_policy::{POLICY_KEYS, PolicyTextError};
    use crate::jwk::{KNOWN_ALGORITHMS, PublicKey, RSA_MIN_MODULUS_BITS};
    use crate::persistence::registry::KeyAlgorithm;

    /// The released rows: name, JWS names, surfaces and form. Append only,
    /// from the first release on. Every value is written out here, so that
    /// a change to a constant of the table cannot change the snapshot too.
    const RELEASED: &[Released] = &[
        (
            "ed25519",
            &["EdDSA"],
            &[
                Surface::OperatorCredential,
                Surface::Checker,
                Surface::Keyset,
            ],
            KeyForm::Okp(OkpCurve::Ed25519),
        ),
        (
            "p256",
            &["ES256"],
            &[
                Surface::OperatorCredential,
                Surface::Checker,
                Surface::Keyset,
            ],
            KeyForm::Ec(EcCurve::P256),
        ),
        (
            "p384",
            &["ES384"],
            &[Surface::Keyset],
            KeyForm::Ec(EcCurve::P384),
        ),
        (
            "p521",
            &["ES512"],
            &[Surface::Keyset],
            KeyForm::Ec(EcCurve::P521),
        ),
        (
            "rsa",
            &["RS256", "PS256"],
            &[Surface::Keyset],
            KeyForm::Rsa {
                min_bits: 2049,
                max_bits: 8192,
            },
        ),
        (
            "rsa2048",
            &["RS256", "PS256"],
            &[Surface::Keyset],
            KeyForm::Rsa {
                min_bits: 2048,
                max_bits: 2048,
            },
        ),
    ];

    type Released = (
        &'static str,
        &'static [&'static str],
        &'static [Surface],
        KeyForm,
    );

    /// Whether one public key can have both forms.
    fn overlap(one: KeyForm, other: KeyForm) -> bool {
        match (one, other) {
            (
                KeyForm::Rsa { min_bits, max_bits },
                KeyForm::Rsa {
                    min_bits: from,
                    max_bits: to,
                },
            ) => min_bits <= to && from <= max_bits,
            _ => one == other,
        }
    }

    /// The names of the rows that break the append-only rule.
    fn drift(released: &[Released], current: &[AlgorithmRow]) -> Vec<&'static str> {
        let mut broken = Vec::new();
        for &(name, jws, surfaces, form) in released {
            let kept = current.iter().any(|row| {
                row.name == name
                    && row.jws.iter().map(|jws| jws.name()).eq(jws.iter().copied())
                    && row.form == form
                    && surfaces
                        .iter()
                        .all(|surface| row.surfaces.contains(surface))
            });
            if !kept {
                broken.push(name);
            }
        }
        for row in current {
            let new = released.iter().all(|&(name, ..)| name != row.name);
            if new && released.iter().any(|&(.., form)| overlap(form, row.form)) {
                broken.push(row.name);
            }
        }
        broken
    }

    #[test]
    fn the_registry_keeps_every_released_row() {
        assert_eq!(drift(RELEASED, &ALGORITHM_REGISTRY), Vec::<&str>::new());
        // Until the first release, the snapshot is the whole table.
        assert_eq!(RELEASED.len(), ALGORITHM_REGISTRY.len());
    }

    #[test]
    fn a_changed_split_or_overlapping_row_is_drift() {
        let with = |change: fn(&mut Vec<AlgorithmRow>)| {
            let mut rows = ALGORITHM_REGISTRY.to_vec();
            change(&mut rows);
            drift(RELEASED, &rows)
        };
        assert_eq!(
            with(|rows| {
                rows.remove(3);
            }),
            ["p521"]
        );
        assert_eq!(with(|rows| rows[1].surfaces = KEYSET), ["p256"]);
        assert_eq!(with(|rows| rows[2].surfaces = &[]), ["p384"]);
        assert_eq!(with(|rows| rows[2].jws = RSA_JWS), ["p384"]);
        // A released form narrowed, and the rest named again.
        assert_eq!(
            with(|rows| {
                rows[4].form = KeyForm::Rsa {
                    min_bits: 2049,
                    max_bits: 4096,
                };
                rows.push(AlgorithmRow {
                    name: "rsa4097",
                    form: KeyForm::Rsa {
                        min_bits: 4097,
                        max_bits: 8192,
                    },
                    ..rows[4]
                });
            }),
            ["rsa", "rsa4097"]
        );
        assert_eq!(
            with(|rows| rows.push(AlgorithmRow {
                name: "again",
                ..rows[0]
            })),
            ["again"]
        );
        // A new key of a form no released key accepts, and a new surface.
        assert!(
            with(|rows| {
                rows[2].surfaces = IDENTITY_AND_KEYSET;
                rows.push(AlgorithmRow {
                    name: "rsa16384",
                    form: KeyForm::Rsa {
                        min_bits: 8193,
                        max_bits: 16384,
                    },
                    ..rows[4]
                });
            })
            .is_empty()
        );
    }

    #[test]
    fn the_policy_keys_are_the_rows_in_order() {
        assert_eq!(ALGORITHM_REGISTRY.map(|row| row.key), POLICY_KEYS);
        for pair in ALGORITHM_REGISTRY.windows(2) {
            assert!(pair[0].name < pair[1].name, "{}", pair[1].name);
        }
        for row in ALGORITHM_REGISTRY {
            assert_eq!(row.key.name(), row.name);
            assert_eq!(PolicyKey::from_name(row.name), Some(row.key));
        }
        // The diagnostic lists exactly these names.
        let names = ALGORITHM_REGISTRY.map(|row| row.name);
        let (last, rest) = names.split_last().expect("the table has rows");
        assert_eq!(
            PolicyTextError::UnknownKey.to_string(),
            format!(
                "names an unknown key; the keys are {} and {last}",
                rest.join(", ")
            )
        );
    }

    #[test]
    fn the_jws_names_are_the_parsers() {
        for algorithm in &KNOWN_ALGORITHMS {
            let rows: Vec<_> = ALGORITHM_REGISTRY
                .into_iter()
                .filter(|row| row.jws.contains(algorithm))
                .map(|row| row.key)
                .collect();
            assert_eq!(algorithm.policy_keys(), rows, "{}", algorithm.name());
        }
        for row in ALGORITHM_REGISTRY {
            for algorithm in row.jws {
                assert!(KNOWN_ALGORITHMS.contains(algorithm), "{}", row.name);
            }
        }
    }

    #[test]
    fn a_public_keys_policy_key_is_the_row_of_its_form() {
        let rsa = |bits: usize| {
            let mut n = vec![0xff; bits.div_ceil(8)];
            n[0] = 0xff >> (n.len() * 8 - bits);
            PublicKey::Rsa {
                n,
                e: vec![1, 0, 1],
            }
        };
        for row in ALGORITHM_REGISTRY {
            let keys = match row.form {
                KeyForm::Okp(curve) => vec![PublicKey::Okp {
                    curve,
                    x: vec![0; curve.key_len()],
                }],
                KeyForm::Ec(curve) => vec![PublicKey::Ec {
                    curve,
                    x: vec![0; curve.coordinate_len()],
                    y: vec![0; curve.coordinate_len()],
                }],
                KeyForm::Rsa { min_bits, max_bits } => vec![rsa(min_bits), rsa(max_bits)],
            };
            for key in keys {
                assert_eq!(key.policy_key(), row.key, "{}", row.name);
                assert_eq!(key.compatible_algorithms(), row.jws, "{}", row.name);
            }
        }
        // The RSA rows together hold every accepted size.
        let sizes: Vec<_> = ALGORITHM_REGISTRY
            .iter()
            .filter_map(|row| match row.form {
                KeyForm::Rsa { min_bits, max_bits } => Some((min_bits, max_bits)),
                _ => None,
            })
            .collect();
        assert_eq!(
            sizes,
            [
                (RSA_MIN_MODULUS_BITS + 1, RSA_MAX_MODULUS_BITS),
                (RSA_MIN_MODULUS_BITS, RSA_MIN_MODULUS_BITS)
            ]
        );
    }

    #[test]
    fn the_identity_rows_are_the_identity_algorithms() {
        for surface in [Surface::OperatorCredential, Surface::Checker] {
            let rows: Vec<_> = ALGORITHM_REGISTRY
                .iter()
                .filter(|row| row.surfaces.contains(&surface))
                .map(|row| row.key)
                .collect();
            let identities = [KeyAlgorithm::Ed25519, KeyAlgorithm::P256];
            assert_eq!(rows, identities.map(KeyAlgorithm::policy_key));
        }
    }
}
