//! Server-generated opaque IDs (T10.2; identity-registry IR-020 to IR-024).
//!
//! Every object the registry creates gets an ID the service generates, never
//! one the client chooses (IR-020, IR-022). An ID is an opaque string
//! compared byte for byte (IR-024; OQ-IR-4): neither the service nor a
//! client or verifier parses it, so this module has no decode or parse
//! function, and the format below may change without notice. In particular
//! clients MUST NOT change the letter case of an ID: `ten_0abc…` and
//! `ten_0ABC…` are two different IDs.
//!
//! # Sources
//!
//! - Identity-registry IR-020: "All object IDs and public OAuth `client_id`
//!   values MUST be server-generated opaque random identifiers."
//! - IR-023: "ID prefixes indicate type, not authority. A verifier MUST NOT
//!   derive a profile, role or authorization from a prefix."
//! - IR-024: "IDs are opaque strings compared exactly (byte for byte). The
//!   prefixes and the length seen in examples are not part of a frozen ID
//!   format; clients and verifiers MUST NOT parse IDs or rely on a prefix or
//!   length."
//! - IR-057: the `instance_id` is a lowercase hyphenated UUIDv7, so it is not
//!   an [`IdKind`] here.
//! - IR-034: a tenant's `secret_namespace` is "a server-generated opaque
//!   value"; a newly generated one is a DNS-1123 label of a lowercase
//!   prefix, `-` and 26 lowercase Crockford base32 characters of 128
//!   random bits (lead ruling, 2026-12-19, OQ-WR-2 of
//!   `docs/proposals/workload-admin-routes.md`), the prefix `tns` (lead,
//!   S10a-6). It is generated as the kind
//!   [`IdKind::TenantSecretNamespace`] (see "Secret namespaces" below).
//!
//! # Format
//!
//! An ID is the kind's prefix ([`IdKind::prefix`]), its separator
//! ([`IdKind::separator`]: `_`, but `-` for a secret namespace), and a
//! [`ID_BODY_LEN`]-character body: the 128 random bits of 16 bytes, read
//! big-endian as one unsigned 128-bit number, written in Crockford's base32
//! alphabet [`ALPHABET`] (`0123456789abcdefghjkmnpqrstvwxyz`, without `i`,
//! `l`, `o` and `u`), most significant digit first, with no padding and no
//! check symbol. 26 digits hold 130 bits; the top two are zero, so the first
//! body character is one of `0` to `7`. The body is the ULID text layout in
//! lowercase (lead decision, 2026-11-24).
//!
//! - One letter case, lowercase, and nothing else: every ID matches
//!   `^[a-z]{3,4}_[0-9a-hjkmnp-tv-z]{26}$`, at most 31 bytes, well inside the
//!   255-byte bound every ID column has (migrations README, "What 0004
//!   adds"). Since IDs compare byte for byte, an upper-case spelling is
//!   another ID, not an alias (lead decision, 2026-11-24). A secret
//!   namespace is the one exception to the separator (see "Secret
//!   namespaces").
//! - The prefix is cosmetic: it helps a human reading a log or an export
//!   tell a tenant from a grant (IR-023), and nothing parses it
//!   (lead decision, 2026-11-24). The prefixes of the design's
//!   examples are kept where they have three or four letters (`ten`, `usr`,
//!   `wld`, `svc`, `adm`); the others are abbreviated to three or four
//!   letters (inferred).
//! - No generated ID is a reserved actor ID
//!   ([`is_reserved_actor_id`](crate::persistence::registry::is_reserved_actor_id)):
//!   the alphabet and every prefix lack `:`, so no ID begins with
//!   `recovery_key:`, and every ID is longer than `deployment_operator`. A
//!   test checks both for every kind.
//!
//! # Secret namespaces
//!
//! A tenant's `secret_namespace` (IR-034) is no table's `id`, but it is
//! generated as one: [`IdKind::TenantSecretNamespace`], drawn from the same
//! [`IdGenerator`] (so from the same source, the operating system's CSPRNG
//! in production) and encoded by the same [`encode_id`], with the prefix
//! `tns` and the separator `-`: `tns-` and the 26-character body, 30
//! characters matching `^tns-[0-7][0-9a-hjkmnp-tv-z]{25}$`. That is a
//! DNS-1123 label (at most 63 characters of `[a-z0-9-]`, beginning and
//! ending with a letter or a digit), so the value can name a Kubernetes
//! namespace or a Secret's prefix, which an ID's `_` cannot (OQ-WR-2). It
//! carries the 128 random bits of an ID. As an ID, it is opaque and never
//! parsed; the column keeps it unique (`0002`), and an existing value of
//! another form is kept as stored. Tests check the form for every byte
//! pattern and for the production generator.
//!
//! # Generators
//!
//! [`IdGenerator`] is the interface a write path takes. **Its one
//! production caller is the server's start**: `serve()` passes a
//! [`RandomIds`] to the policy mirror (`persistence::registry::mirror`) for
//! the IDs of its audit events, the sink task one for those of its
//! validation records, and the local transport one for the IDs of its
//! bootstrap and recovery (`crate::local_transport`, "Served by
//! `serve()`"). Otherwise the registry writers still take caller-supplied
//! IDs (migrations README, "Rust registry surface"), and the audited
//! writes of [`crate::admin`] take a `&dyn IdGenerator` for every ID they
//! create (and for a tenant's secret namespace), which the admin router's
//! production state makes a [`RandomIds`] ([`crate::admin_http`]).
//!
//! The production generator is [`RandomIds`]: each ID's 16 bytes come from
//! the operating system's CSPRNG through `getrandom::fill` (`getrandom`
//! 0.4.3, tasks §13, "ID randomness"), then [`encode_id`]. The server's
//! start alone constructs it. Tests use the deterministic generator
//! `test_support::SequentialIds`, compiled only with the `test-support`
//! feature.
//!
//! Generating an ID is fallible: [`IdGenerator::new_id`] returns an
//! [`IdError`] when it has no new ID to give. [`RandomIds`] maps a failure
//! of the CSPRNG to [`IdError::SourceFailed`], dropping the operating
//! system's error; it never falls back to a weaker source (a time-seeded
//! or user-space generator, a counter) and never panics. A write path
//! turns the error into a server error (5xx) and writes nothing (lead
//! decision, 2026-11-24). `SequentialIds` returns [`IdError::Exhausted`]
//! once a kind's counter is used up, rather than panic or repeat an ID.

use std::fmt;

/// Crockford's base32 alphabet, lowercase: the digits, then the letters
/// without `i`, `l`, `o` and `u`.
pub const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// The length of an ID's body, after the prefix and its `_`: 26 base32
/// digits for 128 bits.
pub const ID_BODY_LEN: usize = 26;

/// What a generated ID identifies. Each kind is one table's own `id` column;
/// a principal has one kind per `principal.kind`.
///
/// Not a kind (inferred): the `instance_id` (a UUIDv7, IR-057); a service
/// identity, whose ID is its service principal's (`0004`); the rows keyed
/// by other IDs (the list rows, `recovery_state`, `audit_chain_head`) or by
/// a presented value (`consumed_assertion`, keyed by the assertion's `jti`).
/// Other server-generated opaque values and the objects of later slices
/// (OAuth clients, human providers) are not kinds yet: a kind is added when
/// its writer lands, with its own ruling on the character set, since such
/// a value may have to fit another syntax than an ID's (lead decision,
/// 2026-11-24). Two opaque values that are no table's `id` are kinds:
/// [`IdKind::TrustSourceCluster`], a trust source's `cluster_id`, and
/// [`IdKind::TenantSecretNamespace`], a tenant's `secret_namespace`, the
/// one kind of another syntax (see "Secret namespaces" in the module
/// documentation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdKind {
    /// `tenant.id`.
    Tenant,
    /// `principal.id` of a `human` principal.
    HumanPrincipal,
    /// `principal.id` of a `workload` principal.
    WorkloadPrincipal,
    /// `principal.id` of a `service` principal, and so of its service
    /// identity.
    ServicePrincipal,
    /// `resource_server.id`.
    ResourceServer,
    /// `audience_tenant_assignment.id`.
    AudienceAssignment,
    /// `resource_server_checker.id`.
    Checker,
    /// `resource_action.id`.
    ResourceAction,
    /// `trust_keyset.id`.
    TrustKeyset,
    /// `trust_keyset_version.id`.
    TrustKeysetVersion,
    /// `trust_source.id`.
    TrustSource,
    /// `trust_source.cluster_id` of a `kubernetes_token_review` source: an
    /// opaque, server-generated ID owned by the source, never the client's
    /// (OQ-ADR011-1; lead review of S4-2, 2026-12-11). It names the
    /// source's own enrolment of a cluster, not the physical cluster:
    /// several tenants may enrol one physical cluster, each through its own
    /// source and so its own `cluster_id`. An ID's syntax fits the column
    /// (non-empty, at most 255 bytes; `0004`). Its being a kind, with an
    /// ID's syntax, is inferred.
    TrustSourceCluster,
    /// `principal_binding.id`.
    PrincipalBinding,
    /// `service_grant.id`.
    ServiceGrant,
    /// `egress_allowlist_entry.id`.
    EgressEntry,
    /// `issuer_key_version.kid`, the `kid` of the access tokens the key
    /// signs (server-generated: lead decision, 2026-12-30).
    IssuerKey,
    /// `audit_event.id`.
    AuditEvent,
    /// `admin_identity.id`.
    AdminIdentity,
    /// `admin_credential.id`.
    AdminCredential,
    /// `admin_role_binding.id`.
    AdminRoleBinding,
    /// `administrative_operation.id`.
    AdministrativeOperation,
    /// `tenant.secret_namespace` (IR-034): not an ID but a DNS-1123 label,
    /// `tns-` and the 26-character body ([`IdKind::separator`]; lead
    /// ruling, 2026-12-19, OQ-WR-2), generated for each tenant create and
    /// never taken from a request.
    TenantSecretNamespace,
    /// An access token's `jti`.
    AccessToken,
    /// `policy_revision.id`, of a snapshot the token route inserts.
    PolicyRevision,
}

impl IdKind {
    /// Every kind, in declaration order.
    pub const ALL: [IdKind; 24] = [
        IdKind::Tenant,
        IdKind::HumanPrincipal,
        IdKind::WorkloadPrincipal,
        IdKind::ServicePrincipal,
        IdKind::ResourceServer,
        IdKind::AudienceAssignment,
        IdKind::Checker,
        IdKind::ResourceAction,
        IdKind::TrustKeyset,
        IdKind::TrustKeysetVersion,
        IdKind::TrustSource,
        IdKind::TrustSourceCluster,
        IdKind::PrincipalBinding,
        IdKind::ServiceGrant,
        IdKind::EgressEntry,
        IdKind::IssuerKey,
        IdKind::AuditEvent,
        IdKind::AdminIdentity,
        IdKind::AdminCredential,
        IdKind::AdminRoleBinding,
        IdKind::AdministrativeOperation,
        IdKind::TenantSecretNamespace,
        IdKind::AccessToken,
        IdKind::PolicyRevision,
    ];

    /// The cosmetic prefix of this kind's IDs: three or four lowercase ASCII
    /// letters, different for every kind. It indicates type, not authority
    /// (IR-023), and nothing parses it (IR-024).
    pub const fn prefix(self) -> &'static str {
        match self {
            IdKind::Tenant => "ten",
            IdKind::HumanPrincipal => "usr",
            IdKind::WorkloadPrincipal => "wld",
            IdKind::ServicePrincipal => "svc",
            IdKind::ResourceServer => "rsrv",
            IdKind::AudienceAssignment => "asgn",
            IdKind::Checker => "chk",
            IdKind::ResourceAction => "act",
            IdKind::TrustKeyset => "kset",
            IdKind::TrustKeysetVersion => "kver",
            IdKind::TrustSource => "tsrc",
            // The design's export example is `cluster_40ef…`, too long for a
            // prefix, so abbreviated (inferred).
            IdKind::TrustSourceCluster => "clst",
            IdKind::PrincipalBinding => "bind",
            IdKind::ServiceGrant => "grnt",
            IdKind::EgressEntry => "egr",
            IdKind::IssuerKey => "ikey",
            IdKind::AuditEvent => "evt",
            IdKind::AdminIdentity => "adm",
            IdKind::AdminCredential => "cred",
            IdKind::AdminRoleBinding => "role",
            IdKind::AdministrativeOperation => "oper",
            // Named by the lead with S10a-6 (OQ-WR-2).
            IdKind::TenantSecretNamespace => "tns",
            IdKind::AccessToken => "jti",
            IdKind::PolicyRevision => "prv",
        }
    }

    /// The character between this kind's prefix and the body: `_` for an
    /// ID, `-` for a [`IdKind::TenantSecretNamespace`], so that the value
    /// is a DNS-1123 label (OQ-WR-2). Neither is in [`ALPHABET`] or a
    /// prefix.
    pub const fn separator(self) -> char {
        match self {
            IdKind::TenantSecretNamespace => '-',
            _ => '_',
        }
    }
}

/// Generates the IDs of new objects. Every successful call returns a new
/// ID; a write path takes a `&dyn IdGenerator` (or a generic one) so tests
/// can pass a deterministic generator.
pub trait IdGenerator: Send + Sync {
    /// A new ID of `kind`, in the format of [`encode_id`].
    ///
    /// # Errors
    ///
    /// [`IdError`] when the generator cannot give a new ID: its source of
    /// randomness failed, or it is exhausted. The write path writes nothing
    /// and answers with a server error (see "Generators" in the module
    /// documentation); it does not retry with another source.
    fn new_id(&self, kind: IdKind) -> Result<String, IdError>;
}

/// Why an [`IdGenerator`] gave no ID.
///
/// `Display` is fixed text per variant and `Debug` the variant's name: no
/// variant carries a detail of its cause (an operating-system error, a
/// counter, the kind), so neither can leak one into a response or a log. A
/// later generator may add a variant, so the enum is `#[non_exhaustive]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdError {
    /// The source of randomness failed: for [`RandomIds`], the operating
    /// system's CSPRNG. Never answered by falling back to a weaker source.
    SourceFailed,
    /// The generator has no new ID left: a `test_support::SequentialIds`
    /// counter reached `u64::MAX`.
    Exhausted,
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SourceFailed => "the ID generator's source of randomness failed",
            Self::Exhausted => "the ID generator is exhausted",
        })
    }
}

impl std::error::Error for IdError {}

/// The ID of `kind` whose body encodes `random`: [`IdKind::prefix`],
/// [`IdKind::separator`] (`_`, or `-` for a secret namespace) and the 26
/// lowercase Crockford base32 digits of the 16 bytes read as a big-endian
/// 128-bit number (see "Format" in the module documentation). Pure and
/// total: the generators call it with 16 bytes from their source.
pub fn encode_id(kind: IdKind, random: &[u8; 16]) -> String {
    let value = u128::from_be_bytes(*random);
    let prefix = kind.prefix();
    let mut id = String::with_capacity(prefix.len() + 1 + ID_BODY_LEN);
    id.push_str(prefix);
    id.push(kind.separator());
    // Digit `i` holds bits `125 - 5 * i` to `129 - 5 * i`; the first digit's
    // two top bits are beyond bit 127, so zero.
    for digit in 0..ID_BODY_LEN {
        let shift = 5 * (ID_BODY_LEN - 1 - digit);
        // The mask keeps the index below 32, the alphabet's length.
        let index = ((value >> shift) & 0x1f) as usize;
        id.push(char::from(ALPHABET[index]));
    }
    id
}

/// Fills one ID's bytes: `getrandom::fill` in production, a stand-in in
/// this module's unit tests.
type Fill = fn(&mut [u8]) -> Result<(), getrandom::Error>;

/// The production [`IdGenerator`]: every ID encodes 16 fresh bytes from the
/// operating system's CSPRNG (`getrandom::fill`), so it carries 128 random
/// bits (see "Generators" in the module documentation).
///
/// It keeps no state between calls, holds no bytes and logs nothing; a
/// copy is the same generator.
#[derive(Clone, Copy)]
pub struct RandomIds {
    fill: Fill,
}

impl RandomIds {
    /// The generator over the operating system's CSPRNG.
    pub const fn new() -> Self {
        Self {
            fill: getrandom::fill,
        }
    }
}

impl Default for RandomIds {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for RandomIds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RandomIds")
    }
}

impl IdGenerator for RandomIds {
    /// A new ID of `kind`: [`encode_id`] of 16 bytes filled by one call to
    /// the CSPRNG.
    ///
    /// # Errors
    ///
    /// [`IdError::SourceFailed`] when the CSPRNG fails. The operating
    /// system's error is dropped, not carried or logged, and no ID is made
    /// from another source.
    fn new_id(&self, kind: IdKind) -> Result<String, IdError> {
        let mut random = [0u8; 16];
        (self.fill)(&mut random).map_err(|_| IdError::SourceFailed)?;
        Ok(encode_id(kind, &random))
    }
}

/// The deterministic [`IdGenerator`] of tests, compiled only with the
/// `test-support` feature (as `trust::test_support`). Nothing outside tests
/// may enable it, and no endpoint may use it.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod test_support {
    use std::sync::{Mutex, PoisonError};

    use super::{IdError, IdGenerator, IdKind, encode_id};

    /// A counter per [`IdKind`], starting at 1: the `n`th ID of a kind
    /// encodes the 16 bytes `seed` (8 bytes, big-endian) followed by `n`
    /// (8 bytes, big-endian). So two generators with the same seed give the
    /// same sequence for each kind whatever the interleaving of kinds, two
    /// seeds give disjoint IDs, and with seed 0 the first tenant is
    /// `ten_00000000000000000000000001`.
    #[derive(Debug)]
    pub struct SequentialIds {
        seed: u64,
        /// The last count of each kind, indexed by `kind as usize`.
        counters: Mutex<[u64; IdKind::ALL.len()]>,
    }

    impl SequentialIds {
        /// A generator with seed 0.
        pub fn new() -> Self {
            Self::with_seed(0)
        }

        /// A generator whose IDs carry `seed`, so that two generators used
        /// against one database never give the same ID.
        pub fn with_seed(seed: u64) -> Self {
            Self {
                seed,
                counters: Mutex::new([0; IdKind::ALL.len()]),
            }
        }

        /// A generator with seed 0 whose last count of `kind` is `last`,
        /// so tests reach the end of the counter (`u64::MAX`: the next ID
        /// of `kind` is [`IdError::Exhausted`]).
        pub fn with_last_count(kind: IdKind, last: u64) -> Self {
            let ids = Self::new();
            ids.counters.lock().unwrap_or_else(PoisonError::into_inner)[kind as usize] = last;
            ids
        }
    }

    impl Default for SequentialIds {
        fn default() -> Self {
            Self::new()
        }
    }

    impl IdGenerator for SequentialIds {
        /// The next ID of `kind`.
        ///
        /// # Errors
        ///
        /// [`IdError::Exhausted`] after `u64::MAX` IDs of one kind, rather
        /// than panic or repeat one; the counter stays at the end, so every
        /// later call for that kind fails too. Never fails otherwise.
        fn new_id(&self, kind: IdKind) -> Result<String, IdError> {
            let count = {
                let mut counters = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
                let counter = &mut counters[kind as usize];
                *counter = counter.checked_add(1).ok_or(IdError::Exhausted)?;
                *counter
            };
            let mut bytes = [0u8; 16];
            bytes[..8].copy_from_slice(&self.seed.to_be_bytes());
            bytes[8..].copy_from_slice(&count.to_be_bytes());
            Ok(encode_id(kind, &bytes))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::persistence::registry::{
        DEPLOYMENT_OPERATOR_ACTOR, RECOVERY_KEY_ACTOR_PREFIX, is_reserved_actor_id,
    };

    /// Byte patterns for the property checks: the extremes, single bits at
    /// both ends, and a few mixed patterns.
    fn patterns() -> Vec<[u8; 16]> {
        let mut patterns = vec![[0x00; 16], [0xff; 16], [0x55; 16], [0xaa; 16]];
        let mut ascending = [0u8; 16];
        for (i, byte) in ascending.iter_mut().enumerate() {
            *byte = i as u8;
        }
        patterns.push(ascending);
        for bit in [0, 1, 2, 63, 64, 125, 126, 127] {
            patterns.push((1u128 << bit).to_be_bytes());
        }
        patterns.push(u128::MAX.wrapping_sub(1).to_be_bytes());
        patterns
    }

    fn is_body_char(byte: u8) -> bool {
        matches!(byte, b'0'..=b'9' | b'a'..=b'h' | b'j' | b'k' | b'm' | b'n' | b'p'..=b't' | b'v'..=b'z')
    }

    /// Known answers, cross-checked with an independent encoder (Python's
    /// `int.from_bytes(b, "big")`, digit `i` = `(v >> (125 - 5 * i)) & 31`).
    #[test]
    fn known_answers() {
        let cases: [([u8; 16], &str); 6] = [
            ([0x00; 16], "ten_00000000000000000000000000"),
            ([0xff; 16], "ten_7zzzzzzzzzzzzzzzzzzzzzzzzz"),
            (
                [
                    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
                    0x0d, 0x0e, 0x0f,
                ],
                "ten_00041061050r3gg28a1c60t3gf",
            ),
            (
                0x0193_a1b2_c3d4_e5f6_0718_293a_4b5c_6d7e_u128.to_be_bytes(),
                "ten_01jegv5gymwqv0e619795nrvby",
            ),
            (
                (1u128 << 127).to_be_bytes(),
                "ten_40000000000000000000000000",
            ),
            (1u128.to_be_bytes(), "ten_00000000000000000000000001"),
        ];
        for (bytes, expected) in cases {
            assert_eq!(encode_id(IdKind::Tenant, &bytes), expected);
            // A secret namespace is the same body under `tns-`.
            let namespace = encode_id(IdKind::TenantSecretNamespace, &bytes);
            assert_eq!(namespace, expected.replacen("ten_", "tns-", 1));
        }
        // The digit values 6 to 31, then 0 to 7 three times and 0, 1: so
        // every alphabet position is pinned.
        let mut value = 0u128;
        for digit in 6..32u128 {
            value = (value << 5) | digit;
        }
        assert_eq!(
            encode_id(IdKind::Checker, &value.to_be_bytes()),
            "chk_6789abcdefghjkmnpqrstvwxyz"
        );
        let mut value = 0u128;
        for digit in 0..26u128 {
            value = (value << 5) | (digit % 8);
        }
        assert_eq!(
            encode_id(IdKind::Checker, &value.to_be_bytes()),
            "chk_01234567012345670123456701"
        );
    }

    #[test]
    fn the_alphabet_is_crockford_lowercase() {
        assert_eq!(ALPHABET.len(), 32);
        assert!(ALPHABET.iter().all(|&b| is_body_char(b)));
        assert_eq!(ALPHABET.iter().collect::<HashSet<_>>().len(), 32);
        assert!(ALPHABET.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn every_kind_has_a_distinct_short_lowercase_prefix() {
        let mut prefixes = HashSet::new();
        for kind in IdKind::ALL {
            let prefix = kind.prefix();
            assert!((3..=4).contains(&prefix.len()), "{kind:?}");
            assert!(prefix.bytes().all(|b| b.is_ascii_lowercase()), "{kind:?}");
            assert!(prefixes.insert(prefix), "{kind:?}");
        }
        // `ALL` lists every kind once, in declaration order, so `kind as
        // usize` indexes it.
        for (index, kind) in IdKind::ALL.into_iter().enumerate() {
            assert_eq!(kind as usize, index);
        }
    }

    /// Length, character set, case, prefix and separator for every kind and
    /// pattern: `_` for every kind but the secret namespace's `-`.
    #[test]
    fn every_id_is_prefix_separator_and_26_lowercase_digits() {
        for kind in IdKind::ALL {
            let separator = match kind {
                IdKind::TenantSecretNamespace => '-',
                _ => '_',
            };
            assert_eq!(kind.separator(), separator, "{kind:?}");
            assert!(!ALPHABET.contains(&(separator as u8)), "{kind:?}");
            for bytes in patterns() {
                let id = encode_id(kind, &bytes);
                let (prefix, body) = id.split_at(kind.prefix().len());
                assert_eq!(prefix, kind.prefix(), "{id}");
                let body = body.strip_prefix(separator).expect(&id);
                assert_eq!(body.len(), ID_BODY_LEN, "{id}");
                assert!(body.bytes().all(is_body_char), "{id}");
                assert!(matches!(body.as_bytes()[0], b'0'..=b'7'), "{id}");
                assert_eq!(id, id.to_ascii_lowercase(), "{id}");
                assert!(id.len() <= 31 && id.is_ascii(), "{id}");
            }
        }
    }

    /// Whether `value` is a DNS-1123 label (RFC 1123 as Kubernetes reads
    /// it): 1 to 63 characters of `[a-z0-9-]`, beginning and ending with a
    /// letter or a digit.
    fn is_dns_1123_label(value: &str) -> bool {
        let bytes = value.as_bytes();
        let alphanumeric = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        (1..=63).contains(&bytes.len())
            && bytes.iter().all(|b| alphanumeric(b) || *b == b'-')
            && bytes.first().is_some_and(alphanumeric)
            && bytes.last().is_some_and(alphanumeric)
    }

    /// The form of a secret namespace (IR-034, OQ-WR-2): `tns`, `-`, and 26
    /// lowercase Crockford characters, the first of `0` to `7` (128 bits),
    /// 30 characters in all, a DNS-1123 label; an ID's `_` would not be one.
    /// The checker itself refuses what is not a label.
    #[test]
    fn a_secret_namespace_is_a_dns_1123_label_of_128_bits() {
        assert_eq!(IdKind::TenantSecretNamespace.prefix(), "tns");
        for bytes in patterns() {
            let namespace = encode_id(IdKind::TenantSecretNamespace, &bytes);
            assert_secret_namespace(&namespace);
            assert!(!is_dns_1123_label(&encode_id(IdKind::Tenant, &bytes)));
        }
        for refused in [
            "",
            "-tns",
            "tns-",
            "Tns-0",
            "tns_0",
            "tns.0",
            &"a".repeat(64),
        ] {
            assert!(!is_dns_1123_label(refused), "{refused}");
        }
        assert!(is_dns_1123_label(&"a".repeat(63)));
    }

    /// Asserts that `namespace` has a generated secret namespace's form.
    #[track_caller]
    fn assert_secret_namespace(namespace: &str) {
        assert_eq!(namespace.len(), 30, "{namespace}");
        assert!(is_dns_1123_label(namespace), "{namespace}");
        let body = namespace.strip_prefix("tns-").expect(namespace);
        assert_eq!(body.len(), ID_BODY_LEN, "{namespace}");
        assert!(body.bytes().all(is_body_char), "{namespace}");
        assert!(matches!(body.as_bytes()[0], b'0'..=b'7'), "{namespace}");
        assert!(!is_reserved_actor_id(namespace), "{namespace}");
    }

    /// Different bytes give different IDs, and the encoding is the same for
    /// the same input.
    #[test]
    fn the_encoding_is_injective_on_the_patterns() {
        let ids: HashSet<String> = patterns()
            .iter()
            .map(|b| encode_id(IdKind::AuditEvent, b))
            .collect();
        assert_eq!(ids.len(), patterns().len());
        for bytes in patterns() {
            assert_eq!(
                encode_id(IdKind::AuditEvent, &bytes),
                encode_id(IdKind::AuditEvent, &bytes)
            );
        }
    }

    /// No generated ID is reserved, by construction: `is_reserved_actor_id`
    /// reserves exactly `deployment_operator` and every ID beginning with
    /// `recovery_key:`. No prefix and no alphabet character is `:`, and every
    /// ID is longer than `deployment_operator`.
    #[test]
    fn no_generated_id_is_a_reserved_actor_id() {
        assert!(RECOVERY_KEY_ACTOR_PREFIX.contains(':'));
        assert!(!ALPHABET.contains(&b':'));
        for kind in IdKind::ALL {
            assert!(!kind.prefix().contains(':'), "{kind:?}");
            assert!(
                kind.prefix().len() + 1 + ID_BODY_LEN > DEPLOYMENT_OPERATOR_ACTOR.len(),
                "{kind:?}"
            );
            for bytes in patterns() {
                let id = encode_id(kind, &bytes);
                assert!(!is_reserved_actor_id(&id), "{id}");
                assert!(!id.contains(':'), "{id}");
            }
        }
    }

    /// `RandomIds` with a stand-in for the CSPRNG. Each test runs on its
    /// own thread, so the thread-local log is the test's own.
    mod random {
        use std::cell::RefCell;
        use std::collections::HashSet;

        use super::super::{ALPHABET, ID_BODY_LEN, IdError, IdGenerator, IdKind, RandomIds};
        use super::is_body_char;
        use crate::persistence::registry::is_reserved_actor_id;

        thread_local! {
            /// The buffer length of every call to a recording filler.
            static CALLS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
        }

        fn record(len: usize) -> usize {
            CALLS.with(|calls| {
                calls.borrow_mut().push(len);
                calls.borrow().len()
            })
        }

        fn calls() -> Vec<usize> {
            CALLS.with(|calls| calls.borrow().clone())
        }

        /// A CSPRNG that fails, after scribbling on the buffer, so that an
        /// ID made from the buffer anyway would be visible.
        fn failing(bytes: &mut [u8]) -> Result<(), getrandom::Error> {
            record(bytes.len());
            bytes.fill(0x5a);
            Err(getrandom::Error::UNEXPECTED)
        }

        /// The bytes `0x00, 0x01, ..., 0x0f`.
        fn ascending(bytes: &mut [u8]) -> Result<(), getrandom::Error> {
            record(bytes.len());
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = i as u8;
            }
            Ok(())
        }

        /// The call's number, big-endian in the last 8 bytes, and `0xa5`
        /// before them: every call gives other bytes.
        fn numbered(bytes: &mut [u8]) -> Result<(), getrandom::Error> {
            let call = record(bytes.len()) as u64;
            let (high, low) = bytes.split_at_mut(8);
            high.fill(0xa5);
            low.copy_from_slice(&call.to_be_bytes());
            Ok(())
        }

        /// A failure of the source is `SourceFailed`, every time, with no
        /// ID from another source and no panic; the source was asked once
        /// per call.
        #[test]
        fn a_failing_source_is_source_failed_and_no_id() {
            let ids = RandomIds { fill: failing };
            for kind in IdKind::ALL {
                assert_eq!(ids.new_id(kind), Err(IdError::SourceFailed), "{kind:?}");
            }
            assert_eq!(calls(), vec![16; IdKind::ALL.len()]);
            // The error says nothing of its cause.
            assert_eq!(
                IdError::SourceFailed.to_string(),
                "the ID generator's source of randomness failed"
            );
            assert_eq!(format!("{:?}", IdError::SourceFailed), "SourceFailed");
        }

        /// The ID encodes the source's 16 bytes, big-endian, under the
        /// requested kind's prefix.
        #[test]
        fn the_id_encodes_the_sources_bytes_for_the_requested_kind() {
            let ids = RandomIds { fill: ascending };
            // Known answers (`known_answers` above).
            assert_eq!(
                ids.new_id(IdKind::Tenant).unwrap(),
                "ten_00041061050r3gg28a1c60t3gf"
            );
            assert_eq!(
                ids.new_id(IdKind::AdministrativeOperation).unwrap(),
                "oper_00041061050r3gg28a1c60t3gf"
            );
            assert_eq!(
                ids.new_id(IdKind::TenantSecretNamespace).unwrap(),
                "tns-00041061050r3gg28a1c60t3gf"
            );
            for kind in IdKind::ALL {
                assert_eq!(
                    ids.new_id(kind).unwrap(),
                    format!(
                        "{}{}00041061050r3gg28a1c60t3gf",
                        kind.prefix(),
                        kind.separator()
                    )
                );
            }
            assert_eq!(calls(), vec![16; 3 + IdKind::ALL.len()]);
        }

        /// One call to the source per ID, with a 16-byte buffer, and fresh
        /// bytes for every ID: other bytes, another ID.
        #[test]
        fn every_id_asks_the_source_once_for_fresh_bytes() {
            let ids = RandomIds { fill: numbered };
            let mut seen = HashSet::new();
            for n in 1..=50u64 {
                let id = ids.new_id(IdKind::AuditEvent).unwrap();
                let mut bytes = [0xa5u8; 16];
                bytes[8..].copy_from_slice(&n.to_be_bytes());
                assert_eq!(id, super::super::encode_id(IdKind::AuditEvent, &bytes));
                assert!(seen.insert(id));
                assert_eq!(calls().len() as u64, n);
            }
            assert!(calls().iter().all(|len| *len == 16));
            // A copy shares no state: it asks the source again.
            let copy = ids;
            assert_eq!(
                copy.new_id(IdKind::AuditEvent).unwrap(),
                super::super::encode_id(IdKind::AuditEvent, &{
                    let mut bytes = [0xa5u8; 16];
                    bytes[8..].copy_from_slice(&51u64.to_be_bytes());
                    bytes
                })
            );
        }

        /// The value of one body character.
        fn digit(c: u8) -> u32 {
            ALPHABET.iter().position(|&a| a == c).unwrap() as u32
        }

        /// The real CSPRNG: every ID has the format, none is reserved, all
        /// are distinct, and their bits are neither constant nor mostly
        /// zero (a counter or an all-zero buffer would be). Nothing here
        /// depends on which random bytes came: the bounds fail for real
        /// randomness with a probability far below `2^-100`.
        #[test]
        fn the_production_generator_gives_well_formed_distinct_random_ids() {
            let ids = RandomIds::default();
            let mut seen = HashSet::new();
            let mut ones = 0u32;
            let mut bits = 0u32;
            for _ in 0..20 {
                for kind in IdKind::ALL {
                    let id = ids.new_id(kind).unwrap();
                    let body = id
                        .strip_prefix(kind.prefix())
                        .and_then(|rest| rest.strip_prefix(kind.separator()))
                        .expect(&id);
                    if kind == IdKind::TenantSecretNamespace {
                        super::assert_secret_namespace(&id);
                    }
                    assert!((3..=4).contains(&kind.prefix().len()), "{id}");
                    assert!(
                        kind.prefix().bytes().all(|b| b.is_ascii_lowercase()),
                        "{id}"
                    );
                    assert_eq!(body.len(), ID_BODY_LEN, "{id}");
                    assert!(body.bytes().all(is_body_char), "{id}");
                    assert!(matches!(body.as_bytes()[0], b'0'..=b'7'), "{id}");
                    assert!(!is_reserved_actor_id(&id), "{id}");
                    // The 125 bits below the first character.
                    for &c in &body.as_bytes()[1..] {
                        ones += digit(c).count_ones();
                        bits += 5;
                    }
                    assert!(seen.insert(id.clone()), "{id}");
                }
            }
            assert_eq!(seen.len(), 20 * IdKind::ALL.len());
            // 55,000 bits (20 of each of the 22 kinds): half are ones, give
            // or take far fewer than the 2,750 (23 standard deviations) the
            // bounds allow.
            assert_eq!(bits, 20 * 22 * 125);
            assert_eq!(IdKind::ALL.len(), 22);
            assert!(
                (bits * 45 / 100..=bits * 55 / 100).contains(&ones),
                "{ones} of {bits} bits are ones"
            );
        }

        /// The production generator fills from `getrandom::fill` and from
        /// nothing else, a property no output can show (a seeded
        /// user-space generator would pass the test above): the
        /// constructor names it, and so does `Default`.
        #[test]
        fn the_production_generator_is_getrandom_fill() {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/ids.rs");
            let source = std::fs::read_to_string(path).unwrap();
            let library = &source[..source.find("\n#[cfg(test)]\nmod tests").unwrap()];
            let code: String = library
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .flat_map(str::chars)
                .filter(|c| !c.is_whitespace())
                .collect();
            assert!(code.contains("pubconstfnnew()->Self{Self{fill:getrandom::fill,}}"));
            assert!(code.contains("implDefaultforRandomIds{fndefault()->Self{Self::new()}}"));
            // The one place a `RandomIds` is built, and the one filler.
            assert_eq!(code.matches("fill:").count(), 2, "{code}");
            assert_eq!(code.matches("getrandom::").count(), 2);
            assert_eq!(code.matches("getrandom::fill").count(), 1);
            // The field is private and `Fill` is named only by the struct and
            // its type alias, so no other constructor can build one.
            assert!(code.contains("pubstructRandomIds{fill:Fill,}"));
            assert_eq!(code.matches("Fill").count(), 2, "{code}");
        }

        #[test]
        fn is_send_sync_and_debug_shows_no_state() {
            fn generator(_: &dyn IdGenerator) {}
            generator(&RandomIds::new());
            assert_eq!(format!("{:?}", RandomIds::new()), "RandomIds");
        }
    }

    #[cfg(feature = "test-support")]
    mod sequential {
        use super::super::{IdError, IdGenerator, IdKind, test_support::SequentialIds};
        use std::collections::HashSet;

        #[test]
        fn counts_per_kind_from_one() {
            let ids = SequentialIds::new();
            assert_eq!(
                ids.new_id(IdKind::Tenant).unwrap(),
                "ten_00000000000000000000000001"
            );
            assert_eq!(
                ids.new_id(IdKind::WorkloadPrincipal).unwrap(),
                "wld_00000000000000000000000001"
            );
            assert_eq!(
                ids.new_id(IdKind::Tenant).unwrap(),
                "ten_00000000000000000000000002"
            );
            // A secret namespace counts on its own, under `tns-`.
            assert_eq!(
                ids.new_id(IdKind::TenantSecretNamespace).unwrap(),
                "tns-00000000000000000000000001"
            );
            let seeded = SequentialIds::with_seed(1);
            // The seed is the high 64 bits: 2^64 + 1.
            assert_eq!(
                seeded.new_id(IdKind::Tenant).unwrap(),
                "ten_0000000000000g000000000001"
            );
        }

        #[test]
        fn is_reproducible_whatever_the_interleaving() {
            let first = SequentialIds::with_seed(7);
            let second = SequentialIds::with_seed(7);
            let a: Vec<String> = (0..5)
                .map(|_| first.new_id(IdKind::ServiceGrant).unwrap())
                .collect();
            // Other kinds in between do not move the grant counter.
            let mut b = Vec::new();
            for _ in 0..5 {
                second.new_id(IdKind::AuditEvent).unwrap();
                b.push(second.new_id(IdKind::ServiceGrant).unwrap());
            }
            assert_eq!(a, b);
        }

        #[test]
        fn gives_distinct_ids_across_kinds_counts_and_seeds() {
            let mut seen = HashSet::new();
            for seed in [0, 1, u64::MAX] {
                let ids = SequentialIds::with_seed(seed);
                for kind in IdKind::ALL {
                    for _ in 0..50 {
                        let id = ids.new_id(kind).unwrap();
                        assert!(id.starts_with(kind.prefix()), "{id}");
                        assert!(seen.insert(id.clone()), "{id}");
                    }
                }
            }
            assert_eq!(seen.len(), 3 * IdKind::ALL.len() * 50);
        }

        /// At the end of a kind's counter the generator returns
        /// `Exhausted`, again on every later call, instead of panicking or
        /// wrapping to an ID it gave before; the other kinds go on.
        #[test]
        fn an_exhausted_counter_is_an_error_not_a_panic_or_a_repeat() {
            let ids = SequentialIds::with_last_count(IdKind::Tenant, u64::MAX - 1);
            assert_eq!(
                ids.new_id(IdKind::Tenant),
                Ok("ten_0000000000000fzzzzzzzzzzzz".to_owned())
            );
            for _ in 0..2 {
                assert_eq!(ids.new_id(IdKind::Tenant), Err(IdError::Exhausted));
            }
            assert_eq!(
                ids.new_id(IdKind::AuditEvent),
                Ok("evt_00000000000000000000000001".to_owned())
            );
        }

        #[test]
        fn is_send_and_sync() {
            fn generator(_: &dyn IdGenerator) {}
            generator(&SequentialIds::default());
        }
    }
}
