//! The deployment's signature algorithm policy
//! (`docs/proposals/signature-algorithm-policy.md`, sections 2 and 3;
//! slice 1a; `blocked`, slice 4): six policy keys, each `allowed`,
//! `flagged`, `refused` or `blocked`, with every key `allowed` by default
//! (the user, 2026-12-04, U1 and U2).
//!
//! This module is pure: no I/O and no dependency on the registry. It holds
//! the policy's two texts, the widening rule of W1 and the start's
//! "nothing usable" rule; the deployment variable is read by
//! [`crate::persistence::signature_algorithms_from_lookup`], the row is
//! written by [`crate::persistence::registry::mirror`], and a keyset key's
//! policy key is derived by [`PublicKey::policy_key`](crate::jwk::PublicKey::policy_key).
//! The enforcement is [`crate::algorithm_enforcement`]'s (slices 2 and 4).
//!
//! # Keys
//!
//! A key names a key algorithm, not a JWS name (the proposal's pick):
//! `ed25519` (an `OKP` Ed25519 key, an Ed25519 identity), `p256`, `p384`
//! and `p521` (an `EC` key on that curve; `p256` also a P-256 identity),
//! `rsa2048` (an `RSA` key whose modulus is exactly 2048 bits) and `rsa`
//! (an `RSA` key with any other accepted modulus, 2049 to 8192 bits). The
//! policy only narrows each surface's built-in set. The recovery key is
//! exempt (U1; it stays exempt, the owner, 2026-12-12): no key names it, and
//! `ed25519` set to `flagged` or `refused` applies to keysets and identities
//! only, and the server says so in a WARN at start
//! ([`AlgorithmPolicy::recovery_key_exempt`]). A key added later starts
//! `allowed` (the owner, 2026-12-12), as a key the setting does not name.
//!
//! # States
//!
//! `allowed`, `flagged` and `refused` (U2: refuse new only), and `blocked`
//! (slice 4, promoted to release scope by the owner, 2026-12-12): new use
//! refused exactly as `refused` refuses it, and an operator credential
//! already enrolled on the key refused at every admin request
//! ([`AlgorithmState::refuses_new_use`]; the request check is
//! `admin_http`'s). The row's `CHECK` (`0002`) admitted `blocked` before its
//! enforcement, so it needed no migration.
//!
//! # The two texts
//!
//! - **The setting** ([`AlgorithmPolicy::parse_setting`]), the value of
//!   `SKYOAUTH_SIGNATURE_ALGORITHMS`: a comma-separated list of
//!   `key=state`, in any order; a key not named is `allowed`, and an empty
//!   text is every key `allowed`. An unknown key or state, a repeated key,
//!   white space, an empty entry or any other syntax is refused, with an
//!   error that never repeats the text.
//! - **The canonical text** ([`AlgorithmPolicy::canonical`],
//!   [`AlgorithmPolicy::parse_canonical`]), the row's
//!   `signature_algorithm_policy`: every key, in byte-wise order (so `rsa`
//!   before `rsa2048`), `key=state` joined by commas. The all-`allowed`
//!   text is [`DEFAULT_CANONICAL`], the column's `DEFAULT`.
//!
//! # A row written by another release
//!
//! The row may hold keys this release does not know, or lack a key added
//! after the first release. The six first-release keys are required; a
//! later key that is missing reads `allowed`, and an unknown key is not
//! enforced ([`unknown_keys`]). A write keeps every unknown entry as it is
//! ([`AlgorithmPolicy::canonical_keeping`]), so an older release never
//! removes what a newer one configured. The setting still refuses an
//! unknown key.
//!
//! # Widening (W1)
//!
//! A move of a key out of `refused` (to `flagged` or `allowed`) is a
//! widening (D3: it can make a request succeed that failed before), and so
//! is a move out of `blocked` to any other state, `refused` included (an
//! existing credential on the key would authenticate again); `flagged` to
//! `allowed` is not, and every other move is a narrowing
//! ([`AlgorithmPolicy::widened_keys`]). A start whose configuration widens
//! a key against the row is refused unless
//! `SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING` is exactly
//! [`acknowledgement`]`(event, from, to)`: the ID of the latest
//! `instance_security_policy.change_algorithms` event (or `initial`), the
//! row's canonical text and the configured canonical text, the row's unknown
//! entries kept in it, so they never count as widened.
//!
//! # Nothing usable
//!
//! [`AlgorithmPolicy::check_usable`]: a policy that refuses both `ed25519`
//! and `p256` (no operator credential or checker could be enrolled) or all
//! six keys (no keyset key could be uploaded) refuses the start (the
//! proposal's pick); a `blocked` key counts as `refused` here. `flagged`
//! counts as usable, and the recovery key needs no rule.

use std::fmt;

use crate::algorithm_registry::{ALGORITHM_REGISTRY, Surface};

/// A policy key: a key algorithm the policy names (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyKey {
    /// Ed25519 (`OKP`/`Ed25519`, `EdDSA`; an Ed25519 identity).
    Ed25519,
    /// ECDSA P-256 (`EC`/`P-256`, `ES256`; a P-256 identity).
    P256,
    /// ECDSA P-384 (`EC`/`P-384`, `ES384`).
    P384,
    /// ECDSA P-521 (`EC`/`P-521`, `ES512`).
    P521,
    /// RSA with a modulus of 2049 to 8192 bits (`RS256`, `PS256`).
    Rsa,
    /// RSA with a modulus of exactly 2048 bits (`RS256`, `PS256`).
    Rsa2048,
}

/// The modulus size, in bits, of an RSA key on [`PolicyKey::Rsa2048`];
/// every other size is [`PolicyKey::Rsa`] (the proposal's pick; the user,
/// 2026-12-04, U1).
pub const RSA2048_MODULUS_BITS: usize = 2048;

/// Every policy key, in the canonical text's order (byte-wise by name).
pub const POLICY_KEYS: [PolicyKey; 6] = [
    PolicyKey::Ed25519,
    PolicyKey::P256,
    PolicyKey::P384,
    PolicyKey::P521,
    PolicyKey::Rsa,
    PolicyKey::Rsa2048,
];

impl PolicyKey {
    /// The key's name in both texts.
    pub const fn name(self) -> &'static str {
        ALGORITHM_REGISTRY[self.index()].name
    }

    /// The key named `name`, byte for byte.
    pub fn from_name(name: &str) -> Option<Self> {
        POLICY_KEYS.into_iter().find(|key| key.name() == name)
    }

    /// The key's position in [`POLICY_KEYS`].
    const fn index(self) -> usize {
        match self {
            Self::Ed25519 => 0,
            Self::P256 => 1,
            Self::P384 => 2,
            Self::P521 => 3,
            Self::Rsa => 4,
            Self::Rsa2048 => 5,
        }
    }
}

impl fmt::Display for PolicyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The state of a policy key (U2; `blocked`, slice 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlgorithmState {
    /// As today.
    Allowed,
    /// Accepted and warned (audit, WARN log; slice 2 on).
    Flagged,
    /// New use refused (slice 2 on); existing objects keep working.
    Refused,
    /// New use refused exactly as [`Self::Refused`] refuses it (the same
    /// writers, errors and events), and an operator credential already
    /// enrolled on the key refused at every admin request (slice 4). The
    /// other existing objects (checkers, keyset versions) have no
    /// verification path yet that could refuse them.
    Blocked,
}

/// Every state, in the order the docs list them.
pub const ALGORITHM_STATES: [AlgorithmState; 4] = [
    AlgorithmState::Allowed,
    AlgorithmState::Flagged,
    AlgorithmState::Refused,
    AlgorithmState::Blocked,
];

impl AlgorithmState {
    /// The state's name in both texts.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Flagged => "flagged",
            Self::Refused => "refused",
            Self::Blocked => "blocked",
        }
    }

    /// The state named `name`, byte for byte.
    pub fn from_name(name: &str) -> Option<Self> {
        ALGORITHM_STATES
            .into_iter()
            .find(|state| state.name() == name)
    }

    /// Whether a new use of a key in this state is refused: `refused` and
    /// `blocked`, which refuse it alike.
    pub const fn refuses_new_use(self) -> bool {
        matches!(self, Self::Refused | Self::Blocked)
    }
}

impl fmt::Display for AlgorithmState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The canonical text of the default policy, every key `allowed`: the
/// `DEFAULT` of `instance_security_policy.signature_algorithm_policy`
/// (`0002`).
pub const DEFAULT_CANONICAL: &str =
    "ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";

/// The keys a row's text must hold: those of the first release. Frozen: a
/// key added later is not required, so a row written before it stays
/// readable.
const FIRST_RELEASE_KEYS: [PolicyKey; 6] = [
    PolicyKey::Ed25519,
    PolicyKey::P256,
    PolicyKey::P384,
    PolicyKey::P521,
    PolicyKey::Rsa,
    PolicyKey::Rsa2048,
];

/// The entries of the row's text `text` whose key this release does not
/// know, in the text's order. `text` is one
/// [`AlgorithmPolicy::parse_canonical`] accepts.
fn unknown_entries(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.split(',').filter_map(|entry| {
        let (key, _) = entry.split_once('=')?;
        PolicyKey::from_name(key).is_none().then_some((key, entry))
    })
}

/// The keys of the row's text `text` that this release does not know and so
/// does not enforce.
pub fn unknown_keys(text: &str) -> Vec<&str> {
    unknown_entries(text).map(|(key, _)| key).collect()
}

/// The `<event>` of an [`acknowledgement`] while the instance has no
/// `instance_security_policy.change_algorithms` event.
pub const INITIAL_EVENT: &str = "initial";

/// The signature algorithm policy: one [`AlgorithmState`] per
/// [`PolicyKey`]. The default is every key `allowed` (U1). `Display` is the
/// canonical text; a policy is not secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AlgorithmPolicy {
    states: [AlgorithmState; POLICY_KEYS.len()],
}

impl Default for AlgorithmPolicy {
    fn default() -> Self {
        Self {
            states: [AlgorithmState::Allowed; POLICY_KEYS.len()],
        }
    }
}

/// Why a policy text is refused. `Display` and `Debug` name the rule,
/// never the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyTextError {
    /// Not a comma-separated list of `key=state`: an empty entry, an entry
    /// with no `=` or more than one, white space, or a byte outside
    /// lowercase letters, digits, `=` and `,`.
    Syntax,
    /// A key that is not one of [`POLICY_KEYS`].
    UnknownKey,
    /// A state that is not one of [`ALGORITHM_STATES`].
    UnknownState,
    /// A key named twice.
    RepeatedKey,
    /// A well-formed text that is not the canonical one (the row's text
    /// only): a first-release key missing, or a key out of order.
    NotCanonical,
}

impl fmt::Display for PolicyTextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Syntax => {
                "is not a comma-separated list of key=state, without white space or an empty \
                 entry, in lowercase ASCII only (letters a to z, digits, = and ,)"
            }
            Self::UnknownKey => {
                "names an unknown key; the keys are ed25519, p256, p384, p521, rsa and rsa2048"
            }
            Self::UnknownState => {
                "names an unknown state; the states are allowed, flagged, refused and blocked"
            }
            Self::RepeatedKey => "names a key more than once",
            Self::NotCanonical => {
                "is not the canonical text: each key once, in order, none of the first \
                 release's missing"
            }
        })
    }
}

impl std::error::Error for PolicyTextError {}

/// A policy that leaves a surface nothing usable (see the module docs),
/// which the start refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NothingUsable {
    /// `ed25519` and `p256` both `refused` or `blocked`, another key not:
    /// no operator credential or checker could be enrolled.
    Identities,
    /// All six keys `refused` or `blocked`: no keyset key could be uploaded
    /// either.
    Everything,
}

impl fmt::Display for NothingUsable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Identities => {
                "refuses both ed25519 and p256, so no operator credential or checker could be \
                 enrolled (blocked counts as refused)"
            }
            Self::Everything => {
                "refuses every key, so no operator credential, checker or keyset key could be \
                 enrolled (blocked counts as refused)"
            }
        })
    }
}

impl std::error::Error for NothingUsable {}

impl AlgorithmPolicy {
    /// The state of `key`.
    pub const fn state(&self, key: PolicyKey) -> AlgorithmState {
        self.states[key.index()]
    }

    /// This policy with `key` in `state`.
    #[must_use]
    pub fn with(mut self, key: PolicyKey, state: AlgorithmState) -> Self {
        self.states[key.index()] = state;
        self
    }

    /// The keys in `state`, in canonical order.
    pub fn keys_in(&self, state: AlgorithmState) -> Vec<PolicyKey> {
        POLICY_KEYS
            .into_iter()
            .filter(|&key| self.state(key) == state)
            .collect()
    }

    /// The canonical text (see the module docs).
    pub fn canonical(&self) -> String {
        self.to_string()
    }

    /// Parses the setting's text (see the module docs, "The two texts"):
    /// empty is every key `allowed`; a key not named is `allowed`.
    ///
    /// # Errors
    ///
    /// [`PolicyTextError`], never [`PolicyTextError::NotCanonical`].
    pub fn parse_setting(text: &str) -> Result<Self, PolicyTextError> {
        let mut policy = Self::default();
        if text.is_empty() {
            return Ok(policy);
        }
        let mut named = [false; POLICY_KEYS.len()];
        for entry in entries(text)? {
            let (key, state) = entry?;
            let key = PolicyKey::from_name(key).ok_or(PolicyTextError::UnknownKey)?;
            let state = AlgorithmState::from_name(state).ok_or(PolicyTextError::UnknownState)?;
            if named[key.index()] {
                return Err(PolicyTextError::RepeatedKey);
            }
            named[key.index()] = true;
            policy = policy.with(key, state);
        }
        Ok(policy)
    }

    /// Parses the row's text, byte for byte: each key once, in byte-wise
    /// order, none of the first release's missing (the module docs, "A row
    /// written by another release"). The row's `CHECK` admits no other order
    /// or syntax; a reader that finds a text refused here treats the row as
    /// no policy at all.
    ///
    /// # Errors
    ///
    /// [`PolicyTextError`], never [`PolicyTextError::UnknownKey`].
    pub fn parse_canonical(text: &str) -> Result<Self, PolicyTextError> {
        if text.is_empty() {
            return Err(PolicyTextError::NotCanonical);
        }
        let mut policy = Self::default();
        let mut named = [false; POLICY_KEYS.len()];
        let mut previous = "";
        for entry in entries(text)? {
            let (name, state) = entry?;
            let state = AlgorithmState::from_name(state).ok_or(PolicyTextError::UnknownState)?;
            if name == previous {
                return Err(PolicyTextError::RepeatedKey);
            }
            if name < previous {
                return Err(PolicyTextError::NotCanonical);
            }
            previous = name;
            if let Some(key) = PolicyKey::from_name(name) {
                named[key.index()] = true;
                policy = policy.with(key, state);
            }
        }
        if FIRST_RELEASE_KEYS.iter().any(|key| !named[key.index()]) {
            return Err(PolicyTextError::NotCanonical);
        }
        Ok(policy)
    }

    /// The text that writes this policy over the row's text `stored`: the
    /// canonical text, with the entries of `stored` this release does not
    /// know kept, each in its place in the order.
    pub fn canonical_keeping(&self, stored: &str) -> String {
        let mut entries: Vec<(&str, String)> = POLICY_KEYS
            .into_iter()
            .map(|key| (key.name(), format!("{key}={}", self.state(key))))
            .collect();
        entries.extend(unknown_entries(stored).map(|(key, entry)| (key, entry.to_owned())));
        entries.sort_unstable_by_key(|&(key, _)| key);
        let entries: Vec<String> = entries.into_iter().map(|(_, entry)| entry).collect();
        entries.join(",")
    }

    /// The keys this policy (the configured one) widens against `from`
    /// (the row's), in canonical order: `refused` in `from` and `flagged`
    /// or `allowed` here, or `blocked` in `from` and any other state here,
    /// `refused` included. Empty when the move is a narrowing, a removal of
    /// a flag or no change.
    pub fn widened_keys(&self, from: &Self) -> Vec<PolicyKey> {
        POLICY_KEYS
            .into_iter()
            .filter(|&key| match from.state(key) {
                AlgorithmState::Refused => !self.state(key).refuses_new_use(),
                AlgorithmState::Blocked => self.state(key) != AlgorithmState::Blocked,
                AlgorithmState::Allowed | AlgorithmState::Flagged => false,
            })
            .collect()
    }

    /// Whether this policy leaves every surface something usable (see the
    /// module docs); a `blocked` key counts as `refused`. The recovery key
    /// needs no rule: it is exempt.
    ///
    /// # Errors
    ///
    /// [`NothingUsable`], which the start refuses.
    pub fn check_usable(&self) -> Result<(), NothingUsable> {
        let refused = |key: PolicyKey| self.state(key).refuses_new_use();
        if POLICY_KEYS.into_iter().all(refused) {
            return Err(NothingUsable::Everything);
        }
        if ALGORITHM_REGISTRY
            .iter()
            .filter(|row| row.surfaces.contains(&Surface::OperatorCredential))
            .all(|row| refused(row.key))
        {
            return Err(NothingUsable::Identities);
        }
        Ok(())
    }

    /// Whether the start says, in a WARN, that the recovery key is exempt
    /// (U1): `ed25519` is not `allowed`, yet the recovery key stays
    /// Ed25519 with exactly today's checks.
    pub fn recovery_key_exempt(&self) -> bool {
        self.state(PolicyKey::Ed25519) != AlgorithmState::Allowed
    }
}

impl fmt::Display for AlgorithmPolicy {
    /// The canonical text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, key) in POLICY_KEYS.into_iter().enumerate() {
            if index > 0 {
                f.write_str(",")?;
            }
            write!(f, "{key}={}", self.state(key))?;
        }
        Ok(())
    }
}

/// The acknowledgement of one widening (W1, the user, 2026-12-04, U3):
/// `<event>;<from>;<to>`, where `<event>` is the ID of the instance's
/// latest `instance_security_policy.change_algorithms` event by `sequence`,
/// or [`INITIAL_EVENT`] while there is none, `<from>` the row's canonical
/// text and `<to>` the configured canonical text. A row holding unknown
/// keys has them in both texts ([`acknowledgement_of_texts`]).
pub fn acknowledgement(
    event: Option<&str>,
    from: &AlgorithmPolicy,
    to: &AlgorithmPolicy,
) -> String {
    acknowledgement_of_texts(event, &from.canonical(), &to.canonical())
}

/// [`acknowledgement`] from the two texts themselves: `from` the row's text
/// and `to` the text the start would write
/// ([`AlgorithmPolicy::canonical_keeping`]).
pub fn acknowledgement_of_texts(event: Option<&str>, from: &str, to: &str) -> String {
    format!("{};{from};{to}", event.unwrap_or(INITIAL_EVENT))
}

/// The `key=state` entries of a policy text, in its order, each refused as
/// [`PolicyTextError::Syntax`] unless it is one. The whole text is refused
/// for a byte outside lowercase letters, digits, `=` and `,`.
fn entries(
    text: &str,
) -> Result<impl Iterator<Item = Result<(&str, &str), PolicyTextError>>, PolicyTextError> {
    if !text
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"=,".contains(&byte))
    {
        return Err(PolicyTextError::Syntax);
    }
    Ok(text.split(',').map(|entry| match entry.split_once('=') {
        Some((key, state)) if !key.is_empty() && !state.is_empty() && !state.contains('=') => {
            Ok((key, state))
        }
        _ => Err(PolicyTextError::Syntax),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    use AlgorithmState::{Allowed, Blocked, Flagged, Refused};
    use PolicyKey::{Ed25519, P256, P384, P521, Rsa, Rsa2048};

    fn all(state: AlgorithmState) -> AlgorithmPolicy {
        POLICY_KEYS
            .into_iter()
            .fold(AlgorithmPolicy::default(), |policy, key| {
                policy.with(key, state)
            })
    }

    #[test]
    fn the_names_are_fixed_and_round_trip() {
        assert_eq!(
            POLICY_KEYS.map(PolicyKey::name),
            ["ed25519", "p256", "p384", "p521", "rsa", "rsa2048"]
        );
        // The canonical order is byte-wise.
        assert!(POLICY_KEYS.windows(2).all(|w| w[0].name() < w[1].name()));
        for (index, key) in POLICY_KEYS.into_iter().enumerate() {
            assert_eq!(key.index(), index);
            assert_eq!(PolicyKey::from_name(key.name()), Some(key));
            assert_eq!(key.to_string(), key.name());
        }
        assert_eq!(
            ALGORITHM_STATES.map(AlgorithmState::name),
            ["allowed", "flagged", "refused", "blocked"]
        );
        for state in ALGORITHM_STATES {
            assert_eq!(AlgorithmState::from_name(state.name()), Some(state));
            assert_eq!(state.to_string(), state.name());
        }
        for name in ["", "P256", "p-256", "ed448", "rsa4096", "ES256", "rsa2048 "] {
            assert_eq!(PolicyKey::from_name(name), None, "{name:?}");
        }
        for name in [
            "Allowed", "allow", "refuse", "warn", "block", "Blocked", "blocked ", "",
        ] {
            assert_eq!(AlgorithmState::from_name(name), None, "{name:?}");
        }
    }

    /// `refused` and `blocked` refuse a new use alike; `allowed` and
    /// `flagged` accept it.
    #[test]
    fn refused_and_blocked_refuse_a_new_use() {
        for (state, refuses) in [
            (Allowed, false),
            (Flagged, false),
            (Refused, true),
            (Blocked, true),
        ] {
            assert_eq!(state.refuses_new_use(), refuses, "{state}");
        }
    }

    /// A key no text names starts `allowed`, whatever the others' states:
    /// the state a key added later takes (the owner, 2026-12-12).
    #[test]
    fn a_key_not_named_starts_allowed() {
        for key in POLICY_KEYS {
            for state in [Flagged, Refused] {
                let others: Vec<String> = POLICY_KEYS
                    .into_iter()
                    .filter(|&other| other != key)
                    .map(|other| format!("{other}={state}"))
                    .collect();
                let policy = AlgorithmPolicy::parse_setting(&others.join(",")).unwrap();
                assert_eq!(policy.state(key), Allowed, "{key} {state}");
                assert_eq!(policy.keys_in(Allowed), [key]);
            }
        }
    }

    /// `blocked` is parsed by both texts, for every key, as the row's
    /// `CHECK` admits it.
    #[test]
    fn blocked_is_parsed_by_both_texts() {
        for key in POLICY_KEYS {
            let setting = format!("{key}=blocked");
            let policy = AlgorithmPolicy::parse_setting(&setting).unwrap();
            assert_eq!(policy, AlgorithmPolicy::default().with(key, Blocked));
            let row =
                DEFAULT_CANONICAL.replace(&format!("{key}=allowed"), &format!("{key}=blocked"));
            assert_ne!(row, DEFAULT_CANONICAL);
            assert_eq!(policy.canonical(), row);
            assert_eq!(AlgorithmPolicy::parse_canonical(&row), Ok(policy), "{row}");
            assert_eq!(policy.keys_in(Blocked), [key]);
        }
    }

    /// The default is every key `allowed` (U1), and its canonical text is
    /// the column's `DEFAULT`.
    #[test]
    fn the_default_is_every_key_allowed() {
        let policy = AlgorithmPolicy::default();
        for key in POLICY_KEYS {
            assert_eq!(policy.state(key), Allowed, "{key}");
        }
        assert_eq!(policy.canonical(), DEFAULT_CANONICAL);
        assert_eq!(
            AlgorithmPolicy::parse_canonical(DEFAULT_CANONICAL),
            Ok(policy)
        );
        assert_eq!(AlgorithmPolicy::parse_setting(""), Ok(policy));
        assert!(policy.check_usable().is_ok());
        assert!(!policy.recovery_key_exempt());
    }

    /// Every key in every state, alone and in any order; a key not named
    /// stays `allowed`.
    #[test]
    fn the_setting_takes_each_key_in_each_state() {
        for key in POLICY_KEYS {
            for state in ALGORITHM_STATES {
                let text = format!("{key}={state}");
                let policy = AlgorithmPolicy::parse_setting(&text).unwrap();
                for other in POLICY_KEYS {
                    let expected = if other == key { state } else { Allowed };
                    assert_eq!(policy.state(other), expected, "{text} {other}");
                }
            }
        }
        let policy = AlgorithmPolicy::parse_setting("rsa2048=refused,p256=flagged").unwrap();
        assert_eq!(
            policy.canonical(),
            "ed25519=allowed,p256=flagged,p384=allowed,p521=allowed,rsa=allowed,rsa2048=refused"
        );
        assert_eq!(
            AlgorithmPolicy::parse_setting("p256=flagged,rsa2048=refused"),
            Ok(policy)
        );
        // Every key named, in reverse order.
        let text = "rsa2048=flagged,rsa=refused,p521=flagged,p384=refused,p256=allowed,\
                    ed25519=flagged";
        let policy = AlgorithmPolicy::parse_setting(text).unwrap();
        assert_eq!(
            policy.canonical(),
            "ed25519=flagged,p256=allowed,p384=refused,p521=flagged,rsa=refused,rsa2048=flagged"
        );
    }

    /// Anything else is refused, with an error that names the rule and
    /// never the text.
    #[test]
    fn the_setting_refuses_anything_else() {
        use PolicyTextError::{RepeatedKey, Syntax, UnknownKey, UnknownState};
        for (text, expected) in [
            (",", Syntax),
            ("p256=flagged,", Syntax),
            (",p256=flagged", Syntax),
            ("p256=flagged,,rsa=refused", Syntax),
            ("p256", Syntax),
            ("p256=", Syntax),
            ("=flagged", Syntax),
            ("p256==flagged", Syntax),
            ("p256=flagged=refused", Syntax),
            ("p256=flagged rsa=refused", Syntax),
            (" p256=flagged", Syntax),
            ("p256=flagged ", Syntax),
            ("p256 =flagged", Syntax),
            ("p256=flagged\n", Syntax),
            ("p256=flagged\t", Syntax),
            ("p256=flagged;rsa=refused", Syntax),
            ("P256=flagged", Syntax),
            ("p256=Flagged", Syntax),
            ("p-256=flagged", Syntax),
            ("p256:flagged", Syntax),
            ("p256=flagged\u{a0}", Syntax),
            ("es256=refused", UnknownKey),
            ("ed448=flagged", UnknownKey),
            ("rsa4096=refused", UnknownKey),
            ("x=allowed", UnknownKey),
            ("p256=block", UnknownState),
            ("p256=warn", UnknownState),
            ("p256=allow", UnknownState),
            ("p256=0", UnknownState),
            ("p256=flagged,p256=flagged", RepeatedKey),
            ("p256=flagged,rsa=refused,p256=allowed", RepeatedKey),
            ("rsa=refused,rsa=refused", RepeatedKey),
        ] {
            let err = AlgorithmPolicy::parse_setting(text).unwrap_err();
            assert_eq!(err, expected, "{text:?}");
            // A one-character input such as "," is in the rule's own words.
            let shown = format!("{err} {err:?}");
            assert!(text.len() < 2 || !shown.contains(text), "{shown}");
        }
        // At most six entries: a seventh is a repeat.
        let seven = "ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,\
                     rsa2048=allowed,p256=refused";
        assert_eq!(AlgorithmPolicy::parse_setting(seven), Err(RepeatedKey));
        assert_eq!(
            PolicyTextError::UnknownState.to_string(),
            "names an unknown state; the states are allowed, flagged, refused and blocked"
        );
        // An upper-case key is a syntax error, and the message says why.
        assert_eq!(AlgorithmPolicy::parse_setting("P256=flagged"), Err(Syntax));
        assert_eq!(
            Syntax.to_string(),
            "is not a comma-separated list of key=state, without white space or an empty \
             entry, in lowercase ASCII only (letters a to z, digits, = and ,)"
        );
    }

    /// The row's text is the canonical one only: every key once, in order.
    #[test]
    fn the_row_text_is_canonical_only() {
        let flagged = all(Flagged);
        let text = flagged.canonical();
        assert_eq!(AlgorithmPolicy::parse_canonical(&text), Ok(flagged));
        for text in [
            "",
            "p256=flagged",
            "p256=allowed,ed25519=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed",
            "ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa2048=allowed,rsa=allowed",
            "ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed",
        ] {
            assert_eq!(
                AlgorithmPolicy::parse_canonical(text),
                Err(PolicyTextError::NotCanonical),
                "{text:?}"
            );
        }
        let blocked = all(Blocked);
        assert_eq!(
            AlgorithmPolicy::parse_canonical(&blocked.canonical()),
            Ok(blocked)
        );
        for text in [
            "ed25519=allowed,p256=block,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed",
            "ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed,",
            "ed25519=allowed, p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed",
        ] {
            assert!(AlgorithmPolicy::parse_canonical(text).is_err(), "{text:?}");
        }
    }

    /// A row another release wrote: unknown entries, before, between and
    /// after the known ones, are read over, named, and kept by the write.
    #[test]
    fn a_row_with_unknown_keys_is_read_and_kept() {
        let stored = "a1=blocked,ed25519=allowed,mldsa65=refused,p256=flagged,p384=allowed,\
                      p521=allowed,rsa=allowed,rsa2048=allowed,x448=flagged";
        let policy = AlgorithmPolicy::parse_canonical(stored).unwrap();
        assert_eq!(policy, AlgorithmPolicy::default().with(P256, Flagged));
        assert_eq!(unknown_keys(stored), ["a1", "mldsa65", "x448"]);
        assert_eq!(policy.canonical_keeping(stored), stored);
        assert_eq!(
            AlgorithmPolicy::default()
                .with(Rsa2048, Refused)
                .canonical_keeping(stored),
            "a1=blocked,ed25519=allowed,mldsa65=refused,p256=allowed,p384=allowed,\
             p521=allowed,rsa=allowed,rsa2048=refused,x448=flagged"
        );
        assert!(unknown_keys(DEFAULT_CANONICAL).is_empty());
        assert_eq!(
            policy.canonical_keeping(DEFAULT_CANONICAL),
            policy.canonical()
        );
        // An unknown key follows the same rules as a known one.
        for (text, expected) in [
            (
                "a1=allowed,a1=allowed,ed25519=allowed,p256=allowed,p384=allowed,\
                 p521=allowed,rsa=allowed,rsa2048=allowed",
                PolicyTextError::RepeatedKey,
            ),
            (
                "ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,\
                 rsa2048=allowed,a1=allowed",
                PolicyTextError::NotCanonical,
            ),
            (
                "a1=warn,ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,\
                 rsa2048=allowed",
                PolicyTextError::UnknownState,
            ),
            ("a1=allowed", PolicyTextError::NotCanonical),
        ] {
            assert_eq!(
                AlgorithmPolicy::parse_canonical(text),
                Err(expected),
                "{text}"
            );
        }
    }

    /// A widening is a move out of `refused` to `flagged` or `allowed`, or
    /// out of `blocked` to any other state; `flagged` to `allowed` and every
    /// narrowing are not. All sixteen moves, for every key.
    #[test]
    fn a_widening_is_a_move_out_of_refused_or_blocked() {
        for key in POLICY_KEYS {
            let at = |state| AlgorithmPolicy::default().with(key, state);
            for (from, to, widens) in [
                (Refused, Allowed, true),
                (Refused, Flagged, true),
                (Refused, Refused, false),
                (Refused, Blocked, false),
                (Blocked, Allowed, true),
                (Blocked, Flagged, true),
                (Blocked, Refused, true),
                (Blocked, Blocked, false),
                (Flagged, Allowed, false),
                (Flagged, Refused, false),
                (Flagged, Flagged, false),
                (Flagged, Blocked, false),
                (Allowed, Flagged, false),
                (Allowed, Refused, false),
                (Allowed, Blocked, false),
                (Allowed, Allowed, false),
            ] {
                let widened = at(to).widened_keys(&at(from));
                let expected = if widens { vec![key] } else { Vec::new() };
                assert_eq!(widened, expected, "{key} {from} -> {to}");
            }
        }
        // Several keys at once, in canonical order; a narrowing of another
        // key beside them does not hide them.
        let from = AlgorithmPolicy::default()
            .with(Rsa2048, Refused)
            .with(P256, Refused)
            .with(P384, Refused);
        let to = AlgorithmPolicy::default()
            .with(Rsa2048, Flagged)
            .with(P256, Allowed)
            .with(P384, Refused)
            .with(Ed25519, Refused);
        assert_eq!(to.widened_keys(&from), [P256, Rsa2048]);
        assert!(from.widened_keys(&to).contains(&Ed25519));
    }

    /// The start refuses a policy that refuses both identity keys, or all
    /// six; one RSA size alone, `flagged` everywhere and `ed25519` alone
    /// (the recovery key is exempt) are usable.
    #[test]
    fn nothing_usable_is_refused_and_the_rest_is_not() {
        assert_eq!(all(Refused).check_usable(), Err(NothingUsable::Everything));
        let identities = AlgorithmPolicy::default()
            .with(Ed25519, Refused)
            .with(P256, Refused);
        assert_eq!(identities.check_usable(), Err(NothingUsable::Identities));
        assert_eq!(
            identities.with(Rsa, Flagged).check_usable(),
            Err(NothingUsable::Identities)
        );
        // `blocked` counts as `refused`, alone or mixed with it.
        assert_eq!(all(Blocked).check_usable(), Err(NothingUsable::Everything));
        assert_eq!(
            all(Refused).with(P384, Blocked).check_usable(),
            Err(NothingUsable::Everything)
        );
        for (ed25519, p256) in [(Blocked, Blocked), (Blocked, Refused), (Refused, Blocked)] {
            let identities = AlgorithmPolicy::default()
                .with(Ed25519, ed25519)
                .with(P256, p256);
            assert_eq!(
                identities.check_usable(),
                Err(NothingUsable::Identities),
                "{identities}"
            );
        }
        for usable in [
            all(Blocked).with(P256, Flagged),
            AlgorithmPolicy::default().with(Ed25519, Blocked),
            AlgorithmPolicy::default().with(P256, Blocked),
            all(Flagged),
            all(Refused).with(P256, Flagged),
            all(Refused).with(Ed25519, Allowed),
            all(Refused).with(P384, Allowed).with(P256, Allowed),
            AlgorithmPolicy::default().with(Rsa2048, Refused),
            AlgorithmPolicy::default().with(Rsa, Refused),
            AlgorithmPolicy::default()
                .with(Rsa, Refused)
                .with(Rsa2048, Refused),
            AlgorithmPolicy::default().with(P256, Refused),
            // The recovery key is exempt: refusing ed25519 leaves it usable.
            AlgorithmPolicy::default().with(Ed25519, Refused),
            AlgorithmPolicy::default()
                .with(Ed25519, Refused)
                .with(P384, Refused)
                .with(P521, Refused)
                .with(Rsa, Refused)
                .with(Rsa2048, Refused),
        ] {
            assert_eq!(usable.check_usable(), Ok(()), "{usable}");
        }
        assert_eq!(
            NothingUsable::Identities.to_string(),
            "refuses both ed25519 and p256, so no operator credential or checker could be \
             enrolled (blocked counts as refused)"
        );
    }

    /// The start's recovery-key WARN: whenever `ed25519` is not `allowed`.
    #[test]
    fn the_recovery_key_is_exempt_whenever_ed25519_is_not_allowed() {
        for (state, exempt) in [
            (Allowed, false),
            (Flagged, true),
            (Refused, true),
            (Blocked, true),
        ] {
            let policy = AlgorithmPolicy::default().with(Ed25519, state);
            assert_eq!(policy.recovery_key_exempt(), exempt, "{state}");
            // No other key says so.
            for key in [P256, P384, P521, Rsa, Rsa2048] {
                assert!(
                    !AlgorithmPolicy::default()
                        .with(key, state)
                        .recovery_key_exempt()
                );
            }
        }
    }

    /// A keyset key's policy key, from the key itself: the curve, or for
    /// RSA the modulus size, exactly 2048 bits being `rsa2048` and any
    /// other size `rsa` (the parser refuses fewer than 2048 bits, so 2047
    /// never reaches here from an upload; see `service/tests/jwk.rs`).
    #[test]
    fn a_keys_policy_key_is_its_curve_or_its_modulus_size() {
        use crate::jwk::{EcCurve, OkpCurve, PublicKey};
        // An odd modulus of `bits` bits, its first octet holding the top
        // bit.
        let modulus = |bits: usize| {
            let mut n = vec![0xa5; bits.div_ceil(8)];
            n[0] = 1 << ((bits - 1) % 8);
            *n.last_mut().unwrap() |= 1;
            n
        };
        let rsa = |bits: usize| PublicKey::Rsa {
            n: modulus(bits),
            e: vec![1, 0, 1],
        };
        for (bits, key) in [
            (2047, Rsa),
            (2048, Rsa2048),
            (2049, Rsa),
            (2056, Rsa),
            (3072, Rsa),
            (4096, Rsa),
            (8191, Rsa),
            (8192, Rsa),
        ] {
            assert_eq!(rsa(bits).policy_key(), key, "{bits}");
            assert_eq!(
                format!("{:?}", rsa(bits)),
                format!("Rsa {{ modulus_bits: {bits}, .. }}")
            );
        }
        assert_eq!(RSA2048_MODULUS_BITS, crate::jwk::RSA_MIN_MODULUS_BITS);
        for (curve, key) in [
            (EcCurve::P256, P256),
            (EcCurve::P384, P384),
            (EcCurve::P521, P521),
        ] {
            let ec = PublicKey::Ec {
                curve,
                x: Vec::new(),
                y: Vec::new(),
            };
            assert_eq!(ec.policy_key(), key);
        }
        let okp = PublicKey::Okp {
            curve: OkpCurve::Ed25519,
            x: Vec::new(),
        };
        assert_eq!(okp.policy_key(), Ed25519);
    }

    #[test]
    fn the_acknowledgement_names_the_event_and_both_texts() {
        let from = AlgorithmPolicy::default().with(P256, Refused);
        let to = AlgorithmPolicy::default().with(P256, Flagged);
        assert_eq!(
            acknowledgement(None, &from, &to),
            "initial;ed25519=allowed,p256=refused,p384=allowed,p521=allowed,rsa=allowed,\
             rsa2048=allowed;ed25519=allowed,p256=flagged,p384=allowed,p521=allowed,\
             rsa=allowed,rsa2048=allowed"
        );
        assert!(acknowledgement(Some("aud_1"), &from, &to).starts_with("aud_1;ed25519=allowed,"));
        assert_ne!(
            acknowledgement(Some("aud_1"), &from, &to),
            acknowledgement(Some("aud_2"), &from, &to)
        );
        assert_eq!(all(Flagged).keys_in(Flagged), POLICY_KEYS.to_vec());
        assert_eq!(
            AlgorithmPolicy::default()
                .with(P521, Flagged)
                .keys_in(Flagged),
            [P521]
        );
    }
}
