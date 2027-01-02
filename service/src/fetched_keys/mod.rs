//! The keys of an `oidc_discovery` trust source: its discovery document and
//! JWK Set, read through the egress fetcher and kept in memory (M2 WP7;
//! tasks T11.4).
//!
//! - **Where requests go.** A URL is requested only while it equals, byte for
//!   byte, an enabled egress allowlist entry of its purpose, read at that
//!   time: the source's `discovery_url` an `oidc_discovery` one, the
//!   document's `jwks_uri` a `jwks` one (identity-registry IR-152).
//! - **Age.** Keys are fetched again once older than the JWK Set's
//!   `max-age`, taken as no less than [`MIN_AGE`] and no more than
//!   [`MAX_AGE`], when they are next asked for. While the issuer does not
//!   answer, or answers with what cannot be used, the keys last read serve
//!   for up to [`OUTAGE_WINDOW`] after they were read. A refresh that finds
//!   an allowlist entry gone or disabled drops them: a disabled entry's keys
//!   serve to their refresh age and no longer.
//! - **An unknown `kid`** fetches the JWK Set again at once, at most once per
//!   [`FORCED_INTERVAL`] for a source.
//! - **Bounds.** One fetch per source at a time, in a task of its own that
//!   its callers' leaving does not end. After a failed one, none is started
//!   for [`RETRY_INTERVAL`]. A bounded number of callers wait for it.
//!
//! No database connection is held while a request is out.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::{
    sync::{Semaphore, watch},
    time::{Instant, timeout},
};

use crate::{
    egress::{Egress, Fetched},
    jwk::JwkSet,
    persistence::{
        PgPool,
        registry::{self, EgressPurpose},
    },
};

mod document;

/// The least and the most time keys are kept before they are fetched again.
pub const MIN_AGE: Duration = Duration::from_secs(60);
pub const MAX_AGE: Duration = Duration::from_secs(60 * 60);
/// How long after they were read keys serve while no newer ones can be had.
pub const OUTAGE_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);
/// The least time between two fetches an unknown `kid` starts.
pub const FORCED_INTERVAL: Duration = Duration::from_secs(60);
/// How long after a failed fetch no other starts.
pub const RETRY_INTERVAL: Duration = Duration::from_secs(10);

/// The longest a fetch takes, the allowlist reads and both requests.
const FETCH_DEADLINE: Duration = Duration::from_secs(15);
/// The longest an allowlist read takes.
const READ_DEADLINE: Duration = Duration::from_secs(3);

/// The source whose keys are asked for, as its row has it.
#[derive(Debug, Clone)]
pub struct KeySource {
    pub id: String,
    pub revision: i64,
    pub exact_issuer: String,
    pub discovery_url: String,
}

/// Why there are no keys to verify with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeysError {
    /// They cannot be had for now (errors-retry ERR-024).
    Unavailable,
    /// The destination is not allowed, or what it answered is refused.
    Refused,
}

/// Why a request brought nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    Unanswered,
    Refused,
    /// No enabled allowlist entry names the URL.
    NotAllowed,
}

/// The requests the cache makes.
trait Upstream: Send + Sync + 'static {
    /// The answer of `url`, if an enabled allowlist entry of `purpose` names
    /// it.
    fn fetch(
        &self,
        url: &str,
        purpose: EgressPurpose,
    ) -> impl Future<Output = Result<Fetched, Failure>> + Send;
}

/// The egress fetcher, behind the allowlist the pool's database holds.
#[derive(Debug)]
struct Outbound {
    pool: PgPool,
    egress: Egress,
}

impl Upstream for Outbound {
    async fn fetch(&self, url: &str, purpose: EgressPurpose) -> Result<Fetched, Failure> {
        let read = registry::egress_destination_enabled(&self.pool, purpose, url);
        match timeout(READ_DEADLINE, read).await {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => return Err(Failure::NotAllowed),
            Ok(Err(_)) | Err(_) => return Err(Failure::Unanswered),
        }
        self.egress.get(url).await.map_err(|error| {
            if error.unanswered() {
                Failure::Unanswered
            } else {
                Failure::Refused
            }
        })
    }
}

/// The keys last read for a source.
#[derive(Debug, Clone)]
struct Good {
    keys: Arc<JwkSet>,
    jwks_uri: String,
    read_at: Instant,
    /// When the discovery document and the keys are due to be read again.
    fresh_until: Instant,
}

#[derive(Debug, Default)]
struct State {
    good: Option<Good>,
    /// The last fetch's failure, and when it ended.
    failed: Option<(Failure, Instant)>,
    /// When an unknown `kid` last started a fetch.
    forced_at: Option<Instant>,
    /// Closed when the fetch in flight ends.
    flight: Option<watch::Receiver<()>>,
}

#[derive(Debug)]
struct Entry {
    state: Mutex<State>,
    waiters: Semaphore,
}

impl Entry {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug)]
struct Cache<U> {
    upstream: Arc<U>,
    /// By source ID, with the revision the entry was made for.
    entries: Mutex<HashMap<String, (i64, Arc<Entry>)>>,
    max_waiters: usize,
}

impl<U: Upstream> Cache<U> {
    fn new(upstream: U, max_waiters: usize) -> Self {
        Self {
            upstream: Arc::new(upstream),
            entries: Mutex::default(),
            max_waiters,
        }
    }

    fn entry(&self, source: &KeySource) -> Arc<Entry> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((revision, entry)) = entries.get(&source.id)
            && *revision == source.revision
        {
            return Arc::clone(entry);
        }
        let entry = Arc::new(Entry {
            state: Mutex::default(),
            waiters: Semaphore::new(self.max_waiters),
        });
        entries.insert(source.id.clone(), (source.revision, Arc::clone(&entry)));
        entry
    }

    async fn keys(&self, source: &KeySource, kid: &str) -> Result<Arc<JwkSet>, KeysError> {
        let entry = self.entry(source);
        let mut flight = {
            let mut state = entry.state();
            let now = Instant::now();
            // The keys to read again alone, for an unknown `kid`.
            let mut known = None;
            if let Some(good) = &state.good
                && now < good.fresh_until
            {
                if good.keys.get(kid).is_some() {
                    return Ok(Arc::clone(&good.keys));
                }
                known = Some(good.clone());
            }
            // A sender dropped without a word is a fetch that is over.
            match state.flight.clone().filter(|f| f.has_changed().is_ok()) {
                Some(flight) => flight,
                None => {
                    if let Some(good) = &known
                        && state.forced_at.is_some_and(|at| now < at + FORCED_INTERVAL)
                    {
                        // The keys do not hold the `kid`, which refuses it.
                        return Ok(Arc::clone(&good.keys));
                    }
                    if state
                        .failed
                        .is_some_and(|(_, at)| now < at + RETRY_INTERVAL)
                    {
                        return usable(&state, kid, now).ok_or(KeysError::Unavailable);
                    }
                    if known.is_some() {
                        state.forced_at = Some(now);
                    }
                    let flight = self.start(Arc::clone(&entry), source.clone(), known);
                    state.flight = Some(flight.clone());
                    flight
                }
            }
        };
        let _waiter = entry
            .waiters
            .try_acquire()
            .map_err(|_| KeysError::Unavailable)?;
        // Only the sender's drop ends this: nothing is ever sent.
        let _ = flight.changed().await;
        let state = entry.state();
        let now = Instant::now();
        if let Some(keys) = usable(&state, kid, now) {
            return Ok(keys);
        }
        let expired = state
            .good
            .as_ref()
            .is_some_and(|good| now >= good.read_at + OUTAGE_WINDOW);
        match (state.failed, &state.good) {
            // Read, and without the `kid`.
            (None, Some(good)) => Ok(Arc::clone(&good.keys)),
            (Some((Failure::Refused | Failure::NotAllowed, _)), _) if !expired => {
                Err(KeysError::Refused)
            }
            _ => Err(KeysError::Unavailable),
        }
    }

    /// Starts the fetch of `source`'s keys, of the JWK Set alone where
    /// `known` names it.
    fn start(
        &self,
        entry: Arc<Entry>,
        source: KeySource,
        known: Option<Good>,
    ) -> watch::Receiver<()> {
        let (done, flight) = watch::channel(());
        let upstream = Arc::clone(&self.upstream);
        tokio::spawn(async move {
            let forced = known.is_some();
            let read = timeout(FETCH_DEADLINE, read(&*upstream, &source, known))
                .await
                .unwrap_or(Err(Failure::Unanswered));
            let mut state = entry.state();
            match read {
                Ok(good) => {
                    state.good = Some(good);
                    state.failed = None;
                }
                Err(failure) => {
                    if failure == Failure::NotAllowed && !forced {
                        state.good = None;
                    }
                    state.failed = Some((failure, Instant::now()));
                }
            }
            state.flight = None;
            drop(done);
        });
        flight
    }
}

/// The keys `state` holds, if they hold `kid` and are within the outage
/// window.
fn usable(state: &State, kid: &str, now: Instant) -> Option<Arc<JwkSet>> {
    let good = state.good.as_ref()?;
    (now < good.read_at + OUTAGE_WINDOW && good.keys.get(kid).is_some())
        .then(|| Arc::clone(&good.keys))
}

async fn read(
    upstream: &impl Upstream,
    source: &KeySource,
    known: Option<Good>,
) -> Result<Good, Failure> {
    let (jwks_uri, fresh_until) = match known {
        // The refresh of the discovery document stays due when it was.
        Some(good) => (good.jwks_uri, Some(good.fresh_until)),
        None => {
            let fetched = upstream
                .fetch(&source.discovery_url, EgressPurpose::OidcDiscovery)
                .await?;
            let jwks_uri =
                document::jwks_uri(&fetched.body, &source.exact_issuer).ok_or(Failure::Refused)?;
            (jwks_uri, None)
        }
    };
    let fetched = upstream.fetch(&jwks_uri, EgressPurpose::Jwks).await?;
    let keys = document::keys(&fetched.body).ok_or(Failure::Refused)?;
    let now = Instant::now();
    let age = fetched.max_age.unwrap_or(MAX_AGE).clamp(MIN_AGE, MAX_AGE);
    Ok(Good {
        keys: Arc::new(keys),
        jwks_uri,
        read_at: now,
        fresh_until: fresh_until.unwrap_or(now + age),
    })
}

/// The keys of the `oidc_discovery` sources of one instance.
#[derive(Debug)]
pub struct FetchedKeys(Cache<Outbound>);

impl FetchedKeys {
    /// Reads the allowlist on `pool` and fetches with `egress`; at most
    /// `max_waiters` callers wait for one source's fetch.
    pub fn new(pool: PgPool, egress: Egress, max_waiters: usize) -> Self {
        Self(Cache::new(Outbound { pool, egress }, max_waiters))
    }

    /// The keys of `source`, fetched if they are due or do not hold `kid`.
    /// Keys that do not hold `kid` are given when the issuer has none of that
    /// name, or was asked too lately to be asked again.
    ///
    /// # Errors
    ///
    /// [`KeysError`], with no keys to give.
    ///
    /// # Panics
    ///
    /// Outside a `tokio` runtime.
    pub async fn keys(&self, source: &KeySource, kid: &str) -> Result<Arc<JwkSet>, KeysError> {
        self.0.keys(source, kid).await
    }
}

#[cfg(test)]
mod tests;
