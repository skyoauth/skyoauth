//! The keys of an `oidc_discovery` trust source: its discovery document and
//! JWK Set, read through the egress fetcher and kept in memory (M2 WP7;
//! tasks T11.4).
//!
//! - **Where requests go.** A URL is requested only while it equals, byte for
//!   byte, an enabled egress allowlist entry of its purpose, read at that
//!   time: the source's `discovery_url` an `oidc_discovery` one, the
//!   document's `jwks_uri` a `jwks` one (identity-registry IR-152). A refresh
//!   reads both entries, that of the `jwks_uri` last used, before it makes
//!   any request.
//! - **Age.** Keys are fetched again once older than the JWK Set's
//!   `max-age`, taken as no less than [`MIN_AGE`] and no more than
//!   [`MAX_AGE`], when they are next asked for. While the issuer does not
//!   answer, or answers with what cannot be used, the keys last read serve
//!   for up to [`OUTAGE_WINDOW`] after they were read. A fetch that finds an
//!   allowlist entry gone or disabled drops them.
//! - **Past their age** keys are given only where both entries were read
//!   enabled at most [`RETRY_INTERVAL`] before, so a disabled entry's keys
//!   serve no longer than that past it, and an allowlist that cannot be read
//!   ends them. A fetch the issuer fails reads the entries again as it ends.
//! - **A silent issuer.** Once a refresh has gone unanswered, a caller whose
//!   `kid` is cached does not wait for the next one's requests: it gets the
//!   old keys as soon as both entries have been read enabled, and the
//!   requests go on without it.
//! - **An unknown `kid`** fetches the JWK Set again at once, at most once per
//!   [`FORCED_INTERVAL`] for a source.
//! - **Bounds.** One fetch per source at a time, in a task of its own that
//!   its callers' leaving does not end. After a failed one, none is started
//!   for [`RETRY_INTERVAL`], counted from its start where there are keys to
//!   serve and from its end where there are none; until then the failure's
//!   cause is the answer. A bounded number of callers wait for a source.
//! - **Revisions.** A caller with a newer revision of a source starts it
//!   afresh, once the fetch of the older one has ended; that one's result is
//!   dropped. A caller with an older revision gets no keys and starts
//!   nothing.
//! - **Degraded.** A fetch that ends without keys is logged against its
//!   source, at most once per interval: an ERROR where the destination is not
//!   allowed or its answer refused (IR-152).
//!
//! No database connection is held while a request is out.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use serde_json::Value;
use tokio::{
    sync::{Semaphore, watch},
    time::{Instant, timeout, timeout_at},
};

use crate::{
    egress::{Egress, Fetched},
    http_bounds::Throttled,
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
/// How long after a failed fetch no other starts, and how old an allowlist
/// reading may be for keys past their age to be given without waiting.
pub const RETRY_INTERVAL: Duration = Duration::from_secs(10);

/// The longest a fetch takes, the allowlist reads and both requests. The
/// requests are cut off [`READ_DEADLINE`] before it, for the reading that
/// follows a failed one.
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
    /// The allowlist could not be read.
    Unread,
}

/// The allowlist and the requests the cache makes.
trait Upstream: Send + Sync + 'static {
    /// Reads whether an enabled allowlist entry of `purpose` names `url`:
    /// [`Failure::NotAllowed`] if none does, [`Failure::Unread`] if that
    /// cannot be read.
    fn allowed(
        &self,
        url: &str,
        purpose: EgressPurpose,
    ) -> impl Future<Output = Result<(), Failure>> + Send;

    /// The answer of `url`.
    fn get(&self, url: &str) -> impl Future<Output = Result<Fetched, Failure>> + Send;
}

/// The egress fetcher, and the allowlist the pool's database holds.
#[derive(Debug)]
struct Outbound {
    pool: PgPool,
    egress: Egress,
}

impl Upstream for Outbound {
    async fn allowed(&self, url: &str, purpose: EgressPurpose) -> Result<(), Failure> {
        let read = registry::egress_destination_enabled(&self.pool, purpose, url);
        match timeout(READ_DEADLINE, read).await {
            Ok(Ok(true)) => Ok(()),
            Ok(Ok(false)) => Err(Failure::NotAllowed),
            Ok(Err(_)) | Err(_) => Err(Failure::Unread),
        }
    }

    async fn get(&self, url: &str) -> Result<Fetched, Failure> {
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
    /// What `keys` was parsed from.
    usable: Arc<Value>,
    jwks_uri: String,
    read_at: Instant,
    /// When the discovery document and the keys are due to be read again.
    fresh_until: Instant,
}

#[derive(Default)]
struct State {
    /// The newest revision of the source asked for, which all else is of but
    /// `flight`, `logged` and `alerted`.
    revision: i64,
    good: Option<Good>,
    /// The last fetch's failure, and when the next fetch may start.
    failed: Option<(Failure, Instant)>,
    /// When a fetch last read the entries of `good` enabled.
    enabled_at: Option<Instant>,
    /// When an unknown `kid` last started a fetch.
    forced_at: Option<Instant>,
    /// The revision of the fetch in flight, and a channel signalled when it
    /// has read the entries and closed when it ends.
    flight: Option<(i64, watch::Receiver<()>)>,
    /// The log lines of failed fetches, and of those that degrade the source,
    /// which no other line holds back.
    logged: Throttled,
    alerted: Throttled,
}

impl State {
    /// Starts afresh for `revision`, if it is newer than the one held. The
    /// fetch in flight and the log's bounds are the source's, and stay.
    fn advance(&mut self, revision: i64) {
        if self.revision < revision {
            *self = Self {
                revision,
                flight: self.flight.take(),
                logged: std::mem::take(&mut self.logged),
                alerted: std::mem::take(&mut self.alerted),
                ..Self::default()
            };
        }
    }

    /// Logs that a fetch of `source`'s keys ended in `failure`.
    fn report(&mut self, source: &str, failure: Failure) {
        let bound = match failure {
            Failure::NotAllowed | Failure::Refused => &mut self.alerted,
            Failure::Unanswered | Failure::Unread => &mut self.logged,
        };
        let Some(unlogged) = bound.note(Instant::now()) else {
            return;
        };
        match failure {
            Failure::NotAllowed => tracing::error!(
                source,
                unlogged,
                "trust source degraded: no enabled egress allowlist entry names its URL"
            ),
            Failure::Refused => tracing::error!(
                source,
                unlogged,
                "trust source degraded: what its issuer answered is refused"
            ),
            Failure::Unanswered => {
                tracing::warn!(source, unlogged, "the issuer did not answer");
            }
            Failure::Unread => {
                tracing::warn!(source, unlogged, "the egress allowlist could not be read");
            }
        }
    }

    /// Whether the entries were read enabled at most [`RETRY_INTERVAL`] ago.
    fn read_lately(&self, now: Instant) -> bool {
        self.enabled_at.is_some_and(|at| now <= at + RETRY_INTERVAL)
    }

    /// The keys, if they may be given: within the outage window, and past
    /// their age only if the entries were read lately.
    fn givable(&self, now: Instant) -> Option<&Arc<JwkSet>> {
        let good = self.good.as_ref()?;
        (now < good.read_at + OUTAGE_WINDOW && (now < good.fresh_until || self.read_lately(now)))
            .then_some(&good.keys)
    }

    /// [`State::givable`], if they hold `kid`.
    fn usable(&self, kid: &str, now: Instant) -> Option<Arc<JwkSet>> {
        self.givable(now)
            .filter(|keys| keys.get(kid).is_some())
            .map(Arc::clone)
    }

    /// [`State::usable`], if the entries were read lately.
    fn lately_enabled(&self, kid: &str, now: Instant) -> Option<Arc<JwkSet>> {
        self.read_lately(now)
            .then(|| self.usable(kid, now))
            .flatten()
    }

    /// The keys a caller gets without waiting for a refresh's requests: those
    /// of [`State::lately_enabled`], once one has gone unanswered.
    fn at_once(&self, kid: &str, now: Instant) -> Option<Arc<JwkSet>> {
        matches!(self.failed, Some((Failure::Unanswered, _)))
            .then(|| self.lately_enabled(kid, now))
            .flatten()
    }

    /// What a caller gets once the fetch it waited for is over.
    fn answer(&self, kid: &str, now: Instant) -> Result<Arc<JwkSet>, KeysError> {
        // Keys just read are given without the `kid` too, which refuses it.
        if let Some(keys) = self.givable(now)
            && (self.failed.is_none() || keys.get(kid).is_some())
        {
            return Ok(Arc::clone(keys));
        }
        match self.failed {
            Some((Failure::Refused | Failure::NotAllowed, _)) => Err(KeysError::Refused),
            _ => Err(KeysError::Unavailable),
        }
    }
}

struct Entry {
    state: Mutex<State>,
    waiters: Semaphore,
}

impl Entry {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Cache<U> {
    upstream: Arc<U>,
    /// By source ID.
    entries: Mutex<HashMap<String, Arc<Entry>>>,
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

    fn entry(&self, id: &str) -> Arc<Entry> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(entries.entry(id.to_owned()).or_insert_with(|| {
            Arc::new(Entry {
                state: Mutex::default(),
                waiters: Semaphore::new(self.max_waiters),
            })
        }))
    }

    async fn keys(&self, source: &KeySource, kid: &str) -> Result<Arc<JwkSet>, KeysError> {
        let entry = self.entry(&source.id);
        let mut waiter = None;
        // Again once the fetch of an older revision has ended.
        loop {
            let (mut flight, ours) = {
                let mut state = entry.state();
                state.advance(source.revision);
                if state.revision != source.revision {
                    return Err(KeysError::Unavailable);
                }
                let now = Instant::now();
                // The keys, while they are not yet due to be read again.
                let mut fresh = None;
                if let Some(good) = &state.good
                    && now < good.fresh_until
                {
                    if good.keys.get(kid).is_some() {
                        return Ok(Arc::clone(&good.keys));
                    }
                    fresh = Some(Arc::clone(&good.keys));
                }
                // A sender dropped is a fetch that is over.
                let running = state.flight.clone();
                let (flight, ours) = match running.filter(|(_, f)| f.has_changed().is_ok()) {
                    Some((revision, flight)) => (flight, revision == source.revision),
                    None => {
                        if let Some(keys) = &fresh
                            && state.forced_at.is_some_and(|at| now < at + FORCED_INTERVAL)
                        {
                            // The keys do not hold the `kid`, which refuses it.
                            return Ok(Arc::clone(keys));
                        }
                        if state.failed.is_some_and(|(_, retry_at)| now < retry_at) {
                            return state.answer(kid, now);
                        }
                        let forced = fresh.is_some();
                        if forced {
                            state.forced_at = Some(now);
                        }
                        let known = state.good.clone();
                        let flight = self.start(Arc::clone(&entry), source.clone(), known, forced);
                        state.flight = Some((source.revision, flight.clone()));
                        (flight, true)
                    }
                };
                if let Some(keys) = state.at_once(kid, now) {
                    return Ok(keys);
                }
                (flight, ours)
            };
            if waiter.is_none() {
                let Ok(permit) = entry.waiters.try_acquire() else {
                    return entry
                        .state()
                        .at_once(kid, Instant::now())
                        .ok_or(KeysError::Unavailable);
                };
                waiter = Some(permit);
            }
            loop {
                // Nothing is sent but the word that the entries were read.
                let over = flight.changed().await.is_err();
                let state = entry.state();
                if state.revision != source.revision {
                    return Err(KeysError::Unavailable);
                }
                let now = Instant::now();
                if over {
                    if ours {
                        return state.answer(kid, now);
                    }
                    break;
                }
                if let Some(keys) = state.at_once(kid, now) {
                    return Ok(keys);
                }
            }
        }
    }

    /// Starts a fetch of `source`'s keys. `known` are the keys last read; a
    /// `forced` fetch reads their JWK Set alone.
    fn start(
        &self,
        entry: Arc<Entry>,
        source: KeySource,
        known: Option<Good>,
        forced: bool,
    ) -> watch::Receiver<()> {
        let (done, flight) = watch::channel(());
        let done = Arc::new(done);
        let upstream = Arc::clone(&self.upstream);
        tokio::spawn(async move {
            let started = Instant::now();
            let deadline = started + FETCH_DEADLINE;
            let reading = {
                let (entry, done) = (Arc::clone(&entry), Arc::clone(&done));
                let revision = source.revision;
                let enabled = move || {
                    let mut state = entry.state();
                    if state.revision == revision {
                        state.enabled_at = Some(started);
                    }
                    let _ = done.send(());
                };
                let read = read(
                    Arc::clone(&upstream),
                    source.clone(),
                    known,
                    forced,
                    enabled,
                );
                // A task of its own, so that a panic is a failure too.
                // Time is left to read the entries again.
                tokio::spawn(timeout_at(deadline - READ_DEADLINE, read))
            };
            let mut read = match reading.await {
                Ok(Ok(read)) => read,
                Ok(Err(_)) | Err(_) => Err(Failure::Unanswered),
            };
            // The issuer may have taken long over failing: whether the keys
            // kept may still be given is read as of now.
            let kept = {
                let state = entry.state();
                (state.revision == source.revision)
                    .then(|| state.good.as_ref().map(|good| good.jwks_uri.clone()))
                    .flatten()
            };
            let mut reread = None;
            if matches!(read, Err(Failure::Unanswered | Failure::Refused))
                && let Some(jwks_uri) = kept
            {
                let at = Instant::now();
                let enabled = entries_enabled(&*upstream, &source.discovery_url, &jwks_uri);
                match timeout_at(deadline, enabled).await {
                    Ok(Ok(())) => reread = Some(at),
                    Ok(Err(failure)) => read = Err(failure),
                    Err(_) => read = Err(Failure::Unread),
                }
            }
            let mut state = entry.state();
            state.flight = None;
            // A newer revision has been asked for: this one's is dropped.
            if state.revision != source.revision {
                return;
            }
            if reread.is_some() {
                state.enabled_at = reread;
            }
            if let Err(failure) = &read {
                state.report(&source.id, *failure);
            }
            match read {
                Ok(good) => {
                    state.good = Some(good);
                    state.enabled_at = Some(started);
                    state.failed = None;
                }
                Err(failure) => {
                    match failure {
                        Failure::NotAllowed => state.good = None,
                        // No earlier reading stands for what cannot be read.
                        Failure::Unread => state.enabled_at = None,
                        Failure::Unanswered | Failure::Refused => {}
                    }
                    let from = if state.good.is_some() {
                        started
                    } else {
                        Instant::now()
                    };
                    state.failed = Some((failure, from + RETRY_INTERVAL));
                }
            }
        });
        flight
    }
}

/// Reads that both entries of a source's keys are enabled.
async fn entries_enabled<U: Upstream>(
    upstream: &U,
    discovery_url: &str,
    jwks_uri: &str,
) -> Result<(), Failure> {
    upstream
        .allowed(discovery_url, EgressPurpose::OidcDiscovery)
        .await?;
    upstream.allowed(jwks_uri, EgressPurpose::Jwks).await
}

/// Reads `source`'s keys. Where keys are known, `enabled` is called once the
/// entries of both their URLs have been read enabled.
async fn read<U: Upstream>(
    upstream: Arc<U>,
    source: KeySource,
    known: Option<Good>,
    forced: bool,
    enabled: impl FnOnce(),
) -> Result<Good, Failure> {
    let discovery = &source.discovery_url;
    if let Some(known) = &known {
        entries_enabled(&*upstream, discovery, &known.jwks_uri).await?;
        enabled();
    } else {
        upstream
            .allowed(discovery, EgressPurpose::OidcDiscovery)
            .await?;
    }
    let (jwks_uri, fresh_until) = match &known {
        // The discovery document stays due when it was.
        Some(known) if forced => (known.jwks_uri.clone(), Some(known.fresh_until)),
        _ => {
            let fetched = upstream.get(discovery).await?;
            let jwks_uri =
                document::jwks_uri(&fetched.body, &source.exact_issuer).ok_or(Failure::Refused)?;
            // Read again even where unchanged: the document took its time.
            upstream.allowed(&jwks_uri, EgressPurpose::Jwks).await?;
            (jwks_uri, None)
        }
    };
    let fetched = upstream.get(&jwks_uri).await?;
    let usable = document::usable_keys(&fetched.body).ok_or(Failure::Refused)?;
    // The same keys as before are not parsed again.
    let (keys, usable) = match &known {
        Some(known) if *known.usable == usable => {
            (Arc::clone(&known.keys), Arc::clone(&known.usable))
        }
        _ => {
            let keys = document::parse(&usable).ok_or(Failure::Refused)?;
            (Arc::new(keys), Arc::new(usable))
        }
    };
    let now = Instant::now();
    let age = fetched.max_age.unwrap_or(MAX_AGE).clamp(MIN_AGE, MAX_AGE);
    Ok(Good {
        keys,
        usable,
        jwks_uri,
        read_at: now,
        fresh_until: fresh_until.map_or(now + age, |due| due.min(now + age)),
    })
}

/// The keys of the `oidc_discovery` sources of one instance.
pub struct FetchedKeys(Cache<Outbound>);

impl fmt::Debug for FetchedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchedKeys").finish_non_exhaustive()
    }
}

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
