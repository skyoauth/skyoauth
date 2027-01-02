use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use serde_json::{Value, json};
use tokio::time::{Instant, advance, sleep};

use super::{Cache, Failure, KeySource, KeysError, Upstream, document};
use crate::{egress::Fetched, jwk::JwkSet, persistence::registry::EgressPurpose};

const ISSUER: &str = "https://issuer.example";
const DISCOVERY: &str = "https://issuer.example/.well-known/openid-configuration";
const JWKS: &str = "https://issuer.example/jwks";

fn ed25519(kid: &str) -> Value {
    json!({"kty": "OKP", "crv": "Ed25519", "kid": kid,
           "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"})
}

fn p256(kid: &str) -> Value {
    json!({"kty": "EC", "crv": "P-256", "kid": kid,
           "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
           "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"})
}

fn body(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn set(keys: &[Value]) -> Vec<u8> {
    body(&json!({ "keys": keys }))
}

/// A body and its `max-age`, or a failure.
type Answer = Result<(Vec<u8>, Option<u64>), Failure>;

#[derive(Default)]
struct Answers {
    by_url: HashMap<String, Answer>,
    asked: Vec<String>,
    delay: Duration,
    /// How long an allowlist read takes.
    read_delay: Duration,
    panics: bool,
}

/// An issuer that answers as the test sets it.
#[derive(Clone, Default)]
struct Issuer(Arc<Mutex<Answers>>);

impl Issuer {
    fn new() -> Self {
        let issuer = Self::default();
        let discovery = body(&json!({"issuer": ISSUER, "jwks_uri": JWKS}));
        issuer.answer(DISCOVERY, Ok((discovery, None)));
        issuer.answer(JWKS, Ok((set(&[ed25519("a")]), None)));
        issuer
    }

    fn answer(&self, url: &str, answer: Answer) {
        self.0.lock().unwrap().by_url.insert(url.into(), answer);
    }

    /// The requests since the last call.
    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut self.0.lock().unwrap().asked)
    }
}

impl Upstream for Issuer {
    /// A URL answered with [`Failure::NotAllowed`] has no enabled entry, and
    /// the entry of one answered with [`Failure::Unread`] cannot be read.
    async fn allowed(&self, url: &str, purpose: EgressPurpose) -> Result<(), Failure> {
        let expected = if url == DISCOVERY {
            EgressPurpose::OidcDiscovery
        } else {
            EgressPurpose::Jwks
        };
        assert_eq!(purpose, expected, "{url}");
        let delay = self.0.lock().unwrap().read_delay;
        sleep(delay).await;
        match self.0.lock().unwrap().by_url[url] {
            Err(failure @ (Failure::NotAllowed | Failure::Unread)) => Err(failure),
            _ => Ok(()),
        }
    }

    async fn get(&self, url: &str) -> Result<Fetched, Failure> {
        let (answer, delay, panics) = {
            let mut answers = self.0.lock().unwrap();
            answers.asked.push(url.into());
            (answers.by_url[url].clone(), answers.delay, answers.panics)
        };
        sleep(delay).await;
        assert!(!panics, "the fetch is made to panic");
        answer.map(|(body, max_age)| Fetched {
            body,
            max_age: max_age.map(Duration::from_secs),
        })
    }
}

fn source() -> KeySource {
    KeySource {
        id: "src_a".into(),
        revision: 1,
        exact_issuer: ISSUER.into(),
        discovery_url: DISCOVERY.into(),
    }
}

async fn kids(cache: &Cache<Issuer>, kid: &str) -> Result<Vec<String>, KeysError> {
    let keys = cache.keys(&source(), kid).await?;
    Ok(keys
        .keys()
        .iter()
        .map(|key| key.kid().as_str().to_owned())
        .collect())
}

fn seconds(count: u64) -> Duration {
    Duration::from_secs(count)
}

const BOTH: [&str; 2] = [DISCOVERY, JWKS];

#[tokio::test(start_paused = true)]
async fn keys_are_kept_for_the_max_age_within_its_bounds() {
    for (max_age, kept) in [
        (None, 3600),
        (Some(0), 60),
        (Some(600), 600),
        (Some(86_400), 3600),
    ] {
        let issuer = Issuer::new();
        issuer.answer(JWKS, Ok((set(&[ed25519("a")]), max_age)));
        let cache = Cache::new(issuer.clone(), 1);
        assert_eq!(kids(&cache, "a").await.unwrap(), ["a"]);
        assert_eq!(issuer.asked(), BOTH);
        advance(seconds(kept - 1)).await;
        kids(&cache, "a").await.unwrap();
        assert!(issuer.asked().is_empty(), "{max_age:?}");
        advance(seconds(1)).await;
        kids(&cache, "a").await.unwrap();
        assert_eq!(issuer.asked(), BOTH, "{max_age:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_unknown_kid_reads_the_set_again_once_a_minute() {
    let issuer = Issuer::new();
    let cache = Cache::new(issuer.clone(), 1);
    kids(&cache, "a").await.unwrap();
    issuer.asked();

    issuer.answer(JWKS, Ok((set(&[ed25519("a"), p256("b")]), None)));
    assert_eq!(kids(&cache, "b").await.unwrap(), ["a", "b"]);
    assert_eq!(issuer.asked(), [JWKS]);

    // Suppressed: the keys are given without the `kid`, which refuses it.
    advance(seconds(59)).await;
    assert_eq!(kids(&cache, "c").await.unwrap(), ["a", "b"]);
    assert!(issuer.asked().is_empty());
    advance(seconds(1)).await;
    assert_eq!(kids(&cache, "c").await.unwrap(), ["a", "b"]);
    assert_eq!(issuer.asked(), [JWKS]);

    // The discovery document is still due when it was.
    advance(seconds(3600 - 60)).await;
    kids(&cache, "a").await.unwrap();
    assert_eq!(issuer.asked(), BOTH);
}

#[tokio::test(start_paused = true)]
async fn an_unanswered_refresh_serves_the_old_keys_for_a_day() {
    let issuer = Issuer::new();
    let cache = Cache::new(issuer.clone(), 1);
    kids(&cache, "a").await.unwrap();
    issuer.asked();
    issuer.answer(DISCOVERY, Err(Failure::Unanswered));

    advance(seconds(3600)).await;
    assert_eq!(kids(&cache, "a").await.unwrap(), ["a"]);
    assert_eq!(issuer.asked(), [DISCOVERY]);
    // No new attempt for 10 s.
    advance(seconds(9)).await;
    assert_eq!(kids(&cache, "a").await.unwrap(), ["a"]);
    assert_eq!(kids(&cache, "b").await, Err(KeysError::Unavailable));
    assert!(issuer.asked().is_empty());
    advance(seconds(1)).await;
    assert_eq!(kids(&cache, "b").await, Err(KeysError::Unavailable));
    assert_eq!(issuer.asked(), [DISCOVERY]);

    advance(seconds(86_400 - 3610 - 1)).await;
    assert_eq!(kids(&cache, "a").await.unwrap(), ["a"]);
    advance(seconds(1)).await;
    assert_eq!(kids(&cache, "a").await, Err(KeysError::Unavailable));
}

#[tokio::test(start_paused = true)]
async fn a_disabled_entry_ends_the_keys_at_their_refresh_age() {
    for url in BOTH {
        let issuer = Issuer::new();
        let cache = Cache::new(issuer.clone(), 1);
        kids(&cache, "a").await.unwrap();
        issuer.answer(url, Err(Failure::NotAllowed));
        advance(seconds(3599)).await;
        assert_eq!(kids(&cache, "a").await.unwrap(), ["a"]);
        advance(seconds(1)).await;
        assert_eq!(kids(&cache, "a").await, Err(KeysError::Refused));
        // Not asked again at once, and no old keys.
        issuer.asked();
        assert_eq!(kids(&cache, "a").await, Err(KeysError::Refused));
        assert!(issuer.asked().is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn a_first_fetch_that_fails_says_why_and_is_not_repeated_at_once() {
    for (failure, error) in [
        (Failure::Unanswered, KeysError::Unavailable),
        (Failure::Refused, KeysError::Refused),
        (Failure::NotAllowed, KeysError::Refused),
    ] {
        let issuer = Issuer::new();
        issuer.answer(DISCOVERY, Err(failure));
        let cache = Cache::new(issuer.clone(), 1);
        // No request is made for a URL with no entry.
        let requests = usize::from(failure != Failure::NotAllowed);
        assert_eq!(kids(&cache, "a").await, Err(error));
        assert_eq!(kids(&cache, "a").await, Err(error));
        assert_eq!(issuer.asked().len(), requests);
        advance(seconds(10)).await;
        assert_eq!(kids(&cache, "a").await, Err(error));
        assert_eq!(issuer.asked().len(), requests);
    }
}

#[tokio::test(start_paused = true)]
async fn a_disabled_jwks_entry_is_seen_though_discovery_does_not_answer() {
    let issuer = Issuer::new();
    let cache = Cache::new(issuer.clone(), 1);
    kids(&cache, "a").await.unwrap();
    issuer.asked();
    issuer.answer(DISCOVERY, Err(Failure::Unanswered));
    issuer.answer(JWKS, Err(Failure::NotAllowed));
    advance(seconds(3600)).await;
    assert_eq!(kids(&cache, "a").await, Err(KeysError::Refused));
    assert!(issuer.asked().is_empty());
}

/// So does a fetch an unknown `kid` started: a disabled entry's keys are not
/// kept for their age.
#[tokio::test(start_paused = true)]
async fn a_forced_fetch_that_finds_the_entry_disabled_drops_the_keys() {
    let issuer = Issuer::new();
    let cache = Cache::new(issuer.clone(), 1);
    kids(&cache, "a").await.unwrap();
    issuer.answer(JWKS, Err(Failure::NotAllowed));
    assert_eq!(kids(&cache, "b").await, Err(KeysError::Refused));
    assert_eq!(kids(&cache, "a").await, Err(KeysError::Refused));
}

/// A source has one fetch at a time and one bound of waiters, whatever its
/// revisions.
#[tokio::test(start_paused = true)]
async fn a_newer_revision_waits_for_the_older_fetch_to_end() {
    let issuer = Issuer::new();
    issuer.0.lock().unwrap().delay = seconds(1);
    // The callers of the older revisions hold their places while they wait.
    let cache = Cache::new(issuer.clone(), 3);
    let revision = |revision| KeySource {
        revision,
        ..source()
    };
    let newer = revision(2);
    let newest = revision(3);
    let (old, superseded, new, ()) = tokio::join!(
        kids(&cache, "a"),
        async {
            sleep(Duration::from_millis(100)).await;
            cache.keys(&newer, "a").await.map(|_| ())
        },
        async {
            sleep(Duration::from_millis(200)).await;
            cache.keys(&newest, "a").await.map(|_| ())
        },
        async {
            sleep(Duration::from_millis(500)).await;
            assert_eq!(issuer.asked(), [DISCOVERY]);
        },
    );
    // Both are of a revision that the source has left.
    assert_eq!(old, Err(KeysError::Unavailable));
    assert_eq!(superseded, Err(KeysError::Unavailable));
    assert_eq!(new, Ok(()));
    assert_eq!(issuer.asked(), [JWKS, DISCOVERY, JWKS]);
}

#[tokio::test(start_paused = true)]
async fn a_silent_issuer_does_not_hold_the_callers_of_cached_keys() {
    let issuer = Issuer::new();
    let cache = Cache::new(issuer.clone(), 1);
    kids(&cache, "a").await.unwrap();
    issuer.answer(DISCOVERY, Err(Failure::Unanswered));
    advance(seconds(3600)).await;
    kids(&cache, "a").await.unwrap();

    issuer.0.lock().unwrap().delay = seconds(5);
    // Long after the last reading of the entries, the wait is for a new one
    // and not for the issuer.
    advance(seconds(60)).await;
    let before = Instant::now();
    assert_eq!(kids(&cache, "a").await.unwrap(), ["a"]);
    assert_eq!(before.elapsed(), Duration::ZERO);
    // A caller of another `kid` takes the one place to wait in; the callers
    // of the cached one need none.
    let (unknown, first, second) = tokio::join!(kids(&cache, "b"), kids(&cache, "a"), async {
        let keys = kids(&cache, "a").await;
        (keys, before.elapsed())
    });
    assert_eq!(unknown, Err(KeysError::Unavailable));
    assert_eq!(first.unwrap(), ["a"]);
    assert_eq!(second, (Ok(vec!["a".into()]), Duration::ZERO));
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_allowlist_ends_the_keys_at_their_refresh_age() {
    for url in BOTH {
        let issuer = Issuer::new();
        let cache = Cache::new(issuer.clone(), 1);
        kids(&cache, "a").await.unwrap();
        issuer.asked();
        issuer.answer(url, Err(Failure::Unread));
        advance(seconds(3600)).await;
        assert_eq!(kids(&cache, "a").await, Err(KeysError::Unavailable));
        assert_eq!(kids(&cache, "a").await, Err(KeysError::Unavailable));
        assert!(issuer.asked().is_empty());
        // The keys are kept for when it can be read again.
        issuer.answer(url, Err(Failure::Unanswered));
        advance(seconds(10)).await;
        assert_eq!(kids(&cache, "a").await.unwrap(), ["a"]);
    }
}

/// A cache whose keys are due, with an issuer that takes a minute to answer.
async fn hanging() -> (Issuer, Cache<Issuer>) {
    let issuer = Issuer::new();
    let cache = Cache::new(issuer.clone(), 1);
    kids(&cache, "a").await.unwrap();
    issuer.0.lock().unwrap().delay = seconds(60);
    advance(seconds(3600)).await;
    (issuer, cache)
}

/// The caller of a refresh that hangs gets the old keys only on a reading of
/// the entries made as the fetch ends.
#[tokio::test(start_paused = true)]
async fn a_hanging_refresh_reads_the_entries_again_as_it_ends() {
    for (entry, answer) in [
        (None, Ok(vec!["a".to_owned()])),
        (Some(Failure::NotAllowed), Err(KeysError::Refused)),
        (Some(Failure::Unread), Err(KeysError::Unavailable)),
    ] {
        let (issuer, cache) = hanging().await;
        let before = Instant::now();
        let (got, ()) = tokio::join!(kids(&cache, "a"), async {
            sleep(seconds(1)).await;
            if let Some(failure) = entry {
                issuer.answer(JWKS, Err(failure));
            }
        });
        assert_eq!(got, answer, "{entry:?}");
        assert_eq!(before.elapsed(), seconds(12));
    }
}

/// Slow allowlist reads do not carry a fetch past its deadline.
#[tokio::test(start_paused = true)]
async fn the_last_reading_is_within_the_fetch_deadline() {
    let (issuer, cache) = hanging().await;
    let before = Instant::now();
    let (got, ()) = tokio::join!(kids(&cache, "a"), async {
        sleep(seconds(1)).await;
        issuer.0.lock().unwrap().read_delay = seconds(2);
    });
    assert_eq!(got, Err(KeysError::Unavailable));
    assert_eq!(before.elapsed(), seconds(15));
}

/// A failure soon after the entries were read does not leave that reading
/// standing once they cannot be read.
#[tokio::test(start_paused = true)]
async fn an_allowlist_unreadable_as_a_fetch_fails_ends_the_keys() {
    let (issuer, cache) = hanging().await;
    issuer.answer(DISCOVERY, Err(Failure::Unanswered));
    issuer.0.lock().unwrap().delay = seconds(5);
    let (got, ()) = tokio::join!(kids(&cache, "a"), async {
        sleep(seconds(1)).await;
        issuer.answer(JWKS, Err(Failure::Unread));
    });
    assert_eq!(got, Err(KeysError::Unavailable));
    assert_eq!(kids(&cache, "a").await, Err(KeysError::Unavailable));
}

#[tokio::test(start_paused = true)]
async fn an_entry_disabled_while_discovery_is_out_is_not_requested() {
    let (issuer, cache) = hanging().await;
    issuer.asked();
    issuer.0.lock().unwrap().delay = seconds(5);
    let (got, ()) = tokio::join!(kids(&cache, "a"), async {
        sleep(seconds(1)).await;
        issuer.answer(JWKS, Err(Failure::NotAllowed));
    });
    assert_eq!(got, Err(KeysError::Refused));
    assert_eq!(issuer.asked(), [DISCOVERY]);
}

/// Keys read too long ago by the time a waiter looks are not given, with its
/// `kid` or without.
#[tokio::test(start_paused = true)]
async fn a_late_waiter_gets_no_keys_past_their_age() {
    for kid in ["a", "b"] {
        let issuer = Issuer::new();
        issuer.answer(JWKS, Ok((set(&[ed25519("a")]), Some(60))));
        issuer.0.lock().unwrap().delay = seconds(1);
        let cache = Cache::new(issuer.clone(), 1);
        let waiter = kids(&cache, kid);
        tokio::pin!(waiter);
        // Polled once to start the fetch, and again only after the keys' age.
        tokio::select! {
            biased;
            _ = waiter.as_mut() => panic!("the fetch takes a second"),
            () = std::future::ready(()) => {}
        }
        sleep(seconds(70)).await;
        assert_eq!(waiter.await, Err(KeysError::Unavailable), "{kid}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_shorter_max_age_read_for_an_unknown_kid_is_kept_to() {
    let issuer = Issuer::new();
    let cache = Cache::new(issuer.clone(), 1);
    kids(&cache, "a").await.unwrap();
    advance(seconds(10)).await;
    issuer.answer(JWKS, Ok((set(&[ed25519("a"), p256("b")]), Some(60))));
    kids(&cache, "b").await.unwrap();
    issuer.asked();
    advance(seconds(59)).await;
    kids(&cache, "a").await.unwrap();
    assert!(issuer.asked().is_empty());
    advance(seconds(1)).await;
    kids(&cache, "a").await.unwrap();
    assert_eq!(issuer.asked(), BOTH);
}

#[tokio::test(start_paused = true)]
async fn a_caller_with_an_older_revision_gets_nothing_and_asks_nothing() {
    let issuer = Issuer::new();
    let cache = Cache::new(issuer.clone(), 1);
    let newer = KeySource {
        revision: 2,
        ..source()
    };
    cache.keys(&newer, "a").await.unwrap();
    assert_eq!(issuer.asked(), BOTH);
    assert_eq!(kids(&cache, "a").await, Err(KeysError::Unavailable));
    assert!(issuer.asked().is_empty());
    cache.keys(&newer, "a").await.unwrap();
    assert!(issuer.asked().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_fetch_that_panics_is_a_failed_one() {
    let issuer = Issuer::new();
    let cache = Cache::new(issuer.clone(), 1);
    kids(&cache, "a").await.unwrap();
    issuer.0.lock().unwrap().panics = true;
    advance(seconds(3600)).await;
    assert_eq!(kids(&cache, "a").await.unwrap(), ["a"]);
    assert_eq!(kids(&cache, "b").await, Err(KeysError::Unavailable));
    advance(seconds(86_400)).await;
    assert_eq!(kids(&cache, "a").await, Err(KeysError::Unavailable));
}

#[tokio::test(start_paused = true)]
async fn keys_that_did_not_change_are_not_parsed_again() {
    let issuer = Issuer::new();
    let cache = Cache::new(issuer.clone(), 1);
    let first = cache.keys(&source(), "a").await.unwrap();
    advance(seconds(3600)).await;
    let second = cache.keys(&source(), "a").await.unwrap();
    assert!(Arc::ptr_eq(&first, &second));
}

#[tokio::test(start_paused = true)]
async fn callers_share_one_fetch_and_only_so_many_wait() {
    let issuer = Issuer::new();
    issuer.0.lock().unwrap().delay = seconds(1);
    let cache = Cache::new(issuer.clone(), 2);
    let (a, b, c) = tokio::join!(kids(&cache, "a"), kids(&cache, "a"), kids(&cache, "a"));
    assert_eq!(
        (a.unwrap(), b.unwrap()),
        (vec!["a".into()], vec!["a".into()])
    );
    assert_eq!(c, Err(KeysError::Unavailable));
    assert_eq!(issuer.asked(), BOTH);
}

#[tokio::test(start_paused = true)]
async fn a_caller_that_leaves_does_not_end_the_fetch() {
    let issuer = Issuer::new();
    issuer.0.lock().unwrap().delay = seconds(1);
    let cache = Cache::new(issuer.clone(), 1);
    let left = tokio::time::timeout(Duration::from_millis(1), kids(&cache, "a")).await;
    assert!(left.is_err());
    sleep(seconds(3)).await;
    assert_eq!(kids(&cache, "a").await.unwrap(), ["a"]);
    assert_eq!(issuer.asked(), BOTH);
}

#[tokio::test(start_paused = true)]
async fn a_new_revision_of_the_source_starts_afresh() {
    let issuer = Issuer::new();
    let cache = Cache::new(issuer.clone(), 1);
    kids(&cache, "a").await.unwrap();
    issuer.asked();
    let revised = KeySource {
        revision: 2,
        ..source()
    };
    cache.keys(&revised, "a").await.unwrap();
    assert_eq!(issuer.asked(), BOTH);
}

/// The keys a fetched set gives.
fn read_keys(body: &[u8]) -> Option<JwkSet> {
    document::parse(&document::usable_keys(body)?)
}

#[test]
fn a_discovery_document_must_name_the_exact_issuer() {
    let read = |document: Value| document::jwks_uri(&body(&document), ISSUER);
    let good = json!({"issuer": ISSUER, "jwks_uri": JWKS, "other": [1]});
    assert_eq!(read(good).as_deref(), Some(JWKS));
    for document in [
        json!({"issuer": "https://issuer.example/", "jwks_uri": JWKS}),
        json!({"jwks_uri": JWKS}),
        json!({"issuer": ISSUER}),
        json!({"issuer": ISSUER, "jwks_uri": 1}),
        json!([ISSUER, JWKS]),
    ] {
        assert_eq!(read(document.clone()), None, "{document}");
    }
}

#[test]
fn a_fetched_set_keeps_the_keys_that_can_verify() {
    let with = |mut key: Value, member: &str, value: Value| {
        key[member] = value;
        key
    };
    // As GitHub and Entra send them: certificates beside the key.
    let first = with(ed25519("a"), "x5c", json!(["MIIC"]));
    let first = with(first, "x5t", json!("not-read"));
    let keys = [
        first,
        with(p256("enc"), "use", json!("enc")),
        with(p256("ops"), "key_ops", json!(["encrypt"])),
        with(p256("alg"), "alg", json!("ES256K")),
        with(p256("crv"), "crv", json!("secp256k1")),
        json!({"kty": "unknown", "kid": "kty"}),
        // An RSA key takes several algorithms, and this one names none.
        // 2048 bits, all ones.
        json!({"kty": "RSA", "kid": "rsa", "n": format!("{}_w", "_".repeat(340)), "e": "AQAB"}),
        with(p256("b"), "use", json!("sig")),
    ];
    let read = read_keys(&body(&json!({"keys": keys, "other": 1}))).unwrap();
    let kids: Vec<&str> = read.keys().iter().map(|key| key.kid().as_str()).collect();
    assert_eq!(kids, ["a", "b"]);
}

#[test]
fn a_fetched_set_that_breaks_a_rule_is_refused_whole() {
    let mut private = p256("b");
    private["d"] = json!("AA");
    let mut off_the_curve = p256("b");
    off_the_curve["y"] = off_the_curve["x"].clone();
    for keys in [
        vec![ed25519("a"), private],
        vec![ed25519("a"), json!({"kty": "oct", "kid": "s", "k": "AA"})],
        vec![ed25519("a"), off_the_curve],
        vec![ed25519("a"), p256("a")],
        vec![],
    ] {
        assert!(read_keys(&set(&keys)).is_none(), "{keys:?}");
    }
    assert!(read_keys(br#"{"keys": 1}"#).is_none());
}
