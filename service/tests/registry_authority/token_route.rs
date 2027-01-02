//! `POST /oauth/token` ([`skyoauth_service::token_route`]) on the public
//! listener's serve loop, on the exchange login. A part of
//! `registry_authority.rs`, whose seed it exchanges on.

use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use skyoauth_service::{
    egress::{Egress, PrivateNetworks},
    finalize::Issuance,
    persistence::{
        PgPool,
        registry::{
            EgressPurpose, NewEgressAllowlistEntry, Status,
            test_support::create_egress_allowlist_entry,
        },
    },
    public_http, token_route,
};
use sqlx::postgres::PgPoolOptions;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        RootCertStore, ServerConfig, crypto,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _},
    },
};

use super::{
    Db,
    finalizing::{issuance, records, run},
    wait_until_blocked,
};

fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0; 4];
        group[1..=chunk.len()].copy_from_slice(chunk);
        let group = u32::from_be_bytes(group);
        for index in 0..=chunk.len() {
            text.push(char::from(
                ALPHABET[(group >> (18 - 6 * index)) as usize & 63],
            ));
        }
    }
    text
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A proof of `src_up` for `bnd_3_up`, signed by `key`.
fn proof(key: &Ed25519KeyPair) -> String {
    let header = r#"{"alg":"EdDSA","kid":"k1"}"#;
    let now = now();
    let claims = format!(
        r#"{{"iss":"https://jobs.example.com","aud":"https://identity.example.com","sub":"job","iat":{now},"exp":{}}}"#,
        now + 600
    );
    let input = format!(
        "{}.{}",
        base64url(header.as_bytes()),
        base64url(claims.as_bytes())
    );
    let signature = key.sign(input.as_bytes());
    format!("{input}.{}", base64url(signature.as_ref()))
}

/// Makes `src_up` a reusable source of `key`, which the seed's is not.
async fn enrol(db: &Db, key: &Ed25519KeyPair) {
    let x = base64url(key.public_key().as_ref());
    run(
        db,
        &format!(
            "ALTER TABLE trust_source DISABLE TRIGGER USER; \
             UPDATE trust_source SET algorithms = '[\"EdDSA\"]', \
                 assertion_profile = 'reusable_jwt', replay_mode = 'reusable' \
                 WHERE id = 'src_up'; \
             ALTER TABLE trust_source ENABLE TRIGGER USER; \
             ALTER TABLE trust_keyset_version DISABLE TRIGGER USER; \
             UPDATE trust_keyset_version SET public_jwks = \
                 '{{\"keys\": [{{\"kty\": \"OKP\", \"crv\": \"Ed25519\", \"kid\": \"k1\", \
                 \"x\": \"{x}\"}}]}}' WHERE id = 'ksv_1'; \
             ALTER TABLE trust_keyset_version ENABLE TRIGGER USER"
        ),
    )
    .await;
}

/// The certificate or private key `member` of the committed TLS fixture
/// `name`.
fn fixture(name: &str, member: &str) -> String {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tests/conformance/fixtures/_tls/tls.test-key.json"
    );
    let set: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let certificates = set["certificates"].as_array().unwrap();
    let entry = certificates.iter().find(|entry| entry["name"] == name);
    entry.unwrap()[member].as_str().unwrap().to_owned()
}

/// A fetcher that trusts the fixtures' server CA, on loopback.
fn egress() -> Egress {
    let pem = fixture("server_ca", "certificate");
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(pem.as_bytes()).unwrap())
        .unwrap();
    Egress::new(roots, PrivateNetworks::parse("127.0.0.0/8").unwrap())
}

/// The route served by the public listener, until the test ends.
async fn serve(pool: PgPool, issuance: Option<Arc<Issuance>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = token_route::router(pool, issuance, egress());
    tokio::spawn(public_http::serve(listener, router, std::future::pending()));
    address
}

/// The seed with an enrolled key, and the issuance of the route.
async fn seeded() -> (Db, Arc<Issuance>, Ed25519KeyPair) {
    let db = Db::seeded().await;
    let issuance = issuance(&db, SystemTime::now).await;
    let key = Ed25519KeyPair::generate().unwrap();
    enrol(&db, &key).await;
    (db, issuance, key)
}

/// [`seeded`], served on the exchange login's pool.
async fn served() -> (Db, SocketAddr, Ed25519KeyPair) {
    let (db, issuance, key) = seeded().await;
    let address = serve(db.exchange.clone(), Some(issuance)).await;
    (db, address, key)
}

/// A pool of one connection of the exchange login, so one exchange at once.
async fn one_connection(db: &Db) -> PgPool {
    PgPoolOptions::new()
        .max_connections(1)
        .connect_with((*db.exchange.connect_options()).clone())
        .await
        .unwrap()
}

/// The form of a direct exchange of `proof` through `grant` for `audience`.
fn form(proof: &str, grant: &str, audience: &str) -> String {
    format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange\
         &subject_token={proof}\
         &subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt\
         &skyoauth_trust_source=src_up&skyoauth_grant_id={grant}&audience={audience}\
         &scope=read"
    )
}

/// The head of a request that declares `length` body bytes.
fn head(length: usize) -> String {
    format!(
        "POST /oauth/token HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\
         content-type: application/x-www-form-urlencoded\r\ncontent-length: {length}\r\n\r\n"
    )
}

/// The status, the head and the body of the answer to `form`.
async fn post(address: SocketAddr, form: &str) -> (u16, String, serde_json::Value) {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let request = head(form.len()) + form;
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    tokio::time::timeout(Duration::from_secs(20), stream.read_to_string(&mut answer))
        .await
        .expect("an answer")
        .unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, head.to_owned(), serde_json::from_str(body).unwrap())
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_verified_proof_is_exchanged_for_a_recorded_token() {
    let (db, address, key) = served().await;
    let (status, head, body) = post(address, &form(&proof(&key), "grt_direct", "api-1")).await;
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("cache-control: no-store"), "{head}");
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(
        body["issued_token_type"],
        "urn:ietf:params:oauth:token-type:access_token"
    );
    assert_eq!(body["scope"], "read");
    let expires_in = body["expires_in"].as_u64().unwrap();
    assert!((1..=300).contains(&expires_in), "{expires_in}");
    assert_eq!(body["access_token"].as_str().unwrap().split('.').count(), 3);
    let (jti, snapshot): (String, String) =
        sqlx::query_as("SELECT jti, policy_revision_id FROM issuance_record")
            .fetch_one(&db.owner)
            .await
            .unwrap();
    assert!(jti.starts_with("jti_"), "{jti}");
    assert!(snapshot.starts_with("prv_"), "{snapshot}");
    db.drop().await;
}

/// The claims of `token`, unverified.
fn claims_of(token: &str) -> serde_json::Value {
    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let (mut bytes, mut bits, mut held) = (Vec::new(), 0_u32, 0);
    for character in token.split('.').nth(1).unwrap().chars() {
        bits = (bits << 6) | u32::try_from(ALPHABET.find(character).unwrap()).unwrap();
        held += 6;
        if held >= 8 {
            held -= 8;
            bytes.push(u8::try_from(bits >> held).unwrap());
            bits &= (1 << held) - 1;
        }
    }
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_delegation_grant_is_exchanged_for_a_token_of_the_service() {
    let (db, address, key) = served().await;
    run(
        &db,
        "INSERT INTO service_grant_binding VALUES ('grt_deleg', 'bnd_3_up', 'ten_a', 'wld_a')",
    )
    .await;
    let form = format!(
        "grant_type=urn%3Askyoauth%3Aparams%3Aoauth%3Agrant-type%3Aservice-delegation\
         &actor_token={}\
         &actor_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt\
         &skyoauth_trust_source=src_up&skyoauth_grant_id=grt_deleg&audience=api-1",
        proof(&key)
    );
    let (status, _, body) = post(address, &form).await;
    assert_eq!(status, 200, "{body}");
    let claims = claims_of(body["access_token"].as_str().unwrap());
    assert_eq!(claims["sub"], "svc_1", "{claims}");
    assert_eq!(claims["act"]["sub"], "wld_a", "{claims}");
    db.drop().await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_refused_exchange_gets_its_error_and_no_record() {
    let (db, address, key) = served().await;
    let other = Ed25519KeyPair::generate().unwrap();
    let good = proof(&key);
    for (form, code) in [
        (form(&proof(&other), "grt_direct", "api-1"), "invalid_grant"),
        (form(&good, "grt_none", "api-1"), "invalid_grant"),
        (form(&good, "grt_direct", "api-none"), "invalid_target"),
        (
            form(&good, "grt_direct", "api-1").replace("scope=read", "scope=write"),
            "invalid_scope",
        ),
        (
            form(&good, "grt_direct", "api-1") + "&resource=x",
            "invalid_target",
        ),
        ("grant_type=password".to_owned(), "unsupported_grant_type"),
        (String::new(), "invalid_request"),
    ] {
        let (status, _, body) = post(address, &form).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (400, Some(code)),
            "{form}"
        );
    }
    assert_eq!(records(&db).await, 0);
    db.drop().await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_replica_without_a_key_answers_503() {
    let db = Db::seeded().await;
    let address = serve(db.exchange.clone(), None).await;
    let (status, head, body) = post(address, &form("a.b.c", "grt_direct", "api-1")).await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["error"], "temporarily_unavailable");
    assert!(head.contains("retry-after: 1"), "{head}");
    db.drop().await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_proof_past_its_limit_is_answered_429() {
    let (db, address, key) = served().await;
    let form = form(&proof(&key), "grt_direct", "api-1");
    for _ in 0..30 {
        assert_eq!(post(address, &form).await.0, 200);
    }
    let (status, head, body) = post(address, &form).await;
    assert_eq!(status, 429, "{body}");
    assert_eq!(body["error"], "rate_limited");
    assert!(head.contains("retry-after: "), "{head}");
    assert_eq!(records(&db).await, 30);
    db.drop().await;
}

/// The status and head of the answer to a request of `method` without a body.
async fn send(address: SocketAddr, method: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let request = format!("{method} /oauth/token HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    tokio::time::timeout(Duration::from_secs(20), stream.read_to_string(&mut answer))
        .await
        .expect("an answer")
        .unwrap();
    let status = answer.split(' ').nth(1).unwrap().parse().unwrap();
    (status, answer)
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn another_method_is_405_and_not_stored() {
    let db = Db::seeded().await;
    let address = serve(db.exchange.clone(), None).await;
    for method in ["GET", "HEAD", "PUT", "OPTIONS"] {
        let (status, head) = send(address, method).await;
        assert_eq!(status, 405, "{method}");
        assert!(head.contains("cache-control: no-store"), "{head}");
        assert!(head.contains("allow: POST"), "{head}");
    }
    db.drop().await;
}

/// The server ends a verification that waits for a lock, so the client gets
/// its answer and no permit stays taken.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_verification_that_waits_too_long_is_503() {
    let (db, issuance, key) = seeded().await;
    let one = one_connection(&db).await;
    let address = serve(one.clone(), Some(issuance)).await;
    let form = form(&proof(&key), "grt_direct", "api-1");
    let mut locked = db.owner.begin().await.unwrap();
    sqlx::query("LOCK TABLE trust_source IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *locked)
        .await
        .unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(10), post(address, &form));
    let (status, head, body) = answer.await.expect("the read is bounded");
    assert_eq!(status, 503, "{body}");
    assert!(head.contains("retry-after: 1"), "{head}");
    assert_eq!(post(address, "").await.0, 400);
    locked.rollback().await.unwrap();
    assert_eq!(post(address, &form).await.0, 200);
    one.close().await;
    db.drop().await;
}

/// A way to the server of `db` whose open connections can be made to lose
/// every reply, as on a network path that has died one way. The last of the
/// three counts the connections it has carried: a pool over a Unix socket
/// would not come this way, and its test would lose nothing.
async fn lossy_way(
    db: &Db,
) -> (
    SocketAddr,
    impl Fn() + Send + Sync + use<>,
    impl Fn() -> usize + use<>,
) {
    let options = db.exchange.connect_options();
    let server = (options.get_host().to_owned(), options.get_port());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let open = Arc::new(Mutex::new(Vec::<Arc<AtomicBool>>::new()));
    let accepted = Arc::clone(&open);
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let upstream = TcpStream::connect((server.0.as_str(), server.1))
                .await
                .unwrap();
            let lost = Arc::new(AtomicBool::new(false));
            accepted.lock().unwrap().push(Arc::clone(&lost));
            let (mut from_client, mut to_client) = client.into_split();
            let (mut from_server, mut to_server) = upstream.into_split();
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut from_client, &mut to_server).await;
            });
            tokio::spawn(async move {
                let mut part = [0; 4096];
                while let Ok(length @ 1..) = from_server.read(&mut part).await {
                    if !lost.load(Ordering::SeqCst)
                        && to_client.write_all(&part[..length]).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    let counted = Arc::clone(&open);
    let lose = move || {
        for lost in open.lock().unwrap().iter() {
            lost.store(true, Ordering::SeqCst);
        }
    };
    (address, lose, move || counted.lock().unwrap().len())
}

/// A read whose replies stop coming is cut off by the client, its connection
/// closed, and the next exchange gets a new one.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_verification_with_no_reply_is_503_and_frees_the_pool() {
    let (db, issuance, key) = seeded().await;
    let (way, lose, carried) = lossy_way(&db).await;
    // The host name stays, which TLS checks the certificate against.
    let options = (*db.exchange.connect_options())
        .clone()
        .hostaddr(way.ip())
        .port(way.port());
    // No ping at acquire: the reply is lost to the read itself.
    let one = PgPoolOptions::new()
        .max_connections(1)
        .test_before_acquire(false)
        .connect_with(options)
        .await
        .unwrap();
    assert!(carried() > 0, "the pool did not come the lossy way");
    let address = serve(one.clone(), Some(issuance)).await;
    let form = form(&proof(&key), "grt_direct", "api-1");
    lose();
    // Short of the route's 15 s, which would answer and leave the read.
    let answer = tokio::time::timeout(Duration::from_secs(14), post(address, &form));
    let (status, _, body) = answer.await.expect("the client bounds the read");
    assert_eq!(status, 503, "{body}");
    let (status, _, body) = post(address, &form).await;
    assert_eq!(status, 200, "{body}");
    one.close().await;
    db.drop().await;
}

/// Loses the replies after the exchange's `nth` release of a connection, so
/// the pool's test of that connection gets none, then exchanges twice.
///
/// With `acquire` the pool's timeout is that one, which a wait for the place
/// can run out: an exchange is then 503 until the place is free.
async fn exchange_past_a_lost_release(nth: usize, acquire: Option<Duration>) {
    let (db, issuance, key) = seeded().await;
    let (way, lose, carried) = lossy_way(&db).await;
    let options = (*db.exchange.connect_options())
        .clone()
        .hostaddr(way.ip())
        .port(way.port());
    let armed = Arc::new(AtomicBool::new(false));
    let releases = Arc::new(AtomicUsize::new(0));
    let (counting, counted) = (Arc::clone(&armed), Arc::clone(&releases));
    let lose = Arc::new(lose);
    let mut pool = PgPoolOptions::new().max_connections(1);
    if let Some(acquire) = acquire {
        pool = pool.acquire_timeout(acquire);
    }
    let one = pool
        .after_release(move |_, _| {
            if counting.load(Ordering::SeqCst) && counted.fetch_add(1, Ordering::SeqCst) + 1 == nth
            {
                lose();
            }
            Box::pin(async { Ok(true) })
        })
        .connect_with(options)
        .await
        .unwrap();
    assert!(carried() > 0, "the pool did not come the lossy way");
    // The release of the connection that opened the pool is not counted.
    tokio::time::sleep(Duration::from_millis(500)).await;
    armed.store(true, Ordering::SeqCst);
    let address = serve(one.clone(), Some(issuance)).await;
    let form = form(&proof(&key), "grt_direct", "api-1");
    // A token already recorded is answered without waiting for the release.
    let started = std::time::Instant::now();
    let (status, _, body) = post(address, &form).await;
    // The wait for the place and the release's deadline end together in the
    // case with a timeout of 10 s, so either answer may be the first.
    assert!(
        status == 200 || (acquire.is_some() && status == 503),
        "{status} {body}"
    );
    if nth == 2 {
        assert!(started.elapsed() < Duration::from_secs(10));
    }
    let served = async {
        loop {
            let (status, _, body) = post(address, &form).await;
            if status == 200 {
                break;
            }
            assert!(acquire.is_some() && status == 503, "{status} {body}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(25), served)
        .await
        .expect("the place is freed");
    assert!(releases.load(Ordering::SeqCst) >= nth);
    one.close().await;
    db.drop().await;
}

/// The test of the connection the proof was read on gets no reply: the
/// connection is dropped and its place is free for the transaction.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_read_connection_that_cannot_be_returned_frees_its_place() {
    exchange_past_a_lost_release(1, None).await;
}

/// With the service's default acquire timeout, as long as the release's
/// deadline.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_lost_release_is_recovered_from_with_the_default_acquire_timeout() {
    exchange_past_a_lost_release(1, Some(Duration::from_secs(10))).await;
}

/// The same after the transaction: its token is answered, and the next
/// exchange gets a new connection.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_transaction_connection_that_cannot_be_returned_frees_its_place() {
    exchange_past_a_lost_release(2, None).await;
}

/// The status of the answer to `GET /.well-known/jwks.json`.
async fn jwks(address: SocketAddr) -> u16 {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let request = "GET /.well-known/jwks.json HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n";
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    tokio::time::timeout(Duration::from_secs(20), stream.read_to_string(&mut answer))
        .await
        .expect("an answer")
        .unwrap();
    answer.split(' ').nth(1).unwrap().parse().unwrap()
}

/// The JWKS read gives its connection back in the same way.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_jwks_connection_that_cannot_be_returned_frees_its_place() {
    let db = Db::seeded().await;
    let (way, lose, carried) = lossy_way(&db).await;
    let options = (*db.owner.connect_options())
        .clone()
        .hostaddr(way.ip())
        .port(way.port());
    let armed = Arc::new(AtomicBool::new(false));
    let once = Arc::clone(&armed);
    let lose = Arc::new(lose);
    let one = PgPoolOptions::new()
        .max_connections(1)
        .after_release(move |_, _| {
            if once.swap(false, Ordering::SeqCst) {
                lose();
            }
            Box::pin(async { Ok(true) })
        })
        .connect_with(options)
        .await
        .unwrap();
    assert!(carried() > 0, "the pool did not come the lossy way");
    tokio::time::sleep(Duration::from_millis(500)).await;
    armed.store(true, Ordering::SeqCst);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = skyoauth_service::app(one.clone());
    tokio::spawn(public_http::serve(listener, app, std::future::pending()));
    assert_eq!(jwks(address).await, 200);
    let served = async {
        while jwks(address).await != 200 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(15), served)
        .await
        .expect("the place is freed");
    assert!(!armed.load(Ordering::SeqCst));
    one.close().await;
    db.drop().await;
}

/// A wait for a connection ends inside the listener's time for a handler, with
/// the route's own answer, and frees the permit.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_wait_for_a_connection_is_503_within_the_budget() {
    let (db, issuance, key) = seeded().await;
    let one = one_connection(&db).await;
    let address = serve(one.clone(), Some(issuance)).await;
    let form = form(&proof(&key), "grt_direct", "api-1");
    let busy = one.acquire().await.unwrap();
    let (status, head, body) = post(address, &form).await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["error"], "temporarily_unavailable");
    assert!(head.contains("retry-after: 1"), "{head}");
    // The wait for the connection ends with the request, just after it.
    let freed = async {
        while post(address, "").await.0 != 400 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(2), freed)
        .await
        .expect("the permit is freed while the connection is taken");
    drop(busy);
    assert_eq!(post(address, &form).await.0, 200);
    one.close().await;
    db.drop().await;
}

/// A transaction begun inside the budget is waited for past it: its record
/// is not left with a token that no one got.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_transaction_begun_in_time_is_answered_past_the_budget() {
    let (db, issuance, key) = seeded().await;
    let one = one_connection(&db).await;
    let address = serve(one.clone(), Some(issuance)).await;
    let form = form(&proof(&key), "grt_direct", "api-1");
    // Read by the transaction, not by the verifier.
    let mut locked = db.owner.begin().await.unwrap();
    sqlx::query("LOCK TABLE service_grant IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *locked)
        .await
        .unwrap();
    let busy = one.acquire().await.unwrap();
    // The connection comes 1 s inside the budget of 15 s, and the
    // transaction's wait for the lock, 2 s at most, ends 0.5 s past it.
    let released = async {
        tokio::time::sleep(Duration::from_secs(14)).await;
        drop(busy);
        tokio::time::sleep(Duration::from_millis(1500)).await;
        locked.rollback().await.unwrap();
    };
    let ((status, _, body), ()) = tokio::join!(post(address, &form), released);
    assert_eq!(status, 200, "{body}");
    assert_eq!(records(&db).await, 1);
    one.close().await;
    db.drop().await;
}

/// The whole answer to `request`, which the server may close before it has
/// read it all.
async fn answer_to(address: SocketAddr, request: String) -> String {
    let (mut read, mut write) = TcpStream::connect(address).await.unwrap().into_split();
    let sent = tokio::spawn(async move {
        let _ = write.write_all(request.as_bytes()).await;
        write
    });
    let mut answer = Vec::new();
    let mut part = [0; 4096];
    let reading = async {
        while let Ok(length @ 1..) = read.read(&mut part).await {
            answer.extend_from_slice(&part[..length]);
        }
    };
    tokio::time::timeout(Duration::from_secs(20), reading)
        .await
        .expect("an answer");
    drop(sent.await.unwrap());
    String::from_utf8(answer).unwrap()
}

/// A body over 64 KiB: one that declares its length gets the listener's 413;
/// one that streams past it is refused as an empty one is, `resource` in the
/// query first.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_oversized_body_is_refused() {
    let db = Db::seeded().await;
    let address = serve(db.exchange.clone(), None).await;
    let head = |query: &str, framing: &str| {
        format!(
            "POST /oauth/token{query} HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\
             content-type: application/x-www-form-urlencoded\r\n{framing}\r\n\r\n"
        )
    };
    let chunk = "a".repeat(65_537);
    for (query, code) in [("", "invalid_request"), ("?resource=x", "invalid_target")] {
        let declared = answer_to(address, head(query, "content-length: 65537")).await;
        assert!(declared.starts_with("HTTP/1.1 413 "), "{declared}");
        let streamed =
            head(query, "transfer-encoding: chunked") + &format!("10001\r\n{chunk}\r\n0\r\n\r\n");
        let streamed = answer_to(address, streamed).await;
        assert!(streamed.starts_with("HTTP/1.1 400 "), "{streamed}");
        assert!(streamed.contains(code), "{streamed}");
    }
    db.drop().await;
}

/// With no sink no token is recorded, which says nothing of the proof.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_exchange_with_no_sink_is_503() {
    let (db, address, key) = served().await;
    run(
        &db,
        "UPDATE instance_security_policy SET audit_sink_config_digest = NULL",
    )
    .await;
    let (status, _, body) = post(address, &form(&proof(&key), "grt_direct", "api-1")).await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(records(&db).await, 0);
    db.drop().await;
}

/// An authority read that a lock held too long is read once more.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_retryable_authority_read_is_run_once_more() {
    let (db, address, key) = served().await;
    let form = form(&proof(&key), "grt_direct", "api-1");
    // Read by the authority read, not by the verifier.
    let mut locked = db.owner.begin().await.unwrap();
    sqlx::query("LOCK TABLE service_grant IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *locked)
        .await
        .unwrap();
    // Past the first read's wait for the lock, 2 s, and short of the second's.
    let released = async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        locked.rollback().await.unwrap();
    };
    let ((status, _, body), ()) = tokio::join!(post(address, &form), released);
    assert_eq!(status, 200, "{body}");
    assert_eq!(records(&db).await, 1);
    db.drop().await;
}

/// The permit of an exchange whose client left stays with the transaction
/// that goes on.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_transaction_keeps_its_permit_when_the_client_leaves() {
    let (db, issuance, key) = seeded().await;
    let one = one_connection(&db).await;
    let backend: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&one)
        .await
        .unwrap();
    let address = serve(one.clone(), Some(issuance)).await;
    let form = form(&proof(&key), "grt_direct", "api-1");
    let mut locked = db.owner.begin().await.unwrap();
    sqlx::query("LOCK TABLE service_grant IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *locked)
        .await
        .unwrap();
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *locked)
        .await
        .unwrap();
    let mut first = TcpStream::connect(address).await.unwrap();
    let request = head(form.len()) + &form;
    first.write_all(request.as_bytes()).await.unwrap();
    wait_until_blocked(&db.owner, backend, holder).await;
    drop(first);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(post(address, "").await.0, 503);
    locked.rollback().await.unwrap();
    let freed = async {
        while post(address, "").await.0 != 400 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), freed)
        .await
        .expect("the transaction ended");
    one.close().await;
    db.drop().await;
}

/// A client that has sent its head and part of its body holds no permit.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_slow_body_holds_no_permit() {
    let (db, issuance, key) = seeded().await;
    let one = one_connection(&db).await;
    let address = serve(one.clone(), Some(issuance)).await;
    let form = form(&proof(&key), "grt_direct", "api-1");
    let mut slow = TcpStream::connect(address).await.unwrap();
    let begun = head(form.len()) + &form[..10];
    slow.write_all(begun.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (status, _, body) = post(address, &form).await;
    assert_eq!(status, 200, "{body}");
    drop(slow);
    one.close().await;
    db.drop().await;
}

/// An exchange past the bound is 503 at once. A client that disconnects
/// while its proof is being verified leaves the read its permit until the
/// server ends it, so clients that leave cannot have the server at work for
/// more of them than the pool holds, and no transaction begins.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_client_that_leaves_cannot_outrun_the_pool() {
    let (db, issuance, key) = seeded().await;
    let one = one_connection(&db).await;
    let backend: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&one)
        .await
        .unwrap();
    let address = serve(one.clone(), Some(issuance)).await;
    let form = form(&proof(&key), "grt_direct", "api-1");
    // The verifier waits for the source's table.
    let mut locked = db.owner.begin().await.unwrap();
    sqlx::query("LOCK TABLE trust_source IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *locked)
        .await
        .unwrap();
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *locked)
        .await
        .unwrap();
    let mut first = TcpStream::connect(address).await.unwrap();
    let request = head(form.len()) + &form;
    first.write_all(request.as_bytes()).await.unwrap();
    wait_until_blocked(&db.owner, backend, holder).await;
    // The permit is taken before the request is parsed: an empty form is
    // 503 while it is held, and 400 once it is free.
    assert_eq!(post(address, "").await.0, 503);
    drop(first);
    for _ in 0..20 {
        let mut next = TcpStream::connect(address).await.unwrap();
        next.write_all(request.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(next);
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(&db.owner)
        .await
        .unwrap();
        assert!(waiting <= 1, "{waiting} backends wait");
    }
    // The server ends the read while the lock is still held.
    let freed = async {
        while post(address, "").await.0 != 400 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), freed)
        .await
        .expect("the read ended");
    let same: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&one)
        .await
        .unwrap();
    assert_eq!(same, backend, "the connection was given back, not closed");
    locked.rollback().await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(records(&db).await, 0);
    one.close().await;
    db.drop().await;
}

/// An issuer on loopback with the fixtures' `server_localhost` certificate,
/// serving the discovery document of the seed's `src_up` and `key` as its
/// JWK Set.
struct Issuer {
    port: u16,
    requests: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Issuer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Issuer {
    async fn start(key: &Ed25519KeyPair) -> Self {
        let certificate = fixture("server_localhost", "certificate");
        let private = fixture("server_localhost", "private_key");
        let config =
            ServerConfig::builder_with_provider(Arc::new(crypto::aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from_pem_slice(certificate.as_bytes()).unwrap()],
                    PrivateKeyDer::from_pem_slice(private.as_bytes()).unwrap(),
                )
                .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let x = base64url(key.public_key().as_ref());
        let discovery = format!(
            r#"{{"issuer":"https://jobs.example.com","jwks_uri":"https://127.0.0.1:{port}/jwks"}}"#
        );
        let set = format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"{x}"}}]}}"#);
        let requests = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    continue;
                };
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    match stream.read_u8().await {
                        Ok(byte) => request.push(byte),
                        Err(_) => break,
                    }
                }
                counted.fetch_add(1, Ordering::SeqCst);
                let body = if request.starts_with(b"GET /jwks ") {
                    &set
                } else {
                    &discovery
                };
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(answer.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        Self {
            port,
            requests,
            task,
        }
    }

    fn discovery_url(&self) -> String {
        format!(
            "https://127.0.0.1:{}/.well-known/openid-configuration",
            self.port
        )
    }

    fn jwks_uri(&self) -> String {
        format!("https://127.0.0.1:{}/jwks", self.port)
    }
}

/// Makes `src_up` an `oidc_discovery` source of `discovery_url`.
async fn discovered(db: &Db, discovery_url: &str) {
    run(
        db,
        &format!(
            "ALTER TABLE trust_source DISABLE TRIGGER USER; \
             UPDATE trust_source SET kind = 'oidc_discovery', jwks_keyset_id = NULL, \
                 discovery_url = '{discovery_url}' WHERE id = 'src_up'; \
             ALTER TABLE trust_source ENABLE TRIGGER USER"
        ),
    )
    .await;
}

async fn allow(db: &Db, id: &str, purpose: EgressPurpose, url: &str) {
    let entry = NewEgressAllowlistEntry {
        id: id.into(),
        purpose,
        exact_destination: url.into(),
        status: Status::Enabled,
    };
    create_egress_allowlist_entry(&db.owner, &entry)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_proof_of_a_discovered_key_is_exchanged_for_a_token() {
    let (db, address, key) = served().await;
    let issuer = Issuer::start(&key).await;
    discovered(&db, &issuer.discovery_url()).await;
    allow(
        &db,
        "egr_disc",
        EgressPurpose::OidcDiscovery,
        &issuer.discovery_url(),
    )
    .await;
    allow(&db, "egr_jwks", EgressPurpose::Jwks, &issuer.jwks_uri()).await;
    for _ in 0..2 {
        let (status, _, body) = post(address, &form(&proof(&key), "grt_direct", "api-1")).await;
        assert_eq!(status, 200, "{body}");
    }
    // The second exchange is answered from the cache.
    assert_eq!(issuer.requests.load(Ordering::SeqCst), 2);
    // A proof that another key signed under the same `kid` is refused, and
    // calls for no fetch.
    let other = Ed25519KeyPair::generate().unwrap();
    let (status, _, body) = post(address, &form(&proof(&other), "grt_direct", "api-1")).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );
    assert_eq!(issuer.requests.load(Ordering::SeqCst), 2);
    assert_eq!(records(&db).await, 2);
    db.drop().await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_destination_with_no_entry_is_not_requested_and_refuses_the_proof() {
    let (db, address, key) = served().await;
    let issuer = Issuer::start(&key).await;
    discovered(&db, &issuer.discovery_url()).await;
    let (status, _, body) = post(address, &form(&proof(&key), "grt_direct", "api-1")).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );
    assert_eq!(issuer.requests.load(Ordering::SeqCst), 0);
    assert_eq!(records(&db).await, 0);
    db.drop().await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_issuer_that_does_not_answer_is_503() {
    let (db, address, key) = served().await;
    // Nothing listens on port 1.
    let url = "https://127.0.0.1:1/.well-known/openid-configuration";
    discovered(&db, url).await;
    allow(&db, "egr_silent", EgressPurpose::OidcDiscovery, url).await;
    // Also while no other fetch is started.
    for _ in 0..2 {
        let (status, head, body) = post(address, &form(&proof(&key), "grt_direct", "api-1")).await;
        assert_eq!(status, 503, "{body}");
        assert_eq!(body["error"], "temporarily_unavailable");
        assert!(head.contains("retry-after:"), "{head}");
    }
    assert_eq!(records(&db).await, 0);
    db.drop().await;
}
