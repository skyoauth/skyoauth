//! What minkgw hands the external-auth service and the backend of a request:
//! hostile path targets, an upgrade, the assertion header, and calls over
//! HTTPS, HTTP/2 and gRPC. As in `minkgw_check`, the service is a stand-in,
//! so these tests show the gateway's behaviour only. Refusing a target is
//! SkyOAuth's Check's part: these show what it is given to refuse it by.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::http::{request, request_as};
use crate::minkgw_check::{MARKER, PATH, asked, list, reached_backend};

const SERVICE: &str = "/skyoauth.test.v1.EchoService";
const ASSERTION: &str = "x-skyoauth-assertion";

/// A marker that no other call of the run has.
fn marker(name: &str) -> String {
    format!("requests-{name}-{}", std::process::id())
}

/// The header section of the request `marker` names, as the backend's capture
/// read it off an HTTP/1.1 connection.
fn head_at_backend(marker: &str) -> Option<String> {
    list("SKYOAUTH_IT_CAPTURE", "/streams")
        .iter()
        .find_map(|stream| {
            let stream = stream.as_str().expect("a string");
            let at = stream.find(&format!("{marker}\r\n"))?;
            let start = stream[..at].rfind("POST ").expect("a request line");
            let length = stream[start..].find("\r\n\r\n").expect("a header section");
            Some(stream[start..start + length].to_owned())
        })
}

/// The target of the request line of `head`.
fn target_of(head: &str) -> String {
    let line = head.split("\r\n").next().expect("a request line");
    let target = line.strip_prefix("POST ").expect("a POST");
    let target = target.strip_suffix(" HTTP/1.1").expect("HTTP/1.1");
    target.to_owned()
}

/// What became of a target: the status, the path the stand-in was asked
/// about, and the target the backend received.
#[derive(Debug, PartialEq)]
struct Outcome {
    status: Option<u16>,
    check: Option<String>,
    backend: Option<String>,
}

/// The outcome expected of a target the gateway passes on: the stand-in sees
/// `seen`, and the backend receives what the stand-in saw.
fn passed(seen: &str) -> Outcome {
    Outcome {
        status: None,
        check: Some(format!("{SERVICE}{seen}")),
        backend: Some(format!("{SERVICE}{seen}")),
    }
}

/// The gateway refuses the target itself: nothing is asked or forwarded.
fn refused() -> Outcome {
    Outcome {
        status: Some(400),
        check: None,
        backend: None,
    }
}

/// The outcome expected of a target the gateway resolves out of the service's
/// prefix: the stand-in is asked about `seen`, which no route has.
fn resolved_away(seen: &str) -> Outcome {
    Outcome {
        status: Some(404),
        check: Some(seen.to_owned()),
        backend: None,
    }
}

/// The targets of GW-002 and of issue #611, after the service's prefix, with
/// what becomes of each. The gateway decodes unreserved characters and resolves
/// dot segments before it asks the stand-in, so the service cannot refuse
/// those. The rest reach it as the client sent them, unless marked.
fn targets() -> Vec<(&'static str, Outcome)> {
    let as_sent = |target| (target, passed(target));
    vec![
        as_sent("/Echo"),
        ("/./Echo", passed("/Echo")),
        ("/a/../Echo", passed("/Echo")),
        ("/%45cho", passed("/Echo")),
        ("/../Echo", resolved_away("/Echo")),
        ("/%2e%2e/Echo", resolved_away("/Echo")),
        ("/%2E./Echo", resolved_away("/Echo")),
        as_sent("/a%2fEcho"),
        as_sent("/a%2FEcho"),
        as_sent("/a%5cEcho"),
        // A literal backslash is encoded.
        ("/a\\Echo", passed("/a%5CEcho")),
        as_sent("//Echo"),
        as_sent("/%00Echo"),
        as_sent("/%0d%0aEcho"),
        // A `%` that starts no escape is encoded, so the service cannot tell
        // it from a `%25` the client sent.
        ("/%zzEcho", passed("/%25zzEcho")),
        ("/Echo%", passed("/Echo%25")),
        // A fragment is dropped before the stand-in is asked, so the service
        // cannot refuse it; the backend does not receive it either.
        ("/Echo#fragment", passed("/Echo")),
        ("/a\u{1}Echo", refused()),
        ("/a\tEcho", refused()),
    ]
}

#[test]
#[ignore = "needs the minkgw environment"]
fn minkgw_requests_a_target_reaches_the_service_and_the_backend_alike() {
    let mut wrong = Vec::new();
    for (index, (target, expected)) in targets().into_iter().enumerate() {
        let marker = marker(&format!("path{index}"));
        let headers = [
            ("Content-Type", "application/json"),
            (MARKER, marker.as_str()),
        ];
        let path = format!("{SERVICE}{target}");
        let (status, _) = request_as(
            "SKYOAUTH_IT_GATEWAY",
            Some("allow.check.test"),
            "POST",
            &path,
            &headers,
            "{}",
        );
        let outcome = Outcome {
            // The status of a passed target is the backend's, not the matter.
            status: expected.status.map(|_| status),
            check: asked(&marker).map(|check| check["path"].as_str().expect("a path").to_owned()),
            backend: head_at_backend(&marker).map(|head| target_of(&head)),
        };
        if outcome != expected {
            wrong.push(format!("{target:?} ({status}): {outcome:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
#[ignore = "needs the minkgw environment"]
fn minkgw_requests_an_upgrade_is_shown_to_the_service_and_can_be_denied() {
    let marker = marker("upgrade");
    let headers = [
        (MARKER, marker.as_str()),
        ("Connection", "Upgrade"),
        ("Upgrade", "websocket"),
        ("x-check-standin", "deny"),
    ];
    let response = request_as(
        "SKYOAUTH_IT_GATEWAY",
        Some("allow.check.test"),
        "POST",
        PATH,
        &headers,
        "",
    );
    assert_eq!(response, (403, "standin-denied".to_owned()));
    let check = asked(&marker).expect("the stand-in was asked");
    assert_eq!(check["headers"]["upgrade"], "websocket", "{check}");
    assert!(!reached_backend(&marker));
}

/// The values of the assertion header the backend receives when a client
/// forges two of them and the stand-in gives `answer`.
fn assertions_at_backend(answer: &str) -> Vec<String> {
    let marker = marker(&format!("assertion-{answer}"));
    let headers = [
        ("Content-Type", "application/json"),
        ("X-SkyOAuth-Assertion", "forged-1"),
        (ASSERTION, "forged-2"),
        ("x-check-standin", answer),
        (MARKER, marker.as_str()),
    ];
    let (status, body) = request_as(
        "SKYOAUTH_IT_GATEWAY",
        Some("allow.check.test"),
        "POST",
        PATH,
        &headers,
        "{}",
    );
    assert_eq!(status, 200, "{body}");
    let head = head_at_backend(&marker).expect("the backend was called");
    head.split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case(ASSERTION))
        .map(|(_, value)| value.trim().to_owned())
        .collect()
}

#[test]
#[ignore = "needs the minkgw environment"]
fn minkgw_requests_the_service_replaces_or_removes_the_clients_assertion() {
    // The control: with neither, what the client sent is forwarded.
    assert_eq!(assertions_at_backend("allow"), ["forged-1", "forged-2"]);
    assert_eq!(assertions_at_backend("assert"), ["standin-assertion"]);
    assert_eq!(assertions_at_backend("strip"), [""; 0]);
}

/// The CA of the gateway's HTTPS certificate, in a file of this value's own
/// for curl, removed when dropped.
struct CaFile(PathBuf);

impl CaFile {
    fn fetch() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let (status, pem) = request("SKYOAUTH_IT_CHECK", "GET", "/ca", &[], "");
        assert_eq!(status, 200);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("skyoauth-minkgw-ca-{}-{next}.crt", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, pem).expect("write the CA");
        Self(path)
    }
}

impl Drop for CaFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A POST over HTTPS and HTTP/2 to `host`, made by curl (the tests' own
/// client speaks neither): the headers and trailers of the response. The
/// request target is sent as it is given.
fn https(ca: &CaFile, host: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> String {
    let address = std::env::var("SKYOAUTH_IT_GATEWAY_TLS").expect("run up.sh");
    let mut curl = Command::new("curl");
    curl.args(["--silent", "--show-error", "--http2", "--max-time", "10"])
        .args([
            "--noproxy",
            "*",
            "--output",
            "/dev/null",
            "--dump-header",
            "-",
        ])
        .args(["--write-out", "version=%{http_version}"])
        .arg("--cacert")
        .arg(&ca.0)
        .args(["--connect-to", &format!("{host}:443:{address}")])
        .args(["--request", "POST", "--request-target", target])
        .args(["--data-binary", "@-"]);
    for (name, value) in headers {
        curl.args(["--header", &format!("{name}: {value}")]);
    }
    let mut child = curl
        .arg(format!("https://{host}/"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run curl");
    child
        .stdin
        .take()
        .expect("piped")
        .write_all(body)
        .expect("send the body");
    let output = child.wait_with_output().expect("curl");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{host} {target}: {stderr}");
    let response = String::from_utf8(output.stdout).expect("UTF-8 headers");
    assert!(response.ends_with("version=2"), "{response}");
    response
}

#[test]
#[ignore = "needs the minkgw environment"]
fn minkgw_requests_https_and_http2_calls_go_through_the_filter() {
    let ca = CaFile::fetch();
    for (answer, status) in [("allow", "200"), ("deny", "403")] {
        let marker = marker(&format!("h2-{answer}"));
        let headers = [
            ("Content-Type", "application/json"),
            ("x-check-standin", answer),
            (MARKER, marker.as_str()),
        ];
        let response = https(&ca, "https.check.test", PATH, &headers, b"{}");
        assert!(
            response.starts_with(&format!("HTTP/2 {status}")),
            "{response}"
        );
        let check = asked(&marker).expect("the stand-in was asked");
        assert_eq!(check["scheme"], "https", "{check}");
        assert_eq!(reached_backend(&marker), answer == "allow", "{answer}");
    }
}

// The HTTP/2 form of the targets #611 tested over HTTP/1.1.
#[test]
#[ignore = "needs the minkgw environment"]
fn minkgw_requests_a_target_over_http2_is_read_as_over_http1() {
    let ca = CaFile::fetch();
    let mut wrong = Vec::new();
    let as_sent = |target: &str| {
        let path = format!("{SERVICE}{target}");
        (path.clone(), Some(path))
    };
    let resolved_away = || ("/Echo".to_owned(), None);
    let targets = [
        ("/../Echo", resolved_away()),
        ("/%2e%2e/Echo", resolved_away()),
        ("/a%2fEcho", as_sent("/a%2fEcho")),
        ("/a%5cEcho", as_sent("/a%5cEcho")),
        ("//Echo", as_sent("//Echo")),
    ];
    for (index, (target, (seen, forwarded))) in targets.into_iter().enumerate() {
        let marker = marker(&format!("h2-path{index}"));
        let path = format!("{SERVICE}{target}");
        let headers = [(MARKER, marker.as_str())];
        let response = https(&ca, "https.check.test", &path, &headers, b"{}");
        let check = asked(&marker).map(|check| check["path"].clone());
        let backend = head_at_backend(&marker).map(|head| target_of(&head));
        let found = forwarded.is_some() || response.starts_with("HTTP/2 404");
        if check != Some(seen.into()) || backend != forwarded || !found {
            wrong.push(format!("{target}: {check:?}, {backend:?}, {response}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
#[ignore = "needs the minkgw environment"]
fn minkgw_requests_a_grpc_call_goes_through_the_filter() {
    let ca = CaFile::fetch();
    for answer in ["allow", "deny"] {
        let marker = marker(&format!("grpc-{answer}"));
        // EchoRequest{message: marker}, in one uncompressed gRPC frame: the
        // marker is then in the bytes the backend's capture keeps.
        let length = u8::try_from(marker.len()).expect("a short marker");
        let mut frame = vec![0, 0, 0, 0, length + 2, 0x0a, length];
        frame.extend_from_slice(marker.as_bytes());
        let headers = [
            ("Content-Type", "application/grpc"),
            ("TE", "trailers"),
            ("x-check-standin", answer),
            (MARKER, marker.as_str()),
        ];
        let response = https(&ca, "grpc.check.test", PATH, &headers, &frame);
        assert!(asked(&marker).is_some(), "{answer}: not asked");
        if answer == "allow" {
            assert!(response.starts_with("HTTP/2 200"), "{response}");
            assert!(response.contains("grpc-status: 0\r\n"), "{response}");
            assert!(reached_backend(&marker), "not forwarded");
        } else {
            assert!(response.starts_with("HTTP/2 403"), "{response}");
            assert!(!reached_backend(&marker), "forwarded");
        }
    }
}
