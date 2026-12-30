//! A credential sent through the gateway is in none of the gateway's logs
//! (`skyoauth_scenarios::log_scan`). It runs on each gateway the
//! environment has, in the cluster and namespaces that `up.sh`'s printed
//! `SKYOAUTH_K3S_NAME` and `SKYOAUTH_GATEWAY` name. It shows the
//! gateway's logging as configured here: SkyOAuth is not in this
//! environment yet, so it is not evidence about SkyOAuth's logs, and no
//! conformance scenario rests on it.

use std::hash::{BuildHasher, RandomState};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use skyoauth_scenarios::log_scan::{assert_clean, wait_for_marker};

use crate::http::request;

/// A variable that `up.sh` prints. No default: a guess could read the log
/// of another cluster.
fn printed(variable: &str) -> String {
    std::env::var(variable).unwrap_or_else(|_| {
        panic!("{variable} is not set: run tests/integration/env/up.sh");
    })
}

/// `kubectl logs ARGUMENTS...` in the environment's cluster.
fn logs(arguments: &[&str]) -> Vec<u8> {
    let container = printed("SKYOAUTH_K3S_NAME");
    let output = Command::new("docker")
        .args(["exec", &container, "kubectl", "logs", "--tail=-1"])
        .args(arguments)
        .output()
        .expect("run docker");
    assert!(
        output.status.success(),
        "kubectl logs {arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

#[test]
fn gateway_logs_hold_no_credential_that_was_sent() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a time after 1970")
        .as_nanos();
    let credential = format!("canary-{nanos:x}-credential");
    // Not secret, and not made from the credential: it names this request
    // in a log that records requests. New on a reused cluster, and delimited.
    let marker = format!("[log-scan-{:016x}]", RandomState::new().hash_one(()));
    let path = "/skyoauth.test.v1.EchoService/Echo";
    let message = r#"{"message":"skyoauth-log-scan"}"#;
    let authorization = format!("Bearer {credential}");
    let answer = request(
        "SKYOAUTH_IT_GATEWAY",
        "POST",
        path,
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &authorization),
            ("User-Agent", &marker),
        ],
        message,
    );
    assert_eq!(answer, (200, message.to_owned()));
    // The control: the credential did go through the gateway.
    let (status, streams) = request("SKYOAUTH_IT_CAPTURE", "GET", "/streams", &[], "");
    assert_eq!(status, 200);
    assert!(streams.contains(&credential), "the backend never got it");

    let minkgw = printed("SKYOAUTH_GATEWAY") == "minkgw";
    let (controller, proxy): (&[&str], &[&str]) = if minkgw {
        (
            &[
                "-n",
                "minkgw-system",
                "deployment/minkgw-controller",
                "--all-containers",
            ],
            &[
                "-l",
                "gateway.networking.k8s.io/gateway-name=skyoauth",
                "--all-containers",
            ],
        )
    } else {
        (
            &["-n", "envoy-gateway-system", "deployment/envoy-gateway"],
            &[
                "-n",
                "envoy-gateway-system",
                "-l",
                "gateway.envoyproxy.io/owning-gateway-name=skyoauth",
                "--all-containers",
            ],
        )
    };

    // Envoy writes an access log line per request, buffered for seconds:
    // wait for this one, or the scan would not cover the request. minkgw's
    // access log is off by default, so its data plane's log holds no line
    // per request to wait for.
    let proxy_log = if minkgw {
        logs(proxy)
    } else {
        wait_for_marker(
            &marker,
            Duration::from_secs(60),
            Duration::from_secs(2),
            || logs(proxy),
        )
    };

    let secrets = [("the credential".to_owned(), credential.into_bytes())];
    assert_clean("the gateway's data plane log", &proxy_log, &secrets);
    assert_clean("the gateway controller's log", &logs(controller), &secrets);
}
