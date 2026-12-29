//! Target `envoy_k3s`: tests of execution environment `envoy-k3s`
//! (docs/testing/conformance-layout.md §1.1), run by the `scenarios-envoy-k3s`
//! CI job as `cargo nextest run -p skyoauth-scenarios --test envoy_k3s`
//! against the cluster `tests/integration/env/up.sh` starts. Every test needs
//! the variables that script prints and fails without them.

#[path = "harness/backend_smoke.rs"]
mod backend_smoke;
#[path = "harness/gateway_smoke.rs"]
mod gateway_smoke;
#[path = "harness/http.rs"]
mod http;
