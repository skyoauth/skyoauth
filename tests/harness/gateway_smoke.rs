//! Smoke test of the `envoy-k3s` environment: the gateway that
//! `tests/integration/env/up.sh` installed serves its routes. It holds for any
//! gateway behind that script's seam. Not a conformance scenario: no registry
//! entry lists it.

use crate::http::request;

fn get(path: &str) -> (u16, String) {
    request("SKYOAUTH_IT_GATEWAY", "GET", path, &[], "")
}

#[test]
fn gateway_smoke_direct_response_through_the_gateway() {
    assert_eq!(get("/smoke"), (200, "skyoauth-gateway-smoke".to_owned()));
}

// The control of the test above: the answer comes from the route, not from
// whatever listens on the port.
#[test]
fn gateway_smoke_a_path_with_no_route_is_not_found() {
    assert_eq!(get("/no-such-route").0, 404);
}
