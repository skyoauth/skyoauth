# Envoy Gateway in the cluster `up.sh` started; `up.sh` sources this file and
# provides kube, retry, load_image and install_chart. See there for what a
# gateway's install.sh must leave behind.
# shellcheck shell=bash source=pins.env
. "$here/gateways/envoy/pins.env"

load_image "$CONTROLLER_IMAGE"
load_image "$ENVOY_IMAGE"
install_chart eg envoy-gateway-system "$CHART_REPO" "$CHART_DIGEST"
retry 300 kube -n envoy-gateway-system wait --for=condition=Available deployment/envoy-gateway --timeout=1s

sed "s|@ENVOY_IMAGE@|${ENVOY_IMAGE%@*}|" "$here/gateways/envoy/gateway.yaml" | kube apply -f - >/dev/null
retry 180 kube wait --for=condition=Programmed gateway/skyoauth --timeout=1s
