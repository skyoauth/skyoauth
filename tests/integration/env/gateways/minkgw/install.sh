# minkgw in the cluster `up.sh` started; `up.sh` sources this file and
# provides kube, retry, load_image and install_chart. See there for what a
# gateway's install.sh must leave behind.
# shellcheck shell=bash source=pins.env
. "$here/gateways/minkgw/pins.env"

load_image "$CONTROLLER_IMAGE"
load_image "$DATAPLANE_IMAGE"
load_image "$NODE_IMAGE"

# The Gateway API CRDs come first: minkgw's chart does not carry them. A git
# commit names their content, so fetching it is a pinned download.
git init --quiet "$work/gateway-api"
stage "fetch the Gateway API CRDs"
timeout 120 git -C "$work/gateway-api" fetch --quiet --depth 1 https://github.com/kubernetes-sigs/gateway-api "$GATEWAY_API_COMMIT"
git -C "$work/gateway-api" checkout --quiet FETCH_HEAD -- config/crd/experimental
for crd in "$work"/gateway-api/config/crd/experimental/gateway*.yaml; do
  printf -- '---\n'
  cat "$crd"
done | kube apply --server-side -f - >/dev/null

install_chart minkgw minkgw-system "$CHART_REPO" "$CHART_DIGEST" "$here/gateways/minkgw/values.yaml"
retry 300 kube -n minkgw-system wait --for=condition=Available deployment --all --timeout=1s

sed "s|@NODE_IMAGE@|${NODE_IMAGE%@*}|" "$here/gateways/minkgw/gateway.yaml" | kube apply -f - >/dev/null
