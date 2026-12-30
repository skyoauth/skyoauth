#!/usr/bin/env bash
# Starts the envoy-k3s environment: one k3s server in a privileged Docker
# container, in it one gateway, and behind that the reference backend. Every image and chart is pinned by digest
# (pins.env here and in gateways/<name>/); the images are pulled by the host's
# Docker and imported, so the cluster pulls no pinned image. Prints
# `SKYOAUTH_IT_GATEWAY=<address>:<port>` and `SKYOAUTH_IT_CAPTURE=...` (the
# backend's captured streams), then `SKYOAUTH_K3S_NAME` and `SKYOAUTH_GATEWAY`
# as used, for tests that read the cluster, last, and appends all of them to
# $GITHUB_ENV where set.
# Needs docker, curl, jq and npm. It only starts the environment; tests assert.
#
# The gateway is the one seam: gateways/$SKYOAUTH_GATEWAY/install.sh, sourced
# once the cluster is ready. It must leave a Gateway `default/skyoauth` whose
# HTTP listener is served on node port 30080 and answers `GET /smoke` with
# 200 and the body `skyoauth-gateway-smoke`, and any path with no route with
# 404. Tests, and a backend, know nothing else about it. It may also have a
# check.sh, for the external-auth tests of that gateway (see the end).
#
#   SKYOAUTH_GATEWAY         which gateway (default envoy)
#   SKYOAUTH_K3S_NAME        container name (default skyoauth-k3s)
#   SKYOAUTH_K3S_EXTRA_ARGS  more `k3s server` arguments, for example
#                            --kubelet-arg=fail-cgroupv1=false on a cgroup v1 host
#   SKYOAUTH_K3S_DOCKER_ARGS more `docker run` arguments, for a host that needs
#                            them; CI passes none
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=pins.env
. "$here/pins.env"
name="${SKYOAUTH_K3S_NAME:-skyoauth-k3s}"
gateway_dir="$here/gateways/${SKYOAUTH_GATEWAY:-envoy}"
[ -f "$gateway_dir/install.sh" ] || { echo "up.sh: no gateway $gateway_dir" >&2; exit 1; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

kube() { docker exec -i "$name" kubectl "$@"; }
# stage TEXT...: says what comes next, so a stall is visible in the log.
stage() { echo "up.sh: $*" >&2; }
# fetch CURL ARGUMENTS...: a registry request that cannot stall for ever.
fetch() { curl -fsS --connect-timeout 10 --max-time 120 "$@"; }
# retry SECONDS COMMAND...: until it succeeds, or fail after SECONDS.
retry() {
  local deadline=$((SECONDS + $1))
  shift
  until "$@" >/dev/null 2>&1; do
    if [ "$SECONDS" -ge "$deadline" ]; then
      echo "up.sh: timed out: $*" >&2
      "$@" >&2 || true
      kube get pods -A >&2 || docker logs --tail 50 "$name" >&2 || true
      return 1
    fi
    sleep 3
  done
}
# pull REFERENCE: pulls `repo:tag@digest` by digest and names it `repo:tag`.
pull() {
  local tagged="${1%@*}" digest="${1#*@}"
  stage "pull $tagged"
  timeout 300 docker pull --quiet --platform linux/amd64 "${tagged%:*}@$digest" >/dev/null
  docker tag "${tagged%:*}@$digest" "$tagged"
}

# load_image REFERENCE: pulls by digest and imports into the cluster.
load_image() {
  pull "$1"
  docker save --platform linux/amd64 "${1%@*}" | docker exec -i "$name" ctr images import - >/dev/null
}
# install_chart RELEASE NAMESPACE REPOSITORY DIGEST [VALUES]: an OCI chart on
# Docker Hub or ghcr.io, fetched by manifest digest and then by the layer digest
# it names, and installed by k3s's Helm controller. `create`, not `apply`: a
# chart is too large for the annotation `apply` adds.
install_chart() {
  local repository="$3" host=registry-1.docker.io auth="https://auth.docker.io/token?service=registry.docker.io"
  if [ "${repository%%/*}" = ghcr.io ]; then
    repository="${repository#ghcr.io/}" host=ghcr.io auth="https://ghcr.io/token?service=ghcr.io"
  fi
  local registry="https://$host/v2/$repository" token layer
  stage "chart $3: token and manifest"
  token="$(fetch "$auth&scope=repository:$repository:pull" | jq -r .token)"
  fetch -H "Authorization: Bearer $token" -H 'Accept: application/vnd.oci.image.manifest.v1+json' \
    -o "$work/manifest.json" "$registry/manifests/$4"
  echo "${4#sha256:}  $work/manifest.json" | sha256sum --check --quiet
  layer="$(jq -er '.layers[] | select(.mediaType | endswith("chart.content.v1.tar+gzip")) | .digest' "$work/manifest.json")"
  stage "chart $3: download"
  fetch -L -H "Authorization: Bearer $token" -o "$work/chart.tgz" "$registry/blobs/$layer"
  echo "${layer#sha256:}  $work/chart.tgz" | sha256sum --check --quiet
  {
    printf 'apiVersion: helm.cattle.io/v1\nkind: HelmChart\n'
    printf 'metadata: {name: %s, namespace: kube-system}\nspec:\n' "$1"
    printf '  targetNamespace: %s\n  createNamespace: true\n' "$2"
    printf '  chartContent: %s\n' "$(base64 -w0 "$work/chart.tgz")"
    if [ -n "${5:-}" ]; then
      printf '  valuesContent: |\n'
      sed 's/^/    /' "$5"
    fi
  } | kube create -f - >/dev/null
}

# The cluster's own images are in k3s's import directory before it starts:
# k3s deploys CoreDNS as soon as it is up, and would pull it by tag.
mkdir -p "$work/agent/images"
count=0
for image in $CLUSTER_IMAGES; do
  pull "$image"
  count=$((count + 1))
  docker save --platform linux/amd64 --output "$work/agent/images/$count.tar" "${image%@*}"
done

pull "$K3S_IMAGE"
# shellcheck disable=SC2086 # one argument per word
docker create --name "$name" --privileged --tmpfs /run --tmpfs /var/run \
  --publish 127.0.0.1::30080 --publish 127.0.0.1::30081 --publish 127.0.0.1::30082 --publish 127.0.0.1::30083 \
  ${SKYOAUTH_K3S_DOCKER_ARGS:-} "${K3S_IMAGE%@*}" server \
  --disable=traefik,metrics-server,servicelb,local-storage ${SKYOAUTH_K3S_EXTRA_ARGS:-} >/dev/null
docker cp "$work/agent" "$name:/var/lib/rancher/k3s/"
stage "start the cluster"
docker start "$name" >/dev/null
retry 180 kube wait --for=condition=Ready node --all --timeout=1s

# shellcheck source=gateways/envoy/install.sh
. "$gateway_dir/install.sh"

# The reference backend: its packages as locked, then an image of them on the
# pinned Node, imported like the others.
backend="$here/../backend"
npm ci --prefix "$backend" --ignore-scripts --omit=dev --no-audit --no-fund >&2
pull "$NODE_IMAGE"
docker build --quiet --build-arg "BASE=${NODE_IMAGE%@*}" --tag skyoauth-reference-backend:local "$backend" >/dev/null
docker save --platform linux/amd64 skyoauth-reference-backend:local | docker exec -i "$name" ctr images import - >/dev/null
kube apply -f - <"$here/backend.yaml" >/dev/null
retry 180 kube wait --for=condition=Available deployment/reference-backend --timeout=1s
# serves URL [CURL ARGUMENTS]: the answer is a whole 200: curl succeeds and
# the status is 200.
serves() {
  local status
  status="$(curl -sS --max-time 5 --noproxy '*' -o /dev/null -w '%{http_code}' "$@")" || return 1
  [ "$status" = 200 ]
}
# A programmed Gateway can still be ahead of its node port or its routes, and a
# route has no condition `kubectl wait` reads: call through both until they serve.
gateway="$(docker port "$name" 30080/tcp | head -1)"
# The capture has its own node port.
capture="$(docker port "$name" 30081/tcp | head -1)"
stage "call through the gateway"
retry 60 serves "http://$gateway/smoke"
retry 60 serves "http://$gateway/skyoauth.test.v1.EchoService/Echo" \
  -H 'Content-Type: application/json' -d '{}'
retry 60 serves "http://$capture/streams"

addresses=("SKYOAUTH_IT_GATEWAY=$gateway" "SKYOAUTH_IT_CAPTURE=$capture"
  "SKYOAUTH_K3S_NAME=$name" "SKYOAUTH_GATEWAY=${SKYOAUTH_GATEWAY:-envoy}")
# A gateway's check.sh deploys what its external-auth tests need, once the
# backend's image is loaded, and adds that to the addresses.
if [ -f "$gateway_dir/check.sh" ]; then
  # shellcheck source=gateways/minkgw/check.sh
  . "$gateway_dir/check.sh"
fi

for address in "${addresses[@]}"; do
  if [ -n "${GITHUB_ENV:-}" ]; then
    echo "$address" >>"$GITHUB_ENV"
  fi
  echo "$address"
done
