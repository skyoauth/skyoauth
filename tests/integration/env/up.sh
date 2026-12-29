#!/usr/bin/env bash
# Starts the envoy-k3s environment: one k3s server in a privileged Docker
# container, Envoy Gateway from its Helm chart, and the gateway of
# gateway.yaml. Every image and the chart are pinned by digest (pins.env);
# the images are pulled by the host's Docker and imported, so the cluster
# pulls nothing. Prints `SKYOAUTH_IT_ENVOY=<address>:<port>` last, and
# appends it to $GITHUB_ENV where set. It only starts the environment;
# tests assert.
#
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
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

kube() { docker exec -i "$name" kubectl "$@"; }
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
  docker pull --quiet --platform linux/amd64 "${tagged%:*}@$digest" >/dev/null
  docker tag "${tagged%:*}@$digest" "$tagged"
}

# The chart, by manifest digest and then by the layer digest it names.
registry=https://registry-1.docker.io/v2/$CHART_REPO
token="$(curl -fsS "https://auth.docker.io/token?service=registry.docker.io&scope=repository:$CHART_REPO:pull" | jq -r .token)"
curl -fsS -H "Authorization: Bearer $token" -H 'Accept: application/vnd.oci.image.manifest.v1+json' \
  -o "$work/manifest.json" "$registry/manifests/$CHART_DIGEST"
echo "${CHART_DIGEST#sha256:}  $work/manifest.json" | sha256sum --check --quiet
layer="$(jq -er '.layers[] | select(.mediaType | endswith("chart.content.v1.tar+gzip")) | .digest' "$work/manifest.json")"
curl -fsSL -H "Authorization: Bearer $token" -o "$work/chart.tgz" "$registry/blobs/$layer"
echo "${layer#sha256:}  $work/chart.tgz" | sha256sum --check --quiet

pull "$K3S_IMAGE"
# shellcheck disable=SC2086 # one argument per word
docker run --detach --name "$name" --privileged --tmpfs /run --tmpfs /var/run \
  --publish 127.0.0.1::30080 ${SKYOAUTH_K3S_DOCKER_ARGS:-} "${K3S_IMAGE%@*}" server \
  --disable=traefik,metrics-server,servicelb,local-storage ${SKYOAUTH_K3S_EXTRA_ARGS:-} >/dev/null
retry 180 kube wait --for=condition=Ready node --all --timeout=1s

for image in $CLUSTER_IMAGES; do
  pull "$image"
  docker save --platform linux/amd64 "${image%@*}" | docker exec -i "$name" ctr images import - >/dev/null
done

# k3s's Helm controller installs the chart. `create`, not `apply`: the chart
# is too large for the annotation `apply` adds.
{
  printf 'apiVersion: helm.cattle.io/v1\nkind: HelmChart\n'
  printf 'metadata: {name: eg, namespace: kube-system}\nspec:\n'
  printf '  targetNamespace: envoy-gateway-system\n  createNamespace: true\n'
  printf '  chartContent: %s\n' "$(base64 -w0 "$work/chart.tgz")"
} | kube create -f - >/dev/null
retry 300 kube -n envoy-gateway-system wait --for=condition=Available deployment/envoy-gateway --timeout=1s

sed "s|@ENVOY_IMAGE@|${ENVOY_IMAGE%@*}|" "$here/gateway.yaml" | kube apply -f - >/dev/null
retry 180 kube wait --for=condition=Programmed gateway/skyoauth --timeout=1s

port="$(docker port "$name" 30080/tcp | head -1)"
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "SKYOAUTH_IT_ENVOY=$port" >>"$GITHUB_ENV"
fi
echo "SKYOAUTH_IT_ENVOY=$port"
