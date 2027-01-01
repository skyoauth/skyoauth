# What the minkgw_check tests need (tests/harness/minkgw_check.rs): a stand-in
# for SkyOAuth's Check, and listeners whose ExternalAuth filter calls it, or
# fails to. `up.sh` sources this file last and provides kube, retry, stage,
# work, name, addresses and gateway.
# shellcheck shell=bash

stage "external auth: certificates and the stand-in"
certs="$work/check"
mkdir "$certs"
# No P-256, except for one service that the TLS policy below must refuse: the
# deployment will not use it.
new_ca() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -noenc -sha384 -days 2 \
    -subj "/CN=$1" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign \
    -keyout "$certs/$1.key" -out "$certs/$1.crt" 2>/dev/null
}
new_ca server-ca
new_ca client-ca
new_ca other-client-ca
# leaf NAME CA EXTENSIONS KEY-OPTIONS...: a certificate for NAME signed by CA.
leaf() {
  local subject="$1" ca="$2" extensions="$3"
  shift 3
  openssl req -newkey "$@" -noenc -subj "/CN=$subject" -keyout "$certs/$subject.key" -out "$certs/$subject.csr" 2>/dev/null
  printf '%b' "$extensions" >"$certs/$subject.ext"
  openssl x509 -req -in "$certs/$subject.csr" -CA "$certs/$ca.crt" -CAkey "$certs/$ca.key" -CAcreateserial \
    -sha384 -days 2 -extfile "$certs/$subject.ext" -out "$certs/$subject.crt" 2>/dev/null
}
leaf check.skyoauth.test server-ca 'subjectAltName=DNS:check.skyoauth.test\nextendedKeyUsage=serverAuth\n' \
  ec -pkeyopt ec_paramgen_curve:P-384
# The same service's certificate on a P-256 key.
leaf p256.skyoauth.test server-ca 'subjectAltName=DNS:check.skyoauth.test\nextendedKeyUsage=serverAuth\n' \
  ec -pkeyopt ec_paramgen_curve:P-256
# The certificate of the gateway's own HTTPS listeners.
leaf https.check.test server-ca \
  'subjectAltName=DNS:https.check.test,DNS:grpc.check.test\nextendedKeyUsage=serverAuth\n' \
  ec -pkeyopt ec_paramgen_curve:P-384
leaf skyoauth-gateway client-ca 'extendedKeyUsage=clientAuth\n' ed25519

data() { base64 -w0 "$certs/$1"; }
# The indented PEM of a CA, for a ConfigMap.
pem() { sed 's/^/    /' "$certs/$1"; }
{
  printf 'apiVersion: v1\nkind: Secret\nmetadata: {name: check-standin, namespace: default}\ndata:\n'
  printf '  tls.crt: %s\n  tls.key: %s\n' "$(data check.skyoauth.test.crt)" "$(data check.skyoauth.test.key)"
  printf '  client-ca.crt: %s\n  other-client-ca.crt: %s\n' "$(data client-ca.crt)" "$(data other-client-ca.crt)"
  printf '  server-ca.crt: %s\n' "$(data server-ca.crt)"
  printf '  p256.crt: %s\n  p256.key: %s\n' "$(data p256.skyoauth.test.crt)" "$(data p256.skyoauth.test.key)"
  printf -- '---\napiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\n'
  printf 'metadata: {name: gateway-server, namespace: default}\ndata:\n'
  printf '  tls.crt: %s\n  tls.key: %s\n' "$(data https.check.test.crt)" "$(data https.check.test.key)"
  printf -- '---\napiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\n'
  printf 'metadata: {name: gateway-client, namespace: default}\ndata:\n'
  printf '  tls.crt: %s\n  tls.key: %s\n' "$(data skyoauth-gateway.crt)" "$(data skyoauth-gateway.key)"
  # other-client-ca signs no server certificate: trusting it for one fails.
  for ca in server-ca other-client-ca; do
    printf -- '---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: %s, namespace: default}\n' "$ca"
    printf 'data:\n  ca.crt: |\n'
    pem "$ca.crt"
  done
} | kube apply -f - >/dev/null
kube apply -f - <"$gateway_dir/check.yaml" >/dev/null
retry 180 kube wait --for=condition=Available deployment/check-standin --timeout=1s

stage "external auth: call through the filtered listeners"
# as HOST: the status of an Echo call that names HOST.
as() {
  curl -sS --max-time 10 --noproxy '*' -o /dev/null -w '%{http_code}' -H "Host: $1" \
    -H 'Content-Type: application/json' -d '{}' "http://$gateway/skyoauth.test.v1.EchoService/Echo"
}
# Until a listener is programmed, its host falls to the unfiltered one, which
# answers 200: the allowing host is checked with a denial, the others by not
# being allowed.
# denial HOST: the status of a call that names HOST and asks for a denial.
denial() {
  curl -sS --max-time 10 --noproxy '*' -o /dev/null -w '%{http_code}' -H "Host: $1" \
    -H 'x-check-standin: deny' "http://$gateway/smoke"
}
# denies HOST: HOST's filter is answered by the stand-in.
denies() {
  local status
  status="$(denial "$1")" || return 1
  [ "$status" = 403 ]
}
# refuses HOST: HOST's filter fails to call the stand-in.
refuses() {
  local status
  status="$(denial "$1")" || return 1
  [ "$status" = 502 ]
}
allows() {
  local status
  status="$(as allow.check.test)" || return 1
  [ "$status" = 200 ]
}
not_allowed() {
  local status
  status="$(as "$1")" || return 1
  [ "$status" != 200 ]
}
retry 90 denies allow.check.test
retry 60 allows
# The control of the TLS policy: without one, the P-256 service answers.
retry 60 denies p256.check.test
stage "external auth: enforce the TLS policy"
kube apply -f - <"$gateway_dir/tls-policy.yaml" >/dev/null
kube patch gatewayclass minkgw --type merge -p '{"spec":{"parametersRef":
  {"group":"","kind":"ConfigMap","namespace":"default","name":"skyoauth-tls-policy"}}}' >/dev/null
retry 120 kube wait --for=condition=minkgw.dev/ParametersValid gatewayclass/minkgw --timeout=1s
retry 90 refuses p256.check.test
retry 60 denies allow.check.test
retry 60 allows
for host in no-endpoints wrong-ca plaintext other-client-ca; do
  retry 60 not_allowed "$host.check.test"
done
check="$(docker port "$name" 30082/tcp | head -1)"
gateway_tls="$(docker port "$name" 30083/tcp | head -1)"
# tls HOST: a denied call over HTTP/2 is answered by HOST's filter.
tls() {
  local status
  status="$(curl -sS --max-time 10 --noproxy '*' -o /dev/null -w '%{http_code}' --cacert "$certs/server-ca.crt" \
    --connect-to "$1:443:$gateway_tls" -H 'x-check-standin: deny' -H 'Content-Type: application/grpc' \
    -H 'te: trailers' -X POST "https://$1/skyoauth.test.v1.EchoService/Echo")" || return 1
  [ "$status" = 403 ]
}
retry 60 tls https.check.test
retry 60 tls grpc.check.test
addresses+=("SKYOAUTH_IT_CHECK=$check" "SKYOAUTH_IT_GATEWAY_TLS=$gateway_tls")
