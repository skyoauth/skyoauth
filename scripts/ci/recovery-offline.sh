#!/usr/bin/env bash
# The steps of A64's `recovery-offline` chain (docs/testing/conformance-layout.md
# §5 Q6), as the three ci.yml jobs run them; run the same way by hand to
# reproduce the chain (tests/conformance/README.md, "The recovery-offline
# chain"). Each job hands the next its files as an artifact:
#
#   emit DIR          (job recovery-offline-emit; PostgreSQL)
#       Issues the restoration challenge on a fresh database with the clock
#       at ISSUED_AT (the helper example `recovery_offline_db` of
#       skyoauth-scenarios, $SKYOAUTH_RECOVERY_OFFLINE_HELPER), and writes to the new
#       directory DIR: `challenge`, `instance` and `clock` (the helper's),
#       and `database.sql`, a plain pg_dump of that database (test keys'
#       public halves only). Then the hybrid pair's chain, in DIR/pair:
#       `skyoauth-operator keygen` ($SKYOAUTH_OPERATOR_BIN) makes a new pair,
#       whose key file, in a private temporary directory, is removed at
#       once and whose public key file is `new-recovery.pub` (its printed
#       algorithm and identity: `keygen`); a second fresh database is
#       bootstrapped with the TEST-ONLY pair `a` and issues, at the same
#       ISSUED_AT, a challenge whose new recovery key is the generated pair;
#       `challenge`, `instance`, `clock` and `database.sql` as above.
#   sign EMIT DIR     (job recovery-offline-sign; the operator binary only)
#       The workstation, offline: `verify-challenge`, `sign` and
#       `verify-response` of $SKYOAUTH_OPERATOR_BIN on EMIT's challenge,
#       the first two with `--now` one minute after EMIT's `clock`
#       (`verify-response` takes no time); the seed file is
#       the TEST-ONLY recovery key `recovery`, written to a private
#       temporary directory and removed. The expectations come from the
#       committed key file, not from the challenge: the replacement's
#       identity is computed here from `rfc8032_test1`'s public key. Writes
#       to the new directory DIR: `response`, and `clock` with the signing
#       time added. Then the same for EMIT/pair into DIR/pair: `sign
#       --key-file` with the key file of the pair `a` (from
#       recovery_pair.test-key.json, mode 0600 in the private directory),
#       the replacement key given as EMIT/pair/new-recovery.pub unchanged
#       (`--new-recovery-key-file`), and `verify-response
#       --recovery-key-file` with `a`'s public key file.
#   restore-dump EMIT (job recovery-offline; PostgreSQL)
#       Restores EMIT's `database.sql` into a new database
#       $SKYOAUTH_RECOVERY_OFFLINE_DATABASE, which the `recovery_offline` target of
#       skyoauth-operator clones for each test and applies the response to,
#       and EMIT/pair/database.sql into ${SKYOAUTH_RECOVERY_OFFLINE_DATABASE}_pair.
#
# PostgreSQL is $SKYOAUTH_IT_DATABASE_URL. With $PG_CONTAINER set, pg_dump
# and psql run in that container (`docker exec`), so their version is the
# server's; without it, the local ones run.
set -euo pipefail

# The chain's fixed inputs. ISSUED_AT is 2026-09-21T14:13:20Z in whole
# microseconds, as the A32 tests' clock; the run's real time never enters
# the chain.
INSTANCE_ID=019a9f3c-5b2e-7c41-9d8e-0000000a6401
OPERATION_ID=op_a64_recovery_offline
ISSUED_AT=1790000000000000
EMIT_DATABASE=a64_recovery_offline_emit
# The hybrid pair's chain: its own database and operation, the same clock
# and instance; the TEST-ONLY pair `a` is its recovery key of epoch 1.
PAIR_EMIT_DATABASE=a64_recovery_offline_emit_pair
PAIR_OPERATION_ID=op_a64_recovery_offline_pair
PAIR_KEYS=tests/conformance/fixtures/_recovery/recovery_pair.test-key.json
PAIR_SIGNER=a
KEY_FILE_HEADER='skyoauth-recovery-key-v1 mldsa87+p384'
PUBLIC_KEY_FILE_HEADER='skyoauth-recovery-public-key-v1 mldsa87+p384'
# One minute between the steps, well inside the default TTL of 300 s.
STEP=60000000
TRUST_ANCHOR=deployment/operator-ca
KEYS=tests/conformance/fixtures/_recovery/recovery.test-key.json
# The DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410).
ED25519_SPKI_PREFIX=302a300506032b6570032100

fail() {
  echo "::error::recovery-offline.sh: $*" >&2
  exit 1
}

need() {
  [ -n "${!1:-}" ] || fail "$1 must be set"
}

# Runs a PostgreSQL client tool in $PG_CONTAINER, or here.
pg() {
  if [ -n "${PG_CONTAINER:-}" ]; then
    docker exec -i "$PG_CONTAINER" "$@"
  else
    "$@"
  fi
}

# $SKYOAUTH_IT_DATABASE_URL naming the database $1: a URL without a query,
# and with a path, which is what gets replaced (without one, the host would).
db_url() {
  case "$SKYOAUTH_IT_DATABASE_URL" in
    *\?*) fail "SKYOAUTH_IT_DATABASE_URL must have no query" ;;
  esac
  [[ "$SKYOAUTH_IT_DATABASE_URL" =~ ^postgres(ql)?://[^/]+/[^/]*$ ]] \
    || fail "SKYOAUTH_IT_DATABASE_URL must be postgres://[user@]host[:port]/database"
  printf '%s/%s' "${SKYOAUTH_IT_DATABASE_URL%/*}" "$1"
}

# The member $2 of the test key $1 in the committed key file ($3, by
# default the Ed25519 keys').
key() {
  jq -er --arg name "$1" --arg member "$2" \
    '.keys[] | select(.name == $name) | .[$member] | ascii_downcase' "${3:-$KEYS}"
}

# The pair $1's public key file (recovery_pair.test-key.json) to the new
# file $2.
pair_public_file() {
  local public
  public=$(key "$1" public_key "$PAIR_KEYS")
  printf '%s\n%s\n' "$PUBLIC_KEY_FILE_HEADER" "$public" > "$2"
}

# The pair $1's key file to the new file $2, mode 0600.
pair_key_file() {
  local seed scalar
  seed=$(key "$1" seed "$PAIR_KEYS")
  scalar=$(key "$1" private_key "$PAIR_KEYS")
  (umask 077 && printf '%s\n%s\n%s\n' "$KEY_FILE_HEADER" "$seed" "$scalar" > "$2")
}

# Dumps the database $1 to the file $2, which must hold the operation $3.
dump() {
  local target_url
  target_url=$(db_url "$1") || exit 1
  pg pg_dump --no-owner --no-privileges --dbname="$target_url" > "$2"
  grep -q "$3" "$2" || fail "the dump of $1 holds no row of the issued challenge"
}

# The database name $1, which SQL takes unquoted: PostgreSQL would fold an
# uppercase letter there but not in the URL. The helper's rule.
database_name() {
  local LC_ALL=C
  [[ "$1" =~ ^[a-z_][a-z0-9_]{0,49}$ ]] \
    || fail "a database name is 1 to 50 lowercase ASCII letters, digits and underscores, no digit first"
}

# A new, empty directory $1.
new_dir() {
  [ ! -e "$1" ] || fail "$1 exists"
  mkdir -p "$1"
}

emit() {
  local out=$1 target_url
  need SKYOAUTH_IT_DATABASE_URL
  need SKYOAUTH_RECOVERY_OFFLINE_HELPER
  # On its own line, and first: a refused URL in a command's argument would
  # exit the substitution's subshell only, and the client would run.
  target_url=$(db_url "$EMIT_DATABASE") || exit 1
  new_dir "$out"
  "$SKYOAUTH_RECOVERY_OFFLINE_HELPER" emit --database "$EMIT_DATABASE" --instance-id "$INSTANCE_ID" \
    --operation-id "$OPERATION_ID" --issued-at "$ISSUED_AT" --out "$out"
  pg pg_dump --no-owner --no-privileges --dbname="$target_url" > "$out/database.sql"
  grep -q "$OPERATION_ID" "$out/database.sql" || fail "the dump holds no row of the issued challenge"
  emit_pair "$out/pair"
  ls -l "$out" "$out/pair"
}

# The hybrid pair's chain of `emit`, into the new directory $1.
emit_pair() {
  local out=$1 printed
  need SKYOAUTH_OPERATOR_BIN
  new_dir "$out"
  # Not local: the EXIT trap also runs when a command below fails.
  private=$(mktemp -d)
  trap 'rm -rf "$private"' EXIT
  # The workstation's keygen: the key file stays in the private directory
  # and is removed below; only the public key file is handed on.
  printed=$("$SKYOAUTH_OPERATOR_BIN" keygen --out "$private/new.key" --public-out "$out/new-recovery.pub")
  [[ "$printed" =~ ^recovery_key_algorithm:\ mldsa87\+p384$'\n'recovery_key_identity:\ recovery-sha384:[0-9a-f]{96}$ ]] \
    || fail "keygen printed something else than the algorithm and the identity"
  printf '%s\n' "$printed" > "$out/keygen"
  [ "$(stat -c %a "$private/new.key")" = 600 ] || fail "keygen's key file is not of mode 0600"
  [ "$(stat -c %a "$out/new-recovery.pub")" = 644 ] || fail "keygen's public key file is not of mode 0644"
  pair_public_file "$PAIR_SIGNER" "$private/recovery.pub"
  "$SKYOAUTH_RECOVERY_OFFLINE_HELPER" emit --database "$PAIR_EMIT_DATABASE" --instance-id "$INSTANCE_ID" \
    --operation-id "$PAIR_OPERATION_ID" --issued-at "$ISSUED_AT" --out "$out" \
    --recovery-key-file "$private/recovery.pub" --new-recovery-key-file "$out/new-recovery.pub"
  rm -rf "$private"
  trap - EXIT
  dump "$PAIR_EMIT_DATABASE" "$out/database.sql" "$PAIR_OPERATION_ID"
}

sign() {
  local emit=$1 out=$2
  need SKYOAUTH_OPERATOR_BIN
  for file in challenge instance clock; do
    [ -f "$emit/$file" ] || fail "the emit artifact has no $file"
  done
  new_dir "$out"
  local instance epoch issued now identity new_key recovery_key
  instance=$(jq -er .instance_id "$emit/instance")
  epoch=$(jq -er .recovery_key_epoch "$emit/instance")
  issued=$(jq -er .issued_at "$emit/clock")
  now=$((issued + STEP))
  # Its own line, so that a failed lookup stops the script here.
  identity=$(replacement_identity)
  new_key=$(key other public_key)
  recovery_key=$(key recovery public_key)
  # Not local: the EXIT trap also runs when a command below fails.
  private=$(mktemp -d)
  trap 'rm -rf "$private"' EXIT
  (umask 077 && key recovery seed > "$private/seed")
  local expect=(--instance-id "$instance" --epoch "$epoch" --replacement-identity "$identity"
    --trust-anchor "$TRUST_ANCHOR" --new-recovery-key "$new_key" --now "$now")
  "$SKYOAUTH_OPERATOR_BIN" verify-challenge --challenge "$emit/challenge" "${expect[@]}"
  "$SKYOAUTH_OPERATOR_BIN" sign --challenge "$emit/challenge" --seed-file "$private/seed" \
    --out "$out/response" "${expect[@]}"
  "$SKYOAUTH_OPERATOR_BIN" verify-response --challenge "$emit/challenge" \
    --response "$out/response" --key "$recovery_key"
  rm -rf "$private"
  trap - EXIT
  jq -nc --argjson issued "$issued" --argjson signed "$now" \
    '{issued_at: $issued, signed_at: $signed}' > "$out/clock"
  sign_pair "$emit/pair" "$out/pair"
  ls -l "$out" "$out/pair"
}

# The replacement's public identity: spki-sha256: and the lowercase hex
# SHA-256 of `rfc8032_test1`'s Ed25519 SPKI.
replacement_identity() {
  local replacement_key
  replacement_key=$(key rfc8032_test1 public_key) || return 1
  printf 'spki-sha256:%s\n' "$(printf '%s%s' "$ED25519_SPKI_PREFIX" "$replacement_key" \
    | tr a-f A-F | basenc --base16 -d | sha256sum | cut -d' ' -f1)"
}

# The hybrid pair's chain of `sign`: EMIT/pair $1 into the new directory $2.
sign_pair() {
  local emit=$1 out=$2 instance epoch issued now identity generated printed
  for file in challenge instance clock new-recovery.pub keygen; do
    [ -f "$emit/$file" ] || fail "the emit artifact has no pair/$file"
  done
  new_dir "$out"
  instance=$(jq -er .instance_id "$emit/instance")
  epoch=$(jq -er .recovery_key_epoch "$emit/instance")
  issued=$(jq -er .issued_at "$emit/clock")
  now=$((issued + STEP))
  identity=$(replacement_identity)
  generated=$(sed -n 's/^recovery_key_identity: //p' "$emit/keygen")
  [ -n "$generated" ] || fail "pair/keygen names no identity"
  # Not local: the EXIT trap also runs when a command below fails.
  private=$(mktemp -d)
  trap 'rm -rf "$private"' EXIT
  pair_key_file "$PAIR_SIGNER" "$private/recovery.key"
  pair_public_file "$PAIR_SIGNER" "$private/recovery.pub"
  # keygen's public key file, unchanged, is the replacement recovery key.
  local expect=(--instance-id "$instance" --epoch "$epoch" --replacement-identity "$identity"
    --trust-anchor "$TRUST_ANCHOR" --new-recovery-key-file "$emit/new-recovery.pub" --now "$now")
  printed=$("$SKYOAUTH_OPERATOR_BIN" verify-challenge --challenge "$emit/challenge" "${expect[@]}")
  printf '%s\n' "$printed"
  grep -qxE "new_recovery_key_identity: \"?$generated\"?" <<< "$printed" \
    || fail "verify-challenge names another new recovery key than the one keygen made"
  "$SKYOAUTH_OPERATOR_BIN" sign --challenge "$emit/challenge" --key-file "$private/recovery.key" \
    --out "$out/response" "${expect[@]}"
  "$SKYOAUTH_OPERATOR_BIN" verify-response --challenge "$emit/challenge" \
    --response "$out/response" --recovery-key-file "$private/recovery.pub"
  rm -rf "$private"
  trap - EXIT
  jq -nc --argjson issued "$issued" --argjson signed "$now" \
    '{issued_at: $issued, signed_at: $signed}' > "$out/clock"
}

restore_dump() {
  local emit=$1
  need SKYOAUTH_IT_DATABASE_URL
  need SKYOAUTH_RECOVERY_OFFLINE_DATABASE
  restore_one "$emit/database.sql" "$SKYOAUTH_RECOVERY_OFFLINE_DATABASE"
  restore_one "$emit/pair/database.sql" "${SKYOAUTH_RECOVERY_OFFLINE_DATABASE}_pair"
}

# Restores the dump $1 into the new database $2.
restore_one() {
  local dump=$1 database=$2 target_url
  database_name "$database"
  target_url=$(db_url "$database") || exit 1
  [ -s "$dump" ] || fail "the emit artifact has no ${dump#*/emit/}"
  pg psql -v ON_ERROR_STOP=1 -q --dbname="$SKYOAUTH_IT_DATABASE_URL" \
    -c "CREATE DATABASE $database TEMPLATE template0 ENCODING 'UTF8'"
  pg psql -v ON_ERROR_STOP=1 -q --dbname="$target_url" < "$dump" > /dev/null
  echo "restored the emit job's database into $database"
}

case "${1:-}" in
  emit) [ $# -eq 2 ] || fail "usage: emit DIR"; emit "$2" ;;
  sign) [ $# -eq 3 ] || fail "usage: sign EMIT DIR"; sign "$2" "$3" ;;
  restore-dump) [ $# -eq 2 ] || fail "usage: restore-dump EMIT"; restore_dump "$2" ;;
  *) fail "usage: emit DIR | sign EMIT DIR | restore-dump EMIT" ;;
esac
