#!/usr/bin/env bash
# The Verus proof gate of skyoauth-core (docs/aip-0001-verus.md, "Migration
# and acceptance", item 4). The `verus-proof` job of .github/workflows/ci.yml
# runs it with no argument; it runs the same way locally:
#
#   bash scripts/ci/verus-gate.sh            tools, then gate, in a new
#                                            temporary directory
#   bash scripts/ci/verus-gate.sh tools DIR  only build the tools into DIR,
#                                            which must be new or empty
#   bash scripts/ci/verus-gate.sh gate DIR   only run the gate, with the
#                                            tools a `tools DIR` built
#
# Needs Linux x86_64 (the Z3 wheel), bash, git, tar, rustup, python3 with
# its venv module, and HTTPS access to github.com, PyPI, crates.io and
# static.rust-lang.org. The pins are in scripts/ci/verus-pins.env.
#
# tools: installs the pinned Rust toolchain with RUST_COMPONENTS through
# rustup; installs Z3 from the pinned wheel into a venv with
# `pip --require-hashes`; clones Verus, checks out VERUS_COMMIT and checks
# that HEAD is exactly that commit, and builds `verus`, `rust_verify` and
# `cargo-verus` from it. Nothing is cached between runs.
#
# gate: checks the tools' versions against the pins, builds the body lister
# (verus-gate/body-lister, rustc_private, no dependency), and runs these on
# a copy of the working tree (tracked and untracked, not ignored, files):
#
#   1. In a new, empty CARGO_TARGET_DIR, one run that verifies vstd and the
#      crate, the crate with --no-cheating and -V check-api-safety:
#        cargo verus verify --locked -p skyoauth-core --fwd-verus-args-to roots \
#          -- --no-cheating -V check-api-safety --output-json --time --log vir
#      `cargo verus verify` cannot pass --no-cheating to vstd (it refuses
#      `--is-vstd` with it), so the flags go to the root crate alone.
#   2. The body lister over an ordinary `cargo check` of the same crate.
#   3. verus-gate/check.py over both outputs (its docstring lists the
#      checks): every built body is verified, under its name and from the
#      same span; the trusted items equal core/trusted-items.txt; the cfg
#      source rule; the verified count is at least VERIFIED_FLOOR. A run
#      that verifies nothing (all cached) exits 0 and prints no JSON, which
#      check.py fails.
#   4. Each negative test, verus-gate/negative/NAME.patch: a fresh copy, the
#      patch applied (a patch that no longer applies fails the gate), steps
#      1 to 3 again (reusing step 1's target directory, so vstd is not
#      verified again), which must fail, with the text of the patch's one
#      `expect:` header line in Verus's stderr or check.py's output. The
#      unmodified copy is step 1's.
#
# Verus at the pinned commit: -V check-api-safety panics on a derived Clone
# or PartialEq inside verus! (vir/src/safe_api.rs) and rejects calling a
# closure (the requires of vstd::pervasive::exec_nonstatic_call); the crate
# uses neither.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)
# shellcheck source=scripts/ci/verus-pins.env
. "$here/verus-pins.env"
export RUSTUP_TOOLCHAIN=$RUST_TOOLCHAIN
# Verus's diagnostics are matched as text (negative tests): no colour codes.
export CARGO_TERM_COLOR=never

say() { printf 'verus-gate: %s\n' "$*"; }
die() { printf 'verus-gate: error: %s\n' "$*" >&2; exit 1; }
timed() { # LABEL COMMAND...: runs COMMAND, reports its wall time, returns its status
  local label=$1 start=$SECONDS status=0
  shift
  "$@" || status=$?
  say "$label took $((SECONDS - start)) s"
  return "$status"
}

[ "$(uname -s)/$(uname -m)" = Linux/x86_64 ] || die "Linux x86_64 only (the pinned Z3 wheel)"

install_rust() {
  rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal --component "$RUST_COMPONENTS"
}

install_z3() { # DIR
  local version tag
  version=$(printf '%s' "$Z3_WHEEL" | cut -d- -f2)
  tag=${Z3_WHEEL#z3_solver-"$version"-}
  tag=${tag%.whl}
  python3 -m venv "$1/z3"
  printf 'z3-solver==%s --hash=sha256:%s\n' "$version" "$Z3_WHEEL_SHA256" >"$1/z3-requirements.txt"
  "$1/z3/bin/python" -I -m pip install --quiet --disable-pip-version-check --no-deps \
    --only-binary=:all: --require-hashes -r "$1/z3-requirements.txt"
  # --require-hashes accepts only the file with the pinned hash; this names it.
  grep -qx "Tag: $tag" "$1"/z3/lib/python3*/site-packages/z3_solver-"$version".dist-info/WHEEL ||
    die "the installed Z3 wheel is not $Z3_WHEEL"
}

install_verus() { # DIR
  git clone --quiet --no-checkout "$VERUS_REPO" "$1/verus"
  git -C "$1/verus" -c advice.detachedHead=false checkout --quiet --detach "$VERUS_COMMIT"
  [ "$(git -C "$1/verus" rev-parse HEAD)" = "$VERUS_COMMIT" ] || die "Verus HEAD is not $VERUS_COMMIT"
  grep -qx "channel = \"$RUST_TOOLCHAIN\"" "$1/verus/rust-toolchain.toml" ||
    die "Verus $VERUS_COMMIT is not built with Rust $RUST_TOOLCHAIN"
  (cd "$1/verus/source" && cargo build --release --locked -p verus -p rust_verify -p cargo-verus)
}

tools() { # DIR
  mkdir -p "$1"
  [ -z "$(ls -A "$1")" ] || die "$1 is not empty"
  timed "installing Rust $RUST_TOOLCHAIN" install_rust
  timed "installing Z3 $Z3_VERSION" install_z3 "$1"
  timed "building Verus $VERUS_VERSION" install_verus "$1"
}

check_tools() { # DIR
  local v
  [ "$(git -C "$1/verus" rev-parse HEAD)" = "$VERUS_COMMIT" ] || die "Verus in $1 is not $VERUS_COMMIT"
  v=$("$1/z3/bin/z3" --version)
  [ "$v" = "Z3 version $Z3_VERSION - 64 bit" ] || die "Z3 is '$v', not $Z3_VERSION"
  v=$("$bin/verus" --version 2>/dev/null)
  grep -qx "  Version: $VERUS_VERSION" <<<"$v" || die "verus --version does not report $VERUS_VERSION: $v"
  grep -q "^  Toolchain: $RUST_TOOLCHAIN-x86_64-unknown-linux-gnu" <<<"$v" ||
    die "verus --version does not report Rust $RUST_TOOLCHAIN: $v"
}

copy_tree() { # DEST: the working tree's tracked and untracked, not ignored, files
  mkdir -p "$1"
  (cd "$repo" && git ls-files -z --cached --others --exclude-standard --deduplicate |
    while IFS= read -r -d '' f; do if [ -e "$f" ]; then printf '%s\0' "$f"; fi; done |
    tar --null -T - -cf -) | tar -C "$1" -xf -
}

# Steps 1 to 3 on TREE, outputs in OUT. Prints check.py's lines; returns its status.
run_tree() { # TREE OUT TARGET [--expect-vstd]
  local tree=$1 out=$2 target=$3 status=0
  shift 3
  rm -rf "$out" # check.py must never read an earlier run's outputs
  mkdir -p "$out/vir"
  (cd "$tree" && CARGO_TARGET_DIR=$target cargo verus verify --locked -p skyoauth-core \
    --fwd-verus-args-to roots -- --no-cheating -V check-api-safety \
    --output-json --time --log-dir "$out/vir" --log vir) >"$out/verus.out" 2>"$out/verus.err" || status=$?
  (cd "$tree" && BODY_LISTER_CRATE=skyoauth_core BODY_LISTER_OUT=$out/bodies.tsv \
    RUSTC_WORKSPACE_WRAPPER=$lister LD_LIBRARY_PATH=$sysroot/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH} \
    CARGO_TARGET_DIR=$work/lister-check cargo check --locked -p skyoauth-core --lib) \
    >"$out/lister.log" 2>&1 || say "the body lister's build failed: see $out/lister.log"
  python3 -I "$here/verus-gate/check.py" --crate-dir "$tree/core" --crate skyoauth_core \
    --verus-status "$status" --verus-out "$out/verus.out" --vir "$out/vir/crate.vir" \
    --bodies "$out/bodies.tsv" --trusted "$tree/core/trusted-items.txt" \
    --anon-consts "$tree/core/reviewed-anon-consts.txt" --floor "$VERIFIED_FLOOR" \
    --verus-version "$VERUS_VERSION" --verus-commit "$VERUS_COMMIT" "$@"
}

proof() {
  local status=0
  copy_tree "$work/tree"
  run_tree "$work/tree" "$work/out" "$work/target" --expect-vstd >"$work/out.txt" || status=$?
  cat "$work/out/verus.err" "$work/out.txt"
  return "$status"
}

negative() { # PATCH
  local name expect tree out status=0
  name=$(basename "$1" .patch)
  expect=$(sed -n 's/^expect: //p' "$1")
  [ "$(printf '%s\n' "$expect" | grep -c .)" = 1 ] || { say "negative test $name: needs one 'expect:' line"; return 1; }
  tree=$work/neg-$name/tree out=$work/neg-$name/out
  copy_tree "$tree"
  (cd "$tree" && git apply --check "$1" && git apply "$1") ||
    { say "negative test $name: the patch no longer applies"; return 1; }
  run_tree "$tree" "$out" "$work/target" >"$out.txt" || status=$?
  if [ "$status" != 0 ] && grep -Fq -- "$expect" "$out/verus.err" "$out.txt"; then
    say "negative test $name: failed as expected: $expect"
    return 0
  fi
  cat "$out/verus.err" "$out.txt"
  say "negative test $name: expected the gate to fail with: $expect"
  return 1
}

gate() { # TOOLS
  local tools_dir failed=0 p
  tools_dir=$(cd "$1" && pwd)
  bin=$tools_dir/verus/source/target-verus/release
  check_tools "$tools_dir"
  export PATH="$bin:$PATH" VERUS_Z3_PATH="$tools_dir/z3/bin/z3"
  sysroot=$(rustc --print sysroot)
  work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/verus-gate.XXXXXX")
  say "work directory: $work"
  timed "building the body lister" env CARGO_TARGET_DIR="$work/lister-build" RUSTC_BOOTSTRAP=1 \
    cargo build --quiet --locked --manifest-path "$here/verus-gate/body-lister/Cargo.toml"
  lister=$work/lister-build/debug/body-lister
  timed "the proof" proof || die "the proof gate failed"
  for p in "$here"/verus-gate/negative/*.patch; do
    [ -e "$p" ] || die "no negative test in $here/verus-gate/negative"
    timed "negative test $(basename "$p" .patch)" negative "$p" || failed=1
  done
  [ "$failed" = 0 ] || die "a negative test did not fail as expected"
  say "passed"
}

case "${1-}" in
  "")
    [ $# = 0 ] || die "usage: $0 [tools DIR | gate DIR]"
    t=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/verus-tools.XXXXXX")
    tools "$t"
    gate "$t"
    ;;
  tools | gate)
    [ $# = 2 ] || die "usage: $0 [tools DIR | gate DIR]"
    "$1" "$2"
    ;;
  *) die "usage: $0 [tools DIR | gate DIR]" ;;
esac
