#!/usr/bin/env bash
# The Verus proof gate of skyoauth-core (docs/aip-0001-verus.md, "Migration
# and acceptance", item 4). The `verus-proof` job of .github/workflows/ci.yml
# runs it with no argument; it runs the same way locally:
#
# Threat model: the gate catches code of skyoauth-core that is unverified,
# trusted without review, or built differently from what Verus verified. It
# does not defend against a change that also edits the gate, .cargo/, CI or
# the build tooling; review of those changes controls that.
#
#   bash scripts/ci/verus-gate.sh            tools, then gate, in a new
#                                            temporary directory
#   bash scripts/ci/verus-gate.sh tools DIR  only build the tools into DIR,
#                                            which must be new or empty
#   bash scripts/ci/verus-gate.sh gate DIR   only run the gate, with the
#                                            tools a `tools DIR` built
#
# for example `tools ~/.cache/verus-tools`, then `gate ~/.cache/verus-tools`.
# DIR and the work directory (under RUNNER_TEMP or TMPDIR) must be outside
# the checkout, which the script checks before it builds anything: the
# copies of the tree would hold them (the Z3 venv's symlinks fail check 1),
# and cargo reads the configuration of each directory above the one it
# runs in, so files of the checkout that the gate neither copies nor checks
# (an ignored .cargo/config.toml) would configure the build of Verus or of
# the crate.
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
# a copy of the working tree (tracked and untracked, not ignored, files);
# verus-gate/check.py's docstring lists its checks:
#
#   1. The tree may hold no symlink. Before cargo reads it:
#      `check.py manifests` (symlinks, cargo configuration, [patch], trusted crates, core/Cargo.toml). Then
#      `cargo metadata --locked` and `check.py metadata` (a lib target
#      alone, the dependency closure equal to CORE_DEPENDENCIES). If either
#      fails, nothing is built.
#   2. In a new, empty CARGO_TARGET_DIR, one run that verifies vstd and the
#      crate, the crate with --no-cheating and -V check-api-safety:
#        cargo-verus verify --locked -p skyoauth-core --fwd-verus-args-to roots \
#          -- --no-cheating -V check-api-safety --output-json --time --log vir
#      cargo-verus is called by path, so no cargo alias can stand in for it.
#      `cargo verus verify` cannot pass --no-cheating to vstd (it refuses
#      `--is-vstd` with it), so the flags go to the root crate alone.
#   3. The body lister over an ordinary `cargo check` of the same crate,
#      which must succeed.
#   4. `check.py proof` over both outputs: every built body is verified,
#      under its name and from the same span; the trusted items equal
#      core/trusted-items.txt; the source files and the source rule; the
#      verified count is at least VERIFIED_FLOOR. A run that verifies
#      nothing (all cached) exits 0 and prints no JSON, which check.py
#      fails.
#   5. Each negative test, verus-gate/negative/NAME.patch: a fresh copy, the
#      patch applied (a patch that no longer applies fails the gate), steps
#      1 to 4 again (reusing step 2's target directory, so vstd is not
#      verified again), which must fail, with the text of the patch's one
#      `expect:` header line in Verus's stderr or check.py's output, where
#      every `.rs:LINE` reads `.rs:N` (an unrelated edit moves the lines).
#      The unmodified copy is step 2's.
#   6. Each positive test, verus-gate/positive/NAME.patch: the same, but
#      steps 1 to 4 must pass. Each is a change that the gate once refused
#      although the proof was sound.
#
# The temporary directories the script creates are removed when it passes and
# kept, with their paths printed, when it fails. A DIR given to `tools` or
# `gate` is never removed.
#
# Python runs isolated (-I) and every command that is not about the tree
# runs outside it, so that nothing in the tree is imported or configures
# cargo before check.py has read it. The environment's compiler and cargo
# settings are unset, and the gate's cargo has its own, new CARGO_HOME.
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
# Nothing from the caller may change what is built or which tool builds it.
for v in $(compgen -e); do
  case $v in
    CARGO | RUSTC | RUSTC_WRAPPER | RUSTC_WORKSPACE_WRAPPER | RUSTFLAGS | RUSTDOCFLAGS | \
      CARGO_ENCODED_* | CARGO_BUILD_* | CARGO_TARGET_* | CARGO_PROFILE_* | CARGO_UNSTABLE_*) unset "$v" ;;
  esac
done

say() { printf 'verus-gate: %s\n' "$*"; }
die() { printf 'verus-gate: error: %s\n' "$*" >&2; exit 1; }
timed() { # LABEL COMMAND...: runs COMMAND, reports its wall time, returns its status
  local label=$1 start=$SECONDS status=0
  shift
  "$@" || status=$?
  say "$label took $((SECONDS - start)) s"
  return "$status"
}

temp=${RUNNER_TEMP:-${TMPDIR:-/tmp}} # where they are created
temps=() # the temporary directories this run created
cleanup() {
  local status=$?
  [ ${#temps[@]} -gt 0 ] || return 0
  if [ "$status" = 0 ]; then
    rm -rf "${temps[@]}"
  else
    say "kept for diagnostics: ${temps[*]}"
  fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

[ "$(uname -s)/$(uname -m)" = Linux/x86_64 ] || die "Linux x86_64 only (the pinned Z3 wheel)"

install_rust() { # DIR
  (cd "$1" && rustup toolchain install "$RUST_TOOLCHAIN" --no-self-update --profile minimal \
    --component "$RUST_COMPONENTS")
}

install_z3() { # DIR
  local version tag
  version=$(printf '%s' "$Z3_WHEEL" | cut -d- -f2)
  tag=${Z3_WHEEL#z3_solver-"$version"-}
  tag=${tag%.whl}
  (cd "$1" && python3 -I -m venv z3)
  printf 'z3-solver==%s --hash=sha256:%s\n' "$version" "$Z3_WHEEL_SHA256" >"$1/z3-requirements.txt"
  (cd "$1" && z3/bin/python -I -m pip install --quiet --disable-pip-version-check --no-deps \
    --only-binary=:all: --require-hashes -r z3-requirements.txt)
  # --require-hashes accepts only the file with the pinned hash; this names it.
  grep -qx "Tag: $tag" "$1"/z3/lib/python3*/site-packages/z3_solver-"$version".dist-info/WHEEL ||
    die "the installed Z3 wheel is not $Z3_WHEEL"
}

install_verus() { # DIR
  (cd "$1" && git clone --quiet --no-checkout "$VERUS_REPO" verus)
  git -C "$1/verus" -c advice.detachedHead=false checkout --quiet --detach "$VERUS_COMMIT"
  [ "$(git -C "$1/verus" rev-parse HEAD)" = "$VERUS_COMMIT" ] || die "Verus HEAD is not $VERUS_COMMIT"
  grep -qx "channel = \"$RUST_TOOLCHAIN\"" "$1/verus/rust-toolchain.toml" ||
    die "Verus $VERUS_COMMIT is not built with Rust $RUST_TOOLCHAIN"
  (cd "$1/verus/source" && cargo build --release --locked -p verus -p rust_verify -p cargo-verus)
}

tools() { # DIR
  mkdir -p "$1"
  [ -z "$(ls -A "$1")" ] || die "$1 is not empty"
  outside_checkout "$1"
  set -- "$(cd "$1" && pwd)"
  timed "installing Rust $RUST_TOOLCHAIN" install_rust "$1"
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

outside_checkout() { # DIR: fails unless DIR is outside the checkout
  local top dir
  top=$(cd "$repo" && pwd -P)
  dir=$(cd "$1" && pwd -P)
  case $dir/ in
    "$top"/*) die "$1 is inside the checkout $repo: give a directory outside it" ;;
  esac
}

copy_tree() { # DEST: the working tree's tracked and untracked, not ignored, files
  mkdir -p "$1"
  local links
  links=$(cd "$repo" && git ls-files -s | sed -n 's/^120000 [^\t]*\t//p') || return 1
  [ -z "$links" ] || { say "symlink in the repository: $links"; return 1; }
  (cd "$repo" && git ls-files -z --cached --others --exclude-standard --deduplicate |
    while IFS= read -r -d '' f; do if [ -e "$f" ] || [ -L "$f" ]; then printf '%s\0' "$f"; fi; done |
    tar --null -T - -cf -) | tar -C "$1" -xf -
}

check() { # STAGE ARGS...: check.py, isolated, outside the tree
  (cd "$work" && python3 -I "$here/verus-gate/check.py" "$@")
}

# Steps 1 to 4 on TREE, outputs in OUT. Prints check.py's lines; returns its status.
run_tree() { # TREE OUT TARGET [--expect-vstd]
  local tree=$1 out=$2 target=$3 status=0 built=0 checked=0
  shift 3
  rm -rf "$out" # check.py must never read an earlier run's outputs
  mkdir -p "$out/vir"
  : >"$out/verus.err"
  check manifests --tree "$tree" || return 1
  (cd "$tree" && cargo metadata --locked --format-version 1) >"$out/metadata.json" 2>"$out/metadata.err" ||
    { cat "$out/metadata.err"; say "cargo metadata failed"; return 1; }
  check metadata --tree "$tree" --metadata "$out/metadata.json" --dependencies "$CORE_DEPENDENCIES" || return 1
  (cd "$tree" && CARGO_TARGET_DIR=$target "$bin/cargo-verus" verify --locked -p skyoauth-core \
    --fwd-verus-args-to roots -- --no-cheating -V check-api-safety \
    --output-json --time --log-dir "$out/vir" --log vir) >"$out/verus.out" 2>"$out/verus.err" || status=$?
  (cd "$tree" && BODY_LISTER_CRATE=skyoauth_core BODY_LISTER_OUT=$out/lister.tsv \
    RUSTC_WORKSPACE_WRAPPER=$lister LD_LIBRARY_PATH=$sysroot/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH} \
    CARGO_TARGET_DIR=$work/lister-check cargo check --locked -p skyoauth-core --lib) \
    >"$out/lister.log" 2>&1 || built=$?
  check proof --tree "$tree" --verus-status "$status" --verus-out "$out/verus.out" \
    --vir "$out/vir/crate.vir" --lister "$out/lister.tsv" --floor "$VERIFIED_FLOOR" \
    --verus-version "$VERUS_VERSION" --verus-commit "$VERUS_COMMIT" "$@" || checked=$?
  # The lister writes its records before the build ends, so they can be
  # complete although the ordinary build failed.
  if [ "$built" != 0 ]; then
    cat "$out/lister.log"
    say "the body lister's build failed with status $built"
    return 1
  fi
  return "$checked"
}

proof() {
  local status=0
  copy_tree "$work/tree" || return 1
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
  copy_tree "$tree" || return 1
  (cd "$tree" && git apply --check "$1" && git apply "$1") ||
    { say "negative test $name: the patch no longer applies"; return 1; }
  run_tree "$tree" "$out" "$work/target" >"$out.txt" || status=$?
  if [ "$status" != 0 ] &&
    sed -E 's/(\.rs:)[0-9]+/\1N/g' "$out/verus.err" "$out.txt" | grep -F -- "$expect" >/dev/null; then
    say "negative test $name: failed as expected: $expect"
    return 0
  fi
  cat "$out/verus.err" "$out.txt"
  say "negative test $name: expected the gate to fail with: $expect"
  return 1
}

positive() { # PATCH
  local name tree out status=0
  name=$(basename "$1" .patch)
  tree=$work/pos-$name/tree out=$work/pos-$name/out
  copy_tree "$tree" || return 1
  (cd "$tree" && git apply --check "$1" && git apply "$1") ||
    { say "positive test $name: the patch no longer applies"; return 1; }
  run_tree "$tree" "$out" "$work/target" >"$out.txt" || status=$?
  if [ "$status" = 0 ]; then
    say "positive test $name: passed as expected"
    return 0
  fi
  cat "$out/verus.err" "$out.txt"
  say "positive test $name: expected the gate to pass"
  return 1
}

gate() { # TOOLS
  local tools_dir failed=0 p
  tools_dir=$(cd "$1" && pwd)
  outside_checkout "$tools_dir"
  bin=$tools_dir/verus/source/target-verus/release
  check_tools "$tools_dir"
  export PATH="$bin:$PATH" VERUS_Z3_PATH="$tools_dir/z3/bin/z3"
  sysroot=$(rustc --print sysroot)
  outside_checkout "$temp"
  work=$(mktemp -d "$temp/verus-gate.XXXXXX")
  temps+=("$work")
  say "work directory: $work"
  export CARGO_HOME=$work/cargo-home
  timed "building the body lister" env -C "$work" CARGO_TARGET_DIR="$work/lister-build" RUSTC_BOOTSTRAP=1 \
    cargo build --quiet --locked --manifest-path "$here/verus-gate/body-lister/Cargo.toml"
  lister=$work/lister-build/debug/body-lister
  timed "the proof" proof || die "the proof gate failed"
  for p in "$here"/verus-gate/negative/*.patch; do
    [ -e "$p" ] || die "no negative test in $here/verus-gate/negative"
    timed "negative test $(basename "$p" .patch)" negative "$p" || failed=1
  done
  for p in "$here"/verus-gate/positive/*.patch; do
    [ -e "$p" ] || die "no positive test in $here/verus-gate/positive"
    timed "positive test $(basename "$p" .patch)" positive "$p" || failed=1
  done
  [ "$failed" = 0 ] || die "a negative test did not fail or a positive test did not pass as expected"
  say "passed"
}

case "${1-}" in
  "")
    [ $# = 0 ] || die "usage: $0 [tools DIR | gate DIR]"
    outside_checkout "$temp"
    t=$(mktemp -d "$temp/verus-tools.XXXXXX")
    temps+=("$t")
    tools "$t"
    gate "$t"
    ;;
  tools | gate)
    [ $# = 2 ] || die "usage: $0 [tools DIR | gate DIR]"
    "$1" "$2"
    ;;
  *) die "usage: $0 [tools DIR | gate DIR]" ;;
esac
