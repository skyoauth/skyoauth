#!/usr/bin/env bash
# Collects the artifacts of every trusted run of one commit on main and, with
# a milestone, gives the reporter's gate verdict on them
# (tests/conformance/README.md, "Gate PRs" and "The reporter"):
#
#   gate-collect.sh COMMIT OUT [MILESTONE]
#
# COMMIT is the judged commit (a gate PR's merge-base), 40 hexadecimal
# digits, present in this checkout; OUT is a new directory. Trusted runs are
# the push, schedule and workflow_dispatch runs on main (layout §3 "Result
# join"), except those of the workflow "Gate verdict" (gate-verdict.yml):
# the run that judges is itself a run of main's tip, and an earlier verdict
# is not evidence. OUT/artifacts is the reporter's --artifacts: for each run its
# run.json and one directory per artifact, each artifact downloaded by name
# and every name the Actions API lists for the run present (layout §6 "Still
# open", item 6). With MILESTONE, OUT/root is a detached worktree of COMMIT (removed at the end),
# the reporter runs with --require-milestone on it (waivers from
# origin/main) and its exit status is the script's; OUT/conformance.json and
# OUT/summary.md hold the result. Needs gh (authenticated), jq, git and, for
# a verdict, node with scripts/ci's dependencies installed.
#
# It stops, with nothing judged, on a run that has not completed, an expired
# artifact, no trusted run at all or any failed call: a partial collection
# is not a smaller result. GATE_ALLOW_INCOMPLETE=1 (for a dry run only)
# skips unfinished runs and expired artifacts with a warning, and then the
# verdict is never 0.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)

fail() {
  echo "gate-collect.sh: $*" >&2
  exit 2
}

incomplete=0
skip() {
  [ "${GATE_ALLOW_INCOMPLETE:-}" = 1 ] || fail "$*"
  echo "gate-collect.sh: WARNING (incomplete): $*" >&2
  incomplete=1
}

[ $# -eq 2 ] || [ $# -eq 3 ] || fail "usage: gate-collect.sh COMMIT OUT [MILESTONE]"
commit=$1 out=$2 milestone=${3:-}
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "COMMIT must be 40 lowercase hexadecimal digits"
[ ! -e "$out" ] || fail "$out exists"
git cat-file -e "$commit^{commit}" 2>/dev/null || fail "commit $commit is not in this checkout"

mkdir -p "$out/artifacts"

runs=$(gh run list --commit "$commit" --branch main --limit 1000 \
  --json databaseId,event,status,workflowName)
[ "$(jq length <<<"$runs")" -lt 1000 ] || fail "1000 runs or more: raise --limit"
trusted=$(jq -r '.[]
  | select(.event == "push" or .event == "schedule" or .event == "workflow_dispatch")
  | select(.workflowName != "Gate verdict")
  | [.databaseId, .status, .workflowName] | @tsv' <<<"$runs")
[ -n "$trusted" ] || fail "no push, schedule or workflow_dispatch run of $commit on main"

while IFS=$'\t' read -r id status workflow <&3; do
  [[ "$id" =~ ^[0-9]+$ ]] || fail "a run ID is not a number"
  if [ "$status" != completed ]; then
    skip "run $id ($workflow) is $status"
    continue
  fi
  dir=$out/artifacts/$id
  mkdir "$dir"
  gh run view "$id" --json databaseId,headSha,attempt,workflowName,event,headBranch \
    > "$dir/run.json"
  page=1 names=""
  while :; do
    listed=$(gh api "repos/{owner}/{repo}/actions/runs/$id/artifacts?per_page=100&page=$page")
    names+=$(jq -r '.artifacts[] | [.name, .expired] | @tsv' <<<"$listed")$'\n'
    [ "$(jq '.artifacts | length' <<<"$listed")" -eq 100 ] || break
    page=$((page + 1))
  done
  while IFS=$'\t' read -r name expired <&4; do
    [ -n "$name" ] || continue
    [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || fail "run $id has an artifact with an unusable name"
    if [ "$expired" != false ]; then
      skip "artifact $name of run $id has expired"
      continue
    fi
    [ ! -e "$dir/$name" ] || fail "run $id lists artifact $name twice"
    gh run download "$id" --name "$name" --dir "$dir/$name" \
      || fail "artifact $name of run $id did not download"
    [ -d "$dir/$name" ] || fail "artifact $name of run $id did not download"
  done 4<<<"$names"
  echo "collected run $id ($workflow)"
done 3<<<"$trusted"

[ -n "$milestone" ] || exit 0

waivers=()
if git show origin/main:tests/conformance/waivers.toml > "$out/waivers.toml" 2>/dev/null; then
  waivers=(--waivers "$out/waivers.toml")
else
  rm -f "$out/waivers.toml"
fi
git worktree add --quiet --detach "$out/root" "$commit"
trap 'git worktree remove --force "$out/root"' EXIT
verdict=0
node "$here/report-conformance.mjs" --root "$out/root" --commit "$commit" \
  --require-milestone "$milestone" --require-history --artifacts "$out/artifacts" \
  ${waivers[@]+"${waivers[@]}"} --json "$out/conformance.json" --summary "$out/summary.md" \
  || verdict=$?
if [ "$incomplete" = 1 ] && [ "$verdict" = 0 ]; then
  fail "the collection is incomplete, so this is no verdict"
fi
exit "$verdict"
