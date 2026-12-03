#!/usr/bin/env bash
# Preview or remove clean, unlocked worktrees with no process using them whose
# HEAD is the head of a merged pull request.
set -euo pipefail

mode=${1:-}
case "$mode" in
  ""|--dry-run) apply=0 ;;
  apply|--apply) apply=1 ;;
  *) echo "usage: $0 [apply]" >&2; exit 2 ;;
esac

root=$(git rev-parse --show-toplevel)
common=$(git -C "$root" rev-parse --path-format=absolute --git-common-dir)
main=$(cd "$(dirname "$common")" && pwd -P)
root=$(cd "$root" && pwd -P)
[ "$root" = "$main" ] || { echo "prune-worktrees: run from the main checkout ($main)" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

command -v lsof >/dev/null || { echo "prune-worktrees: lsof is required to check active worktrees" >&2; exit 1; }
git -C "$main" worktree list --porcelain > "$tmp/worktrees"
lsof -d cwd -Fn > "$tmp/cwd" || { echo "prune-worktrees: could not inspect process working directories" >&2; exit 1; }
awk '/^n/ { print substr($0, 2) }' "$tmp/cwd" > "$tmp/paths"

# Ask about every branch before removing anything, so a failure removes nothing.
command -v gh >/dev/null || { echo "prune-worktrees: gh is required to check for merged pull requests; nothing removed" >&2; exit 1; }
: > "$tmp/merged"
while IFS= read -r line; do
  case "$line" in
    "branch refs/heads/"*)
      branch=${line#branch refs/heads/}
      (cd "$main" && gh pr list --head "$branch" --state merged --limit 100 --json headRefOid --jq '.[].headRefOid') > "$tmp/heads" ||
        { echo "prune-worktrees: gh could not list merged pull requests for $branch; nothing removed" >&2; exit 1; }
      while IFS= read -r head; do echo "$branch $head"; done < "$tmp/heads" >> "$tmp/merged"
      ;;
  esac
done < "$tmp/worktrees"

remove_candidate() {
  [ -n "$worktree" ] || return 0
  if [ "$worktree" = "$main" ] || [ "$worktree" = "$root" ]; then
    echo "keep  current-checkout  $worktree"
  elif [ "$detached" -eq 1 ]; then
    echo "keep  detached  $worktree"
  elif [ "$locked" -eq 1 ]; then
    echo "keep  locked  $worktree"
  elif [ ! -d "$worktree" ]; then
    echo "keep  missing  $worktree"
  elif [ -n "$(git -C "$worktree" status --porcelain=v1 --untracked-files=normal 2>/dev/null)" ]; then
    echo "keep  dirty  $worktree"
  elif ! head=$(git -C "$worktree" rev-parse HEAD) || ! grep -qxF "$branch $head" "$tmp/merged"; then
    echo "keep  no-merged-pr-at-head  $worktree"
  else
    # Recheck immediately before removal; process cwd is a snapshot and cannot
    # prevent a new process from starting after this check.
    lsof -d cwd -Fn > "$tmp/cwd" || { echo "prune-worktrees: could not recheck process working directories" >&2; exit 1; }
    awk '/^n/ { print substr($0, 2) }' "$tmp/cwd" > "$tmp/paths"
    active=0
    while IFS= read -r path; do
      case "$path" in
        "$worktree"|"$worktree"/*) active=1; break ;;
      esac
    done < "$tmp/paths"
    if [ "$active" -eq 1 ]; then
      echo "keep  live-process  $worktree"
    elif [ "$apply" -eq 0 ]; then
      echo "would remove  $worktree"
    elif git -C "$main" worktree remove "$worktree"; then
      echo "removed  $worktree"
    else
      echo "keep  removal-failed  $worktree" >&2
      failures=$((failures + 1))
    fi
  fi
  worktree=
  branch=
  detached=0
  locked=0
}

worktree=
branch=
detached=0
locked=0
failures=0
while IFS= read -r line; do
  case "$line" in
    "worktree "*) remove_candidate; worktree=${line#worktree } ;;
    "branch refs/heads/"*) branch=${line#branch refs/heads/} ;;
    detached) detached=1 ;;
    locked*) locked=1 ;;
    "") remove_candidate ;;
  esac
done < "$tmp/worktrees"
remove_candidate

[ "$failures" -eq 0 ] || exit 1
