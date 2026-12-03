#!/usr/bin/env bash
#
# Tests for prune-worktrees.sh: it may remove only a worktree whose branch has a
# merged pull request at exactly the worktree HEAD, and nothing at all when
# GitHub cannot answer. Runs against temporary repositories with a fake gh.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
SCRIPT="$PWD/scripts/prune-worktrees.sh"

tmp=$(cd "$(mktemp -d)" && pwd -P) # lsof reports real paths; /var is a symlink on macOS
cleanup() { [ -n "${pid:-}" ] && kill "$pid" 2>/dev/null; rm -rf "$tmp"; }
trap cleanup EXIT
failures=0

export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@invalid

# Answers `pr list --head B [--state S]` from "branch state sha" lines. Like the
# real gh it lists open pull requests unless told otherwise.
mkdir "$tmp/bin"
cat > "$tmp/bin/gh" <<'GH'
#!/usr/bin/env bash
head='' state=open
while [ $# -gt 0 ]; do
    case $1 in
        --head) head=$2; shift ;;
        --state) state=$2; shift ;;
    esac
    shift
done
if [ "$head" = "${FAKE_GH_FAIL:-}" ]; then echo "error connecting to api.github.com" >&2; exit 1; fi
awk -v b="$head" -v s="$state" '$1 == b && $2 == s { print $3 }' "$FAKE_PRS"
GH
chmod +x "$tmp/bin/gh"
export FAKE_PRS="$tmp/prs"
: > "$FAKE_PRS"

main="$tmp/main"
git init -q -b main "$main"
git -C "$main" commit -q --allow-empty -m base
add() { # name, pull request state or "none"
    git -C "$main" worktree add -q -b "t/$1" "$tmp/wt/$1"
    git -C "$tmp/wt/$1" commit -q --allow-empty -m "$1"
    [ "$2" = none ] || echo "t/$1 $2 $(git -C "$tmp/wt/$1" rev-parse HEAD)" >> "$FAKE_PRS"
}
add merged merged
add open open
add closed closed
add nopr none
add ahead merged
git -C "$tmp/wt/ahead" commit -q --allow-empty -m "after the merge"
add dirty merged
echo x > "$tmp/wt/dirty/untracked"
add locked merged
git -C "$main" worktree lock "$tmp/wt/locked"
add live merged
(cd "$tmp/wt/live" && exec sleep 60) & pid=$!
sleep 1

check() { # name, command...
    local name=$1; shift
    if "$@"; then echo "ok   $name"; else echo "FAIL $name"; echo "$out"; failures=$((failures + 1)); fi
}
run() { rc=0; out=$(cd "$main" && PATH="$tmp/bin:$PATH" "$BASH" "$SCRIPT" "$@" 2>&1) || rc=$?; }
has() { grep -q -- "$1" <<< "$out"; }
intact() { local n; for n in merged open closed nopr ahead dirty locked live; do [ -d "$tmp/wt/$n" ] || return 1; done; }

run
check "preview succeeds" test "$rc" -eq 0
check "preview lists the merged worktree" has "would remove  $tmp/wt/merged\$"
check "preview removes nothing" intact

# The failing branch is listed after a removable one: nothing may go first.
export FAKE_GH_FAIL=t/open
run apply
check "failing gh exits nonzero" test "$rc" -ne 0
check "failing gh says why" has 'error connecting'
check "failing gh says nothing was removed" has 'nothing removed'
check "failing gh removes nothing" intact
unset FAKE_GH_FAIL

# A PATH holding everything the script needs except gh.
mkdir "$tmp/nogh"
for tool in git lsof awk grep mktemp rm dirname; do ln -s "$(command -v "$tool")" "$tmp/nogh/$tool"; done
rc=0; out=$(cd "$main" && PATH="$tmp/nogh" "$BASH" "$SCRIPT" apply 2>&1) || rc=$?
check "missing gh exits nonzero" test "$rc" -ne 0
check "missing gh says why" has 'gh is required'
check "missing gh removes nothing" intact

run apply
check "apply succeeds" test "$rc" -eq 0
check "apply removes the merged worktree" test ! -d "$tmp/wt/merged"
check "open pull request kept" test -d "$tmp/wt/open"
check "open pull request reason" has "keep  no-merged-pr-at-head  $tmp/wt/open\$"
check "closed pull request kept" test -d "$tmp/wt/closed"
check "branch without pull request kept" test -d "$tmp/wt/nopr"
check "commits past the merged head kept" test -d "$tmp/wt/ahead"
check "dirty worktree kept" test -d "$tmp/wt/dirty"
check "locked worktree kept" test -d "$tmp/wt/locked"
check "live-process worktree kept" test -d "$tmp/wt/live"

[ "$failures" -eq 0 ] || { echo "$failures failed"; exit 1; }
echo "all passed"
