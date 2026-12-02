#!/bin/sh
# Build the Git object reader corpus with real git (2.56.1 wrote the committed
# copy). Deterministic actor, dates and config. Tooling only; CI never runs it.
set -eu
out=${1:?fixture dir}
work=${2:?scratch dir}
rm -rf "$work" "$out"; mkdir -p "$work" "$out"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
export GIT_AUTHOR_NAME=mvm-test GIT_AUTHOR_EMAIL=mvm-test@example.invalid
export GIT_COMMITTER_NAME=mvm-test GIT_COMMITTER_EMAIL=mvm-test@example.invalid
export GIT_AUTHOR_DATE='1700000000 +0000' GIT_COMMITTER_DATE='1700000000 +0000'
g() { git -c init.defaultBranch=main -c gc.auto=0 -c core.autocrlf=false -c core.symlinks=true -c core.precomposeunicode=false -c core.hooksPath=/dev/null "$@"; }
src="$work/src"
g init -q "$src"
cd "$src"
mkdir -p bin dir/deeper/deepest
i=0; while [ $i -lt 300 ]; do echo "line $i of a text file that deltas well"; i=$((i+1)); done > a.txt
printf '#!/bin/sh\necho run\n' > bin/run.sh; chmod 755 bin/run.sh
ln -s a.txt link
ln -s ../../a.txt dir/deeper/uplink
printf 'unicode\n' > "dir/unicodé ✓.txt"
printf 'spaces\n' > "odd name  with spaces"
printf 'tab\n' > "$(printf 'tab\there')"
printf 'dash\n' > -dash
: > empty
printf 'deep\n' > dir/deeper/deepest/leaf
# 3 MiB compressible blob: crosses inflate buffer boundaries.
awk 'BEGIN { for (i = 0; i < 98304; i++) printf "%031d\n", i % 16 }' > big.bin
g add -A; g commit -q -m one
echo "appended line" >> a.txt
awk 'BEGIN { for (i = 0; i < 98304; i++) printf "%031d\n", (i == 5000 ? 7 : i % 16) }' > big.bin
g add -A; g commit -q -m two
printf '#!/bin/sh\necho run twice\n' > bin/run.sh
sed 's/line 7 /line seven /' a.txt > a.tmp && mv a.tmp a.txt
g add -A; g commit -q -m three
g tag -a v1 -m 'annotated tag'
keep() { # copy only the repository data, no hooks/logs/index
  mkdir -p "$2"
  (cd "$1" && find . -type f \( -path './objects/*' -o -path './refs/*' -o -name HEAD -o -name packed-refs -o -name shallow \) ! -path './logs/*' ! -name ORIG_HEAD ! -name FETCH_HEAD -print) |
    while read -r f; do mkdir -p "$2/$(dirname "$f")"; cp "$1/$f" "$2/$f"; done
  mkdir -p "$2/refs" "$2/objects"
  # Real git needs a config to read the copy back.
  printf '[core]\n\trepositoryformatversion = 0\n\tbare = true\n' > "$2/config"
}
keep "$src/.git" "$out/loose.git"
g clone -q --no-local --no-checkout "$src" "$work/packed"
(cd "$work/packed" && g fetch -q origin 'refs/tags/*:refs/tags/*' && g update-ref refs/heads/main origin/main && g symbolic-ref HEAD refs/heads/main && g remote remove origin && g gc -q --aggressive --prune=now && g pack-refs --all)
keep "$work/packed/.git" "$out/packed.git"
cp -R "$work/packed" "$work/refdelta"
(cd "$work/refdelta" && g -c repack.useDeltaBaseOffset=false repack -q -adf)
keep "$work/refdelta/.git" "$out/ref-delta.git"
g clone -q --depth 1 --no-checkout "file://$src" "$work/shallow"
keep "$work/shallow/.git" "$out/shallow.git"
keep "$work/packed/.git" "$out/detached.git"
g --git-dir="$out/packed.git" rev-parse 'main~1' > "$out/detached.git/HEAD"
keep "$work/packed/.git" "$out/tag-head.git"
printf 'ref: refs/tags/v1\n' > "$out/tag-head.git/HEAD"
mkdir -p "$out/alternates.git/objects/info" "$out/alternates.git/refs/heads"
printf '../../packed.git/objects\n' > "$out/alternates.git/objects/info/alternates"
printf 'ref: refs/heads/main\n' > "$out/alternates.git/HEAD"
printf '[core]\n\trepositoryformatversion = 0\n\tbare = true\n' > "$out/alternates.git/config"
g --git-dir="$out/packed.git" rev-parse main > "$out/alternates.git/refs/heads/main"
sub="$work/sub"
g init -q "$sub"; cd "$sub"
printf 'with a submodule\n' > README
g add README
g update-index --add --cacheinfo "160000,$(g --git-dir="$src/.git" rev-parse HEAD),vendor/lib"
g commit -q -m gitlink
keep "$sub/.git" "$out/submodule.git"
