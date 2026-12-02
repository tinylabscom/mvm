#!/usr/bin/env bash
# Tests for resume-release-upload.sh against a stub `gh` and `cosign`: which
# existing releases it refuses, which assets it uploads, and that it never
# replaces an asset already on the release.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
script="$here/resume-release-upload.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0
commit=1111111111111111111111111111111111111111

mkdir "$work/bin"
cat > "$work/bin/gh" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
echo "gh $*" >> "$FAKE/log"
case "$1 $2" in
  "release view") cat "$FAKE/release.json" ;;
  "api repos/o/r/commits/refs/tags/v1.0.0") printf '{"sha":"%s"}\n' "$FAKE_TAG_SHA" ;;
  "release upload")
    shift 5 # release upload <tag> --repo <repo>
    # A case may have the upload report success without the asset listed yet.
    [ -z "${FAKE_UPLOAD_UNLISTED:-}" ] || exit 0
    for f in "$@"; do
      name="$(basename "$f")"; name="${name//\~/.}"
      digest="sha256:$(shasum -a 256 "$f" | cut -d' ' -f1)"
      jq --arg n "$name" --arg d "$digest" '.assets += [{name: $n, digest: $d, state: "uploaded"}]' \
        "$FAKE/release.json" > "$FAKE/next.json"
      mv "$FAKE/next.json" "$FAKE/release.json"
    done
    # A case may change the release between the upload and the re-check.
    if [ -f "$FAKE/after-upload.jq" ]; then
      jq -f "$FAKE/after-upload.jq" "$FAKE/release.json" > "$FAKE/next.json"
      mv "$FAKE/next.json" "$FAKE/release.json"
    fi ;;
  "release download") cp "$FAKE/remote/$7" "$9/" ;; # download <tag> --repo <r> --pattern <n> --dir <d>
  "release edit") ;;
  *) echo "unexpected gh call: $*" >&2; exit 2 ;;
esac
STUB
cat > "$work/bin/cosign" <<'STUB'
#!/usr/bin/env bash
echo "cosign $*" >> "$FAKE/log"
exit "$FAKE_COSIGN"
STUB
chmod +x "$work/bin/gh" "$work/bin/cosign"

digest() { echo "sha256:$(shasum -a 256 "$1" | cut -d' ' -f1)"; }

# A fresh case: three local assets (one carrying the "~" GitHub stores as
# "."), and a release whose fields and existing asset names the caller sets.
# Each existing asset gets this run's digest unless the caller overrides it.
setup() {
  export FAKE="$work/case"
  rm -rf "$FAKE"; mkdir -p "$FAKE/assets" "$FAKE/remote"
  echo tarball > "$FAKE/assets/mvmctl-x86_64.tar.gz"
  echo bundle > "$FAKE/assets/mvmctl-x86_64.tar.gz.bundle"
  echo deb > "$FAKE/assets/mvmctl_1.0.0~rc.1-1_amd64.deb"
  : > "$FAKE/log"
  export FAKE_TAG_SHA="$commit" FAKE_COSIGN=0 FAKE_UPLOAD_UNLISTED=
  local fields="$1"; shift
  local assets="[]" name file digest
  for name in "$@"; do
    file="$FAKE/assets/$name"
    [ -f "$file" ] || file="$FAKE/assets/mvmctl_1.0.0~rc.1-1_amd64.deb"
    digest="$(digest "$file")"
    assets="$(jq --arg n "$name" --arg d "$digest" '. + [{name: $n, digest: $d, state: "uploaded"}]' <<<"$assets")"
  done
  jq -n --argjson a "$assets" \
    '{tagName: "v1.0.0", name: "v1.0.0", author: {login: "github-actions[bot]"},
      isDraft: true, isPrerelease: true, assets: $a} + '"$fields" > "$FAKE/release.json"
}
set_digest() {
  jq --arg n "$1" --arg d "$2" '(.assets[] | select(.name == $n) | .digest) = $d' \
    "$FAKE/release.json" > "$FAKE/next.json"
  mv "$FAKE/next.json" "$FAKE/release.json"
}
run() {
  PATH="$work/bin:$PATH" GITHUB_REPOSITORY=o/r bash "$script" v1.0.0 "$commit" "$FAKE"/assets/* \
    > "$FAKE/out" 2>&1
}
pass() { echo "ok: $1"; }
fail() { echo "FAIL: $1"; sed 's/^/    /' "$FAKE/out" "$FAKE/log"; failures=$((failures + 1)); }
expect_refused() {
  if run; then fail "$1 (accepted)"
  elif grep -q "release upload\|release edit" "$FAKE/log"; then fail "$1 (wrote to the release)"
  elif ! grep -q "$2" "$FAKE/out"; then fail "$1 (wrong reason)"
  else pass "$1"; fi
}

setup '{}' mvmctl-x86_64.tar.gz mvmctl-x86_64.tar.gz.bundle
if run && grep -q "release upload v1.0.0 --repo o/r $FAKE/assets/mvmctl_1.0.0~rc.1-1_amd64.deb$" "$FAKE/log" \
  && [ "$(grep -c 'release upload' "$FAKE/log")" = 1 ] \
  && grep -q "release edit v1.0.0 --repo o/r --draft=false --prerelease$" "$FAKE/log"; then
  pass "a staged draft gets only its missing asset, then is published"
else fail "a staged draft gets only its missing asset, then is published"; fi

setup '{isDraft: false}' mvmctl-x86_64.tar.gz mvmctl-x86_64.tar.gz.bundle mvmctl_1.0.0.rc.1-1_amd64.deb
if run && ! grep -q "release upload\|release edit" "$FAKE/log"; then
  pass "a complete prerelease is left as it is"
else fail "a complete prerelease is left as it is"; fi

setup '{isDraft: false, isPrerelease: false}' mvmctl-x86_64.tar.gz
expect_refused "a promoted full release is refused" "not a prerelease"

setup '{author: {login: "someone"}}' mvmctl-x86_64.tar.gz
expect_refused "a release someone else created is refused" "not by this workflow"

setup '{name: "other"}' mvmctl-x86_64.tar.gz
expect_refused "a release titled differently is refused" "titled"

setup '{}' mvmctl-x86_64.tar.gz
FAKE_TAG_SHA=2222222222222222222222222222222222222222
expect_refused "a tag moved off the built commit is refused" "not the commit this run built"

setup '{}' mvmctl-x86_64.tar.gz
set_digest mvmctl-x86_64.tar.gz sha256:0000
expect_refused "an existing asset with a different digest is refused" "refusing to replace"

setup '{}' mvmctl-x86_64.tar.gz
jq '.assets += [{name: "extra.sh", digest: "sha256:00", state: "uploaded"}]' "$FAKE/release.json" > "$FAKE/next.json"
mv "$FAKE/next.json" "$FAKE/release.json"
expect_refused "an asset this run did not produce is refused" "did not produce"

# Only promote-release makes a full release, so a draft that is not a
# prerelease would be published as one; release.yml never stages such a draft.
setup '{isPrerelease: false}' mvmctl-x86_64.tar.gz
expect_refused "a draft that is not a prerelease is refused" "not a prerelease"

# An upload an interrupted run left behind has no digest to compare; the
# operator is told the exact command that clears it.
setup '{}' mvmctl-x86_64.tar.gz
jq '(.assets[0] | .digest, .state) |= null | .assets[0].state = "starter"' \
  "$FAKE/release.json" > "$FAKE/next.json"
mv "$FAKE/next.json" "$FAKE/release.json"
expect_refused "a partial upload is refused with the command that clears it" \
  "(state starter, no digest).*gh release delete-asset v1.0.0 mvmctl-x86_64.tar.gz --repo o/r --yes"

# The release is read again after the upload and checked in full before it is
# published: metadata and every asset.
publish_refused_after_upload() {
  echo "$2" > "$FAKE/after-upload.jq"
  if run; then fail "$1 (accepted)"
  elif ! grep -q "release upload" "$FAKE/log"; then fail "$1 (refused before the upload)"
  elif grep -q "release edit" "$FAKE/log"; then fail "$1 (published)"
  elif ! grep -q "$3" "$FAKE/out"; then fail "$1 (wrong reason)"
  else pass "$1"; fi
}
setup '{}' mvmctl-x86_64.tar.gz
publish_refused_after_upload "a release taken over during the upload is not published" \
  '.author.login = "mallory" | .isPrerelease = false' "not by this workflow"
setup '{}' mvmctl-x86_64.tar.gz
publish_refused_after_upload "an asset swapped during the upload is not published" \
  '(.assets[] | select(.name == "mvmctl-x86_64.tar.gz") | .digest) = "sha256:0000"' "refusing to replace"

setup '{}' mvmctl-x86_64.tar.gz
FAKE_UPLOAD_UNLISTED=1
publish_refused_after_upload "an upload the release does not list is not published" '.' "still lacks"

# A bundle differs on every signing; a different one is kept only if it
# verifies this run's blob under the release identity.
setup '{}' mvmctl-x86_64.tar.gz mvmctl-x86_64.tar.gz.bundle
set_digest mvmctl-x86_64.tar.gz.bundle sha256:0000
echo earlier-signing > "$FAKE/remote/mvmctl-x86_64.tar.gz.bundle"
if run && grep -q "cosign verify-blob --bundle .*/mvmctl-x86_64.tar.gz.bundle --certificate-identity https://github.com/o/r/.github/workflows/release.yml@refs/tags/v1.0.0 --certificate-oidc-issuer https://token.actions.githubusercontent.com $FAKE/assets/mvmctl-x86_64.tar.gz$" "$FAKE/log" \
  && ! grep -q "release upload.*tar.gz.bundle" "$FAKE/log"; then
  pass "an earlier signing that verifies is kept, not replaced"
else fail "an earlier signing that verifies is kept, not replaced"; fi

setup '{}' mvmctl-x86_64.tar.gz mvmctl-x86_64.tar.gz.bundle
set_digest mvmctl-x86_64.tar.gz.bundle sha256:0000
echo forged > "$FAKE/remote/mvmctl-x86_64.tar.gz.bundle"
FAKE_COSIGN=1
expect_refused "a bundle that does not verify is refused" "refusing to replace"

if [ "$failures" -ne 0 ]; then echo "$failures failure(s)"; exit 1; fi
echo "all resume-release-upload tests passed"
