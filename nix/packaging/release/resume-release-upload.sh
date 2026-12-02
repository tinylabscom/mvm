#!/usr/bin/env bash
# Finish a release an earlier attempt of release.yml created but did not
# complete, by uploading only the assets it is missing.
#
# Usage: resume-release-upload.sh <tag> <commit> <asset>...
# Needs GITHUB_REPOSITORY, an authenticated gh, jq and cosign.
#
# Refuses, writing nothing, unless the release is a draft or prerelease that
# github-actions[bot] created under the tag's own title and the tag resolves to
# <commit>, the commit this run built. A full release, which only
# promote-release makes, is never modified.
#
# Nothing on the release is replaced. An asset already there must have the
# digest of this run's file. A signature bundle differs on every signing, so an
# existing one is kept instead when it verifies this run's blob under the
# release identity. An asset this run did not produce is refused.
set -euo pipefail

usage="usage: resume-release-upload.sh <tag> <commit> <asset>..."
tag="${1:?$usage}"
commit="${2:?$usage}"
shift 2
[ "$#" -gt 0 ] || { echo "$usage" >&2; exit 1; }
repo="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY must be set}"
identity="https://github.com/${repo}/.github/workflows/release.yml@refs/tags/${tag}"

die() { echo "::error::$*" >&2; exit 1; }

# GitHub stores an uploaded asset's "~" as "." (mvmctl_0.28.0~rc.2-1_amd64.deb).
declare -A path_of
for path in "$@"; do
  name="$(basename "$path")"
  name="${name//\~/.}"
  [ -z "${path_of[$name]+x}" ] || die "two assets publish as ${name}"
  path_of[$name]="$path"
done

release="$(gh release view "$tag" --repo "$repo" --json tagName,name,author,isDraft,isPrerelease,assets)"
field() { jq -r "$1" <<<"$release"; }
[ "$(field .tagName)" = "$tag" ] || die "release $(field .tagName) is not ${tag}"
[ "$(field .name)" = "$tag" ] || die "release ${tag} is titled $(field .name), not ${tag}"
[ "$(field .author.login)" = "github-actions[bot]" ] \
  || die "release ${tag} was created by $(field .author.login), not by this workflow"
if [ "$(field .isDraft)" != true ] && [ "$(field .isPrerelease)" != true ]; then
  die "release ${tag} is a full release; a published release is never modified"
fi
tagged="$(gh api "repos/${repo}/commits/refs/tags/${tag}" | jq -r .sha)"
[ "$tagged" = "$commit" ] || die "tag ${tag} points at ${tagged}, not the commit this run built (${commit})"

# True when the release's copy of bundle $1 verifies this run's blob $2.
earlier_signing_verifies() {
  local dir rc=0
  dir="$(mktemp -d)"
  gh release download "$tag" --repo "$repo" --pattern "$1" --dir "$dir" \
    && cosign verify-blob --bundle "$dir/$1" --certificate-identity "$identity" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com "$2" >/dev/null 2>&1 \
    || rc=1
  rm -rf "$dir"
  return "$rc"
}

# Sets `missing` to this run's assets the release lacks; dies on any other
# difference between the two.
reconcile() {
  local -A digest_of=()
  local listing name digest path want
  listing="$(gh release view "$tag" --repo "$repo" --json assets \
    | jq -r '.assets[] | [.name, (.digest // "")] | @tsv')"
  while IFS=$'\t' read -r name digest; do
    [ -n "$name" ] || continue
    [ -n "${path_of[$name]+x}" ] || die "${name} is on release ${tag} but this run did not produce it"
    digest_of[$name]="$digest"
  done <<<"$listing"
  missing=()
  for name in "${!path_of[@]}"; do
    path="${path_of[$name]}"
    if [ -z "${digest_of[$name]+x}" ]; then
      missing+=("$path")
      continue
    fi
    want="sha256:$(shasum -a 256 "$path" | cut -d' ' -f1)"
    [ "${digest_of[$name]}" != "$want" ] || continue
    if [[ "$name" == *.bundle ]] && earlier_signing_verifies "$name" "${path%.bundle}"; then
      echo "kept ${name}: an earlier signing of the same blob under ${identity}"
      continue
    fi
    die "${name} on release ${tag} has digest ${digest_of[$name]:-none}, this run's file ${want}; refusing to replace it"
  done
}

reconcile
if [ "${#missing[@]}" -gt 0 ]; then
  echo "uploading ${#missing[@]} missing asset(s) to ${tag}"
  gh release upload "$tag" --repo "$repo" "${missing[@]}"
  reconcile
  [ "${#missing[@]}" -eq 0 ] || die "release ${tag} still lacks: ${missing[*]}"
else
  echo "release ${tag} already carries every asset this run built"
fi

# `gh release create` uploads to a draft and publishes it last, so a create
# that stopped part-way leaves a draft. It stays a prerelease.
if [ "$(field .isDraft)" = true ]; then
  gh release edit "$tag" --repo "$repo" --draft=false
fi
