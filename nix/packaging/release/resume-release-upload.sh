#!/usr/bin/env bash
# Finish a release an earlier attempt of release.yml created but did not
# complete, by uploading only the assets it is missing.
#
# Usage: resume-release-upload.sh <tag> <commit> <asset>...
# Needs GITHUB_REPOSITORY, an authenticated gh, jq and cosign.
#
# Refuses, writing nothing, unless the release is a prerelease (a draft or
# not) that github-actions[bot] created under the tag's own title and the tag
# resolves to <commit>, the commit this run built. A full release, which only
# promote-release makes, is never modified. All of it is checked again after
# the upload, before a draft is published.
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

field() { jq -r "$1" <<<"$release"; }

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

# Reads the release again and checks all of it: who made it, that it is still
# a staged prerelease of this tag at the built commit, and its assets. Sets
# `release` to what it read and `missing` to this run's assets the release
# lacks; dies on any other difference.
reconcile() {
  local -A digest_of=()
  local listing name digest state path want tagged
  release="$(gh release view "$tag" --repo "$repo" --json name,author,isDraft,isPrerelease,assets)"
  [ "$(field .name)" = "$tag" ] || die "release ${tag} is titled $(field .name), not ${tag}"
  [ "$(field .author.login)" = "github-actions[bot]" ] \
    || die "release ${tag} was created by $(field .author.login), not by this workflow"
  # release.yml stages every tag as a prerelease; only promote-release makes a
  # full one, and publishing a draft that is not a prerelease would make it.
  [ "$(field .isPrerelease)" = true ] \
    || die "release ${tag} is not a prerelease; only promote-release makes a full release"
  tagged="$(gh api "repos/${repo}/commits/refs/tags/${tag}" | jq -r .sha)"
  [ "$tagged" = "$commit" ] || die "tag ${tag} points at ${tagged}, not the commit this run built (${commit})"

  # Unit separator, not a tab: `read` collapses runs of whitespace, so an
  # empty digest would shift the state into its place. Control characters in
  # a name become "?", which matches no asset this run built.
  listing="$(field '.assets[] | [.name, (.digest // ""), (.state // "")]
    | map(gsub("[[:cntrl:]]"; "?")) | join("\u001f")')"
  while IFS=$'\x1f' read -r name digest state; do
    [ -n "$name" ] || continue
    [ -n "${path_of[$name]+x}" ] || die "${name} is on release ${tag} but this run did not produce it"
    if [ "$state" != uploaded ] || [ -z "$digest" ]; then
      die "${name} on release ${tag} is an incomplete upload (state ${state:-none}, no digest), most likely from a cancelled run. It cannot be compared with this run's file, so it is not replaced automatically. Delete it, then re-run this job: gh release delete-asset ${tag} ${name} --repo ${repo} --yes"
    fi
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
    die "${name} on release ${tag} has digest ${digest_of[$name]}, this run's file ${want}; refusing to replace it"
  done
}

reconcile
if [ "${#missing[@]}" -gt 0 ]; then
  echo "uploading ${#missing[@]} missing asset(s) to ${tag}"
  gh release upload "$tag" --repo "$repo" "${missing[@]}"
else
  echo "release ${tag} already carries every asset this run built"
fi
# Everything is read and checked again right before the publish, so a change
# made to the release while this ran is refused rather than published.
reconcile
[ "${#missing[@]}" -eq 0 ] || die "release ${tag} still lacks: ${missing[*]}"

# A create killed part-way through its uploads leaves a draft (`gh release
# create` uploads to a draft and publishes it last). The check above
# guarantees it is a prerelease; --prerelease keeps it one even if it changed
# since, so publishing never makes a full or latest release.
if [ "$(field .isDraft)" = true ]; then
  gh release edit "$tag" --repo "$repo" --draft=false --prerelease
fi
