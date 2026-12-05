#!/usr/bin/env bash
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#
# Wait until a release is published, then commit the Homebrew cask and the
# Scoop manifest that GoReleaser left in DIST to the tap and the bucket.
# A draft's files are a 404 to everyone else, so a manifest pushed while the
# release is a draft points brew and scoop at downloads that fail (#1855).
#
#   scripts/push-manifests.sh VERSION DIST
#
# RELEASE_TOKEN reads the release, drafts included (the workflow's own
# token). TAP_TOKEN writes to conn3xorg/homebrew-tap and conn3xorg/scoop-bucket.
# WAIT_MINUTES bounds the wait (default 300). Run by hand from the release
# run's manifests artifact if the wait ran out.
set -euo pipefail

version=$1 dist=$2
repo=${GITHUB_REPOSITORY:-conn3xorg/conn3x}
: "${RELEASE_TOKEN:?}" "${TAP_TOKEN:?}"
wait_minutes=${WAIT_MINUTES:-300}

cask="$dist/homebrew/Casks/conn3x.rb"
scoop="$dist/scoop/conn3x.json"
for f in "$cask" "$scoop"; do
  [ -s "$f" ] || { echo "$f is missing or empty" >&2; exit 1; }
done

deadline=$(( $(date +%s) + wait_minutes * 60 ))
until [ "$(GH_TOKEN=$RELEASE_TOKEN gh release view "v$version" -R "$repo" --json isDraft -q .isDraft)" = false ]; do
  if [ "$(date +%s)" -ge "$deadline" ]; then
    echo "v$version is still a draft after $wait_minutes minutes; nothing pushed." >&2
    echo "Once it's published, run this script by hand with the run's manifests artifact." >&2
    exit 1
  fi
  sleep 60
done
echo "v$version is published"

# push FILE OWNER/REPO PATH MESSAGE commits FILE at PATH, replacing what's there.
push() {
  local file=$1 target=$2 path=$3 message=$4 sha args
  sha=$(GH_TOKEN=$TAP_TOKEN gh api "repos/$target/contents/$path" -q .sha 2>/dev/null || true)
  args=(-X PUT "repos/$target/contents/$path" -f message="$message" -f content="$(base64 < "$file" | tr -d '\n')")
  [ -z "$sha" ] || args+=(-f sha="$sha")
  GH_TOKEN=$TAP_TOKEN gh api "${args[@]}" -q '"pushed \(.content.path) as \(.commit.sha[0:7])"' | sed "s|^|$target: |"
}

push "$cask" conn3xorg/homebrew-tap Casks/conn3x.rb "Brew cask update for conn3x version v$version"
# As skip_upload: auto did, a prerelease such as 1.0.0-rc.1 leaves Scoop alone.
case $version in
  *-*) echo "v$version is a prerelease; the Scoop bucket stays as it is" ;;
  *) push "$scoop" conn3xorg/scoop-bucket conn3x.json "Scoop update for conn3x version v$version" ;;
esac
