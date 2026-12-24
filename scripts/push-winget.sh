#!/usr/bin/env bash
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#
# Open the winget-pkgs pull request for a published release, from the
# manifests GoReleaser left in DIST/winget. GoReleaser used to open it during
# the draft build, and a draft's files are a 404 to winget's validation, so
# the pull request failed with URL-Validation-Error until a moderator re-ran
# it (#2342). Run after scripts/push-manifests.sh has seen the release
# published.
#
#   scripts/push-winget.sh VERSION DIST
#
# Before anything is pushed, it checks that:
#   - DIST/checksums.txt is signed by this repository's release workflow;
#   - every InstallerUrl is this release's download and its InstallerSha256
#     is the one checksums.txt gives for that file;
#   - each download, fetched now, has that hash.
#
# RELEASE_TOKEN reads the release (the workflow's own token). WINGET_TOKEN
# writes to the jamesconwaydev/winget-pkgs fork and opens the pull request.
# DRY_RUN=1 runs every check and prints the pull request it would open,
# without writing anything. Run by hand from the release run's manifests
# artifact if the step failed.
set -euo pipefail

version=$1 dist=$2
repo=${GITHUB_REPOSITORY:-conn3xorg/conn3x}
id=Conn3x.Conn3x
fork=jamesconwaydev/winget-pkgs
upstream=microsoft/winget-pkgs
base=master
: "${RELEASE_TOKEN:?}"
[ -n "${DRY_RUN:-}" ] || : "${WINGET_TOKEN:?}"

echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' \
  || { echo "version must look like 0.1.0 or 0.2.0-rc.1, got: $version" >&2; exit 1; }
# As skip_upload: auto did, a prerelease such as 1.0.0-rc.1 doesn't go to winget.
case $version in
  *-*) echo "v$version is a prerelease; no winget pull request"; exit 0 ;;
esac

[ "$(GH_TOKEN=$RELEASE_TOKEN gh release view "v$version" -R "$repo" --json isDraft -q .isDraft)" = false ] \
  || { echo "v$version is still a draft; winget would get 404s. Nothing pushed." >&2; exit 1; }

# GoReleaser's default path: manifests/<first letter>/<Publisher>/<Name>/<version>.
path="manifests/c/Conn3x/Conn3x/$version"
dir="$dist/winget/$path"
installer="$dir/$id.installer.yaml"
files=("$dir/$id.yaml" "$installer" "$dir/$id.locale.en-US.yaml")
for f in "${files[@]}" "$dist/checksums.txt" "$dist/checksums.txt.sigstore.json"; do
  [ -s "$f" ] || { echo "$f is missing or empty" >&2; exit 1; }
done
# macOS awk stops reading a line at a NUL byte, so text after one would
# pass the form checks below unseen. GoReleaser never writes one.
for f in "${files[@]}"; do
  [ "$(wc -c <"$f")" -eq "$(tr -d '\000' <"$f" | wc -c)" ] \
    || { echo "$f has a NUL byte; nothing pushed" >&2; exit 1; }
done
for f in "${files[@]}"; do
  if ! grep -qx "PackageIdentifier: $id" "$f" || ! grep -qx "PackageVersion: $version" "$f"; then
    echo "$f is not the manifest for $id $version" >&2; exit 1
  fi
done
# The version and locale manifests must be what their names say and carry
# no installers of their own: only the installer manifest's are checked.
for f in "$dir/$id.yaml:version" "$dir/$id.locale.en-US.yaml:defaultLocale"; do
  [ "$(grep -cx "ManifestType: ${f##*:}" "${f%:*}")" = 1 ] && [ "$(grep -c '^ManifestType' "${f%:*}")" = 1 ] \
    || { echo "${f%:*} is not exactly one ${f##*:} manifest" >&2; exit 1; }
  if grep -Eiq "^[[:space:]-]*[\"']?(Installers|InstallerUrl)" "${f%:*}"; then
    echo "${f%:*} lists installers; only the installer manifest may" >&2; exit 1
  fi
done
# The grep above is a second layer: YAML has spellings it doesn't know, such
# as "? Installers", "!!str Installers:", a flow mapping or a "\u" escape in
# a key (#2344). So both files must also look exactly like what GoReleaser
# v2.20.0 writes: its two comment lines, then one "Key: value" per line at
# column 0 from the keys its template has for that file, none twice, and in
# the locale file "  - item" lines under Tags. Values are plain characters,
# except in the text fields, whose plain scalars may hold prose but no
# quotes, backslashes, brackets or braces, no indicator at the start, and no
# ": " or " #". A multi-line ReleaseNotes block is refused: our config sets
# none, and one would need a check of its own.
for f in "$dir/$id.yaml:version" "$dir/$id.locale.en-US.yaml:defaultLocale"; do
  LC_ALL=C awk -v type="${f##*:}" '
    function bad(why) { printf "%s line %d: %s: %s\n", FILENAME, NR, why, $0 > "/dev/stderr"; failed = 1; exit 1 }
    BEGIN {
      plain = "PackageIdentifier PackageVersion ManifestType ManifestVersion"
      if (type == "version") plain = plain " DefaultLocale"
      else {
        plain = plain " PackageLocale"
        split("Publisher Author PackageName License Copyright ShortDescription Description Moniker ReleaseNotes InstallationNotes", t, " ")
        for (i in t) text[t[i]] = 1
        split("PublisherUrl PublisherSupportUrl PrivacyUrl PackageUrl LicenseUrl CopyrightUrl ReleaseNotesUrl", t, " ")
        for (i in t) url[t[i]] = 1
      }
      split(plain, t, " "); for (i in t) word[t[i]] = 1
      header = "# This file was generated by GoReleaser. DO NOT EDIT."
      refused = "\"\047\\{}[]`"
      schema = "# yaml-language-server: $schema=https://aka.ms/winget-manifest." type ".1.28.0.schema.json"
    }
    # Prose a plain scalar reads as written: no quoting or escapes, no flow
    # collections, no indicator or space at the start, nothing that starts a
    # mapping or a comment, and no colon or space at the end.
    function prose(v,   i) {
      if (v !~ /^[A-Za-z0-9(]/ || v ~ /: | #|[: ]$/) return 0
      for (i = 1; i <= length(refused); i++) if (index(v, substr(refused, i, 1))) return 0
      return 1
    }
    NR == 1 { if ($0 != header) bad("not the header GoReleaser writes"); next }
    NR == 2 { if ($0 != schema) bad("not the " type " schema line"); next }
    /[^ -~]/ { bad("character outside the allowlist") }
    /^  - / && list { if (!prose(substr($0, 5))) bad("not a plain Tags item"); items++; next }
    list && !items { bad("Tags with no items") }
    { list = 0 }
    !/^[A-Za-z]+:( |$)/ { bad("not a line GoReleaser writes") }
    {
      k = substr($0, 1, index($0, ":") - 1); v = substr($0, length(k) + 3)
      if (k in seen) bad("repeated key")
      seen[k] = 1
      if (k == "ManifestType" && v != type) bad("not a " type " manifest")
      if (k == "Tags" && type == "defaultLocale" && $0 == "Tags:") { list = 1; items = 0; next }
      if (k in word) { if (v !~ /^[A-Za-z0-9][A-Za-z0-9._-]*$/) bad("not a plain value"); next }
      if (k in url) { if (v !~ /^https:\/\/[A-Za-z0-9._~\/:?=&%#+@-]+$/ || v ~ /:$/) bad("not a plain https URL"); next }
      if (k in text) { if (!prose(v)) bad("not plain text"); next }
      bad("not a key GoReleaser writes in a " type " manifest")
    }
    END { if (!failed && list && !items) { print FILENAME ": Tags with no items" > "/dev/stderr"; failed = 1 } exit failed }
  ' "${f%:*}" || { echo "${f%:*} is not in the form GoReleaser writes; nothing pushed" >&2; exit 1; }
done

cosign verify-blob \
  --certificate-identity "https://github.com/$repo/.github/workflows/release.yml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle "$dist/checksums.txt.sigstore.json" "$dist/checksums.txt"

# The installer manifest must look exactly like what GoReleaser writes, or
# nothing is pushed: plain characters only (no quotes, escapes, flow style,
# anchors or tags), GoReleaser's indentation, and no key twice in one
# mapping. A key YAML reads differently from how it's spelled, such as
# "Installer\u0055rl", could otherwise smuggle in a URL the checks below
# never see. The schema comment and the quoted ReleaseDate are the only
# lines allowed outside the character set, and only in GoReleaser's form.
LC_ALL=C awk -v schema="# yaml-language-server: \$schema=https://aka.ms/winget-manifest.installer.1.28.0.schema.json" '
  function bad(why) { printf "%s line %d: %s: %s\n", FILENAME, NR, why, $0 > "/dev/stderr"; failed = 1; exit 1 }
  function key(seen,   s) {
    s = $0; sub(/^ *(- )?/, "", s); s = substr(s, 1, index(s, ":") - 1)
    if (s in seen) bad("repeated key")
    seen[s] = 1
  }
  $0 == schema { next }
  /^ReleaseDate: "[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]"$/ { key(top); list = 0; next }
  /[^A-Za-z0-9 ._:\/#+-]/ { bad("character outside the allowlist") }
  /^$/ || /^#/ { next }
  /^Installers:$/ { key(top); list = 1; next }
  /^[A-Za-z0-9]+: [^ ]+$/ { key(top); list = 0; next }
  list && /^  - [A-Za-z0-9]+: [^ ]+$/ { split("", entry); entries = 1; nested = 0; key(entry); next }
  list && entries && /^    NestedInstallerFiles:$/ { key(entry); nested = 1; files = 0; next }
  list && entries && /^    [A-Za-z0-9]+: [^ ]+$/ { key(entry); nested = 0; next }
  list && nested && /^      - [A-Za-z0-9]+: [^ ]+$/ { split("", file); files = 1; key(file); next }
  list && nested && files && /^        [A-Za-z0-9]+: [^ ]+$/ { key(file); next }
  { bad("not a line GoReleaser writes") }
  END { exit failed }
' "$installer" || { echo "$installer is not in the form GoReleaser writes; nothing pushed" >&2; exit 1; }

# One "URL SHA256" line per installer, in the order GoReleaser wrote them.
pairs=$(awk '$1 == "InstallerUrl:" { u = $2 } $1 == "InstallerSha256:" { print u, $2; u = "" }' "$installer")
[ -n "$pairs" ] || { echo "$installer lists no installers" >&2; exit 1; }
# A second layer under the form check: every mention of either key must be
# a pair that gets checked, with no flow mappings, anchors, aliases or merges.
n=$(echo "$pairs" | wc -l | tr -d ' ')
for key in InstallerUrl InstallerSha256; do
  [ "$(grep -oi "$key" "$installer" | wc -l | tr -d ' ')" = "$n" ] \
    || { echo "$installer mentions $key outside the $n installer entries it checks" >&2; exit 1; }
done
if grep -q '[&*]\|<<' "$installer"; then
  echo "$installer uses a YAML anchor, alias or merge key" >&2; exit 1
fi
if awk '/^Installers:/ { in_list = 1 } in_list && /^[^ #-]/ && !/^Installers:/ { in_list = 0 }
        in_list && /\{/ { found = 1 } END { exit !found }' "$installer"; then
  echo "$installer has a flow mapping in its Installers list" >&2; exit 1
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
prefix="https://github.com/$repo/releases/download/v$version/"
while read -r url sha; do
  name=${url#"$prefix"}
  [[ "$url" == "$prefix"* && "$name" =~ ^[A-Za-z0-9._-]+$ ]] \
    || { echo "$url is not a download from $repo v$version" >&2; exit 1; }
  want=$(awk -v n="$name" '$2 == n { print $1 }' "$dist/checksums.txt")
  [ -n "$want" ] && [ "$sha" = "$want" ] \
    || { echo "$name: manifest says ${sha:-nothing}, signed checksums.txt says ${want:-nothing}" >&2; exit 1; }
  curl -fsSL --retry 3 -o "$tmp/$name" "$url" \
    || { echo "$url can't be downloaded; winget would fail too" >&2; exit 1; }
  got=$(sha256sum "$tmp/$name" | cut -d' ' -f1)
  [ "$got" = "$want" ] || { echo "$url downloads as $got, not the signed $want" >&2; exit 1; }
  echo "$name: $sha matches checksums.txt and the download"
done <<<"$pairs"

# The same branch, commits and title GoReleaser used.
branch="$id-$version"
title="New version: $id $version"
head="${fork%%/*}:$branch"
if [ -n "${DRY_RUN:-}" ]; then
  echo "dry run: would push to $fork@$branch:"
  for f in "${files[@]}"; do echo "  $path/${f##*/}"; done
  echo "dry run: would open $upstream pull request from $head into $base: $title"
  exit 0
fi

wg() { GH_TOKEN=$WINGET_TOKEN gh api "$@"; }

existing=$(wg "repos/$upstream/pulls?head=$head&state=open" -q '.[0].html_url // empty')
if [ -n "$existing" ]; then
  echo "already open: $existing"
  exit 0
fi

# Like GoReleaser: bring the fork up to date first, and carry on if it can't.
wg -X POST "repos/$fork/merge-upstream" -f branch="$base" -q .message \
  || echo "could not sync $fork with $upstream; branching from the fork's $base" >&2
if ! wg "repos/$fork/git/ref/heads/$branch" --silent 2>/dev/null; then
  from=$(wg "repos/$fork/git/ref/heads/$base" -q .object.sha)
  wg -X POST "repos/$fork/git/refs" -f ref="refs/heads/$branch" -f sha="$from" --silent
fi
for f in "${files[@]}"; do
  case $f in
    *.installer.yaml) what="installer" ;;
    *.locale.*) what="locale" ;;
    *) what="version" ;;
  esac
  target="$path/${f##*/}"
  sha=$(wg "repos/$fork/contents/$target?ref=$branch" -q .sha 2>/dev/null || true)
  args=(-X PUT "repos/$fork/contents/$target" -f branch="$branch" -f message="$title: add $what"
    -f content="$(base64 <"$f" | tr -d '\n')")
  [ -z "$sha" ] || args+=(-f sha="$sha")
  wg "${args[@]}" -q '"pushed \(.content.path) as \(.commit.sha[0:7])"'
done

template=$(wg "repos/$upstream/contents/.github/PULL_REQUEST_TEMPLATE.md?ref=$base" \
  -H 'Accept: application/vnd.github.raw' 2>/dev/null || true)
body=$(printf '%s\n###### Manifest generated with [GoReleaser](https://goreleaser.com), submitted once the release was published\n' "$template")
wg -X POST "repos/$upstream/pulls" -f title="$title" -f head="$head" -f base="$base" -f body="$body" \
  -F maintainer_can_modify=true -q '"opened \(.html_url)"'
