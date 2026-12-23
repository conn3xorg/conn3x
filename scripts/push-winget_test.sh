#!/usr/bin/env bash
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#
# Tests for push-winget.sh, against a gh, curl and cosign that answer from
# files and log what they were asked.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

v=1.2.3
dl="https://github.com/conn3xorg/conn3x/releases/download/v$v"
mkdir -p "$work/assets" "$work/bin"
for arch in amd64 arm64; do echo "conn3x $arch" >"$work/assets/conn3x_${v}_windows_$arch.zip"; done
sum() { sha256sum "$work/assets/conn3x_${v}_windows_$1.zip" | cut -d' ' -f1; }

# A dist/ as GoReleaser leaves it: the three manifests, checksums.txt, its bundle.
setup() {
  rm -rf "$work/dist" && dist="$work/dist" && m="$dist/winget/manifests/c/Conn3x/Conn3x/$v"
  mkdir -p "$m"
  printf '%s  %s\n' "$(sum amd64)" "conn3x_${v}_windows_amd64.zip" "$(sum arm64)" "conn3x_${v}_windows_arm64.zip" >"$dist/checksums.txt"
  echo '{}' >"$dist/checksums.txt.sigstore.json"
  printf 'PackageIdentifier: Conn3x.Conn3x\nPackageVersion: %s\nManifestType: version\n' "$v" >"$m/Conn3x.Conn3x.yaml"
  printf 'PackageIdentifier: Conn3x.Conn3x\nPackageVersion: %s\nManifestType: defaultLocale\n' "$v" >"$m/Conn3x.Conn3x.locale.en-US.yaml"
  cat >"$m/Conn3x.Conn3x.installer.yaml" <<EOF
PackageIdentifier: Conn3x.Conn3x
PackageVersion: $v
InstallerType: zip
Installers:
  - Architecture: arm64
    InstallerUrl: $dl/conn3x_${v}_windows_arm64.zip
    InstallerSha256: $(sum arm64)
  - Architecture: x64
    InstallerUrl: $dl/conn3x_${v}_windows_amd64.zip
    InstallerSha256: $(sum amd64)
ManifestType: installer
EOF
  echo false >"$work/draft"
  : >"$work/log"
  rm -f "$work/cosign-fails" "$work/open-pr"
}

cat >"$work/bin/gh" <<EOF
#!/usr/bin/env bash
printf '%s|' "\$@" >>"$work/log"; echo >>"$work/log"
case "\$*" in
  "release view"*) cat "$work/draft" ;;
  *"pulls?head="*) cat "$work/open-pr" 2>/dev/null || true ;;
  *merge-upstream*) echo synced ;;
  *"git/ref/heads/master"*) echo base-sha ;;
  *"git/ref/heads/"*) exit 1 ;;
  "api -X POST repos/jamesconwaydev/winget-pkgs/git/refs"*) ;;
  *"contents/manifests/"*"?ref="*) exit 1 ;;
  "api -X PUT "*) echo pushed ;;
  *PULL_REQUEST_TEMPLATE*) echo TEMPLATE ;;
  "api -X POST repos/microsoft/winget-pkgs/pulls"*) echo opened ;;
  *) echo "unexpected gh \$*" >&2; exit 1 ;;
esac
EOF
# curl -fsSL --retry 3 -o FILE URL
cat >"$work/bin/curl" <<EOF
#!/usr/bin/env bash
url=\${!#}
cp "$work/assets/\${url##*/}" "\${@: -2:1}"
EOF
# Passes only for the release workflow's identity on main and dist's bundle.
cat >"$work/bin/cosign" <<EOF
#!/usr/bin/env bash
want="verify-blob --certificate-identity https://github.com/conn3xorg/conn3x/.github/workflows/release.yml@refs/heads/main --certificate-oidc-issuer https://token.actions.githubusercontent.com --bundle $work/dist/checksums.txt.sigstore.json $work/dist/checksums.txt"
[ "\$*" = "\$want" ] || { echo "cosign: wrong arguments: \$*" >&2; exit 1; }
[ ! -e "$work/cosign-fails" ]
EOF
chmod +x "$work/bin/"*
run() { PATH="$work/bin:$PATH" GITHUB_REPOSITORY=conn3xorg/conn3x RELEASE_TOKEN=r WINGET_TOKEN=w bash "$here/push-winget.sh" "$@" "$dist"; }
logged() { grep -qF -- "$1" "$work/log" || fail "gh was not asked for: $1"; }

# A published release: three commits on the branch, then the pull request.
setup
out=$(run "$v" 2>&1) || fail "a good release failed: $out"
logged "-X|POST|repos/jamesconwaydev/winget-pkgs/git/refs|-f|ref=refs/heads/Conn3x.Conn3x-$v|-f|sha=base-sha|"
for what in version installer locale; do
  logged "-f|branch=Conn3x.Conn3x-$v|-f|message=New version: Conn3x.Conn3x $v: add $what|"
done
for f in Conn3x.Conn3x.yaml Conn3x.Conn3x.installer.yaml Conn3x.Conn3x.locale.en-US.yaml; do
  logged "-X|PUT|repos/jamesconwaydev/winget-pkgs/contents/manifests/c/Conn3x/Conn3x/$v/$f|"
done
logged "-X|POST|repos/microsoft/winget-pkgs/pulls|-f|title=New version: Conn3x.Conn3x $v|-f|head=jamesconwaydev:Conn3x.Conn3x-$v|-f|base=master|-f|body=TEMPLATE"

# A dry run checks everything and writes nothing.
setup
out=$(DRY_RUN=1 run "$v" 2>&1) || fail "the dry run failed: $out"
echo "$out" | grep -qx "dry run: would open microsoft/winget-pkgs pull request from jamesconwaydev:Conn3x.Conn3x-$v into master: New version: Conn3x.Conn3x $v" \
  || fail "the dry run didn't name the pull request: $out"
if grep -q '^api|-X' "$work/log"; then fail "the dry run wrote: $(cat "$work/log")"; fi

# A pull request that's already open is left alone.
setup
echo https://github.com/microsoft/winget-pkgs/pull/1 >"$work/open-pr"
out=$(run "$v" 2>&1) || fail "an open pull request failed the run: $out"
if grep -q '^api|-X' "$work/log"; then fail "pushed though a pull request was open"; fi

# A prerelease goes nowhere, as with skip_upload: auto.
setup
out=$(run "$v-rc.1" 2>&1) || fail "a prerelease failed: $out"
[ ! -s "$work/log" ] || fail "a prerelease called gh: $(cat "$work/log")"

# Everything below must stop before anything is pushed.
refused() {
  if out=$(run "$v" 2>&1); then fail "$1 was accepted"; fi
  echo "$out" | grep -qF "$2" || fail "$1: no reason given: $out"
  if grep -q '^api|-X' "$work/log"; then fail "$1: pushed anyway"; fi
}
setup; echo true >"$work/draft"
refused "a draft" "still a draft"
setup; touch "$work/cosign-fails"
refused "an unsigned checksums.txt" ""
setup; sed -i.bak "s/InstallerSha256: $(sum amd64)/InstallerSha256: $(sum arm64)/" "$m/Conn3x.Conn3x.installer.yaml"
refused "a hash that isn't in checksums.txt" "signed checksums.txt says $(sum amd64)"
setup; sed -i.bak "s|$dl|https://example.com/v$v|" "$m/Conn3x.Conn3x.installer.yaml"
refused "a download from elsewhere" "is not a download from conn3xorg/conn3x v$v"
setup; echo tampered >"$work/assets/conn3x_${v}_windows_arm64.zip"
refused "a download that doesn't match" "not the signed"
echo "conn3x arm64" >"$work/assets/conn3x_${v}_windows_arm64.zip"
setup; sed -i.bak "s/PackageVersion: $v/PackageVersion: 9.9.9/" "$m/Conn3x.Conn3x.yaml"
refused "a manifest for another version" "is not the manifest for Conn3x.Conn3x $v"

# Installer entries the checks above can't see must be refused, not skipped.
add() { awk -v l="$1" '/^ManifestType:/ { print l } { print }' "$m/Conn3x.Conn3x.installer.yaml" >"$work/i" \
  && mv "$work/i" "$m/Conn3x.Conn3x.installer.yaml"; }
setup; add "  - {Architecture: x86, InstallerUrl: \"https://evil.example/x.zip\", InstallerSha256: $(sum amd64)}"
refused "a flow-style installer entry" "mentions InstallerUrl outside"
setup; add "  - {Architecture: x86}"
refused "a flow mapping in the Installers list" "flow mapping"
setup; add "  - &evil"
refused "an anchor" "anchor, alias or merge key"
setup; add "  - <<: {Architecture: x86}"
refused "a merge key" "anchor, alias or merge key"
setup; add "  - Architecture: x86"; add "    Note: \"'InstallerUrl': https://evil.example/x.zip\""
refused "an extra InstallerUrl in a string" "mentions InstallerUrl outside"

echo "PASS: push-winget_test.sh"
