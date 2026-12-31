#!/bin/sh
# Installs the prebuilt `oqalis` binary for this machine from a GitHub release.
#
#   curl -fsSL https://raw.githubusercontent.com/gregoriuseldwinp/oqalis-cli/production/packaging/install.sh | sh
#
# Environment:
#   OQALIS_VERSION      version to install, e.g. 0.1.2 (default: the latest release)
#   OQALIS_INSTALL_DIR  where the binary goes (default: $HOME/.local/bin)
#
# The archive is checked against the release's SHA256SUMS. Both come from the
# same place, so this catches a damaged download, not a compromised release.
set -eu

repo="gregoriuseldwinp/oqalis-cli"
dir="${OQALIS_INSTALL_DIR:-$HOME/.local/bin}"

fail() {
  echo "oqalis install: $*" >&2
  exit 1
}

command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v tar >/dev/null 2>&1 || fail "tar is required"

case "$(uname -s)" in
  Darwin) os="apple-darwin" ;;
  Linux) os="unknown-linux-gnu" ;;
  *) fail "no prebuilt binary for $(uname -s); on Windows use \`npm install -g oqalis\` or the .tar.gz from the releases page" ;;
esac
case "$(uname -m)" in
  arm64 | aarch64) arch="aarch64" ;;
  x86_64 | amd64) arch="x86_64" ;;
  *) fail "no prebuilt binary for $(uname -m)" ;;
esac
if [ "$os" = "unknown-linux-gnu" ] && ! (ldd --version 2>&1 | grep -qi -e glibc -e "gnu libc"); then
  fail "the Linux binary needs glibc (2.34 or newer); this system uses another C library"
fi

version="${OQALIS_VERSION:-}"
if [ -z "$version" ]; then
  # The "latest" page redirects to the newest release's tag.
  latest=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$repo/releases/latest") ||
    fail "cannot reach GitHub"
  version="${latest##*/v}"
fi
case "$version" in
  "" | *[!0-9A-Za-z.-]*) fail "cannot tell which version to install (got '$version')" ;;
esac

archive="oqalis-v$version-$arch-$os.tar.gz"
base="https://github.com/$repo/releases/download/v$version"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "Downloading oqalis $version ($arch-$os)..."
curl -fsSL -o "$tmp/$archive" "$base/$archive" || fail "cannot download $base/$archive"
curl -fsSL -o "$tmp/SHA256SUMS" "$base/SHA256SUMS" || fail "cannot download the checksums"

expected=$(awk -v f="$archive" '$2 == f { print $1 }' "$tmp/SHA256SUMS")
[ -n "$expected" ] || fail "the release lists no checksum for $archive"
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$tmp/$archive" | awk '{ print $1 }')
elif command -v shasum >/dev/null 2>&1; then
  actual=$(shasum -a 256 "$tmp/$archive" | awk '{ print $1 }')
else
  fail "sha256sum or shasum is required to check the download"
fi
[ "$expected" = "$actual" ] || fail "checksum mismatch for $archive; nothing was installed"

tar -xzf "$tmp/$archive" -C "$tmp" oqalis
mkdir -p "$dir"
# Moved into place in one step, so a running oqalis is never half replaced.
chmod 755 "$tmp/oqalis"
mv -f "$tmp/oqalis" "$dir/oqalis"

echo "Installed $("$dir/oqalis" --version) to $dir/oqalis"
case ":$PATH:" in
  *":$dir:"*) ;;
  *) echo "Add $dir to your PATH to run it as \`oqalis\`." ;;
esac
if [ "$os" = "unknown-linux-gnu" ]; then
  echo "On Linux the keychain needs libdbus-1 and a Secret Service (GNOME Keyring, KWallet)."
fi
