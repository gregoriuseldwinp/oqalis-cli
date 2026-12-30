#!/bin/sh
# Prints the Homebrew formula for a release:
#
#   packaging/homebrew/formula.sh <version> <SHA256SUMS file> > Formula/oqalis.rb
#
# The formula installs the prebuilt binaries from the GitHub release, so the
# release assets must be downloadable by whoever runs `brew install`.
set -eu

version=$1
sums=$2
base="https://github.com/gregoriuseldwinp/oqalis-cli/releases/download/v${version}"

sha() {
  awk -v f="oqalis-v${version}-$1.tar.gz" '$2 == f { print $1 }' "$sums" | grep -E '^[0-9a-f]{64}$'
}

# A failed substitution inside the here-document below would not stop the
# script, so every checksum is looked up first.
for target in aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu; do
  sha "$target" >/dev/null || {
    echo "formula.sh: no checksum for $target in $sums" >&2
    exit 1
  }
done

cat <<FORMULA
class Oqalis < Formula
  desc "End-to-end encrypted .env sync"
  homepage "https://oqalis.com"
  version "${version}"

  on_macos do
    on_arm do
      url "${base}/oqalis-v${version}-aarch64-apple-darwin.tar.gz"
      sha256 "$(sha aarch64-apple-darwin)"
    end
    on_intel do
      url "${base}/oqalis-v${version}-x86_64-apple-darwin.tar.gz"
      sha256 "$(sha x86_64-apple-darwin)"
    end
  end

  on_linux do
    depends_on "dbus"

    on_arm do
      url "${base}/oqalis-v${version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "$(sha aarch64-unknown-linux-gnu)"
    end
    on_intel do
      url "${base}/oqalis-v${version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "$(sha x86_64-unknown-linux-gnu)"
    end
  end

  def install
    bin.install "oqalis"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/oqalis --version")
  end
end
FORMULA
