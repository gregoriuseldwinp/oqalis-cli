class Oqalis < Formula
  desc "End-to-end encrypted .env sync"
  homepage "https://oqalis.com"
  version "0.2.0"

  on_macos do
    on_arm do
      url "https://github.com/gregoriuseldwinp/oqalis-cli/releases/download/v0.2.0/oqalis-v0.2.0-aarch64-apple-darwin.tar.gz"
      sha256 "b363106c40b3555d5a02f34e923d43ede310cdb543e8f940f794c3f812cdf78b"
    end
    on_intel do
      url "https://github.com/gregoriuseldwinp/oqalis-cli/releases/download/v0.2.0/oqalis-v0.2.0-x86_64-apple-darwin.tar.gz"
      sha256 "9d74adb6e598e233f095293808fafd7fe5d0b18f4216062d4fdb8bbe02b58092"
    end
  end

  on_linux do
    depends_on "dbus"

    on_arm do
      url "https://github.com/gregoriuseldwinp/oqalis-cli/releases/download/v0.2.0/oqalis-v0.2.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "39a9f6416bc48c95d49c8614c67b13fff995ffa38fab160fa0cc6c7e83df2ff7"
    end
    on_intel do
      url "https://github.com/gregoriuseldwinp/oqalis-cli/releases/download/v0.2.0/oqalis-v0.2.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "e0f44968f1677559a6df03cf81f03f5c15ee6b778c4a5877e62bdb6cd43c4a90"
    end
  end

  def install
    bin.install "oqalis"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/oqalis --version")
  end
end
