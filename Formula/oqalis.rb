class Oqalis < Formula
  desc "End-to-end encrypted .env sync"
  homepage "https://oqalis.com"
  version "0.1.1"

  on_macos do
    on_arm do
      url "https://github.com/gregoriuseldwinp/oqalis-cli/releases/download/v0.1.1/oqalis-v0.1.1-aarch64-apple-darwin.tar.gz"
      sha256 "b7c091d26a2e847fff9d6a237667d2efd73ea20ef5523bd023b2dd407f7c888e"
    end
    on_intel do
      url "https://github.com/gregoriuseldwinp/oqalis-cli/releases/download/v0.1.1/oqalis-v0.1.1-x86_64-apple-darwin.tar.gz"
      sha256 "8609a6cc35b1c04b0b6d1975584ff9a8bf6cdd5576f4c955e1f5170e77b7116b"
    end
  end

  on_linux do
    depends_on "dbus"

    on_arm do
      url "https://github.com/gregoriuseldwinp/oqalis-cli/releases/download/v0.1.1/oqalis-v0.1.1-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "8521437effb0465734d0acc7121deb7629ea6d59ecb1dddd421744498c0d39c3"
    end
    on_intel do
      url "https://github.com/gregoriuseldwinp/oqalis-cli/releases/download/v0.1.1/oqalis-v0.1.1-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "c6045d2a6cc593801ffcc03bff8635f83ab92c0e639e414c791592ad3d0b1961"
    end
  end

  def install
    bin.install "oqalis"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/oqalis --version")
  end
end
