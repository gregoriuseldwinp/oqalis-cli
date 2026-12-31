class Oqalis < Formula
  desc "End-to-end encrypted .env sync"
  homepage "https://oqalis.com"
  version "0.1.2"

  on_macos do
    on_arm do
      url "https://github.com/gregoriuseldwinp/oqalis-cli/releases/download/v0.1.2/oqalis-v0.1.2-aarch64-apple-darwin.tar.gz"
      sha256 "3c1777c7d0a2f001c1fc6b6f51dec5a244c868bc316f0561e3bcc52de90d5d73"
    end
    on_intel do
      url "https://github.com/gregoriuseldwinp/oqalis-cli/releases/download/v0.1.2/oqalis-v0.1.2-x86_64-apple-darwin.tar.gz"
      sha256 "d7ab803b7158f42ea96b6bf2d5e525ce30e44bc5d791ef4bee2f59af37e5c650"
    end
  end

  on_linux do
    depends_on "dbus"

    on_arm do
      url "https://github.com/gregoriuseldwinp/oqalis-cli/releases/download/v0.1.2/oqalis-v0.1.2-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "1e94677ce7d812dcafb902d4adcfb2d2c3c2cd0ec6316e5ee1ee54a3926f8e43"
    end
    on_intel do
      url "https://github.com/gregoriuseldwinp/oqalis-cli/releases/download/v0.1.2/oqalis-v0.1.2-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "5640aeba19038904277f5feb00b8de4b6745fb12bf6c02fa4005aecff6e6df86"
    end
  end

  def install
    bin.install "oqalis"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/oqalis --version")
  end
end
