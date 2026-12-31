class Oqalis < Formula
  desc "End-to-end encrypted .env sync"
  homepage "https://oqalis.com"
  version "0.2.1"

  on_macos do
    on_arm do
      url "https://github.com/gregoriuseldwinp/oqalis-cli/releases/download/v0.2.1/oqalis-v0.2.1-aarch64-apple-darwin.tar.gz"
      sha256 "1a813f8a130a109ea9d52a67494fc2ddd44ab46d97e8c4f5a177889e98071adb"
    end
    on_intel do
      url "https://github.com/gregoriuseldwinp/oqalis-cli/releases/download/v0.2.1/oqalis-v0.2.1-x86_64-apple-darwin.tar.gz"
      sha256 "de0966f2fcb0d9cab8c1af0f2c6ad8bf571bf6822c633d697a4964e7c38de084"
    end
  end

  on_linux do
    depends_on "dbus"

    on_arm do
      url "https://github.com/gregoriuseldwinp/oqalis-cli/releases/download/v0.2.1/oqalis-v0.2.1-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "463f5d8cebb21b8938950bd3aff9d64703b62024ccd17cc2778aa039bcf4f1ca"
    end
    on_intel do
      url "https://github.com/gregoriuseldwinp/oqalis-cli/releases/download/v0.2.1/oqalis-v0.2.1-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "4de65c8427825de943f1d364d9917052c344ea1781ee85a0477a482c67d79981"
    end
  end

  def install
    bin.install "oqalis"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/oqalis --version")
  end
end
