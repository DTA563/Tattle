class Tattle < Formula
  desc "Lightweight CLI that traces package installs and scripts for suspicious behavior"
  homepage "https://github.com/DTA563/Tattle"
  version "0.4.0"
  license "MIT"

  url "https://github.com/DTA563/Tattle/releases/download/v0.4.0/tattle-v0.4.0-aarch64-apple-darwin.tar.gz"
  # Replace with the matching sha256 from SHA256SUMS.txt after release publication.
  sha256 "REPLACE_WITH_SHA256_FROM_RELEASE"

  def install
    libexec.install "tattle", "libtattle_macos_preload.dylib"
    bin.install_symlink libexec/"tattle"
  end

  test do
    assert_match "tattle #{version}", shell_output("#{bin}/tattle --version")
  end
end
