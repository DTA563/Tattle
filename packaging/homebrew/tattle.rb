class Tattle < Formula
  desc "Lightweight CLI that traces package installs and scripts for suspicious behavior"
  homepage "https://github.com/DTA563/Tattle"
  version "0.4.0"
  license "MIT"

  url "https://github.com/DTA563/Tattle/releases/download/v0.4.0/tattle-v0.4.0-aarch64-apple-darwin.tar.gz"
  sha256 "5de22f66d2a569a481322473e8d45cd3eb9d405c78f663e3050d42c6e9e06f0d"

  def install
    libexec.install "tattle", "libtattle_macos_preload.dylib"
    bin.install_symlink libexec/"tattle"
  end

  test do
    assert_match "tattle #{version}", shell_output("#{bin}/tattle --version")
  end
end
