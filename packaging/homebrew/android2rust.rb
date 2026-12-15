class Android2rust < Formula
  desc "Pure-Rust Iced GUI, ADB/Fastboot device orchestrator, offline APK/.ab/SQLite forensics workstation, and MCP server"
  homepage "https://guap.ca/android2rust/"
  version "0.1.0"
  license "Apache-2.0"

  # Platform Support: Linux (x86_64) via Homebrew; macOS is currently not supported for the time being.
  depends_on :linux

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/TitanHold/android2rust/releases/download/v0.1.0/android2rust-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "b4900cd77a296cfb86bfd29a0c577a59f63fb2adc82cdec8dcc9287d522359dd"
    end
  end

  def install
    bin.install "android2rust"
    bin.install "android2rust-iced"
    bin.install "android2rust-mcp"
    doc.install "README.md", "CHANGELOG.md"
    doc.install "SBOM-crates.txt" if File.exist?("SBOM-crates.txt")
    prefix.install "LICENSE", "NOTICE"
  end

  test do
    assert_match "android2rust", shell_output("#{bin}/android2rust --help")
    assert_match "INSTALL_FAILED_INSUFFICIENT_STORAGE", shell_output("#{bin}/android2rust decode INSTALL_FAILED_INSUFFICIENT_STORAGE")
    assert_match "android2rust-iced", shell_output("#{bin}/android2rust-iced --help")
  end
end
