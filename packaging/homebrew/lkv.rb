# Template Homebrew formula for Linkee Vault CLI (`lkv`).
# Live tap repository: https://github.com/YuniQ1/homebrew-tap
# Install via: brew install yuniq1/tap/lkv
class Lkv < Formula
  desc "Zero-knowledge secret vault CLI & MCP server for AI coding agents"
  homepage "https://github.com/YuniQ1/vault"
  version "0.4.1"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    url "https://github.com/YuniQ1/vault/releases/download/v#{version}/lkv-darwin-universal"
    sha256 "REPLACE_WITH_DARWIN_SHA256"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/YuniQ1/vault/releases/download/v#{version}/lkv-linux-aarch64"
      sha256 "REPLACE_WITH_LINUX_ARM64_SHA256"
    else
      url "https://github.com/YuniQ1/vault/releases/download/v#{version}/lkv-linux-x86_64"
      sha256 "REPLACE_WITH_LINUX_X86_64_SHA256"
    end
  end

  def install
    binary = Dir["lkv-*"].first || "lkv"
    bin.install binary => "lkv"
  end

  test do
    assert_match "lkv", shell_output("#{bin}/lkv --version")
  end
end
