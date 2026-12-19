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
    sha256 "40b363ff50caa806b83649c28a9072234fd23ab262f458250064f07fb5dc2bbb"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/YuniQ1/vault/releases/download/v#{version}/lkv-linux-aarch64"
      sha256 "3a9b2ed89c90cbeac9f5911caca434186eb16d00916a2f4102ac4061d43180ae"
    else
      url "https://github.com/YuniQ1/vault/releases/download/v#{version}/lkv-linux-x86_64"
      sha256 "6a72eb656025fd11ec0d20fdebdd053bcb9f8e1d767d77ce733e3360cb421eb9"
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
