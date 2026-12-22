# Homebrew formula template for argstop.
# Replace each `REPLACE_WITH_SHA256_*` placeholder from `SHA256SUMS.txt`
# when publishing a tagged GitHub Release.
class Argstop < Formula
  desc "Typed CLI contracts, PATH shims, and Ed25519 approval broker for AI agents"
  homepage "https://jpoehnelt.github.io/argstop/"
  version "0.2.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/jpoehnelt/argstop/releases/download/v#{version}/argstop-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_AARCH64_APPLE_DARWIN"
    else
      url "https://github.com/jpoehnelt/argstop/releases/download/v#{version}/argstop-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_X86_64_APPLE_DARWIN"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/jpoehnelt/argstop/releases/download/v#{version}/argstop-v#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "REPLACE_WITH_SHA256_AARCH64_UNKNOWN_LINUX_MUSL"
    else
      url "https://github.com/jpoehnelt/argstop/releases/download/v#{version}/argstop-v#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "REPLACE_WITH_SHA256_X86_64_UNKNOWN_LINUX_MUSL"
    end
  end

  def install
    bin.install "bin/argstop", "bin/argstop-shim"
    pkgshare.install "recipes", "schemas"
    pkgshare.install "claws" if Dir.exist?("claws")
  end

  test do
    assert_match "argstop #{version}", shell_output("#{bin}/argstop --version")
    assert_match '"status": "ok"', shell_output("#{bin}/argstop-shim canary")
  end
end
