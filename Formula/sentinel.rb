# Homebrew formula for sentinel — seccomp notify enforcement daemon.
# SHA256 values are placeholders until the first GitHub Release is published.
# Update with values from the SHA256SUMS release asset.
class Sentinel < Formula
  desc "Lightweight seccomp notify enforcement daemon"
  homepage "https://github.com/Vegas97/seccomp-sentinel"
  version "0.1.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/Vegas97/seccomp-sentinel/releases/download/v#{version}/sentinel-x86_64-unknown-linux-musl"
      sha256 "PLACEHOLDER_UPDATE_AFTER_FIRST_RELEASE"
    end
    if Hardware::CPU.arm?
      url "https://github.com/Vegas97/seccomp-sentinel/releases/download/v#{version}/sentinel-aarch64-unknown-linux-musl"
      sha256 "PLACEHOLDER_UPDATE_AFTER_FIRST_RELEASE"
    end
  end

  def install
    binary_name = stable.url.split("/").last
    bin.install binary_name => "sentinel"
  end

  test do
    assert_match "sentinel", shell_output("#{bin}/sentinel --version")
  end
end
