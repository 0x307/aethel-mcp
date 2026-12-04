#!/usr/bin/env bash
# Build the macOS release binaries (arm64 and x64) on a fresh Mac.
# Run from anywhere: bash scripts/build-macos.sh
# Output: target/<triple>/release/aethel-mcp, with SHA-256 printed for each.
# Then stage them: node scripts/npm-stage.mjs <binary> darwin-arm64 (and darwin-x64).
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "$(uname -s)" != "Darwin" ]; then
  echo "This script builds macOS binaries and must run on a Mac." >&2
  exit 1
fi

# Xcode command line tools provide the linker and C compiler.
xcode-select -p >/dev/null 2>&1 || { echo "Install the Xcode command line tools first: xcode-select --install" >&2; exit 1; }

# Rust 1.95 or newer (aethel-sdk embeds a WebAssembly runtime).
if ! command -v rustup >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi
# shellcheck disable=SC1091
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
rustup toolchain install stable --profile minimal
rustup update stable

for target in aarch64-apple-darwin x86_64-apple-darwin; do
  rustup target add "$target"
  cargo build --release --locked --target "$target"
done

echo
for target in aarch64-apple-darwin x86_64-apple-darwin; do
  bin="target/$target/release/aethel-mcp"
  echo "$target  $bin"
  shasum -a 256 "$bin"
done
