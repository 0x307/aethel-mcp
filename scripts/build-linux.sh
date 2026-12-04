#!/usr/bin/env bash
# Build the Linux x64 (glibc) release binary on a Linux x64 machine.
# Run from anywhere: bash scripts/build-linux.sh
# Output: target/x86_64-unknown-linux-gnu/release/aethel-mcp, with SHA-256 printed.
# Then stage it: node scripts/npm-stage.mjs <binary> linux-x64
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "$(uname -s)" != "Linux" ] || [ "$(uname -m)" != "x86_64" ]; then
  echo "This script builds the linux-x64 binary and must run on Linux x86_64." >&2
  exit 1
fi

command -v cc >/dev/null 2>&1 || { echo "A C compiler and linker are needed (for example: sudo apt install build-essential)." >&2; exit 1; }

# Rust 1.95 or newer (aethel-sdk embeds a WebAssembly runtime).
if ! command -v rustup >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi
# shellcheck disable=SC1091
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
rustup toolchain install stable --profile minimal
rustup update stable

target=x86_64-unknown-linux-gnu
rustup target add "$target"
cargo build --release --locked --target "$target"

echo
bin="target/$target/release/aethel-mcp"
echo "$target  $bin"
sha256sum "$bin"
