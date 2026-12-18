#!/usr/bin/env sh
# Build the browser-side WASM decryption module from open-source Rust core.
set -eu
cd "$(dirname "$0")/.."
ROOT="$(cd .. && pwd)"
CARGO="${CARGO:-$HOME/.cargo/bin/cargo}"
"$CARGO" build --manifest-path "$ROOT/wasm/Cargo.toml" \
  --target wasm32-unknown-unknown --release
cp "$ROOT/target/wasm32-unknown-unknown/release/linkee_vault_wasm.wasm" \
  "static/lkv.wasm"
