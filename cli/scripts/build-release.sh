#!/usr/bin/env bash
# 构建发布产物（macOS 通用 / Linux / Windows），产物在 dist/，不入库。
# 依赖：Rust、lipo、zig + cargo-zigbuild（跨平台）。
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.local/bin:$PATH"
# 可复现构建：固定时间戳、关闭增量、锁定依赖版本（SOURCE_DATE_EPOCH 可由发布机覆盖）。
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}"
export CARGO_INCREMENTAL=0
export RUSTFLAGS="${RUSTFLAGS:-} -C debuginfo=0"
mkdir -p dist
shasum_b64() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi; }

# macOS 通用
cargo build --locked --release --target aarch64-apple-darwin
cargo build --locked --release --target x86_64-apple-darwin
lipo -create target/aarch64-apple-darwin/release/linkee-vault-cli target/x86_64-apple-darwin/release/linkee-vault-cli -output dist/lkv-darwin-universal
( cd dist && shasum -a 256 lkv-darwin-universal > lkv-darwin-universal.sha256 )

# Linux / Windows（zig 交叉；glibc 基线）
cargo zigbuild --locked --release --target x86_64-unknown-linux-gnu
cp target/x86_64-unknown-linux-gnu/release/linkee-vault-cli dist/lkv-linux-x86_64
shasum_b64 "dist/lkv-linux-x86_64" > "dist/lkv-linux-x86_64.sha256"
cargo zigbuild --locked --release --target x86_64-pc-windows-gnu
cp target/x86_64-pc-windows-gnu/release/linkee-vault-cli.exe dist/lkv-windows-x86_64.exe
shasum_b64 "dist/lkv-windows-x86_64.exe" > "dist/lkv-windows-x86_64.exe.sha256"
( cd dist && shasum -a 256 lkv-darwin-universal lkv-linux-x86_64 lkv-windows-x86_64.exe > SHA256SUMS )
ls -lh dist
echo "SHA256SUMS:"
cat dist/SHA256SUMS
