#!/usr/bin/env bash
# Linux 冒烟：在 linux/amd64 容器里编译 CLI 并跑本地闭环（macOS 上也可执行）。
# 依赖：Docker；镜像 rust:1.99-slim（可换本地可用的 rust 镜像）。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"   # code/ 目录（含 support 与 base）
CLI="code/support/linkee-vault-cli"
CORE="code/base/linkee-vault-core"
IMAGE="${LKV_RUST_IMAGE:-docker.m.daocloud.io/library/rust:1.99-slim}"

docker run --rm --platform linux/amd64 \
  -v "$ROOT/$CLI:/work/$CLI" \
  -v "$ROOT/$CORE:/work/$CORE" \
  -v lkv-cargo-registry:/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/tmp/target \
  -w "/work/$CLI" \
  "$IMAGE" bash -c '
    set -euo pipefail
    mkdir -p /root/.cargo
    cat > /root/.cargo/config.toml <<CFG
[source.crates-io]
replace-with = "rsproxy"
[source.rsproxy]
registry = "sparse+https://rsproxy.cn/index/"
[net]
git-fetch-with-cli = true
CFG
    echo "== cargo build (linux/amd64)"
    cargo build --release
    echo "== version"
    /tmp/target/release/linkee-vault-cli --version
    echo "== local flow"
    export LKV_HOME=/tmp/lkv-linux LKV_MASTER_PASSWORD=linux-test
    rm -rf "$LKV_HOME"; mkdir -p "$LKV_HOME"
    /tmp/target/release/linkee-vault-cli init >/dev/null
    printf "linux-secret\n" | /tmp/target/release/linkee-vault-cli add linux-item --username linux --value-stdin >/dev/null
    /tmp/target/release/linkee-vault-cli ls
    /tmp/target/release/linkee-vault-cli exec linux-item -- sh -c "test -n \"\$LKV_PASSWORD\" && echo linux-exec-ok"
    if grep -R "linux-secret" "$LKV_HOME" >/dev/null 2>&1; then echo "LEAK: plaintext found"; exit 1; fi
    echo "== no plaintext in LKV_HOME"
    echo "LINUX_SMOKE_OK"
  '
