#!/usr/bin/env sh
# release.sh — buildx 构建 linux/amd64 镜像并推 ACR（nginx 静态页，无构建步骤）。
set -eu
TAG="${1:?用法: ./scripts/release.sh <tag>}"
IMAGE="crpi-nwgtrdwjc6euo9ue.cn-hangzhou.personal.cr.aliyuncs.com/linkee/vault-web:${TAG}"
cd "$(dirname "$0")/.."
./scripts/build-wasm.sh
docker buildx build --platform linux/amd64 --provenance=false --sbom=false -t "${IMAGE}" --push .
echo "已推送: ${IMAGE}"
