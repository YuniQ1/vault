#!/usr/bin/env sh
# release.sh — buildx 构建 linux/amd64 镜像并推 ACR（照 auth-service 范式）。
# 用法：./scripts/release.sh <tag>
set -eu
TAG="${1:?用法: ./scripts/release.sh <tag>}"
IMAGE="crpi-nwgtrdwjc6euo9ue.cn-hangzhou.personal.cr.aliyuncs.com/linkee/vault-service:${TAG}"
cd "$(dirname "$0")/.."
docker buildx build --platform linux/amd64 --provenance=false --sbom=false -t "${IMAGE}" --push .
echo "已推送: ${IMAGE}"
