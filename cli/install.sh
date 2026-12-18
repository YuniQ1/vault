#!/usr/bin/env bash
# Linkee Vault 一键安装（macOS 通用二进制；Linux/Windows 待发布）
# 用法：curl -fsSL <install.sh URL> | bash
set -euo pipefail

REPO="activeclub/linkee-vault-cli"
VERSION="${LKV_VERSION:-v0.2.1}"
INSTALL_DIR="${LKV_INSTALL_DIR:-$HOME/.local/bin}"
OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Darwin)
    case "$ARCH" in
      arm64|x86_64) ASSET="lkv-darwin-universal" ;;
      *) echo "不支持的 macOS 架构：$ARCH" >&2; exit 1 ;;
    esac
    ;;
  Linux)
    case "$ARCH" in
      x86_64|aarch64) ASSET="lkv-linux-$ARCH" ;;
      *) echo "不支持的 Linux 架构：$ARCH" >&2; exit 1 ;;
    esac
    ;;
  MINGW*|MSYS*|CYGWIN*)
    ASSET="lkv-windows-x86_64.exe"
    ;;
  *) echo "暂不支持的系统：$OS（支持 macOS/Linux；Windows 可走 Git Bash）" >&2; exit 1 ;;
esac

BASE="https://gitee.com/${REPO}/releases/download/${VERSION}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

AUTH=()
if [ -n "${GITEE_TOKEN:-}" ]; then
  AUTH=(-H "Authorization: token ${GITEE_TOKEN}")
fi

echo "下载 Linkee Vault CLI ${VERSION}（${ASSET}）…"
curl -fsSL --retry 3 "${AUTH[@]}" "${BASE}/${ASSET}" -o "${TMP}/lkv"
curl -fsSL --retry 3 "${AUTH[@]}" "${BASE}/${ASSET}.sha256" -o "${TMP}/lkv.sha256"

echo "校验完整性…"
( cd "$TMP" && mv lkv "$ASSET" && \
  if command -v sha256sum >/dev/null 2>&1; then sha256sum -c lkv.sha256; else shasum -a 256 -c lkv.sha256; fi )

mkdir -p "$INSTALL_DIR"
if [ "${ASSET##*.}" = "exe" ]; then
  install -m 0755 "${TMP}/${ASSET}" "${INSTALL_DIR}/lkv.exe"
  BIN_NAME="lkv.exe"
else
  install -m 0755 "${TMP}/${ASSET}" "${INSTALL_DIR}/lkv"
  BIN_NAME="lkv"
fi
echo "已安装：${INSTALL_DIR}/${BIN_NAME}"
echo
echo "下一步："
echo "  1) 确保 ${INSTALL_DIR} 在 PATH 中"
echo "  2) lkv init                # 首次创建本地保险库"
echo "  3) lkv login               # 微信扫码登录并绑定云端"
echo "  4) lkv keychain-set        # 主密码存入钥匙串（后台 daemon 自动解锁）"
echo "  5) lkv install             # macOS 开机自启"
