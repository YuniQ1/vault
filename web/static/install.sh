#!/bin/sh
# Linkee Vault CLI 公开安装脚本（macOS / Linux）
# 用法：
#   curl -fsSL https://linkee.top/vault/install.sh | sh
#   LKV_SOURCE=github curl -fsSL https://linkee.top/vault/install.sh | sh
# 可选：
#   LKV_INSTALL_DIR=$HOME/bin  指定安装目录（默认 ~/.local/bin）
#   LKV_VERSION=0.4.1          指定版本（github 源默认 0.4.1；国内镜像默认 0.4.0）
#   LKV_SOURCE=github|cos      下载源（默认 github；国内直连慢可设 cos）
#   LKV_BASE_URL=...           仅测试/镜像：产物基础 URL
#   LKV_SHA256=...             仅测试：覆盖期望哈希
# 说明：不修改 ~/.linkee-vault，不需要 sudo；下载后强制校验 SHA-256。
set -eu

SOURCE="${LKV_SOURCE:-github}"
if [ -n "${LKV_VERSION:-}" ]; then
  VERSION="$LKV_VERSION"
elif [ "$SOURCE" = "cos" ]; then
  VERSION="0.4.0"
else
  VERSION="0.4.1"
fi

if [ -n "${LKV_BASE_URL:-}" ]; then
  BASE="$LKV_BASE_URL"
elif [ "$SOURCE" = "cos" ]; then
  BASE="https://grove-1256686935.cos.ap-shanghai.myqcloud.com/release/vault"
else
  BASE="https://github.com/YuniQ1/vault/releases/download"
fi

INSTALL_DIR="${LKV_INSTALL_DIR:-${HOME:-}/.local/bin}"
DARWIN_SHA_040="e53983bd3ab03cc78a8ed49002b7891931c3a7ce1562c4e8a16ab9cb32635e06"
LINUX_SHA_040="80ed901808a94bd9058df9e67b4d4f50e0b78cda68b9cbcd30f16e7bdf7ed176"
DRY_RUN=0

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --version=*) VERSION="${arg#*=}" ;;
    --source=*) SOURCE="${arg#*=}" ;;
    -h|--help)
      sed -n '2,12p' "$0" 2>/dev/null || true
      exit 0
      ;;
    *) echo "未知参数：${arg}（支持 --dry-run、--version=X、--source=github|cos）" >&2; exit 2 ;;
  esac
done

if [ -z "${HOME:-}" ] && [ "${INSTALL_DIR#/}" = "$INSTALL_DIR" ]; then
  echo "无法确定 HOME，请用 LKV_INSTALL_DIR 指定安装目录" >&2
  exit 4
fi

OS="$(uname -s 2>/dev/null || echo unknown)"
ARCH="$(uname -m 2>/dev/null || echo unknown)"
EXPECTED="${LKV_SHA256:-}"

case "$OS" in
  Darwin)
    case "$ARCH" in
      arm64|x86_64) ASSET="lkv-darwin-universal" ;;
      *) echo "不支持的 macOS 架构：${ARCH}（支持 arm64 / x86_64）" >&2; exit 2 ;;
    esac
    if [ -z "$EXPECTED" ] && [ "$VERSION" = "0.4.0" ]; then
      EXPECTED="$DARWIN_SHA_040"
    fi
    ;;
  Linux)
    case "$ARCH" in
      x86_64|amd64)
        ASSET="lkv-linux-x86_64"
        if [ -z "$EXPECTED" ] && [ "$VERSION" = "0.4.0" ]; then
          EXPECTED="$LINUX_SHA_040"
        fi
        ;;
      aarch64|arm64)
        ASSET="lkv-linux-aarch64"
        ;;
      *) echo "暂不支持此 Linux 架构：${ARCH}（支持 x86_64 / aarch64）" >&2; exit 2 ;;
    esac
    ;;
  *)
    echo "暂不支持的系统：${OS}（macOS/Linux 可用本脚本；Windows 请从 GitHub Releases 下载 lkv-windows-x86_64.exe）" >&2
    exit 2
    ;;
esac

URL="$BASE/v$VERSION/$ASSET"
SUMS_URL="$BASE/v$VERSION/SHA256SUMS"
BIN="$INSTALL_DIR/lkv"

echo "Linkee Vault CLI 安装"
echo "  版本：v$VERSION"
echo "  平台：$OS/${ARCH}（${ASSET}）"
echo "  安装到：$BIN"
echo "  下载：$URL"
if [ "$DRY_RUN" = "1" ]; then
  echo "（dry-run：未下载、未写入）"
  exit 0
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/lkv-install.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

echo "下载中…"
if ! curl -fsSL --retry 3 --connect-timeout 15 --max-time 120 "$URL" -o "$TMP/lkv"; then
  echo "下载失败：请检查网络/代理后重试（或设 LKV_SOURCE=cos 使用国内镜像）；此脚本不会改动已安装版本。" >&2
  exit 1
fi

if [ -z "$EXPECTED" ]; then
  if curl -fsSL --retry 3 --connect-timeout 15 --max-time 30 "$SUMS_URL" -o "$TMP/SHA256SUMS"; then
    EXPECTED="$(awk -v f="$ASSET" '$2 == f || $2 == ("*" f) {print $1; exit}' "$TMP/SHA256SUMS")"
  fi
fi

if [ -z "$EXPECTED" ]; then
  echo "未获取到 ${ASSET} 的期望 SHA-256（可确认版本号或设置 LKV_SHA256），已中止。" >&2
  exit 3
fi

if command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "$TMP/lkv" | awk '{print $1}')"
elif command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "$TMP/lkv" | awk '{print $1}')"
else
  echo "找不到 shasum/sha256sum，无法校验文件，已中止。" >&2
  exit 3
fi

if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "校验失败：下载文件与发布哈希不一致，已中止（未写入）。" >&2
  echo "期望：$EXPECTED" >&2
  echo "实际：$ACTUAL" >&2
  exit 3
fi

if [ -f "$BIN" ]; then
  BACKUP="$BIN.bak-$(date +%Y%m%d-%H%M%S)"
  cp "$BIN" "$BACKUP"
  rm "$BIN"
  echo "已备份旧版本：$BACKUP"
fi

mkdir -p "$INSTALL_DIR" || {
  echo "安装目录不可写：$INSTALL_DIR" >&2
  echo "可改用：LKV_INSTALL_DIR=\$HOME/bin curl -fsSL https://linkee.top/vault/install.sh | sh" >&2
  exit 4
}
if command -v install >/dev/null 2>&1; then
  install -m 0755 "$TMP/lkv" "$BIN"
else
  cp "$TMP/lkv" "$BIN"
  chmod 0755 "$BIN"
fi

echo
echo "已安装：$BIN"
if "$BIN" --version >/dev/null 2>&1; then
  echo "版本检查：$("$BIN" --version 2>/dev/null | head -1)"
else
  echo "警告：已写入，但执行 --version 失败；请把错误反馈给开发者。" >&2
fi

case ":${PATH:-}:" in
  *":$INSTALL_DIR:"*) ;;
  *) echo "提示：$INSTALL_DIR 不在 PATH 中，可执行：export PATH=\"$INSTALL_DIR:\$PATH\"" ;;
esac

echo
echo "下一步（1 分钟上手）："
echo "  lkv init                                # 1 步向导：离线初始化 + 存钥匙串 + 接入 AI"
echo "  lkv import-env .env --as my-app         # 一键把项目 .env 导入加密库（不回显密码）"
echo "  lkv exec my-app -- your-command         # 仅注入子进程执行命令"
echo "  lkv login                               # （可选）微信扫码开启多设备加密云同步"
echo
echo "开源仓与多平台安装包：https://github.com/YuniQ1/vault"
echo "说明：安装/升级不会改动 ~/.linkee-vault 数据；macOS 如遇首次安全提示可在系统设置中放行。"
