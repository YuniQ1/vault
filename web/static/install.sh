#!/bin/sh
# Linkee Vault CLI 公开安装脚本（阶段 1：macOS / Linux）
# 用法：
#   curl -fsSL https://linkee.top/vault/install.sh | sh
# 可选：
#   LKV_INSTALL_DIR=$HOME/bin  指定安装目录（默认 ~/.local/bin）
#   LKV_VERSION=0.4.0          指定版本（当前公开版）
#   LKV_BASE_URL=...           仅测试/镜像：产物基础 URL
#   LKV_SHA256=...             仅测试：覆盖期望哈希
# 说明：不修改 ~/.linkee-vault，不需要 sudo；下载后校验 SHA-256。
set -eu

VERSION="${LKV_VERSION:-0.4.0}"
BASE="${LKV_BASE_URL:-https://grove-1256686935.cos.ap-shanghai.myqcloud.com/release/vault}"
INSTALL_DIR="${LKV_INSTALL_DIR:-${HOME:-}/.local/bin}"
DARWIN_SHA="e53983bd3ab03cc78a8ed49002b7891931c3a7ce1562c4e8a16ab9cb32635e06"
LINUX_SHA="80ed901808a94bd9058df9e67b4d4f50e0b78cda68b9cbcd30f16e7bdf7ed176"
DRY_RUN=0

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --version=*) VERSION="${arg#*=}" ;;
    -h|--help)
      sed -n '2,12p' "$0" 2>/dev/null || true
      exit 0
      ;;
    *) echo "未知参数：${arg}（支持 --dry-run、--version=X）" >&2; exit 2 ;;
  esac
done

if [ -z "${HOME:-}" ] && [ "${INSTALL_DIR#/}" = "$INSTALL_DIR" ]; then
  echo "无法确定 HOME，请用 LKV_INSTALL_DIR 指定安装目录" >&2
  exit 4
fi

OS="$(uname -s 2>/dev/null || echo unknown)"
ARCH="$(uname -m 2>/dev/null || echo unknown)"

case "$OS" in
  Darwin)
    case "$ARCH" in
      arm64|x86_64) ASSET="lkv-darwin-universal" ;;
      *) echo "不支持的 macOS 架构：${ARCH}（支持 arm64 / x86_64）" >&2; exit 2 ;;
    esac
    EXPECTED="${LKV_SHA256:-$DARWIN_SHA}"
    ;;
  Linux)
    case "$ARCH" in
      x86_64) ASSET="lkv-linux-x86_64" ;;
      *) echo "暂不支持此 Linux 架构：${ARCH}（当前公开版仅 x86_64）" >&2; exit 2 ;;
    esac
    EXPECTED="${LKV_SHA256:-$LINUX_SHA}"
    ;;
  *)
    echo "暂不支持的系统：${OS}（当前公开版仅 macOS；Linux 产物待发布）" >&2
    exit 2
    ;;
esac

# 版本锁（仅限已发布版本）
CASE_VERSION=$(echo "$VERSION" | tr -d '\n')
if [ "$CASE_VERSION" != "0.4.0" ] && [ "$CASE_VERSION" != "0.3.0" ] && [ "$CASE_VERSION" != "0.2.7" ] && [ "$CASE_VERSION" != "0.2.6" ]; then
  echo "当前公开版为 0.4.0；你指定的是 ${VERSION}。" >&2
  echo "后续版本会通过版本清单发布；现在请用：LKV_VERSION=0.4.0" >&2
  exit 2
fi

URL="$BASE/v$VERSION/$ASSET"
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
  echo "下载失败：请检查网络/代理后重试；此脚本不会改动已安装版本。" >&2
  exit 1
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
echo "下一步："
echo "  lkv init        # 首次创建本地保险库，抄下恢复码"
echo "  lkv login       # 微信扫码登录并绑定云端"
echo "  lkv setup --agent pi --write  # 接入 AI（MCP）"
echo "  lkv --help      # 查看全部命令"
echo
echo "说明：这是内测公开版，暂未做 macOS 公证；如系统拦截请反馈。安装/升级不会改动 ~/.linkee-vault 数据。"
