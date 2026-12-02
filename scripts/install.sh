#!/bin/sh
# Downloads the prebuilt libcurl-impersonate release into ext/.
# Runs as the shard's postinstall step; safe to run again.
set -eu

VERSION="2.3.3"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$ROOT/ext"
STAMP="$DEST/VERSION"

if [ -f "$STAMP" ] && [ "$(cat "$STAMP")" = "$VERSION" ] && [ -e "$DEST/libcurl-impersonate.so" ]; then
  exit 0
fi

fail() {
  echo "curl_impersonate: $*" >&2
  exit 1
}

[ "$(uname -s)" = "Linux" ] || fail "unsupported OS $(uname -s); only Linux is supported"

case "$(uname -m)" in
  x86_64 | amd64) arch="x86_64" ;;
  i386 | i686) arch="i386" ;;
  aarch64 | arm64) arch="aarch64" ;;
  armv6l | armv7l) arch="arm" ;;
  riscv64) arch="riscv64" ;;
  loongarch64) arch="loongarch64" ;;
  *) fail "unsupported architecture $(uname -m)" ;;
esac

if [ "$arch" = "arm" ]; then
  libc="gnueabihf"
elif ls /lib/ld-musl-* > /dev/null 2>&1; then
  libc="musl"
else
  libc="gnu"
fi

case "$arch-$libc" in
  x86_64-gnu | x86_64-musl | i386-gnu | aarch64-gnu | aarch64-musl | arm-gnueabihf | riscv64-gnu | riscv64-musl | loongarch64-gnu) ;;
  *) fail "no prebuilt libcurl-impersonate for $arch-linux-$libc" ;;
esac

archive="libcurl-impersonate-v$VERSION.$arch-linux-$libc.tar.gz"
url="https://github.com/lexiforest/curl-impersonate/releases/download/v$VERSION/$archive"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "curl_impersonate: downloading $archive"
if command -v curl > /dev/null 2>&1; then
  curl -fsSL -o "$tmp/$archive" "$url" || fail "download failed: $url"
elif command -v wget > /dev/null 2>&1; then
  wget -q -O "$tmp/$archive" "$url" || fail "download failed: $url"
else
  fail "curl or wget is required to download $url"
fi

rm -rf "$DEST"
mkdir -p "$DEST"
tar -xzf "$tmp/$archive" -C "$DEST" || fail "cannot extract $archive"
[ -e "$DEST/libcurl-impersonate.so" ] || fail "$archive has no libcurl-impersonate.so"
echo "$VERSION" > "$STAMP"
