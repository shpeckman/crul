#!/bin/sh
# Downloads the prebuilt libcurl-impersonate release into ext/ and checks its SHA-256.
# Runs as the shard's postinstall step; safe to run again. $PACKAGER_PLATFORM selects the library
# of another architecture.
set -eu

# A new version needs new checksums in the table below.
VERSION="2.3.3"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$ROOT/ext"
STAMP="$DEST/VERSION"

fail() {
  echo "crul: $*" >&2
  exit 1
}

[ "$(uname -s)" = "Linux" ] || fail "unsupported OS $(uname -s); only Linux is supported"

machine="${PACKAGER_PLATFORM:-$(uname -m)}"
case "$machine" in
  x86_64 | amd64) arch="x86_64" ;;
  i386 | i686) arch="i386" ;;
  aarch64 | arm64) arch="aarch64" ;;
  armv6l | armv7l) arch="arm" ;;
  riscv64) arch="riscv64" ;;
  loongarch64) arch="loongarch64" ;;
  *) fail "unsupported architecture $machine" ;;
esac

if [ "$arch" = "arm" ]; then
  libc="gnueabihf"
elif ls /lib/ld-musl-* > /dev/null 2>&1; then
  libc="musl"
else
  libc="gnu"
fi

stamp="$VERSION $arch-$libc"
if [ -f "$STAMP" ] && [ "$(cat "$STAMP")" = "$stamp" ] && [ -e "$DEST/libcurl-impersonate.so" ]; then
  exit 0
fi

case "$arch-$libc" in
  x86_64-gnu) sha256="5148bed592cd55ac6850634054d3a13233d4697cd36bb3147d026885fbfa4552" ;;
  x86_64-musl) sha256="e18a6f634c5588ab75e4bfe9a971beae08b494283c62800d6b077a1f7c500b08" ;;
  i386-gnu) sha256="1e68857921da9ae021dc97265175871c4c5ac639a1dca6ff59a6ab59c228f777" ;;
  aarch64-gnu) sha256="c6b7a6c81f2c9968a84fff28bd8856d630a12b278884748d914627f03b78c8ef" ;;
  aarch64-musl) sha256="9ffc8d94f9eef1c483002b9b4d9a83dea0868a3525cb32d59694858ddab33337" ;;
  arm-gnueabihf) sha256="a6824ea66ea80ec4da3a551c85d65a63f4ab7a6370e8c72b1272fea07ed6222e" ;;
  riscv64-gnu) sha256="e0bba9dc754f027e88586a66b55abc3fb508d73d584b5936a3aa487bc741838e" ;;
  riscv64-musl) sha256="33fdbc1e0cab5405a4a37ad909ef6f2a59d5d93f3060c1dc96d96f8434d3900a" ;;
  loongarch64-gnu) sha256="e3ac123e8c13b8af4879b5d8a1638724b2c79a00d1ca42d44a1407b5cc11bd22" ;;
  *) fail "no prebuilt libcurl-impersonate for $arch-linux-$libc" ;;
esac

archive="libcurl-impersonate-v$VERSION.$arch-linux-$libc.tar.gz"
url="https://github.com/lexiforest/curl-impersonate/releases/download/v$VERSION/$archive"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "crul: downloading $archive"
if command -v curl > /dev/null 2>&1; then
  curl -fsSL -o "$tmp/$archive" "$url" || fail "download failed: $url"
elif command -v wget > /dev/null 2>&1; then
  wget -q -O "$tmp/$archive" "$url" || fail "download failed: $url"
else
  fail "curl or wget is required to download $url"
fi

if command -v sha256sum > /dev/null 2>&1; then
  actual="$(sha256sum < "$tmp/$archive")"
elif command -v shasum > /dev/null 2>&1; then
  actual="$(shasum -a 256 < "$tmp/$archive")"
else
  fail "sha256sum or shasum is required to verify $archive"
fi
actual="${actual%% *}"
[ "$actual" = "$sha256" ] || fail "checksum mismatch for $archive: expected $sha256, got $actual"

rm -rf "$DEST"
mkdir -p "$DEST"
tar -xzf "$tmp/$archive" -C "$DEST" || fail "cannot extract $archive"
[ -e "$DEST/libcurl-impersonate.so" ] || fail "$archive has no libcurl-impersonate.so"
echo "$stamp" > "$STAMP"
