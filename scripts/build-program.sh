#!/bin/sh
# Builds bin/crul for packages. OpenSSL, the garbage collector, PCRE2 and zlib are linked
# statically, so the program runs on systems without those libraries. Their sources are
# downloaded with pinned SHA-256s and built once into static/.
#
# Run scripts/install.sh first; libcurl-impersonate stays a shared library.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PREFIX="$ROOT/static"
STAMP="$PREFIX/STAMP"

# NAME SHA-256 URL
SOURCES="
openssl 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz
gc 42e5194ad06ab6ffb806c83eb99c03462b495d979cda782f3c72c08af833cd4e https://github.com/ivmai/bdwgc/releases/download/v8.2.12/gc-8.2.12.tar.gz
pcre2 6b82c13aec938cc8187e31d067277160ebd2262524c3ecd2dbf392511d623e4d https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.50/pcre2-10.50.tar.gz
zlib 02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584 https://github.com/madler/zlib/releases/download/v1.4/zlib-1.4.tar.gz
"

# Shared libraries the finished program may need.
ALLOWED="libcurl-impersonate.so.4 libc.so.6 libm.so.6 libgcc_s.so.1 libpthread.so.0 libdl.so.2 ld-linux-x86-64.so.2"

# The newest glibc the finished program may require.
GLIBC="2.34"

fail() {
  echo "crul: $*" >&2
  exit 1
}

# Configures, builds and installs the library $1 from the current directory.
compile() {
  jobs="$(nproc)"
  export CFLAGS="-O2 -fPIC -ffile-prefix-map=$PWD=."
  case "$1" in
    openssl)
      # The program must not depend on the OpenSSL modules or configuration of the system.
      ./Configure --prefix="$PREFIX" --libdir=lib --openssldir=/etc/ssl \
        no-shared no-module no-tests no-apps no-docs no-autoload-config enable-ktls
      make -j"$jobs" build_libs
      make install_dev
      ;;
    gc)
      ./configure --prefix="$PREFIX" --libdir="$PREFIX/lib" --disable-shared --enable-static \
        --disable-docs --enable-large-config --with-libatomic-ops=none
      make -j"$jobs"
      make install
      ;;
    pcre2)
      ./configure --prefix="$PREFIX" --libdir="$PREFIX/lib" --disable-shared --enable-static --enable-jit
      make -j"$jobs"
      make install
      ;;
    zlib)
      ./configure --prefix="$PREFIX" --libdir="$PREFIX/lib" --static
      make -j"$jobs" libz.a
      make install
      ;;
  esac
}

# Downloads, checks and builds the library $1 with the SHA-256 $2 from $3.
build_library() {
  archive="$tmp/$1.tar.gz"
  curl -fsSL -o "$archive" "$3" || fail "download failed: $3"
  actual="$(sha256sum < "$archive")"
  [ "${actual%% *}" = "$2" ] || fail "checksum mismatch for $3: expected $2, got ${actual%% *}"
  mkdir "$tmp/$1"
  tar -xzf "$archive" -C "$tmp/$1" --strip-components=1
  if ! (cd "$tmp/$1" && compile "$1") > "$tmp/$1.log" 2>&1; then
    tail -n 40 "$tmp/$1.log" >&2
    fail "cannot build $1"
  fi
  license "$1" > "$PREFIX/licenses/LICENSE_$(echo "$1" | tr '[:lower:]' '[:upper:]')"
}

# Prints the license of the library $1.
license() {
  case "$1" in
    openssl) cat "$tmp/openssl/LICENSE.txt" ;;
    gc) sed -n '/^## Copyright/,$p' "$tmp/gc/README.md" | grep . ;;
    pcre2) cat "$tmp/pcre2/LICENCE.md" ;;
    zlib) cat "$tmp/zlib/LICENSE" ;;
  esac
}

build_libraries() {
  for tool in curl sha256sum tar make perl cc objcopy; do
    command -v "$tool" > /dev/null 2>&1 || fail "required tool not found: $tool"
  done
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM
  rm -rf "$PREFIX"
  mkdir -p "$PREFIX/licenses"
  echo "crul: building static libraries"
  builds=""
  while read -r name sha256 url; do
    [ -n "$name" ] || continue
    build_library "$name" "$sha256" "$url" &
    builds="$builds $!"
  done <<LIST
$SOURCES
LIST
  failed=""
  for build in $builds; do
    wait "$build" || failed=1
  done
  [ -z "$failed" ] || exit 1
  # Headers of glibc 2.38 and newer redirect these functions to variants that also read binary
  # literals. The classic ones keep the program running on older systems.
  for archive in "$PREFIX"/lib/*.a; do
    objcopy --redefine-sym __isoc23_sscanf=sscanf \
      --redefine-sym __isoc23_strtol=strtol --redefine-sym __isoc23_strtoul=strtoul \
      --redefine-sym __isoc23_strtoll=strtoll --redefine-sym __isoc23_strtoull=strtoull "$archive"
  done
  echo "$stamp" > "$STAMP"
}

[ "$(uname -sm)" = "Linux x86_64" ] || fail "packages are built on x86_64 Linux only"

# The archives depend on this script and, through their pkg-config files, on the location.
stamp="$(cat "$0" | sha256sum | cut -d ' ' -f 1) $PREFIX"
[ -f "$STAMP" ] && [ "$(cat "$STAMP")" = "$stamp" ] || build_libraries

cd "$ROOT"
# static/lib holds only archives and comes first, so the linker prefers them.
export CRYSTAL_LIBRARY_PATH="$PREFIX/lib:$(env -u CRYSTAL_LIBRARY_PATH crystal env CRYSTAL_LIBRARY_PATH)"
export PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig"
export CRUL_RPATH='$ORIGIN/../lib/crul:$ORIGIN/../ext'
# Hidden symbols keep libcurl-impersonate on its own zlib instead of the program's.
shards build crul --release --no-debug --link-flags=-Wl,--exclude-libs,ALL

for library in $(readelf -d bin/crul | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
  case " $ALLOWED " in
    *" $library "*) ;;
    *) fail "bin/crul needs the shared library $library" ;;
  esac
done

newest="$(objdump -T bin/crul | sed -n 's/.*(GLIBC_\([0-9.]*\)).*/\1/p' | sort -V | tail -n 1)"
[ "$(printf '%s\n' "$GLIBC" "$newest" | sort -V | tail -n 1)" = "$GLIBC" ] ||
  fail "bin/crul needs glibc $newest; the limit is $GLIBC"
