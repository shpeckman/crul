#!/bin/sh
# Builds bin/crul for packages: for the platform $PACKAGER_PLATFORM (default: this machine), against
# an old glibc, with every library except libcurl-impersonate linked statically.
# Run scripts/install.sh for the same platform first. scripts/sources.txt pins all downloads.
set -eu

cd "$(dirname "$0")/.."
ROOT="$PWD"
ARCH="${PACKAGER_PLATFORM:-$(uname -m)}"
# The newest glibc the program may require; libcurl-impersonate needs the same one.
GLIBC="2.17"
SOURCES="$ROOT/scripts/sources.txt"
STATIC="$ROOT/static"
PREFIX="$STATIC/$ARCH"
ZIG="$STATIC/zig/zig"
WRAPPERS="$PREFIX/wrappers"

fail() {
  echo "crul: $*" >&2
  exit 1
}

[ "$(uname -sm)" = "Linux x86_64" ] || fail "packages are built on x86_64 Linux only"
case "$ARCH" in
  x86_64) loader="ld-linux-x86-64.so.2" ;;
  aarch64) loader="ld-linux-aarch64.so.1" ;;
  *) fail "unsupported platform $ARCH" ;;
esac
ALLOWED="libcurl-impersonate.so.4 libc.so.6 libm.so.6 libpthread.so.0 libdl.so.2 librt.so.1 $loader"

for tool in crystal curl sha256sum tar xz make perl pkg-config readelf; do
  command -v "$tool" > /dev/null || fail "$tool is required"
done

# Prints the checksum and URL of the source $1.
source_of() {
  sed -n "s/^$1 //p" "$SOURCES"
}

# Downloads the source $1 to the file $2 and checks it.
download() {
  entry="$(source_of "$1")"
  [ -n "$entry" ] || fail "$1 is missing in scripts/sources.txt"
  curl -fsSL --retry 3 -o "$2" "${entry#* }" || fail "cannot download ${entry#* }"
  echo "${entry%% *}  $2" | sha256sum -c --quiet - || fail "checksum mismatch for $1"
}

# Succeeds when the stamp file $1 holds $2.
current() {
  [ -f "$1" ] && [ "$(cat "$1")" = "$2" ]
}

# Configures, builds and installs the library $1 from the current directory.
compile() {
  export CC="$WRAPPERS/cc" AR="$WRAPPERS/ar" RANLIB="$WRAPPERS/ranlib"
  # Hidden symbols keep libcurl-impersonate on its own copies of zlib and TLS.
  export CFLAGS="-O2 -fPIC -fvisibility=hidden -fno-sanitize=undefined -ffile-prefix-map=$PWD=."
  jobs="$(nproc)"
  case "$1" in
    openssl)
      ./Configure "linux-$ARCH" --prefix="$PREFIX" --libdir=lib --openssldir=/etc/ssl \
        no-shared no-module no-tests no-apps no-docs no-autoload-config enable-ktls
      make -j"$jobs" build_libs
      make install_dev
      ;;
    gc)
      ./configure --host="$ARCH-linux-gnu" --prefix="$PREFIX" --disable-shared --enable-static \
        --disable-docs --enable-large-config --with-libatomic-ops=none
      make -j"$jobs"
      make install
      ;;
    pcre2)
      ./configure --host="$ARCH-linux-gnu" --prefix="$PREFIX" --disable-shared --enable-static --enable-jit
      make -j"$jobs"
      make install
      ;;
    zlib)
      ./configure --static --prefix="$PREFIX"
      make -j"$jobs" libz.a
      make install
      ;;
  esac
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

build_library() {
  mkdir "$tmp/$1"
  download "$1" "$tmp/$1.tar.gz"
  tar -xzf "$tmp/$1.tar.gz" -C "$tmp/$1" --strip-components 1
  if ! (cd "$tmp/$1" && set -e && compile "$1") > "$tmp/$1.log" 2>&1; then
    tail -n 40 "$tmp/$1.log" >&2
    fail "cannot build $1 for $ARCH"
  fi
  license "$1" > "$STATIC/licenses/LICENSE_$(echo "$1" | tr '[:lower:]' '[:upper:]')"
}

install_zig() {
  stamp="$(source_of zig)"
  current "$STATIC/zig/STAMP" "$stamp" && return
  echo "crul: downloading the C toolchain"
  rm -rf "$STATIC/zig"
  mkdir -p "$STATIC/zig"
  download zig "$tmp/zig.tar.xz"
  tar -xJf "$tmp/zig.tar.xz" -C "$STATIC/zig" --strip-components 1
  echo "$stamp" > "$STATIC/zig/STAMP"
}

install_cacert() {
  stamp="$(source_of cacert)"
  current "$STATIC/cacert.stamp" "$stamp" && [ -f "$STATIC/cacert.pem" ] && return
  download cacert "$tmp/cacert.pem"
  mv "$tmp/cacert.pem" "$STATIC/cacert.pem"
  chmod 644 "$STATIC/cacert.pem"
  echo "$stamp" > "$STATIC/cacert.stamp"
}

build_libraries() {
  stamp="$(cat "$0" "$SOURCES" | sha256sum | cut -d ' ' -f 1) $PREFIX"
  current "$PREFIX/STAMP" "$stamp" && return
  echo "crul: building static libraries for $ARCH"
  rm -rf "$PREFIX"
  mkdir -p "$WRAPPERS" "$STATIC/licenses"
  printf '#!/bin/sh\nexec "%s" cc -target %s-linux-gnu.%s "$@"\n' "$ZIG" "$ARCH" "$GLIBC" > "$WRAPPERS/cc"
  printf '#!/bin/sh\nexec "%s" ar "$@"\n' "$ZIG" > "$WRAPPERS/ar"
  printf '#!/bin/sh\nexec "%s" ranlib "$@"\n' "$ZIG" > "$WRAPPERS/ranlib"
  chmod +x "$WRAPPERS"/*
  builds=""
  for name in openssl gc pcre2 zlib; do
    build_library "$name" &
    builds="$builds $!"
  done
  failed=""
  for build in $builds; do
    wait "$build" || failed=1
  done
  [ -z "$failed" ] || exit 1
  echo "$stamp" > "$PREFIX/STAMP"
}

mkdir -p "$STATIC" bin
export ZIG_GLOBAL_CACHE_DIR="$STATIC/cache" ZIG_LOCAL_CACHE_DIR="$STATIC/cache"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

install_zig
install_cacert
build_libraries

# Crystal reads library versions through pkg-config; the host's must not leak in.
echo "crul: building the program for $ARCH"
PKG_CONFIG_LIBDIR="$PREFIX/lib/pkgconfig" PKG_CONFIG_PATH="" \
  crystal build src/cli.cr --release --no-debug --cross-compile --target "$ARCH-linux-gnu" \
  -o "$tmp/crul" > "$tmp/link"
"$WRAPPERS/cc" -O2 "$tmp/crul.o" scripts/compat.c -o bin/crul -s -L"$PREFIX/lib" -Lext \
  -lssl -lcrypto -lz -lpcre2-8 -lgc -lcurl-impersonate -lgcc_s -lm -lpthread -ldl -lrt \
  -Wl,-rpath,'$ORIGIN/../lib/crul:$ORIGIN/../ext'

for library in $(readelf -d bin/crul | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
  case " $ALLOWED " in
    *" $library "*) ;;
    *) fail "bin/crul needs the shared library $library" ;;
  esac
done

newest="$(readelf -W --version-info bin/crul | grep -o 'GLIBC_[0-9.]*' | cut -d _ -f 2 | sort -V | tail -n 1)"
[ "$(printf '%s\n' "$GLIBC" "$newest" | sort -V | tail -n 1)" = "$GLIBC" ] ||
  fail "bin/crul needs glibc $newest; the limit is $GLIBC"

# Prints the names of the symbols the file $1 defines for other files.
exports() {
  readelf -W --dyn-syms "$1" | awk '$7 != "UND" && $5 != "LOCAL" && NF >= 8 && $1 ~ /^[0-9]+:$/ { sub(/@.*/, "", $8); print $8 }' | sort -u
}
exports bin/crul > "$tmp/program"
exports ext/libcurl-impersonate.so > "$tmp/library"
shared="$(comm -12 "$tmp/program" "$tmp/library" | grep -v '^_\(init\|fini\)$' | head -n 5 | tr '\n' ' ')"
[ -z "$shared" ] || fail "bin/crul overrides symbols of libcurl-impersonate: $shared"
