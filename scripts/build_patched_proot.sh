#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$ROOT_DIR/app/src/main/jniLibs}"
WORK_DIR="${2:-$ROOT_DIR/app/build/proot-source-build}"
VERSION="5.3.0"
SOURCE_URL="https://codeload.github.com/proot-me/proot/tar.gz/refs/tags/v${VERSION}"
SOURCE_SHA256="7a6438129520d6ee69b271b878dcd00fca2cdf18dbb64826b46a86056c5b3420"
PATCH_FILE="$ROOT_DIR/app/src/main/cpp/third_party/proot-patches/proot-v${VERSION}-peek-errno.patch"
ARCHIVE="$WORK_DIR/proot-v${VERSION}.tar.gz"
EXTRACT_DIR="$WORK_DIR/upstream"

fail() {
  echo "build_patched_proot: ERROR: $*" >&2
  exit 1
}

need_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "'$1' bulunamadı; PRoot derleme araçlarını kurun."
}

need_tool curl
need_tool sha256sum
need_tool tar
need_tool patch
need_tool make
need_tool pkg-config
need_tool python3

[ -f "$PATCH_FILE" ] || fail "PRoot errno yaması bulunamadı: $PATCH_FILE"
mkdir -p "$WORK_DIR" "$OUT_DIR"

if [ ! -f "$ARCHIVE" ] || [ "$(sha256sum "$ARCHIVE" | awk '{print $1}')" != "$SOURCE_SHA256" ]; then
  rm -f "$ARCHIVE"
  echo "XVAULT_PROOT_SOURCE indiriliyor version=$VERSION url=$SOURCE_URL"
  curl --fail --location --retry 3 --connect-timeout 20 --max-time 180 \
    "$SOURCE_URL" -o "$ARCHIVE"
fi
ACTUAL_SHA256="$(sha256sum "$ARCHIVE" | awk '{print $1}')"
[ "$ACTUAL_SHA256" = "$SOURCE_SHA256" ] || \
  fail "PRoot kaynak SHA-256 uyuşmazlığı: beklenen=$SOURCE_SHA256 gerçek=$ACTUAL_SHA256"
echo "XVAULT_PROOT_SOURCE version=$VERSION sha256=$ACTUAL_SHA256"

rm -rf "$EXTRACT_DIR"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE" -C "$EXTRACT_DIR"
BASE_SOURCE="$EXTRACT_DIR/proot-$VERSION"
[ -f "$BASE_SOURCE/src/GNUmakefile" ] || fail "Kaynak arşivinde src/GNUmakefile yok"

for ABI in arm64-v8a armeabi-v7a x86_64; do
  case "$ABI" in
    arm64-v8a)
      CROSS_COMPILE="aarch64-linux-gnu-"
      PKG_CONFIG_LIBDIR="/usr/lib/aarch64-linux-gnu/pkgconfig:/usr/share/pkgconfig"
      EXPECTED_MACHINE=183 # EM_AARCH64
      EXPECTED_CLASS=2      # ELFCLASS64
      BUILD_M32_LOADER=0
      ;;
    armeabi-v7a)
      CROSS_COMPILE="arm-linux-gnueabihf-"
      PKG_CONFIG_LIBDIR="/usr/lib/arm-linux-gnueabihf/pkgconfig:/usr/share/pkgconfig"
      EXPECTED_MACHINE=40  # EM_ARM
      EXPECTED_CLASS=1     # ELFCLASS32
      BUILD_M32_LOADER=0
      ;;
    x86_64)
      CROSS_COMPILE=""
      PKG_CONFIG_LIBDIR=""
      EXPECTED_MACHINE=62  # EM_X86_64
      EXPECTED_CLASS=2     # ELFCLASS64
      BUILD_M32_LOADER=1
      ;;
    *) fail "Desteklenmeyen ABI: $ABI" ;;
  esac

  CC="${CROSS_COMPILE}gcc"
  command -v "$CC" >/dev/null 2>&1 || fail \
    "'$CC' bulunamadı ($ABI). CI'da crossbuild-essential-arm64/armhf paketleri gerekir."
  if [ "$ABI" != "x86_64" ]; then
    [ -d "${PKG_CONFIG_LIBDIR%%:*}" ] || fail \
      "${ABI} için libtalloc pkg-config dizini bulunamadı: $PKG_CONFIG_LIBDIR"
  fi

  SRC_DIR="$WORK_DIR/build/$ABI/proot-$VERSION"
  rm -rf "$(dirname "$SRC_DIR")"
  mkdir -p "$(dirname "$SRC_DIR")"
  cp -a "$BASE_SOURCE" "$SRC_DIR"

  echo "XVAULT_PROOT_PATCH version=$VERSION abi=$ABI patch=$(basename "$PATCH_FILE")"
  patch --batch --fuzz=0 -p1 -d "$SRC_DIR" < "$PATCH_FILE"

  # PRoot 5.3.0 used PTRACE_PEEKDATA in bulk-memory fallbacks without clearing
  # errno first. The JNI preflight can confirm Android libc preserves errno;
  # the static tracer's libc may differ, so apply and verify the upstream guard
  # unconditionally rather than infer the release binary's libc.
  python3 - "$SRC_DIR/src/tracee/mem.c" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
lines = path.read_text().splitlines()
peeks = [
    (index + 1, line.strip())
    for index, line in enumerate(lines)
    if "ptrace(PTRACE_PEEKDATA" in line
    and (index == 0 or lines[index - 1].strip() != "errno = 0;")
]
if peeks:
    raise SystemExit(f"ungarded PTRACE_PEEKDATA call(s): {peeks}")
if not any("ptrace(PTRACE_PEEKDATA" in line for line in lines):
    raise SystemExit("no PTRACE_PEEKDATA calls found in patched PRoot source")
PY

  if [ "$ABI" = "x86_64" ]; then
    unset PKG_CONFIG_LIBDIR PKG_CONFIG_SYSROOT_DIR
  else
    export PKG_CONFIG_LIBDIR
    export PKG_CONFIG_SYSROOT_DIR=/
  fi
  pkg-config --exists talloc || fail \
    "libtalloc-dev bulunamadı ($ABI; pkg-config libdir=${PKG_CONFIG_LIBDIR:-system})"
  TALLOC_CFLAGS="$(pkg-config --cflags talloc)"
  TALLOC_LIBS="$(pkg-config --libs talloc)"

  # The upstream Makefile autodetects SWIG and then tries to include host
  # Python headers under the target compiler. Disable that optional extension
  # explicitly. The APK only needs the PRoot tracer: libarchive is used by the
  # separate CARE target, which is not built here, so query talloc only.
  MAKE_ARGS=(
    CROSS_COMPILE="$CROSS_COMPILE"
    PKG_CONFIG=pkg-config
    HAS_SWIG=
    CFLAGS="-g -Wall -Wextra -O2 $TALLOC_CFLAGS"
    LDFLAGS="-static -Wl,-z,noexecstack $TALLOC_LIBS"
  )
  make -C "$SRC_DIR/src" clean "${MAKE_ARGS[@]}"
  if [ "$BUILD_M32_LOADER" = 1 ]; then
    make -C "$SRC_DIR/src" loader.elf loader-m32.elf build.h "${MAKE_ARGS[@]}"
  else
    make -C "$SRC_DIR/src" loader.elf build.h "${MAKE_ARGS[@]}"
  fi
  # Makefile variables are supplied on the command line to restrict the
  # tracer's static link to libtalloc (the unused CARE target needs libarchive).
  make -C "$SRC_DIR/src" proot "${MAKE_ARGS[@]}"

  BUILT="$SRC_DIR/src/proot"
  [ -s "$BUILT" ] || fail "PRoot çıktısı boş ($ABI)"
  python3 - "$BUILT" "$EXPECTED_MACHINE" "$EXPECTED_CLASS" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
expected_machine = int(sys.argv[2])
expected_class = int(sys.argv[3])
data = path.read_bytes()
if not (300_000 <= len(data) <= 8_000_000):
    raise SystemExit(f"PRoot boyutu şüpheli: {len(data)}")
if data[:4] != b"\x7fELF":
    raise SystemExit("PRoot çıktısı ELF değil")
elf_class = data[4]
byte_order = data[5]
if elf_class != expected_class or byte_order not in (1, 2):
    raise SystemExit(f"ELF class/endianness uyuşmaz: class={elf_class} data={byte_order}")
order = "little" if byte_order == 1 else "big"
machine = int.from_bytes(data[18:20], order)
if machine != expected_machine:
    raise SystemExit(f"ELF makine uyuşmazlığı: expected={expected_machine} actual={machine}")
if elf_class == 1:
    phoff = int.from_bytes(data[28:32], order)
    phentsize = int.from_bytes(data[42:44], order)
    phnum = int.from_bytes(data[44:46], order)
else:
    phoff = int.from_bytes(data[32:40], order)
    phentsize = int.from_bytes(data[54:56], order)
    phnum = int.from_bytes(data[56:58], order)
if phoff + phentsize * phnum > len(data):
    raise SystemExit("ELF program-header tablosu dosya sınırları dışında")
for i in range(phnum):
    offset = phoff + i * phentsize
    p_type = int.from_bytes(data[offset:offset + 4], order)
    if p_type == 3:  # PT_INTERP: static app-process binary must not need a loader.
        raise SystemExit("PRoot statik değil: ELF PT_INTERP içeriyor")
PY

  OUT_FILE="$OUT_DIR/$ABI/libproot.so"
  mkdir -p "$(dirname "$OUT_FILE")"
  cp "$BUILT" "$OUT_FILE"
  chmod 755 "$OUT_FILE"
  SIZE="$(wc -c < "$OUT_FILE" | tr -d ' ')"
  HASH="$(sha256sum "$OUT_FILE" | awk '{print $1}')"
  echo "XVAULT_PROOT_EVIDENCE abi=$ABI version=$VERSION+xfolder-errno-fix size=$SIZE sha256=$HASH"
done
