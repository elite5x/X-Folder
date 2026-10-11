#!/usr/bin/env bash
# build_termux_proot.sh — Termux'un Android-uyumlu PRoot çatallamasını
# (termux/proot, GPL-2.0) BAĞIMSIZ ikili olarak derler.
#
# LİSANS: termux/proot GPL-2.0'dir; X-Folder Apache-2.0'dir. Bu yüzden PRoot
# ASLA libxvault.so (JNI) içine bağlanmaz — pty_bridge.cpp onu ayrı bir süreç
# olarak execve eder. Bu script yalnızca nativeLibraryDir'e konulan, ayrı
# çalıştırılabilir statik ikilileri üretir (CMake XVAULT_SOURCES'e dokunulmaz).
#
# Çıktılar (her ABI için):
#   jniLibs/<abi>/libproot.so          — tracer (statik, PT_INTERP yok)
#   jniLibs/<abi>/libproot-loader.so   — loader (statik, -Ttext=LOADER_ADDRESS)
# İkisi de AYNI termux/proot kaynağından üretilir; tracer↔loader uyumu korunur
# (termux/proot'ta 32-bit ARM LOADER_ADDRESS = 0x20000000; upstream v5.3.0'dan
#  farklıdır — bu yüzden loader da bu kaynaktan derlenir).
#
# Kullanım: build_termux_proot.sh <OUT_DIR> <WORK_DIR>
#   XVAULT_NDK_ROOT ortam değişkeni (gradle verir) loader için NDK kökünü
#   belirtir; boşsa ANDROID_NDK_HOME / ANDROID_HOME / local.properties'a bakılır.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$ROOT_DIR/app/src/main/jniLibs}"
WORK_DIR="${2:-$ROOT_DIR/app/build/termux-proot-build}"
VERSION="5.1.107.96"
SOURCE_URL="https://codeload.github.com/termux/proot/tar.gz/refs/tags/v${VERSION}"
# codeload etiket arşivi SHA-256'sı (iki bağımsız indirmede kararlı doğrulandı).
SOURCE_SHA256="28e0a1275420680ace26bcea811441ecdd7dfabdd62bb451d89dcba15b9934ef"
NDK_VERSION="26.1.10909125" # build.gradle.kts ndkVersion ile aynı
NDK_API="26"                # minSdk ile aynı
ARCHIVE="$WORK_DIR/termux-proot-v${VERSION}.tar.gz"
EXTRACT_DIR="$WORK_DIR/upstream"

fail() {
  echo "build_termux_proot: ERROR: $*" >&2
  exit 1
}

need_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "'$1' bulunamadı; $2"
}

need_tool curl "indirme aracı"
need_tool sha256sum
need_tool tar
need_tool make "PRoot derleme aracı"
need_tool pkg-config "libtalloc için"
need_tool python3

mkdir -p "$WORK_DIR" "$OUT_DIR"

# ── kaynak indir + SHA-256 doğrula (fail-closed) ───────────────────────────
if [ ! -f "$ARCHIVE" ] || [ "$(sha256sum "$ARCHIVE" | awk '{print $1}')" != "$SOURCE_SHA256" ]; then
  rm -f "$ARCHIVE"
  echo "XVAULT_TERMUX_PROOT_SOURCE indiriliyor version=$VERSION url=$SOURCE_URL"
  curl --fail --location --retry 3 --connect-timeout 20 --max-time 180 \
    "$SOURCE_URL" -o "$ARCHIVE"
fi
ACTUAL_SHA256="$(sha256sum "$ARCHIVE" | awk '{print $1}')"
[ "$ACTUAL_SHA256" = "$SOURCE_SHA256" ] || \
  fail "termux/proot kaynak SHA-256 uyuşmazlığı: beklenen=$SOURCE_SHA256 gerçek=$ACTUAL_SHA256"
echo "XVAULT_TERMUX_PROOT_SOURCE version=$VERSION sha256=$ACTUAL_SHA256"

rm -rf "$EXTRACT_DIR"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE" -C "$EXTRACT_DIR"
BASE_SOURCE="$EXTRACT_DIR/proot-$VERSION"
[ -f "$BASE_SOURCE/src/GNUmakefile" ] || fail "Kaynak arşivinde src/GNUmakefile yok"
[ -f "$BASE_SOURCE/src/tracee/mem.c" ] || fail "Kaynak arşivinde src/tracee/mem.c yok"

# ── errno düzeltmesi (bulk-memory PTRACE_PEEKDATA) ──────────────────────────
# termux/proot da PEEKDATA sonrası errno'yu önce sıfırlamadan kontrol eden
# çağrılar içeriyor (upstream v5.3.0 ile aynı hata; yalnızca bir kısmı guard'lı).
# Statik tracer'ın libc'sinin errno'yu koruyup korumadığını çıkarım yapmak
# yerine guard'ı koşulsuz uygula + doğrula (upstream build_patched_proot.sh ile
# aynı felsefe). Yalnızca satır EKLER, mevcut koda dokunmaz.
python3 - "$BASE_SOURCE/src/tracee/mem.c" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
lines = path.read_text().split("\n")
out = []
inserted = 0
for line in lines:
    if "ptrace(PTRACE_PEEKDATA" in line and (not out or out[-1].strip() != "errno = 0;"):
        indent = line[: len(line) - len(line.lstrip())]
        out.append(indent + "errno = 0;")
        inserted += 1
    out.append(line)
path.write_text("\n".join(out))
sys.stderr.write(f"build_termux_proot: {inserted} PEEKDATA errno guard eklendi\n")
PY

# ── doğrulama: tüm PEEKDATA guard'lı, en az bir tane var ────────────────────
python3 - "$BASE_SOURCE/src/tracee/mem.c" <<'PY'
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
    raise SystemExit(f"korumasız PTRACE_PEEKDATA çağrıları: {peeks}")
if not any("ptrace(PTRACE_PEEKDATA" in line for line in lines):
    raise SystemExit("mem.c içinde PTRACE_PEEKDATA bulunamadı")
sys.stderr.write("build_termux_proot: PEEKDATA errno guard doğrulandı\n")
PY

# ── glibc-armhf uyumluluğu: ARM_cpsr / PSR_T_BIT ────────────────────────────
# termux/proot bionic (Android NDK) başlıklarını varsayar: struct user_regs
# ARM_cpsr alanı + PSR_T_BIT makrosuyla gelir. crossbuild-essential-armhf
# (glibc) struct user_regs'i `uregs[18]` olarak tanımlar, bu makroları
# tanımlamaz ⇒ execve/exit.c ve tracee/reg.c derlenemez ("no member ARM_cpsr",
# "PSR_T_BIT undeclared"). ARCH_ARM_EABI bölümüne, YALNIZCA tanımlı değilse
# ekle: CPSR = uregs[16], Thumb biti = (1 << 5). (arm64/x86_64 bu bölümü
# görmediği için etkilenmez; bionic ARM_cpsr'ı zaten tanımlıysa #ifndef atlar.)
python3 - "$BASE_SOURCE/src/arch.h" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
t = p.read_text()
marker = "#define ARM_cpsr uregs[16]"
if marker not in t:
    anchor = "    #define user_regs_struct user_regs\n"
    assert t.count(anchor) == 1, "arch.h: user_regs_struct çapası bulunamadı"
    compat = (
        "    #ifndef ARM_cpsr\n"
        "    #define ARM_cpsr uregs[16]\n"
        "    #endif\n"
        "    #ifndef PSR_T_BIT\n"
        "    #define PSR_T_BIT (1 << 5)\n"
        "    #endif\n"
    )
    t = t.replace(anchor, anchor + compat)
    p.write_text(t)
    sys.stderr.write("build_termux_proot: arch.h ARM_cpsr/PSR_T_BIT glibc-armhf uyumluluğu eklendi\n")
else:
    sys.stderr.write("build_termux_proot: arch.h ARM_cpsr/PSR_T_BIT zaten mevcut\n")
PY

# ── NDK çözümle (yalnızca loader için) ──────────────────────────────────────
resolve_ndk() {
  local cand sdk lp
  for cand in \
    "${XVAULT_NDK_ROOT:-}" \
    "${ANDROID_NDK_HOME:-}" \
    "${ANDROID_HOME:-}/ndk/$NDK_VERSION" \
    "${ANDROID_SDK_ROOT:-}/ndk/$NDK_VERSION"; do
    if [ -n "$cand" ] && [ -d "$cand/toolchains/llvm/prebuilt" ]; then
      echo "$cand"
      return 0
    fi
  done
  lp="$ROOT_DIR/local.properties"
  if [ -f "$lp" ]; then
    sdk="$(grep -E '^[[:space:]]*sdk\.dir=' "$lp" | head -1 | cut -d= -f2- | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    if [ -n "$sdk" ] && [ -d "$sdk/ndk/$NDK_VERSION/toolchains/llvm/prebuilt" ]; then
      echo "$sdk/ndk/$NDK_VERSION"
      return 0
    fi
  fi
  return 1
}
NDK_ROOT="$(resolve_ndk || true)"
[ -n "$NDK_ROOT" ] || fail "NDK bulunamadı (loader için). XVAULT_NDK_ROOT / ANDROID_NDK_HOME / sdk.dir/ndk/$NDK_VERSION ayarlayın."
HOST_TAG="linux-x86_64"
case "$(uname -s)" in
  Darwin) HOST_TAG="darwin-x86_64" ;;
esac
NDK_BIN="$NDK_ROOT/toolchains/llvm/prebuilt/$HOST_TAG/bin"
[ -d "$NDK_BIN" ] || fail "NDK bin dizini yok: $NDK_BIN"
echo "XVAULT_TERMUX_PROOT_NDK root=$NDK_ROOT host=$HOST_TAG"

# Ortak ELF doğrulayıcı (tracer + loader): ELF, class/endian, machine, boyut,
# ve isteğe bağlı PT_INTERP yasağı (statik app-process ikilisi loader istemez).
verify_elf() {
  python3 - "$@" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
expected_machine = int(sys.argv[2])
expected_class = int(sys.argv[3])
lo = int(sys.argv[4])
hi = int(sys.argv[5])
forbid_interp = sys.argv[6] == "1"
data = path.read_bytes()
if not (lo <= len(data) <= hi):
    raise SystemExit(f"boyut şüpheli: {len(data)} (beklenen {lo}..{hi})")
if data[:4] != b"\x7fELF":
    raise SystemExit("çıktı ELF değil")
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
    p_type = int.from_bytes(data[offset : offset + 4], order)
    if p_type == 3 and forbid_interp:  # PT_INTERP
        raise SystemExit("statik değil: ELF PT_INTERP içeriyor")
PY
}

for ABI in arm64-v8a armeabi-v7a x86_64; do
  case "$ABI" in
    arm64-v8a)
      CROSS_COMPILE="aarch64-linux-gnu-"
      PKG_CONFIG_LIBDIR="/usr/lib/aarch64-linux-gnu/pkgconfig:/usr/share/pkgconfig"
      EXPECTED_MACHINE=183 # EM_AARCH64
      EXPECTED_CLASS=2      # ELFCLASS64
      LOADER_TRIPLE="aarch64-linux-android"
      LOADER_ADDRESS="0x2000000000"
      ;;
    armeabi-v7a)
      CROSS_COMPILE="arm-linux-gnueabihf-"
      PKG_CONFIG_LIBDIR="/usr/lib/arm-linux-gnueabihf/pkgconfig:/usr/share/pkgconfig"
      EXPECTED_MACHINE=40  # EM_ARM
      EXPECTED_CLASS=1     # ELFCLASS32
      LOADER_TRIPLE="armv7a-linux-androideabi"
      LOADER_ADDRESS="0x20000000" # termux/proot değeri (v5.3.0: 0x10000000)
      ;;
    x86_64)
      CROSS_COMPILE=""
      PKG_CONFIG_LIBDIR=""
      EXPECTED_MACHINE=62  # EM_X86_64
      EXPECTED_CLASS=2     # ELFCLASS64
      LOADER_TRIPLE="x86_64-linux-android"
      LOADER_ADDRESS="0x600000000000"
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

  # Upstream Makefile SWIG'ı otomatik algılayıp hedef derleyici altında host
  # Python başlıklarını içermeye çalışır; opsiyonel uzantıyı kapat. APK yalnızca
  # PRoot tracer'a ihtiyaç duyar (CARE/libarchive ayrı hedeftir, burada yok).
  # -D'yi doğru kaçışla BASH DEĞİŞKENİ olarak tanımla — MAKE_ARGS dizisinin
  # İÇİNDE DEĞİL (içinde olsaydı dizi elemanı olurdu ve $UNBUNDLE_DEF set -u ile
  # "unbound variable" verirdi). UNBUNDLE_DEF'teki \" , make tarifinde
  # $(CFLAGS) → sh → gcc zincirinde "/proot" dizge sabitine dönüşür (yerelde
  # gcc ile doğrulandı; düz " gcc'ye çıplak /proot gider). /proot, aşağıdaki
  # PROOT_UNBUNDLE_LOADER ile aynı (ikisi de kullanılmayan fallback).
  UNBUNDLE_DEF='-DPROOT_UNBUNDLE_LOADER=\"/proot\"'
  MAKE_ARGS=(
    CROSS_COMPILE="$CROSS_COMPILE"
    # Makefile `CC ?= $(CROSS_COMPILE)gcc` (?) demek ki ENV'daki CC varsa onu
    # KORUR — güncellenen CI runner'ı CC'yi export ediyor, o yüzden derleme
    # host gcc (x86_64) ile yapılıp "ELF makine uyuşmazlığı expected=183
    # actual=62" hatası veriyordu. Komut-satırında CC'yi açıkca vermek hem
    # env'i hem `?=`'ı geçersiz kılar; LD=$(CC) olduğu için link de cross-ld
    # olur (skipping-incompatible/usr/bin/ld uyarısı da biter).
    CC="${CROSS_COMPILE}gcc"
    PKG_CONFIG=pkg-config
    HAS_SWIG=
    # termux makefile, 64-bit arch'lerde (aarch64/x86_64) paketlenmiş 32-bit
    # loader'ı `loader/loader-m32`'yi `-m32` ile derler (HAS_LOADER_32BIT).
    # aarch64-linux-gnu-gcc -m32'yi tanımaz ⇒ "unrecognized option -m32" hatası.
    # X-Folder ayrı loader kullandığı için (PROOT_LOADER → libproot-loader.so)
    # paketlenmiş 32-bit loader hiç kullanılmaz; komut-satırında boş verip
    # ifdef HAS_LOADER_32BIT'i kapat (yerelde doğrulandı: makefile'in
    # `HAS_LOADER_32BIT := $(shell ...)` atamasını geçersiz kılar).
    HAS_LOADER_32BIT=
    # SIGSYS (sinyal 31) KÖK NEDENİ — process_vm. termux tracer, konuk belleğini
    # process_vm_readv/writev ile okur/yazar (mem.c, #if HAVE_PROCESS_VM). Bu
    # syscall'lara bir seccomp filtiri KILL uygularsa (SIGSYS) tracer, mem.c:244
    # "Fallback to ptrace if something went wrong" dalına ÇOK geç kalır — önce
    # ölür. Uygulamanın kendi filtresi bu syscall'a yalnızca EPERM verir (o zaman
    # fallback çalışırdı); SIGSYS görüldüğüne göre KILL Android'in kendi seccomp'u
    # (uygulama domaini) ve uygulama bunu geçersiz kılamaz (KILL, ALLOW'dan üstün
    # öncelikli — additif filtrelerde en yüksek aksiyon kazanır). O yüzden
    # tracer'ı process_vm KULLANMAYA zorlamayı bırak: makefile'in CHECK_FEATURES
    # listesinden process_vm'i çıkar (komut-satırı geçersiz kılması) ⇒ build.h'de
    # HAVE_PROCESS_VM tanımlanmaz ⇒ mem.c ptrace (PEEKDATA/POKEDATA) dalını
    # kullanır. Uygulamanın seccomp'u ptrace'i açıkça İZİN VERİR (allowPtrace) ve
    # ön denetimde çalıştığı doğrulandı. Daha yavaş ama KILL YOK. seccomp_filter
    # korunuyor (tracer kendi seccomp'unu PROOT_NO_SECCOMP=1 ile kapatıyor ve
    # ön denetim onayladı).
    CHECK_FEATURES=seccomp_filter
    # X-Folder AYRI bir loader kullanır (PROOT_LOADER → nativeLibraryDir/
    # libproot-loader.so; SandboxRuntime.kt). PROOT_UNBUNDLE_LOADER, proot'un
    # GÖMÜLÜ loader'ini (loader-wrapped.o) DERLEMEMESİNİ söyler; böylece
    # crossbuild-essential-arm64'nin aarch64 gcc çıktısını tanımayan
    # objcopy/strip araçlarına (OBJIFY: "architecture UNKNOWN", strip: "Unable
    # to recognise the format") hiç gerek kalmaz — proot tamamen gcc/ld ile
    # derlenir. Çalışma zamanında getenv("PROOT_LOADER") ?: bu-yol+"/loader"
    # çözümlenir (execve/enter.c); X-Folder PROOT_LOADER'ı her zaman set ettiği
    # için bu derleme-zamanı yolu yalnızca kullanılmayan bir fallback'tir.
    PROOT_UNBUNDLE_LOADER=/proot
    CFLAGS="-g -Wall -Wextra -O2 $TALLOC_CFLAGS $UNBUNDLE_DEF"
    LDFLAGS="-static -Wl,-z,noexecstack $TALLOC_LIBS"
  )

  # ── TRACER (cross-GCC, statik) ────────────────────────────────────────────
  echo "XVAULT_TERMUX_PROOT_STEP abi=$ABI step=tracer cc=$CC talloc_libs=$TALLOC_LIBS"
  make -C "$SRC_DIR/src" clean "${MAKE_ARGS[@]}"
  # termux/proot GNUmakefile'ı loader'ı proot içine gömer (loader/loader →
  # loader/loader-wrapped.o) ve build.h'yi USE_BUILD_H ile otomatik üretir; bu
  # yüzden `make proot` tek başına tracer + loader + build.h'yi derler. (v5.3.0'daki
  # `loader.elf`/`loader-m32.elf` hedefleri termux çatallamasında YOKtur — onlar
  # `loader/loader` adını taşır.) .check_* probe'ları ikiliyi ÇALIŞTIRMAZ, yalnız
  # varlığını denetler ⇒ cross-ABI derlemesi güvenli. Makefile değişkenleri komut
  # satırında verilir; tracer'ın statik bağını libtalloc ile sınırlar (CARE/libarchive
  # ayrı hedeftir, burada yok).
  make -C "$SRC_DIR/src" proot "${MAKE_ARGS[@]}"

  BUILT="$SRC_DIR/src/proot"
  [ -s "$BUILT" ] || fail "PRoot tracer çıktısı boş ($ABI)"
  verify_elf "$BUILT" "$EXPECTED_MACHINE" "$EXPECTED_CLASS" 300000 8000000 1

  TRACER_OUT="$OUT_DIR/$ABI/libproot.so"
  mkdir -p "$(dirname "$TRACER_OUT")"
  cp "$BUILT" "$TRACER_OUT"
  chmod 755 "$TRACER_OUT"

  # ── LOADER (NDK clang, aynı termux kaynağı, doğru LOADER_ADDRESS) ─────────
  # buildProotLoader gradle göreviyle BİREBİR aynı bayraklar; arch.h derleyici
  # makrolarından ARCH_*'ı kendiliğinden seçer, -Ttext ile bağlayıcı adresi
  # eşleşir. Tracer derlemesi build.h'yi üretmiş olur (loader.c onu istemez,
  # ama compat.h/arch.h zinciri isteyebilir — güvenli tarafta kalmak için aynı
  # SRC_DIR kullanılır).
  echo "XVAULT_TERMUX_PROOT_STEP abi=$ABI step=loader triple=${LOADER_TRIPLE}${NDK_API} addr=$LOADER_ADDRESS"
  LOADER_CC="$NDK_BIN/${LOADER_TRIPLE}${NDK_API}-clang"
  [ -x "$LOADER_CC" ] || fail "NDK clang yok: $LOADER_CC"
  LWORK="$WORK_DIR/loader/$ABI"
  mkdir -p "$LWORK"
  "$LOADER_CC" -O2 -fPIC -ffreestanding -fno-stack-protector \
    -I "$SRC_DIR/src" -c "$SRC_DIR/src/loader/loader.c" -o "$LWORK/loader.o"
  "$LOADER_CC" -fPIC -I "$SRC_DIR/src" \
    -c "$SRC_DIR/src/loader/assembly.S" -o "$LWORK/assembly.o"
  LOADER_OUT="$OUT_DIR/$ABI/libproot-loader.so"
  "$LOADER_CC" -static -nostdlib \
    -Wl,--build-id=none,-Ttext=$LOADER_ADDRESS,-z,noexecstack \
    -o "$LOADER_OUT" "$LWORK/loader.o" "$LWORK/assembly.o"
  STRIP="$NDK_BIN/llvm-strip"
  if [ -x "$STRIP" ]; then "$STRIP" --strip-unneeded "$LOADER_OUT"; fi
  chmod 755 "$LOADER_OUT"
  # Alt sınır yalnız boş/bozuk çıktıyı yakalar: ayıklanmış 32-bit ARM yükleyicisi
  # 8 KB'nin altında olabilir (x86_64 ana makine: ~8.8 KB).
  verify_elf "$LOADER_OUT" "$EXPECTED_MACHINE" "$EXPECTED_CLASS" 2000 4000000 0

  TRACER_SIZE="$(wc -c < "$TRACER_OUT" | tr -d ' ')"
  TRACER_SHA="$(sha256sum "$TRACER_OUT" | awk '{print $1}')"
  LOADER_SIZE="$(wc -c < "$LOADER_OUT" | tr -d ' ')"
  LOADER_SHA="$(sha256sum "$LOADER_OUT" | awk '{print $1}')"
  echo "XVAULT_TERMUX_PROOT_EVIDENCE abi=$ABI version=$VERSION tracer_size=$TRACER_SIZE tracer_sha256=$TRACER_SHA loader_size=$LOADER_SIZE loader_addr=$LOADER_ADDRESS loader_sha256=$LOADER_SHA"
done

echo "XVAULT_TERMUX_PROOT_DONE version=$VERSION out=$OUT_DIR"
