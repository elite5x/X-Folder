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
# ÖNEMLİ (SIGSYS/sinyal 31 kök nedeni): tracer NDK clang + BIONIC ile derlenir,
# Debian cross-gcc (glibc) ile DEĞİL. Debian glibc'nin stat()'i statx çağırır;
# Android'in kendi seccomp filtirisi bu syscall'ı KILL_PROCESS ile sonlandırır ve
# uygulamanın filtiri KILL'ı geçersiz kılamaz (additif filtrelerde en yüksek
# aksiyon kazanır). Bionic stat()'i fstatat kullanır. Termux'un kendi proot'u da
# bu yüzden NDK/bionic ile derlenir. talloc da aynı şekilde bionic için derlenir
# (Samba lib/talloc kaynağı + 15 satırlık replace.h).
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

# ── talloc (proot'un ZORUNLU ayırıcısı) ────────────────────────────────────
# src/GNUmakefile:19 `LDFLAGS += -ltalloc` koşulsuzdur; proot'un tracer'ı
# talloc'ı parent/child, destructor, reparent ve unlink semantiğiyle kullanır
# (31 ayrı talloc_* fonksiyonu) — malloc shimi ile değiştirilemez.
#
# KÖK NEDEN (SIGSYS/sinyal 31): Debian cross-gcc ile glibc'ye bağlı tracer'ın
# stat()'i statx (syscall 291) çağırır. Android'in KENDİ seccomp filtirisi
# (uygulama domaini) bu syscall'ı KILL_PROCESS ile sonlandırır ⇒ proot
# "Kabuk sonlandı — sinyal 31" ile ölüyordu (terminal gövdesi bomboş).
# Uygulamanın kendi filtirinin buna karşı şansı YOKTUR: additif seccomp
# filtrelerinde aksiyonlar EN YÜKSEK değerle birleşir ve
# KILL_PROCESS(0x80000000) > ERRNO(0x00050000) > TRACE/USER_NOTIF'dir
# (golang/go#41004) — sonradan kurulan filtre KILL'ı geçersiz kılamaz.
# Termux'un kendi proot'u aynı cihazda çalışır çünkü BIONIC ile derlenmiştir:
# bionic'nin stat()'i fstatat kullanır; statx/openat2/faccessat2/pidfd_open
# yoluna hiç girmez. O yüzden tracer artık NDK clang + bionic ile derlenir.
#
# Kaynak: Samba deposu lib/talloc (talloc'ın kendi GitHub deposu 404).
# SHA-256'lar İKİ BAĞIMSIZ yoldan birebir doğrulandı: api.github.com içerik
# API'si ve codeload etiket arşivinden çıkarılan dosya.
TALLOC_REF="samba-4.19.0"
TALLOC_C_SHA256="179fe30b781e8bc7356bd076835b4bb9bd4353ade2fc074f2ebc39796e44fbbc"
TALLOC_H_SHA256="b329d695357771dbd325da66e0d7b322249c6e663ac6f5c29abe03f1ecb355e6"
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

# ── bionic uyumluluğu: ashmem_memfd.c <string.h> ────────────────────────────
# NDK clang + bionic derlemesinde ashmem_memfd.c, glibc'de başlıkların
# DOLAYLI olarak sağladığı strcmp/memset bildirimlerini alamıyor: glibc'nin
# <signal.h>/<unistd.h> zinciri <string.h>'yi çeker, bionic çekmez ⇒
# "call to undeclared library function 'strcmp'/'memset'" hatası (CI'da
# doğrulandı). Yalnızca satır EKLER, mevcut koda dokunmaz.
python3 - "$BASE_SOURCE/src/extension/ashmem_memfd/ashmem_memfd.c" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
lines = path.read_text().split("\n")
if any(line.strip().startswith("#include <string.h>") for line in lines):
    sys.stderr.write("build_termux_proot: ashmem_memfd.c <string.h> zaten mevcut\n")
else:
    out = []
    inserted = False
    for line in lines:
        if not inserted and line.startswith("#include"):
            out.append("#include <string.h>")
            inserted = True
        out.append(line)
    if not inserted:
        raise SystemExit("ashmem_memfd.c: #include satırı bulunamadı")
    path.write_text("\n".join(out))
    sys.stderr.write("build_termux_proot: ashmem_memfd.c <string.h> eklendi\n")
PY

# doğrulama: <string.h> gerçekten var
python3 - "$BASE_SOURCE/src/extension/ashmem_memfd/ashmem_memfd.c" <<'PY'
from pathlib import Path
import sys

lines = Path(sys.argv[1]).read_text().splitlines()
if not any(line.strip().startswith("#include <string.h>") for line in lines):
    raise SystemExit("ashmem_memfd.c icinde <string.h> yok")
sys.stderr.write("build_termux_proot: ashmem_memfd.c <string.h> dogrulandi\n")
PY

# ── tanı yaması: seccomp filtresi kurulumu sessizce yutuluyor ───────────────
# event.c:138 `(void) enable_syscall_filtering(tracee);` — DÖNÜŞ DEĞERİ ATILIYOR.
# Android'in seccomp politikası statx/openat2/faccessat2/clone3 gibi yeni
# syscall'ları KILL_PROCESS ile öldürür; PRoot bunları YALNIZCA kendi
# SECCOMP_RET_TRACE filtresiyle yakalar (syscall/seccomp.c). Filtre kurulamazsa
# (prctl EINVAL/EPERM, program çok büyük, ...) konuk o syscall'da SUSAR ve
# proot hiçbir şey yazmaz — tam da gördüğümüz "vpid 1: terminated with
# signal 31" belirtisi. Bu yama hatayı verbose 1'de görünür kılar.
python3 - "$BASE_SOURCE/src/tracee/event.c" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text()

old = (
    '\t\tif (getenv("PROOT_NO_SECCOMP") == NULL)\n'
    '\t\t\t(void) enable_syscall_filtering(tracee);\n'
)
new = (
    '\t\tif (getenv("PROOT_NO_SECCOMP") == NULL) {\n'
    '\t\t\t/* X-Folder tanı yaması: dönüş değeri atılıyordu. Filtre\n'
    '\t\t\t * kurulamazsa konuk yeni syscall\'larda Android seccomp\'una\n'
    '\t\t\t * (KILL_PROCESS) çarpar; bunu görünür kıl. */\n'
    '\t\t\tstatus = enable_syscall_filtering(tracee);\n'
    '\t\t\tif (status < 0)\n'
    '\t\t\t\tnote(tracee, WARNING, SYSTEM, "PRoot seccomp filtresi kurulamadi (%ld); konuk yeni syscall\'larda susabilir", status);\n'
    '\t\t\telse if (tracee->verbose > 0)\n'
    '\t\t\t\tnote(tracee, WARNING, INTERNAL, "PRoot seccomp filtresi kuruldu");\n'
    '\t\t}\n'
)

if "PRoot seccomp filtresi kurulamadi" in text:
    sys.stderr.write("build_termux_proot: seccomp tanı yaması zaten mevcut\n")
elif old in text:
    path.write_text(text.replace(old, new, 1))
    sys.stderr.write("build_termux_proot: seccomp tanı yaması eklendi\n")
else:
    raise SystemExit("event.c: enable_syscall_filtering cagri blogu bulunamadi")
PY

# doğrulama: yama gerçekten uygulanmış ve (void) cast kalkmış
python3 - "$BASE_SOURCE/src/tracee/event.c" <<'PY'
from pathlib import Path
import sys

text = Path(sys.argv[1]).read_text()
if "PRoot seccomp filtresi kurulamadi" not in text:
    raise SystemExit("event.c: seccomp tanı yaması uygulanmadi")
if "(void) enable_syscall_filtering" in text:
    raise SystemExit("event.c: (void) cast hâlâ duruyor")
sys.stderr.write("build_termux_proot: seccomp tanı yaması doğrulandi\n")
PY

# ── düzeltme: tracee çocuk dalında dumpable bayrağını geri al ──────────────
# KÖK NEDEN (cihazda kanıtlandı): X-Folder uygulaması init'inde
# anti_tamper.cpp:174 → HardenProcess() → prctl(PR_SET_DUMPABLE, 0)
# uygular. BU BAYRAK fork() VE execve() ÜZERİNDEN MİRAS ALINIR ve çekirdek,
# dumpable=0 bir süreç üzerinde ptrace(PTRACE_PEEKDATA) /
# process_vm_readv'i CAP_SYS_PTRACE olmadan REDDEDER (yerel testle
# doğrulandı: dumpable=1 → PEEKDATA çalıştı; dumpable=0 → errno=5 EIO).
#
# PRoot konuk yolunu okumak için bu yolu kullandığından
# (tracee/mem.c read_string) ilk execve -EFAULT alıyordu; hata maskelendiği
# için "Bad address" yazıyordu. Artık maskelenmiyor: cihaz "I/O error"
# (EIO=5) diyor — bu da tam olarak dumpable=0 PEEKDATA ret hatası.
#
# Düzeltme en sağlam yerde: TRACEE'nin kendisi, TRACEME'den hemen önce.
# Böylece prctl ile execve arasında hiçbir ara adım (PTY köprüsü, seccomp
# kurulumu) bayrağı sıfırlayamaz. Uygulamanın kendi süreci dumpable=0
# kaldığı için anti-tamper etkilenmez.
python3 - "$BASE_SOURCE/src/tracee/event.c" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text()
if "XF: tracee dumpable" in text:
    sys.stderr.write("build_termux_proot: event.c dumpable yaması zaten mevcut\n")
    sys.exit(0)

old = (
    "\tcase 0: /* child */\n"
    "\t\t/* SIG_IGN survives fork(2) and execve(2), so an ignored\n"
)
new = (
    "\tcase 0: /* child */\n"
    "\t\t/* XF: tracee dumpable bayrağını geri al. Üst süreç (X-Folder)\n"
    "\t\t * prctl(PR_SET_DUMPABLE, 0) uyguladığı için bu bayrak miras\n"
    "\t\t * alındı; çekirdek dumpable=0 süreçte PTRACE_PEEKDATA'yi\n"
    "\t\t * reddeder (EIO) ⇒ ilk execve -EFAULT alıyordu. */\n"
	    "\t\t#ifdef PR_SET_DUMPABLE\n"
	    "\t\tprctl(PR_SET_DUMPABLE, 1, 0, 0, 0);\n"
	    "\t\tfprintf(stderr, \"XF:CHILD dumpable=%d\\n\",\n"
	    "\t\t        prctl(PR_GET_DUMPABLE, 0, 0, 0, 0));\n"
	    "\t\t#endif\n"
    "\n"
    "\t\t/* SIG_IGN survives fork(2) and execve(2), so an ignored\n"
)
if old not in text:
    raise SystemExit("event.c: dumpable yaması hedefi bulunamadı")
text = text.replace(old, new, 1)

# <sys/prctl.h> include'u
if "#include <sys/prctl.h>" not in text:
    lines = text.split("\n")
    idx = next(i for i, l in enumerate(lines) if l.startswith("#include <sys/ptrace.h>"))
    lines.insert(idx, "#include <sys/prctl.h>   /* PR_SET_DUMPABLE, PR_GET_DUMPABLE, */")
    text = "\n".join(lines)

# <stdio.h> (fprintf tanı satırı için)
if "#include <stdio.h>" not in text:
    lines = text.split("\n")
    idx = next(i for i, l in enumerate(lines) if l.startswith("#include <sys/prctl.h>"))
    lines.insert(idx + 1, "#include <stdio.h>       /* fprintf(3), */")
    text = "\n".join(lines)

path.write_text(text)
sys.stderr.write("build_termux_proot: event.c dumpable yaması eklendi\n")
PY

python3 - "$BASE_SOURCE/src/tracee/event.c" <<'PY'
from pathlib import Path
import sys

text = Path(sys.argv[1]).read_text()
if "XF: tracee dumpable" not in text:
    raise SystemExit("event.c: dumpable yaması uygulanmadi")
if "#include <sys/prctl.h>" not in text:
    raise SystemExit("event.c: sys/prctl.h include'u eklenmedi")
if "prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);" not in text:
    raise SystemExit("event.c: prctl çağrısı yok")
if "XF:CHILD dumpable" not in text:
    raise SystemExit("event.c: XF:CHILD tanı satırı yok")
if "#include <stdio.h>" not in text:
    raise SystemExit("event.c: stdio.h include'u yok")
sys.stderr.write("build_termux_proot: event.c dumpable yaması doğrulandi\n")
PY

python3 - "$BASE_SOURCE/src/tracee/mem.c" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text()
if "xf_untag" in text:
    sys.stderr.write("build_termux_proot: mem.c untag yamasi zaten mevcut\n")
    sys.exit(0)

# KÖK NEDEN (cihazda kanitlandi):
#   XF:a1src src=0xb40000788c8b7c00 fail=-5 nr=221
# nr=221 => gerçekten execve, register okumasi dogru. Adres ASLR ile
# degisiyor => gerçek bir gösterici. AMA üst byte 0xb4 = ARM64 TBI/MTE
# etiketi. ptrace(PEEKDATA) ve process_vm_* bu etiketi YOK SAYMAZ:
# find_vma() adresi TASK_SIZE disina iterek EIO döner. Çekirdek normal
# bellek erişiminde untagged_addr() ile etiketi kendisi sıyırir, fakat
# ptrace/process_vm yolu sıyırmaz. Çözüm: kendimiz sıyıralım.
helper = (
    "/* XF: ARM64 TBI/MTE etiketini sıyır. Çekirdeğin untagged_addr()\n"
    " * yaptığının aynısı; ptrace/process_vm_* için gerekli. */\n"
    "static inline void *xf_untag(const void *p)\n"
    "{\n"
    "\treturn (void *)((uintptr_t)p & (uintptr_t)0x00FFFFFFFFFFFFFFULL);\n"
    "}\n"
    "\n"
)
# ÖNEMLİ: mem.c'de read_data fonksiyonu read_string'den ÖNCE gelir; yardımcı
# TÜM PEEKDATA çağrılarından önce tanımlanmalı, bu yüzden include'lardan
# hemen sonraya konur.
inc = '#include "arch.h"            /* word_t, NO_MISALIGNED_ACCESS */\n'
if inc not in text:
    raise SystemExit("mem.c: arch.h include çapasi bulunamadi")
text = text.replace(inc, inc + "\n" + helper, 1)

if "#include <stdint.h>" not in text:
    text = text.replace(
        "#include <errno.h>      /* errno, */",
        "#include <errno.h>      /* errno, */\n"
        "#include <stdint.h>     /* uintptr_t, */", 1)

path.write_text(text)
sys.stderr.write("build_termux_proot: mem.c untag yardimcisi eklendi\n")
PY

python3 - "$BASE_SOURCE/src/tracee/mem.c" <<'PY'
from pathlib import Path
import sys

text = Path(sys.argv[1]).read_text()
if "xf_untag" not in text:
    raise SystemExit("mem.c: xf_untag yok")
if text.count("{") != text.count("}"):
    raise SystemExit("mem.c: parantez dengesiz")
sys.stderr.write("build_termux_proot: mem.c untag yardimcisi doğrulandi\n")
PY



# ── ARM64 TBI/MTE etiket sıyırma + read_string dürüst errno + tanı ──────────
# KÖK NEDEN (cihazda KANITLANDI):
#     XF:a1src src=0xb40000788c8b7c00 fail=-5 nr=221
# nr=221 (execve) => register okuması doğru. Adres iki çalıştırmada farklı
# (ASLR) => gerçek bir gösterici. AMA üst byte 0xb4 = ARM64 TBI/MTE etiketi.
#
# ptrace(PTRACE_PEEKDATA) ve process_vm_* bu etiketi YOK SAYMAZ: find_vma()
# adresi TASK_SIZE dışına iter ve EIO döner. Çekirdek normal bellek erişiminde
# untagged_addr() ile etiketi kendisi sıyırir, fakat ptrace/process_vm yolu
# sıyırmaz. Ayrıca read_string her errno'yu -EFAULT olarak maskeliyordu.
#
# YAMALAR SIRASIYLA:
#   (1) xf_untag yardımcı (tüm PEEKDATA'dan ÖNCE — read_data önce gelir)
#   (2) read_string: gerçek errno + süslü parantez + xf_untag
#   (3) read_data'daki kalan PEEKDATA'lar + process_vm_readv uzak adresi
#   (4) KESİN TANI: neden başarısız? (kısa, ekrana sığan satırlar)

# (1) xf_untag
python3 - "$BASE_SOURCE/src/tracee/mem.c" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text()
if "static inline void *xf_untag" in text:
    sys.stderr.write("build_termux_proot: mem.c xf_untag zaten mevcut\n")
    sys.exit(0)

helper = (
    "/* XF: ARM64 TBI/MTE etiketini sıyır. Çekirdeğin untagged_addr()\n"
    " * yaptığının aynısı; ptrace/process_vm_* için gerekli. */\n"
    "static inline void *xf_untag(const void *p)\n"
    "{\n"
    "\treturn (void *)((uintptr_t)p & (uintptr_t)0x00FFFFFFFFFFFFFFULL);\n"
    "}\n"
    "\n"
)
inc = '#include "arch.h"            /* word_t, NO_MISALIGNED_ACCESS */\n'
if inc not in text:
    raise SystemExit("mem.c: arch.h include çapasi bulunamadi")
text = text.replace(inc, inc + "\n" + helper, 1)

if "#include <stdint.h>" not in text:
    text = text.replace(
        "#include <errno.h>      /* errno, */",
        "#include <errno.h>      /* errno, */\n"
        "#include <stdint.h>     /* uintptr_t, */", 1)

path.write_text(text)
sys.stderr.write("build_termux_proot: mem.c xf_untag yardimcisi eklendi\n")
PY

python3 - "$BASE_SOURCE/src/tracee/mem.c" <<'PY'
from pathlib import Path
import sys

text = Path(sys.argv[1]).read_text()
if "static inline void *xf_untag" not in text:
    raise SystemExit("mem.c: xf_untag tanimi yok")
if text.count("{") != text.count("}"):
    raise SystemExit("mem.c: parantez dengesiz")
sys.stderr.write("build_termux_proot: mem.c xf_untag doğrulandi\n")
PY

# (2) read_string: gerçek errno + süslü parantez + xf_untag
python3 - "$BASE_SOURCE/src/tracee/mem.c" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text()
if "read_string: gerçek errno" in text:
    sys.stderr.write("build_termux_proot: mem.c errno yamasi zaten mevcut\n")
    sys.exit(0)

reps = [
    # read_string döngü PEEKDATA (2 sekme)
    (
        "\t\tword = ptrace(PTRACE_PEEKDATA, tracee->pid, src + i, NULL);\n"
        "\t\tif (errno != 0)\n"
        "\t\t\treturn -EFAULT;\n",
        "\t\tword = ptrace(PTRACE_PEEKDATA, tracee->pid,\n"
        "\t\t             xf_untag(src + i), NULL);\n"
        "\t\tif (errno != 0) {\n"
        "\t\t\t/* XF: read_string: gerçek errno'yu döndür (maskeleme yok). */\n"
        "\t\t\treturn -errno;\n"
        "\t\t}\n",
    ),
    # read_string son kısmi kelime PEEKDATA (1 sekme)
    (
        "\tword = ptrace(PTRACE_PEEKDATA, tracee->pid, src + i, NULL);\n"
        "\tif (errno != 0)\n"
        "\t\treturn -EFAULT;\n",
        "\tword = ptrace(PTRACE_PEEKDATA, tracee->pid,\n"
        "\t     xf_untag(src + i), NULL);\n"
        "\tif (errno != 0) {\n"
        "\t\t/* XF: read_string: gerçek errno'yu döndür (maskeleme yok). */\n"
        "\t\treturn -errno;\n"
        "\t}\n",
    ),
]

n = 0
for old, new in reps:
    if old in text:
        text = text.replace(old, new, 1)
        n += 1
if n != 2:
    raise SystemExit("mem.c: errno yamasi hedefleri bulunamadi (%d/2)" % n)

path.write_text(text)
sys.stderr.write("build_termux_proot: mem.c errno+untag yamasi eklendi (2/2)\n")
PY

python3 - "$BASE_SOURCE/src/tracee/mem.c" <<'PY'
from pathlib import Path
import sys

text = Path(sys.argv[1]).read_text()
if text.count("read_string: gerçek errno") != 2:
    raise SystemExit("mem.c: 2 errno yamasi bekleniyor, %d var"
                     % text.count("read_string: gerçek errno"))
# 2 (ilk tur) veya 4 (read_data da yamalandiktan sonra) kabul edilir.
if text.count("xf_untag(src + i)") not in (2, 4):
    raise SystemExit("mem.c: read_string untag bekleniyor, %d var"
                     % text.count("xf_untag(src + i)"))
if text.count("{") != text.count("}"):
    raise SystemExit("mem.c: parantez dengesiz")
sys.stderr.write("build_termux_proot: mem.c errno+untag doğrulandi (2/2)\n")
PY

# (3) read_data'daki kalan PEEKDATA'lar + process_vm_readv uzak adresi
python3 - "$BASE_SOURCE/src/tracee/mem.c" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text()
if "xf_untag((uint8_t *)src + offset)" in text:
    sys.stderr.write("build_termux_proot: mem.c kalan untag zaten mevcut\n")
    sys.exit(0)

reps = [
    (
        "\t\tword = ptrace(PTRACE_PEEKDATA, tracee->pid, src + i, NULL);\n",
        "\t\tword = ptrace(PTRACE_PEEKDATA, tracee->pid,\n"
        "\t\t             xf_untag(src + i), NULL);\n",
    ),
    (
        "\tword = ptrace(PTRACE_PEEKDATA, tracee->pid, src + i, NULL);\n",
        "\tword = ptrace(PTRACE_PEEKDATA, tracee->pid,\n"
        "\t     xf_untag(src + i), NULL);\n",
    ),
    (
        "\t\tremote.iov_base = (uint8_t *)src + offset;\n",
        "\t\tremote.iov_base = (uint8_t *)xf_untag((uint8_t *)src + offset);\n",
    ),
]

n = 0
for old, new in reps:
    n += text.count(old)
    text = text.replace(old, new)
if n != 3:
    raise SystemExit("mem.c: kalan untag hedefleri bulunamadi (%d/3)" % n)

path.write_text(text)
sys.stderr.write("build_termux_proot: mem.c kalan untag eklendi (3/3)\n")
PY

python3 - "$BASE_SOURCE/src/tracee/mem.c" <<'PY'
from pathlib import Path
import sys

text = Path(sys.argv[1]).read_text()
if text.count("xf_untag(src + i)") != 4:
    raise SystemExit("mem.c: 4 PEEKDATA untag bekleniyor, %d var"
                     % text.count("xf_untag(src + i)"))
if "xf_untag((uint8_t *)src + offset)" not in text:
    raise SystemExit("mem.c: PVMRV untag yok")
d = text.index("static inline void *xf_untag")
if d > text.index("ptrace(PTRACE_PEEKDATA"):
    raise SystemExit("mem.c: untag tanimi kullanimdan SONRA")
if text.count("{") != text.count("}"):
    raise SystemExit("mem.c: parantez dengesiz")
sys.stderr.write("build_termux_proot: mem.c untag yamasi doğrulandi (5/5)\n")
PY

# (4) KESİN TANI — kısa, telefon ekranına sığan satırlar.
python3 - "$BASE_SOURCE/src/tracee/mem.c" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text()
if "xf_report_peek_fail" in text:
    sys.stderr.write("build_termux_proot: mem.c tani yamasi zaten mevcut\n")
    sys.exit(0)

diag = (
    "\t\t\t/* XF: read_string: gerçek errno'yu döndür (maskeleme yok). */\n"
    "\t\t\treturn -errno;\n"
)
diag_new = (
    "\t\t\t/* XF: read_string: gerçek errno'yu döndür (maskeleme yok). */\n"
    "\t\t\txf_report_peek_fail(tracee, src + i, errno);\n"
    "\t\t\treturn -errno;\n"
)
if diag not in text:
    raise SystemExit("mem.c: tani yamasi hedefi bulunamadi")
text = text.replace(diag, diag_new, 1)

helper = (
    '/* XF: PEEKDATA/process_vm_readv neden basarisiz? Kisa, telefon\n'
    ' * ekranina sigan tani. Uid satiri non-dumpable sureclerde sifirlanir. */\n'
    'static void xf_report_peek_fail(const Tracee *tracee, const void *addr, int err)\n'
    '{\n'
    '\tchar p[64];\n'
    '\tchar b[1024];\n'
    '\tconst char *uid = "?";\n'
    '\tint fd;\n'
    '\tsnprintf(p, sizeof(p), "/proc/%d/status", (int)tracee->pid);\n'
    '\tfd = open(p, O_RDONLY);\n'
    '\tif (fd >= 0) {\n'
    '\t\tssize_t r = read(fd, b, sizeof(b) - 1);\n'
    '\t\tclose(fd);\n'
    '\t\tif (r > 0) {\n'
    '\t\t\tchar *u;\n'
    "\t\t\tb[r] = '\\0';\n"
    '\t\t\tu = strstr(b, "\\nUid:");\n'
    '\t\t\tif (u != NULL) {\n'
    "\t\t\t\tchar *e = strchr(u, '\\n');\n"
    '\t\t\t\tif (e != NULL) *e = \'\\0\';\n'
    '\t\t\t\tuid = u + 1;\n'
    '\t\t\t}\n'
    '\t\t}\n'
    '\t}\n'
    '\tfprintf(stderr, "XF:PTRACE errno=%d addr=%p %s\\n", err,\n'
    '\t        (void *)addr, uid);\n'
    '}\n'
    '\n'
    'static inline void *xf_untag(const void *p)\n'
)
text = text.replace('static inline void *xf_untag(const void *p)\n', helper, 1)

old_p = (
    "\t\tstatus = process_vm_readv(tracee->pid, &local, 1, &remote, 1, 0);\n"
    "\t\tif ((size_t) status != size)\n"
    "\t\t\tgoto fallback;\n"
)
new_p = (
    "\t\tstatus = process_vm_readv(tracee->pid, &local, 1, &remote, 1, 0);\n"
    "\t\tif ((size_t) status != size) {\n"
    '\t\t\t/* XF: PVMRV errno=%d (birincil yol) */\n'
    '\t\t\tfprintf(stderr, "XF:PVMRV errno=%d addr=%p\\n", errno,\n'
    '\t\t\t        (void *)((uint8_t *)src + offset));\n'
    '\t\t\tgoto fallback;\n'
    '\t\t}\n'
)
if old_p in text:
    text = text.replace(old_p, new_p, 1)

for inc, anchor in (
    ("#include <fcntl.h>", "#include <sys/uio.h>    /* process_vm_*, struct iovec, */"),
    ("#include <stdio.h>", "#include <sys/uio.h>    /* process_vm_*, struct iovec, */"),
):
    if inc not in text:
        text = text.replace(anchor, anchor + "\n" + inc, 1)

path.write_text(text)
sys.stderr.write("build_termux_proot: mem.c tani yamasi eklendi\n")
PY

python3 - "$BASE_SOURCE/src/tracee/mem.c" <<'PY'
from pathlib import Path
import sys

text = Path(sys.argv[1]).read_text()
if "xf_report_peek_fail" not in text:
    raise SystemExit("mem.c: xf_report_peek_fail yok")
if "XF:PVMRV" not in text:
    raise SystemExit("mem.c: XF:PVMRV yok")
for h in ("fcntl.h", "stdio.h"):
    if "#include <" + h + ">" not in text:
        raise SystemExit("mem.c: %s include'u yok" % h)
if text.count("{") != text.count("}"):
    raise SystemExit("mem.c: parantez dengesiz")
sys.stderr.write("build_termux_proot: mem.c tani yamasi dogrulandi\n")
PY

# ── tanı yaması: translate_execve_enter BAŞINDA tracer ölçümü ───────────────
# Dar telefon ekranında kesilen uzun satırlar yüzünden tanılar görünmüyordu.
# Bu yama hatanın HEMEN YANINA, tracer tarafından tek kısa satır basar:
# tracee'nin gerçek dumpable durumu (/proc/<pid>/status "Uid:" satırı
# non-dumpable süreçlerde sıfırlanır — güvenilir proxy).
python3 - "$BASE_SOURCE/src/execve/enter.c" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text()
if "XF:E pid=" in text:
    sys.stderr.write("build_termux_proot: execve tracer tanı yaması zaten mevcut\n")
    sys.exit(0)

anchor = "int translate_execve_enter(Tracee *tracee)\n{\n"
if anchor not in text:
    raise SystemExit("execve/enter.c: translate_execve_enter bulunamadi")

inject = (
    "int translate_execve_enter(Tracee *tracee)\n"
    "{\n"
    "\t/* XF:E - hata satirinin hemen yaninda, tracer tarafi olcum. */\n"
    "\t{\n"
    "\t\tchar xf_p[64];\n"
    "\t\tchar xf_b[1024];\n"
    "\t\tconst char *xf_uid = \"?\";\n"
    "\t\tint xf_fd;\n"
    "\t\tsnprintf(xf_p, sizeof(xf_p), \"/proc/%d/status\", (int)tracee->pid);\n"
    "\t\txf_fd = open(xf_p, O_RDONLY);\n"
    "\t\tif (xf_fd >= 0) {\n"
    "\t\t\tssize_t xf_r = read(xf_fd, xf_b, sizeof(xf_b) - 1);\n"
    "\t\t\tclose(xf_fd);\n"
    "\t\t\tif (xf_r > 0) {\n"
    "\t\t\t\tchar *u;\n"
    "\t\t\t\txf_b[xf_r] = '\\0';\n"
    "\t\t\t\tu = strstr(xf_b, \"\\nUid:\");\n"
    "\t\t\t\tif (u != NULL) {\n"
    "\t\t\t\t\tchar *e = strchr(u, '\\n');\n"
    "\t\t\t\t\tif (e != NULL) *e = '\\0';\n"
    "\t\t\t\t\txf_uid = u + 1;\n"
    "\t\t\t\t}\n"
    "\t\t\t}\n"
    "\t\t}\n"
    "\t\tfprintf(stderr, \"XF:E pid=%d %s\\n\", (int)tracee->pid, xf_uid);\n"
    "\t}\n"
)
text = text.replace(anchor, inject, 1)

if "#include <fcntl.h>" not in text:
    text = text.replace(
        "#include <sys/types.h>  /* lstat(2), lseek(2), */",
        "#include <fcntl.h>      /* open(2), O_RDONLY, */\n"
        "#include <sys/types.h>  /* lstat(2), lseek(2), */", 1)
if "#include <stdio.h>" not in text:
    text = text.replace(
        "#include <string.h>     /* strlen(3), strcpy(3), */",
        "#include <stdio.h>      /* fprintf(3), snprintf(3), */\n"
        "#include <string.h>     /* strlen(3), strcpy(3), */", 1)

path.write_text(text)
sys.stderr.write("build_termux_proot: execve tracer tanı yaması eklendi\n")
PY

python3 - "$BASE_SOURCE/src/execve/enter.c" <<'PY'
from pathlib import Path
import sys

text = Path(sys.argv[1]).read_text()
if "XF:E pid=" not in text:
    raise SystemExit("execve/enter.c: XF:E tanı satırı yok")
if "#include <fcntl.h>" not in text or "#include <stdio.h>" not in text:
    raise SystemExit("execve/enter.c: fcntl.h/stdio.h include'lari yok")
if text.count("{") != text.count("}"):
    raise SystemExit("execve/enter.c: parantez dengesiz")
sys.stderr.write("build_termux_proot: execve tracer tanı yaması doğrulandi\n")
PY

# ── tanı yaması: tracee Uid proxy'si + kısa hata satırı ─────────────────────
# Dar telefon ekranı satırları sağdan kesiyor ("basaris", "I/0"). Uzun ayrı
# tanı satırları bu yüzden hiç görünmüyor. Bu yama (a) tek kısa yardımcı
# fonksiyon ekler: tracee'nin /proc/<pid>/status "Uid:" satırı — non-dumpable
# süreçlerde sıfırlanır, yani dumpable durumunun güvenilir proxy'si;
# (b) adım-1 hata satırını kısaltıp bu bilgiyi AYNI satıra koyar.
python3 - "$BASE_SOURCE/src/execve/enter.c" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text()
if "xf_uid_of" in text:
    sys.stderr.write("build_termux_proot: execve UID yardimcisi zaten mevcut\n")
    sys.exit(0)

helper = (
    "static const char *xf_uid_of(const Tracee *tracee)\n"
    "{\n"
    "\tstatic char xf_buf[160];\n"
    "\tchar p[64];\n"
    "\tchar b[1024];\n"
    "\tint fd;\n"
    "\tsnprintf(p, sizeof(p), \"/proc/%d/status\", (int)tracee->pid);\n"
    "\tfd = open(p, O_RDONLY);\n"
    "\tif (fd < 0)\n"
    "\t\treturn \"Uid:?\";\n"
    "\t{\n"
    "\t\tssize_t r = read(fd, b, sizeof(b) - 1);\n"
    "\t\tclose(fd);\n"
    "\t\tif (r <= 0)\n"
    "\t\t\treturn \"Uid:?\";\n"
    "\t\tb[r] = '\\0';\n"
    "\t\t{\n"
    "\t\t\tchar *u = strstr(b, \"\\nUid:\");\n"
    "\t\t\tchar *e;\n"
    "\t\t\tif (u == NULL)\n"
    "\t\t\t\treturn \"Uid:?\";\n"
    "\t\t\te = strchr(u, '\\n');\n"
    "\t\t\tif (e != NULL)\n"
    "\t\t\t\t*e = '\\0';\n"
    "\t\t\tsnprintf(xf_buf, sizeof(xf_buf), \"%s\", u + 1);\n"
    "\t\t}\n"
    "\t}\n"
    "\treturn xf_buf;\n"
    "}\n"
    "\n"
    "int translate_execve_enter(Tracee *tracee)\n"
    "{\n"
)
anchor = "int translate_execve_enter(Tracee *tracee)\n{\n"
if anchor not in text:
    raise SystemExit("execve/enter.c: translate_execve_enter bulunamadi")
text = text.replace(anchor, helper, 1)

# adım-1 hata satırını KISALT (telefon ekranı sağdan kesiyor) ve Uid
# bilgisini AYNI satıra koy. Notu oluşturan yama aşağıda çalıştığı için
# kısaltma orada yapılır; burada yalnızca yardımcı fonksiyon eklenir.
if "#include <fcntl.h>" not in text:
    text = text.replace(
        "#include <sys/types.h>  /* lstat(2), lseek(2), */",
        "#include <fcntl.h>      /* open(2), O_RDONLY, */\n"
        "#include <sys/types.h>  /* lstat(2), lseek(2), */", 1)
if "#include <stdio.h>" not in text:
    text = text.replace(
        "#include <string.h>     /* strlen(3), strcpy(3), */",
        "#include <stdio.h>      /* snprintf(3), */\n"
        "#include <string.h>     /* strlen(3), strcpy(3), */", 1)

path.write_text(text)
sys.stderr.write("build_termux_proot: execve UID yardimcisi eklendi\n")
PY

python3 - "$BASE_SOURCE/src/execve/enter.c" <<'PY'
from pathlib import Path
import sys

text = Path(sys.argv[1]).read_text()
if "xf_uid_of" not in text:
    raise SystemExit("execve/enter.c: xf_uid_of yok")
# Not: "XF:a1 fail=" satirini ADIM yamasi (asagida) uretir; burada
# kontrol edilmez, cunku bu blok ondan ONCE calisir.
if "#include <fcntl.h>" not in text or "#include <stdio.h>" not in text:
    raise SystemExit("execve/enter.c: fcntl.h/stdio.h include'lari yok")
if text.count("{") != text.count("}"):
    raise SystemExit("execve/enter.c: parantez dengesiz")
sys.stderr.write("build_termux_proot: execve UID yardimcisi doğrulandi\n")
PY

# ── tanı yaması: get_sysarg_path basarisizliginda konuk ADRESiNİ bas ────────
# Cihaz kanıtı: "XF:a1 fail=-5 Uid: 10500" → tracee DUMPABLE (gerçek uid,
# sıfırlanmamış). Yani dumpable/prctl reddi DEĞİL. -5 = EIO ⇒
# ptrace(PEEKDATA) adresi GEÇERSİZ. Kalan tek bilinmeyen: okunan konuk
# adresi (src = SYSARG_1 registerinin kendisi). peek_reg ÖNBELLEĞE alınmış
# registeri kullandığı için register bozuksa adres de çöptür.
python3 - "$BASE_SOURCE/src/syscall/syscall.c" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text()
if "XF:a1src" in text:
    sys.stderr.write("build_termux_proot: syscall.c adres tanı yaması zaten mevcut\n")
    sys.exit(0)

old = (
    "\t/* Get the path from the tracee's memory space. */\n"
    "\tsize = read_path(tracee, path, src);\n"
    "\tif (size < 0)\n"
    "\t\treturn size;\n"
)
new = (
    "\t/* Get the path from the tracee's memory space. */\n"
    "\tsize = read_path(tracee, path, src);\n"
    "\tif (size < 0) {\n"
    "\t\t/* XF:a1src - konuk adresi + hata kodu + syscall no (tek kisa satir).\n"
    "\t\t * SYSARG_NUM (ARM64'te x8) 221 ise gerçekten execve'deyiz. */\n"
    "\t\tfprintf(stderr, \"XF:a1src src=%p fail=%d nr=%ld\\n\", (void *)src,\n"
    "\t\t        size, (long)peek_reg(tracee, ORIGINAL, SYSARG_NUM));\n"
    "\t\treturn size;\n"
    "\t}\n"
)
if old not in text:
    raise SystemExit("syscall.c: get_sysarg_path hedefi bulunamadi")
text = text.replace(old, new, 1)

if "#include <stdio.h>" not in text:
    lines = text.split("\n")
    idx = next(i for i, l in enumerate(lines) if l.startswith("#include <errno.h>"))
    lines.insert(idx, "#include <stdio.h>   /* fprintf(3), */")
    text = "\n".join(lines)

path.write_text(text)
sys.stderr.write("build_termux_proot: syscall.c adres tanı yaması eklendi\n")
PY

python3 - "$BASE_SOURCE/src/syscall/syscall.c" <<'PY'
from pathlib import Path
import sys

text = Path(sys.argv[1]).read_text()
if "XF:a1src" not in text:
    raise SystemExit("syscall.c: XF:a1src yok")
if "#include <stdio.h>" not in text:
    raise SystemExit("syscall.c: stdio.h include'u yok")
if text.count("{") != text.count("}"):
    raise SystemExit("syscall.c: parantez dengesiz")
sys.stderr.write("build_termux_proot: syscall.c adres tanı yaması doğrulandi\n")
PY

# ── tanı yaması: translate_execve_enter adım adım ───────────────────────────
# Cihazda: execve("/usr/bin/bash"): Bad address (EFAULT), çıkış 1. Bu hata
# print_execve_help'tan gelir (cli.c:488) yani launch_process başarısız olmuştur;
# zincir: execvp → execve → translate_execve_enter → -EFAULT. Fonksiyonun 6
# adımı var (yol oku, shebang, ELF, interp, loader yolu, loader'ı yaz) ve
# hangisinin patladığı bilinmiyor. Her adımı verbose 1'de görünür kıl.
python3 - "$BASE_SOURCE/src/execve/enter.c" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text()
MARK = "XF: adim"
if MARK in text:
    sys.stderr.write("build_termux_proot: execve adım tanı yaması zaten mevcut\n")
    sys.exit(0)

reps = [
    # 1) konuk yolu okuma
    (
        "\tstatus = get_sysarg_path(tracee, user_path, SYSARG_1);\n"
        "\tif (status < 0)\n"
        "\t\treturn status;\n",
        "\tstatus = get_sysarg_path(tracee, user_path, SYSARG_1);\n"
        "\tif (status < 0) {\n"
        "\t\tnote(tracee, WARNING, INTERNAL, \"XF:a1 fail=%d %s\", status,\n"
        "\t\t      xf_uid_of(tracee));\n"
        "\t\treturn status;\n"
        "\t}\n"
        "\tnote(tracee, WARNING, INTERNAL, \"XF: adim 1/6 konuk yolu okundu: %s\", user_path);\n",
    ),
    # 2) shebang / host yolu
    (
        "\tstatus = expand_shebang(tracee, host_path, user_path);\n"
        "\tif (status < 0)\n"
        "\t\t/* The Linux kernel actually returns -EACCES when\n"
        "\t\t * trying to execute a directory.  */\n"
        "\t\treturn status == -EISDIR ? -EACCES : status;\n",
        "\tstatus = expand_shebang(tracee, host_path, user_path);\n"
        "\tif (status < 0) {\n"
        "\t\tnote(tracee, WARNING, INTERNAL, \"XF: adim 2 expand_shebang basarisiz: %d\", status);\n"
        "\t\treturn status == -EISDIR ? -EACCES : status;\n"
        "\t}\n"
        "\tnote(tracee, WARNING, INTERNAL, \"XF: adim 2/6 host yolu: %s\", host_path);\n",
    ),
    # 3) ELF
    (
        "\tstatus = extract_load_info(tracee, tracee->load_info);\n"
        "\tif (status < 0)\n"
        "\t\treturn status;\n",
        "\tstatus = extract_load_info(tracee, tracee->load_info);\n"
        "\tif (status < 0) {\n"
        "\t\tnote(tracee, WARNING, INTERNAL, \"XF: adim 3 extract_load_info(ELF) basarisiz: %d\", status);\n"
        "\t\treturn status;\n"
        "\t}\n"
        "\tnote(tracee, WARNING, INTERNAL, \"XF: adim 3/6 ELF okundu, interp=%s\",\n"
        "\t     tracee->load_info->interp != NULL ? \"var\" : \"yok\");\n",
    ),
    # 4) interpreter ELF
    (
        "\t\tstatus = extract_load_info(tracee, tracee->load_info->interp);\n"
        "\t\tif (status < 0)\n"
        "\t\t\treturn status;\n",
        "\t\tstatus = extract_load_info(tracee, tracee->load_info->interp);\n"
        "\t\tif (status < 0) {\n"
        "\t\t\tnote(tracee, WARNING, INTERNAL, \"XF: adim 4 extract_load_info(interp) basarisiz: %d\", status);\n"
        "\t\t\treturn status;\n"
        "\t\t}\n",
    ),
    # 5) loader yolu
    (
        "\tloader_path = get_loader_path(tracee);\n"
        "\tif (loader_path == NULL)\n"
        "\t\treturn -ENOENT;\n",
        "\tloader_path = get_loader_path(tracee);\n"
        "\tif (loader_path == NULL) {\n"
        "\t\tnote(tracee, WARNING, INTERNAL, \"XF: adim 5 get_loader_path NULL (PROOT_LOADER ayarlı mı?)\");\n"
        "\t\treturn -ENOENT;\n"
        "\t}\n"
        "\tnote(tracee, WARNING, INTERNAL, \"XF: adim 5/6 loader yolu: %s\", loader_path);\n",
    ),
    # 6) loader yolunu konuğa yaz
    (
        "\tstatus = set_sysarg_path(tracee, loader_path, SYSARG_1);\n"
        "\tif (status < 0)\n"
        "\t\treturn status;\n",
        "\tstatus = set_sysarg_path(tracee, loader_path, SYSARG_1);\n"
        "\tif (status < 0) {\n"
        "\t\tnote(tracee, WARNING, INTERNAL, \"XF: adim 6 set_sysarg_path(loader) basarisiz: %d\", status);\n"
        "\t\treturn status;\n"
        "\t}\n"
        "\tnote(tracee, WARNING, INTERNAL, \"XF: adim 6/6 loader yolu konuğa yazıldı\");\n",
    ),
]

for old, new in reps:
    if old not in text:
        raise SystemExit("execve/enter.c: tanı yaması hedefi bulunamadı:\n" + old[:120])
    text = text.replace(old, new, 1)

path.write_text(text)
sys.stderr.write("build_termux_proot: execve adım tanı yaması eklendi (6 adım)\n")
PY

# doğrulama: 6 adımın tamamı işaretlenmiş
python3 - "$BASE_SOURCE/src/execve/enter.c" <<'PY'
from pathlib import Path
import sys

text = Path(sys.argv[1]).read_text()
for n in range(1, 7):
    if ("XF: adim %d" % n) not in text:
        raise SystemExit("execve/enter.c: XF adim %d işareti yok" % n)
sys.stderr.write("build_termux_proot: execve adım tanı yaması doğrulandi (6/6)\n")
PY

# ── tanı iletilerini KALDIR (kullanıcı "abuk subuk çıktı" şikâyeti) ────────
# XF: iletileri YALNIZCA ARM64 TBI/MTE kök-neden araştırması için eklenmişti.
# Kök neden bulunup cihazda doğrulandı (kabuk açılıyor); artık HER komutta
# birkaç satır gereksiz çıktı üretiyorlardı.
#   DAVRANIŞ DÜZELTMELERİNE DOKUNULMAZ: xf_untag (TBI/MTE), read_string
#   dürüst errno, prctl(PR_SET_DUMPABLE,1), statx, PT_TLS, x32-SIGSYS.
python3 "$ROOT_DIR/scripts/strip_proot_diagnostics.py" "$BASE_SOURCE/src"

# doğrulama: kullanıcıya görünen hiçbir XF: iletisi kalmadı (yorumlar hariç)
python3 - "$BASE_SOURCE/src" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1])
bad = []
for p in root.rglob('*'):
    if p.suffix not in ('.c', '.h'):
        continue
    for i, line in enumerate(p.read_text(errors='surrogateescape').split('\n'), 1):
        s = line.strip()
        if s.startswith(('*', '/*', '//')):
            continue
        if 'XF:' in line:
            bad.append('%s:%d' % (p, i))
if bad:
    raise SystemExit('XF: tanı iletisi hâlâ var: %s' % ', '.join(bad[:5]))
sys.stderr.write('build_termux_proot: XF: tanı iletileri temizlendi\n')
PY

# doğrulama: davranış düzeltmeleri SAĞLAM (temizleyici yanlışlıkla silmemiş olmalı)
python3 - "$BASE_SOURCE/src" <<'PY'
import sys
from pathlib import Path

src = Path(sys.argv[1])
mem = (src / 'tracee' / 'mem.c').read_text()
if 'xf_untag(' not in mem:
    raise SystemExit('mem.c: xf_untag kayboldu (TBI/MTE düzeltmesi bozuldu)')
if '0x00FFFFFFFFFFFFFF' not in mem:
    raise SystemExit('mem.c: TBI/MTE maskesi kayboldu')
if 'return -errno' not in mem:
    raise SystemExit('mem.c: dürüst errno kayboldu')
if 'xf_report_peek_fail' in mem or 'xf_uid_of' in (src / 'execve' / 'enter.c').read_text():
    raise SystemExit('boşalan tanı yardımcıları hâlâ duruyor')
ev = (src / 'tracee' / 'event.c').read_text()
if 'PR_SET_DUMPABLE' not in ev:
    raise SystemExit('event.c: dumpable düzeltmesi kayboldu')
sys.stderr.write('build_termux_proot: davranış düzeltmeleri sağlam '
                 '(xf_untag / errno / dumpable)\n')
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

# ── talloc kaynağı (bir kez indir, her ABI için derle) ──────────────────────
# SHA-256 uyuşmazlığında sessizce devam ETMEZ (fail-closed): yanlış/eksik
# kaynakla üretilen tracer, cihazda SIGSYS'ten başka hiçbir şey açıklamaz.
TALLOC_SRC="$WORK_DIR/talloc-src"
fetch_verified() {
  # fetch_verified <çıktı> <beklenen-sha256> <url> [alternatif-url...]
  # api.github.com URL'lerine "Accept: application/vnd.github.raw" başlığı
  # eklenir (içerik API'si bu başlıkla ham dosya döndürür).
  local out="$1" want="$2"; shift 2
  local url hdr got
  for url in "$@"; do
    hdr=""
    case "$url" in
      https://api.github.com/*) hdr="Accept: application/vnd.github.raw" ;;
    esac
    echo "build_termux_proot: talloc indiriliyor url=$url"
    if [ -n "$hdr" ]; then
      curl --fail --location --silent --show-error --retry 2 \
        --connect-timeout 20 --max-time 180 -H "$hdr" "$url" -o "$out"
    else
      curl --fail --location --silent --show-error --retry 2 \
        --connect-timeout 20 --max-time 180 "$url" -o "$out"
    fi
    if [ -s "$out" ]; then
      got="$(sha256sum "$out" | awk '{print $1}')"
      if [ "$got" = "$want" ]; then
        echo "build_termux_proot: talloc sha256 doğrulandı sha256=$got"
        return 0
      fi
      echo "build_termux_proot: talloc SHA-256 uyuşmazlığı beklenen=$want gerçek=$got" >&2
    else
      echo "build_termux_proot: talloc indirmesi başarısız/boş url=$url" >&2
    fi
  done
  rm -f "$out"
  return 1
}

download_talloc() {
  mkdir -p "$TALLOC_SRC"
  # 1) raw CDN (CI'da hız sınırı yok) 2) github.com/.../raw/... yönlendirmesi
  # 3) api.github.com içerik API'si (hız sınırlı ama içerik birebir aynı)
  fetch_verified "$TALLOC_SRC/talloc.c" "$TALLOC_C_SHA256" \
    "https://raw.githubusercontent.com/samba-team/samba/$TALLOC_REF/lib/talloc/talloc.c" \
    "https://github.com/samba-team/samba/raw/$TALLOC_REF/lib/talloc/talloc.c" \
    "https://api.github.com/repos/samba-team/samba/contents/lib/talloc/talloc.c?ref=$TALLOC_REF" \
    || fail "talloc.c indirilemedi veya SHA-256 doğrulanamadı"
  fetch_verified "$TALLOC_SRC/talloc.h" "$TALLOC_H_SHA256" \
    "https://raw.githubusercontent.com/samba-team/samba/$TALLOC_REF/lib/talloc/talloc.h" \
    "https://github.com/samba-team/samba/raw/$TALLOC_REF/lib/talloc/talloc.h" \
    "https://api.github.com/repos/samba-team/samba/contents/lib/talloc/talloc.h?ref=$TALLOC_REF" \
    || fail "talloc.h indirilemedi veya SHA-256 doğrulanamadı"

  # Minimal replace.h: talloc.c yalnızca _PUBLIC_ (görünürlük makrosu), standart
  # tipler, MIN ve ifdef korumalı HAVE_* makrolarını replace.h'den alır; gerisi
  # standart C'dir. Sürüm define'ları Samba lib/talloc/wscript'inden
  # (VERSION='2.4.1'). Yerelde gcc ile doğrulandı: sıfır hata ve proot'un
  # kullandığı 31 talloc fonksiyonunun tamamı (talloc_reparent,
  # talloc_reference, talloc_set_destructor, talloc_unlink, talloc_array_length,
  # talloc_get_size, talloc_realloc, talloc_get_type_abort …) doğru çalışıyor.
  cat > "$TALLOC_SRC/replace.h" <<'EOF'
/* Minimal replace.h — talloc for Android/bionic.
 * Samba lib/replace/replace.h'inin talloc alt kümesi (LGPL-3.0).
 * talloc.c yalnızca _PUBLIC_, standart tipler, MIN ve ifdef korumalı HAVE_*
 * makrolarını buradan alır; gerisi standart C'dir. */
#ifndef _TALLOC_REPLACE_H_
#define _TALLOC_REPLACE_H_
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#define _PUBLIC_
#define TALLOC_BUILD_VERSION_MAJOR 2
#define TALLOC_BUILD_VERSION_MINOR 4
#define TALLOC_BUILD_VERSION_RELEASE 1
#define HAVE_CONSTRUCTOR_ATTRIBUTE 1
#define HAVE_VA_COPY 1
#ifndef MIN
#define MIN(a,b) (((a) < (b)) ? (a) : (b))
#endif
#endif
EOF
  echo "XVAULT_TERMUX_PROOT_TALLOC_SRC ref=$TALLOC_REF dir=$TALLOC_SRC"
}

download_talloc

# build_talloc <triple> <workdir>  →  <workdir> yazar (libtalloc.a burada)
build_talloc() {
  local triple="$1" work="$2"
  local cc="$NDK_BIN/${triple}${NDK_API}-clang"
  local ar="$NDK_BIN/llvm-ar"
  [ -x "$cc" ] || fail "NDK clang yok: $cc"
  [ -x "$ar" ] || fail "NDK llvm-ar yok: $ar"
  local obj="$work/talloc"
  mkdir -p "$obj"
  "$cc" -O2 -fPIC -I"$TALLOC_SRC" -c "$TALLOC_SRC/talloc.c" -o "$obj/talloc.o"
  "$ar" rcs "$obj/libtalloc.a" "$obj/talloc.o"
  [ -s "$obj/libtalloc.a" ] || fail "libtalloc.a üretilemedi (triple=$triple)"
  printf '%s\n' "$obj"
}

# ── PT_TLS hizalama düzeltmesi (bionic/Android) ─────────────────────────────
# Cihazda şu hata görüldü:
#   libc: error: ".../lib/arm64/libproot.so": executable's TLS section is 8
#         (skew 0), needs to be at least 64 for ARM64 private alignment
#   Kabuk sonlandı — çıkış 127
#
# Neden: statik libc.a'nin ürettiği PT_TLS p_align değeri 8'dir; bionic linker
# ANA ÇALIŞTIRILABİLİR dosyada aarch64 için en az 64 ister. Bu, NDK ile statik
# derlenen her ikilide karşılaşılan bilinen bir sorundur (7-Zip, syncthing,
# v2ray-plugin, rclone, foundry/forge aynı hatayı almıştır).
#
# Çözüm: bağlantıya, DOĞRUDAN .tbss bölümüne 64-byte hizalı yer ayıran küçük
# bir assembly nesnesi eklenir. Bu, .tdata/.tbss bölüm hizalamasını (ve
# dolayısıyla PT_TLS p_align'i) 64'e çeker ve bağlayıcı p_vaddr'i de hizalı
# yerleştirir — yani ELF tutarlı kalır. AŞIRI hizalama güvenlidir: çalışma
# zamanı TLS bloğunu 64'e hizalı adrese koyar, değişkenlerin ofsetleri
# değişmez (blok yalnızca birkaç byte büyür). Yerelde doğrulandı:
# PT_TLS ALIGN=8 -> 64 ve proot --help çalışmaya devam etti.
#
# Neden C yerine ASSEMBLY: NDK clang Android hedefinde __thread değişkenlerini
# EMULATED TLS'e (.emutls, normal veri bölümü) koyabilir (LLVM D64457 notu da
# bunu doğrular). O durumda .tbss hizalaması hiç değişmez ve PT_TLS 8 kalarak
# bionic tarafından reddedilir — aarch64 CI'da tam olarak bu gözlendi.
# Assembly, derleyicinin TLS modeli seçiminden bağımsız olarak gerçek .tbss
# bölümünü garanti eder.
TLS_ALIGN_S="$WORK_DIR/tls_align.S"
cat > "$TLS_ALIGN_S" <<'EOF'
/* PT_TLS p_align >= 64 (bionic/aarch64) için .tbss bölümüne 64-byte hizalı
 * yer ayır. Derleyicinin emulated TLS seçiminden bağımsızdır.
 * NOT 1: .balign kullanılır — .align mimariye göre anlam değiştirir (x86'te
 *   byte, ARM/AArch64'te 2^N); .balign HER mimaride byte demektir.
 * NOT 2: bölüm TİPİ (@nobits/%nobits) YAZILMAZ. 32-bit ARM GNU as bu konumda
 *   "%<type>" bekler, diğer mimariler "@<type>" — yazılırsa ARM'da
 *   "expected '%<type>' or \"<type>\"" hatası verir. .tbss adı zaten NOBITS
 *   TLS bölümü anlamına gelir; "awT" bayrağı (alloc/write/TLS) yeterlidir.
 * GPL-2.0 (termux/proot yamalarıyla aynı lisans). */
    .section .tbss,"awT"
    .balign 64
    .globl xfolder_tls_align_pad
xfolder_tls_align_pad:
    .zero 4
    .size xfolder_tls_align_pad, 4
EOF

# build_tls_align <triple> <workdir>  →  nesne dosyasının yolunu yazar
build_tls_align() {
  local triple="$1" work="$2"
  local cc="$NDK_BIN/${triple}${NDK_API}-clang"
  [ -x "$cc" ] || fail "NDK clang yok: $cc"
  local obj="$work/tls-align"
  mkdir -p "$obj"
  "$cc" -c "$TLS_ALIGN_S" -o "$obj/tls_align.o"
  [ -s "$obj/tls_align.o" ] || fail "tls_align.o üretilemedi (triple=$triple)"
  printf '%s\n' "$obj/tls_align.o"
}

# NOT: PT_TLS p_align'i POST-LINK YAMALAMAK DENENDİ ve GERİ ALINDI. Yalnızca
# p_align'i 8'den 64'e çevirmek, p_vaddr'ı hizalı yapmadığı için TUTARSIZ bir
# program başlığı üretir; yerelde test edildiğinde ikili SEGFAULT oldu
# (proot --help çöktü). O yüzden hizalama yalnızca BAĞLANTI seviyesinde,
# kukla TLS nesnesiyle çözülür — bağlayıcı p_vaddr/p_offset/p_align'i tutarlı
# yerleştirir.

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

# PT_TLS p_align denetimi. Bionic linker ANA ÇALIŞTIRILABİLİR dosyada
# aarch64/x86_64 için en az 64, 32-bit ARM için en az 16 ister; aksi halde
# çalışma anında "executable's TLS segment is underaligned" ile çöker
# (çıkış 127). Fail-closed: hizalama yetersizse derleme düşer.
verify_tls_align() {
  python3 - "$@" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
expected_class = int(sys.argv[2])
want = 64 if expected_class == 2 else 16
data = path.read_bytes()
order = "little" if data[5] == 1 else "big"
i32 = lambda o: int.from_bytes(data[o : o + 4], order)
i64 = lambda o: int.from_bytes(data[o : o + 8], order)
if expected_class == 2:
    phoff = i64(32)
    phentsize = data[54] | (data[55] << 8)
    phnum = data[56] | (data[57] << 8)
else:
    phoff = i32(28)
    phentsize = data[42] | (data[43] << 8)
    phnum = data[44] | (data[45] << 8)
found = None
for i in range(phnum):
    off = phoff + i * phentsize
    if i32(off) == 7:  # PT_TLS
        found = i64(off + 48) if expected_class == 2 else i32(off + 28)
        break
if found is None:
    raise SystemExit("PT_TLS bölümü yok (beklenmeyen)")
if found < want:
    raise SystemExit(
        f"PT_TLS hizalaması yetersiz: {found} (bionic en az {want} ister) — "
        "tls_align nesnesi bağlantıya eklenmemiş olabilir"
    )
sys.stderr.write(f"PT_TLS align={found} (en az {want}) tamam\n")
PY
}

for ABI in arm64-v8a armeabi-v7a x86_64; do
  case "$ABI" in
    arm64-v8a)
      EXPECTED_MACHINE=183 # EM_AARCH64
      EXPECTED_CLASS=2      # ELFCLASS64
      LOADER_TRIPLE="aarch64-linux-android"
      LOADER_ADDRESS="0x2000000000"
      ;;
    armeabi-v7a)
      EXPECTED_MACHINE=40  # EM_ARM
      EXPECTED_CLASS=1     # ELFCLASS32
      LOADER_TRIPLE="armv7a-linux-androideabi"
      LOADER_ADDRESS="0x20000000" # termux/proot değeri (v5.3.0: 0x10000000)
      ;;
    x86_64)
      EXPECTED_MACHINE=62  # EM_X86_64
      EXPECTED_CLASS=2     # ELFCLASS64
      LOADER_TRIPLE="x86_64-linux-android"
      LOADER_ADDRESS="0x600000000000"
      ;;
    *) fail "Desteklenmeyen ABI: $ABI" ;;
  esac

  # ── TRACER derleyicisi: NDK clang + bionic (Debian cross-gcc DEĞİL) ───────
  # Bu, "Kabuk sonlandı — sinyal 31" (SIGSYS) hatasının KÖK NEDENİ çözümüdür.
  # Debian glibc'nin stat()'i statx (syscall 291) çağırır; Android'in KENDİ
  # seccomp filtirisi bu syscall'ı KILL_PROCESS ile sonlandırır ve uygulamanın
  # kendi filtirinin KILL'ı geçersiz kılma şansı yoktur (additif filtrelerde
  # EN YÜKSEK aksiyon kazanır: KILL_PROCESS > ERRNO > TRACE/USER_NOTIF).
  # Bionic'nin stat()'i fstatat kullanır; statx/openat2/faccessat2/pidfd_open
  # yoluna hiç girmez. Termux'un kendi proot'u da bu yüzden NDK/bionic ile
  # derlenir ve aynı cihazda sorunsuz çalışır.
  TRACER_TRIPLE="$LOADER_TRIPLE"
  CC="$NDK_BIN/${TRACER_TRIPLE}${NDK_API}-clang"
  [ -x "$CC" ] || fail "NDK clang yok ($ABI): $CC"

  SRC_DIR="$WORK_DIR/build/$ABI/proot-$VERSION"
  rm -rf "$(dirname "$SRC_DIR")"
  mkdir -p "$(dirname "$SRC_DIR")"
  cp -a "$BASE_SOURCE" "$SRC_DIR"

  # ── talloc: NDK clang + bionic için derle (glibc libtalloc-dev DEĞİL) ─────
  # Debian'un libtalloc-dev'i glibc'ye bağlıdır; NDK clang ile statik tracer'a
  # verilemez. talloc.c yalnızca 15 satırlık replace.h ister (yerelde gcc ile
  # doğrulandı), bu yüzden kaynaktan derlenip libtalloc.a olarak verilir.
  TALLOC_DIR="$(build_talloc "$TRACER_TRIPLE" "$WORK_DIR/build/$ABI")" \
    || fail "talloc derlenemedi ($ABI triple=$TRACER_TRIPLE)"
  # talloc.h + replace.h İNDİRME dizininde ($TALLOC_SRC), libtalloc.a ise
  # derleme çıktısında ($TALLOC_DIR). proot kaynağı <talloc.h> (köşeli
  # parantez) ile dahil ettiği için her iki yol da verilmeli.
  TALLOC_CFLAGS="-I$TALLOC_SRC -I$TALLOC_DIR"
  TALLOC_LIBS="-L$TALLOC_DIR -ltalloc"
  echo "XVAULT_TERMUX_PROOT_STEP abi=$ABI step=talloc inc=$TALLOC_CFLAGS lib=$TALLOC_LIBS"

  # ── PT_TLS hizalama düzeltmesi (bionic) ──────────────────────────────────
  TLS_ALIGN_OBJ="$(build_tls_align "$TRACER_TRIPLE" "$WORK_DIR/build/$ABI")" \
    || fail "tls_align derlenemedi ($ABI triple=$TRACER_TRIPLE)"
  echo "XVAULT_TERMUX_PROOT_STEP abi=$ABI step=tls-align obj=$TLS_ALIGN_OBJ"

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
  # CC açıkça verilir: makefile `CC ?= $(CROSS_COMPILE)gcc` (?) demek ki
  # ENV'daki CC varsa onu KORUR — CI runner'ı CC'yi export edebiliyor, o yüzden
  # açık vermek hem env'i hem `?=`'ı geçersiz kılar. LD=$(CC) olduğundan bağlantı
  # da aynı NDK clang ile yapılır (skipping-incompatible/usr/bin/ld uyarısı da
  # biter). CROSS_COMPILE kasıtlı olarak boştur: makefile `STRIP ?=
  # $(CROSS_COMPILE)strip` gibi araçlara düşer, böylece Debian cross-aracı hiç
  # devreye girmez (objcopy/strip "architecture UNKNOWN" hataları da biter).
  MAKE_ARGS=(
    CROSS_COMPILE=
    CC="$CC"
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
    # KORUNUYOR: tracer'ın kendi SECCOMP_RET_TRACE filtresi derlenir ve
    # enable_syscall_filtering() hazır kalır, ANCAK uygulama tarafında
    # PROOT_NO_SECCOMP=1 bilinçli olarak set edilir — çünkü bu filtre
    # konukta açıkken konuğun İLK execve'si EFAULT alıyor (cihazda ölçüldü),
    # kapalıyken ptrace yoluyla sorunsuz çevriliyor. Android seccomp'unun
    # KILL_PROCESS yaptığı yeni syscall'lar zaten uygulamanın allowlist'inde
    # izinli. Uygulamanın allowlist filtresi ayrı bir süreçte (tracer) kurulur
    # → çakışma olmaz.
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
    # -fPIC: hem PIE hem PIE-olmayan statik bağlantıyla uyumludur (bağlantı
    # bayrakları aşağıda denenir). LDFLAGS BURADA DEĞİL: bionic'te -static ile
    # PIE birlikte verilemediği için birden fazla bağlantı bayrağı kümesi
    # denenir (aşağıdaki döngü).
    # NOT: buraya "-include string.h" GÜVENLİK AĞI olarak EKLENMEZ. proot'un
    # loader/loader.c'si kendi `basename`'ini tanımlar (static inline word_t
    # basename(word_t)) ve -D_GNU_SOURCE ile <string.h>'nin POSIX basename'i
    # çakışır ⇒ "conflicting types for 'basename'" hatası (yerelde doğrulandı).
    # Eksik <string.h> gerektiği BİLİNEN tek dosyaya (ashmem_memfd.c) yama
    # uygulanır; toplu -include kullanılmaz.
    CFLAGS="-g -Wall -Wextra -O2 -fPIC $TALLOC_CFLAGS $UNBUNDLE_DEF"
  )

  # ── TRACER (NDK clang + bionic, statik) ──────────────────────────────────
  echo "XVAULT_TERMUX_PROOT_STEP abi=$ABI step=tracer cc=$CC talloc_libs=$TALLOC_LIBS"
  BUILT="$SRC_DIR/src/proot"
  make -C "$SRC_DIR/src" clean "${MAKE_ARGS[@]}"

  # Bionic'te `-static` ile PIE birlikte verilemez (rcrt1.o yoktur) ve NDK
  # sürümüne göre sürücü `-pie`'yi kendiliğinden ekleyebilir. Bu sandbox'ta NDK
  # bulunmadığı için tek bir bayrak seçimine körü körüne güvenilemez; bu yüzden
  # birden fazla bağlantı bayrağı kümesi denenir ve PT_INTERP İÇERMEYEN ilk
  # geçerli ELF kazanır. Yalnızca LDFLAGS değiştiği için ikinci deneme
  # nesneleri yeniden derlemez, sadece bağlantıyı tekrar kurar.
  LINK_FLAG_SETS=( "-static -fno-pie -no-pie" "-static" )
  TRACER_LINKED=0
  TRACER_LINK_USED=""
  for LINK_FLAGS in "${LINK_FLAG_SETS[@]}"; do
    echo "XVAULT_TERMUX_PROOT_STEP abi=$ABI step=tracer-link flags=$LINK_FLAGS"
    # $TLS_ALIGN_OBJ: PT_TLS p_align'i 64'e çıkaran kukla TLS nesnesi (bionic).
    # LINK kuralı `$(LD) -o $@ $^ $(LDFLAGS)` olduğundan LDFLAGS'a konan nesne
    # bağlantıya dahil edilir; loader/loader ayrı LOADER_LDFLAGS kullandığı için
    # etkilenmez.
    if ! make -C "$SRC_DIR/src" proot "${MAKE_ARGS[@]}" \
        LDFLAGS="$LINK_FLAGS -Wl,-z,noexecstack $TALLOC_LIBS $TLS_ALIGN_OBJ"; then
      echo "build_termux_proot: tracer derlemesi başarısız abi=$ABI flags=$LINK_FLAGS" >&2
      continue
    fi
    [ -s "$BUILT" ] || { echo "build_termux_proot: tracer çıktısı boş abi=$ABI" >&2; continue; }
    if verify_elf "$BUILT" "$EXPECTED_MACHINE" "$EXPECTED_CLASS" 200000 12000000 1; then
      TRACER_LINKED=1
      TRACER_LINK_USED="$LINK_FLAGS"
      break
    fi
    echo "build_termux_proot: çıktı doğrulanamadı (dinamik/PIE?) abi=$ABI" >&2
  done
  [ "$TRACER_LINKED" = 1 ] || fail \
    "PRoot tracer üretilemedi ($ABI): hiçbir bağlantı bayrağı geçerli statik ELF vermedi"
  echo "XVAULT_TERMUX_PROOT_STEP abi=$ABI step=tracer-linked flags=$TRACER_LINK_USED"
  # Fail-closed son kapı: PT_TLS hizalaması yetersizse derleme düşer. Böylece
  # cihazda "çıkış 127" ile çökmek yerine CI'da yakalanır.
  verify_tls_align "$BUILT" "$EXPECTED_CLASS"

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
