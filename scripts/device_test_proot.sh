#!/system/bin/sh
# ============================================================================
# X-Folder termux/proot CİHAZ TESTİ — "PRoot ↔ kali-minimal" kanıtı
# ----------------------------------------------------------------------------
# Motor seviyesinde (uygulama UI'sı olmadan) termux/proot tracer + loader'ın
# bir rootfs'i gerçekten ayağa kaldırıp kaldırmadığını sınar. Uygulamanın
# SandboxRuntime.kt'sindeki argv/ortamı BİREBİR taklit eder:
#   proot -r <rootfs> -0 --kill-on-exit --link2symlink -w <cwd> -b /dev -b /proc <cmd>
#   env: PROOT_LOADER=libproot-loader.so  PROOT_TMP_DIR=…  PROOT_NO_SECCOMP=1
#
# KULLANIM (arm64-v8a cihaz):
#   1) CI APK'sından ikilileri çıkar:
#        unzip XFolder-debug.apk 'lib/arm64-v8a/*' -d pl
#   2) Cihaza gönder:
#        adb push pl/lib/arm64-v8a/libproot.so        /data/local/tmp/
#        adb push pl/lib/arm64-v8a/libproot-loader.so /data/local/tmp/
#        adb push <kali-minimal-rootfs>.tar           /data/local/tmp/
#        adb shell 'cd /data/local/tmp && mkdir -p kali && tar xf <rootfs>.tar -C kali'
#   3) Testi çalıştır:
#        adb push scripts/device_test_proot.sh /data/local/tmp/
#        adb shell sh /data/local/tmp/device_test_proot.sh
#      (rootfs farklı bir yoldaysa:  adb shell "ROOTFS=/data/local/tmp/kali sh /data/local/tmp/device_test_proot.sh")
# ============================================================================

DIR="${DIR:-/data/local/tmp}"
PROOT="$DIR/libproot.so"
LOADER="$DIR/libproot-loader.so"
ROOTFS="${ROOTFS:-$DIR/kali}"
GUEST="${GUEST:-/bin/sh}"

hr() { echo "------------------------------------------------------------"; }

echo "### X-Folder termux/proot cihaz testi"
echo "proot=$PROOT"; echo "loader=$LOADER"; echo "rootfs=$ROOTFS"; hr

echo "[1/5] İkililer + rootfs varlığı"
missing=0
for f in "$PROOT" "$LOADER"; do
  if [ -f "$f" ]; then
    chmod 755 "$f" 2>/dev/null
    echo "  OK  $f  ($(wc -c < "$f" 2>/dev/null) bayt)"
  else
    echo "  !!  EKSİK: $f"; missing=1
  fi
done
if [ -d "$ROOTFS" ]; then echo "  OK  rootfs: $ROOTFS";
else echo "  !!  EKSİK rootfs: $ROOTFS"; missing=1; fi
[ "$missing" = 0 ] || { echo "ÖN KOŞULLAR eksik — yukarıdaki adımları tamamla."; exit 2; }

echo "[2/5] ELF mimarisi (arm64 olmalı: AArch64 / machine 183)"
if command -v readelf >/dev/null 2>&1; then
  readelf -h "$PROOT"   2>/dev/null | grep -E "Class|Machine" | sed 's/^/  tracer  /'
  readelf -h "$LOADER"  2>/dev/null | grep -E "Class|Machine" | sed 's/^/  loader  /'
elif command -v file >/dev/null 2>&1; then
  file "$PROOT" "$LOADER" 2>/dev/null | sed 's/^/  /'
else
  echo "  (readelf/file yok — bu adımı atla)"
fi

echo "[3/5] Konuk kabuğu + temel araçlar"
[ -e "$ROOTFS$GUEST" ] && echo "  OK  $ROOTFS$GUEST" || echo "  UYARI: $ROOTFS$GUEST yok (GUEST=… ile değiştir)"
for t in uname id head; do
  [ -e "$ROOTFS/bin/$t" ] || [ -e "$ROOTFS/usr/bin/$t" ] || echo "  UYARI: konukta '$t' yok"
done

echo "[4/5] MOTOR DUMAN TESTİ (tracer + loader + rootfs birlikte)"
hr
PROOT_LOADER="$LOADER" PROOT_TMP_DIR="$DIR" PROOT_NO_SECCOMP=1 \
  "$PROOT" -r "$ROOTFS" -0 --kill-on-exit --link2symlink -w /root \
  -b /dev -b /proc \
  "$GUEST" -c 'echo PROOT_ENGINE_OK; echo -n "arch="; uname -m; echo -n "kernel="; uname -s; echo "--- os-release ---"; head -2 /etc/os-release 2>/dev/null; echo -n "id="; id 2>/dev/null; echo -n "root-ls="; ls / 2>/dev/null | tr "\n" " "; echo'
rc=$?
hr
echo "[5/5] SONUÇ"
if [ "$rc" = 0 ]; then
  echo "  proot çıkış kodu=0 — motor çalıştı. Yukarıda PROOT_ENGINE_OK + arch=aarch64 +"
  echo "  kali os-release görüyorsan PRoot↔kali-minimal KANITLANDI (motor seviyesinde)."
else
  echo "  proot çıkış kodu=$rc — MOTOR BAŞARISIZ. Aşağıdaki teşhislere bak:"
  echo "   * 126/format hatası  : ikili arm64 DEĞİL veya çalıştırma izni yok (chmod 755)."
  echo "   * 'loader' hatası    : PROOT_LOADER yolu/izni; loader arm64 olmalı."
  echo "   * segfault (139)     : LOADER_ADDRESS/tracer-loader uyumsuzluğu."
  echo "   * konuk komut yok    : rootfs eksik/bozuk (GUEST değişkenini dene)."
fi
echo "### tamam (çıkış=$rc)"
exit "$rc"
