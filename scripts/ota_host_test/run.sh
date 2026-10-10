#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════
#  X-Vault · OTA host testi (Faz 3) — Android/NDK GEREKMEZ.
#  Monocypher (commit-pinli) + OTM1 + imzalı index + politika, gerçek C++ kodu.
#  Kullanım:  bash scripts/ota_host_test/run.sh
#  Adım 5: ASan+UBSan+LSan altında sürüm testi + mutasyon-fuzz (fuzz_parsers.cpp).
# ═══════════════════════════════════════════════════════════════════════════
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
CPP="$ROOT/app/src/main/cpp"
WORK="$(mktemp -d)"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

echo "[1/5] Python imzalayıcı öz-testi (RFC 8032)"
python3 "$ROOT/scripts/ota_tool.py" selftest >/dev/null

echo "[2/5] Host fikstürleri (Python üretir, C++ doğrular)"
python3 "$ROOT/scripts/ota_tool.py" host-fixtures --out-dir "$WORK/fx"

echo "[3/5] Derleme (monocypher.c C99; kaynaklar -Wall -Wextra -Werror)"
gcc -std=c99 -O2 -w -c "$CPP/third_party/monocypher/monocypher.c" -o "$WORK/monocypher.o"
gcc -std=c99 -O2 -w -c "$CPP/third_party/monocypher/monocypher-ed25519.c" -o "$WORK/monocypher_ed.o"
g++ -std=c++17 -O1 -Wall -Wextra -Werror \
  -I "$CPP/include" -I "$CPP/third_party/monocypher" \
  "$HERE/ota_host_test.cpp" \
  "$CPP/src/ota_ed25519.cpp" \
  "$CPP/src/ota_index.cpp" \
  "$CPP/src/ota_format.cpp" \
  "$CPP/src/ota_trust.cpp" \
  "$WORK/monocypher.o" "$WORK/monocypher_ed.o" \
  -o "$WORK/ota_host_test"

echo "[4/5] Çalıştırma"
"$WORK/ota_host_test" "$WORK/fx"

# Bellek güvenliği: AddressSanitizer + UBSan + LeakSanitizer ile yeniden derleme.
SAN="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer"
echo "[5/5] ASan+UBSan: sürüm testi ve mutasyon-fuzz (imza atlatma kontrolü dahil)"
gcc -std=c99 -O1 -g $SAN -w -c "$CPP/third_party/monocypher/monocypher.c" -o "$WORK/mono_san.o"
gcc -std=c99 -O1 -g $SAN -w -c "$CPP/third_party/monocypher/monocypher-ed25519.c" -o "$WORK/mono_ed_san.o"
SRC_OTA=("$CPP/src/ota_ed25519.cpp" "$CPP/src/ota_index.cpp" "$CPP/src/ota_format.cpp" "$CPP/src/ota_trust.cpp")
g++ -std=c++17 -O1 -g $SAN -Wall -Wextra -Werror \
  -I "$CPP/include" -I "$CPP/third_party/monocypher" \
  "$HERE/ota_host_test.cpp" "${SRC_OTA[@]}" "$WORK/mono_san.o" "$WORK/mono_ed_san.o" \
  -o "$WORK/ota_host_test_san"
ASAN_OPTIONS=detect_leaks=1 "$WORK/ota_host_test_san" "$WORK/fx"
g++ -std=c++17 -O1 -g $SAN -Wall -Wextra -Werror \
  -I "$CPP/include" -I "$CPP/third_party/monocypher" \
  "$HERE/fuzz_parsers.cpp" "${SRC_OTA[@]}" "$WORK/mono_san.o" "$WORK/mono_ed_san.o" \
  -o "$WORK/fuzz_parsers_san"
ASAN_OPTIONS=detect_leaks=1 "$WORK/fuzz_parsers_san" "$WORK/fx" 20000 1
