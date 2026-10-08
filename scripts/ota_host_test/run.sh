#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════
#  X-Vault · OTA host testi (Faz 3) — Android/NDK GEREKMEZ.
#  Monocypher (commit-pinli) + OTM1 + imzalı index + politika, gerçek C++ kodu.
#  Kullanım:  bash scripts/ota_host_test/run.sh
# ═══════════════════════════════════════════════════════════════════════════
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
CPP="$ROOT/app/src/main/cpp"
WORK="$(mktemp -d)"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

echo "[1/4] Python imzalayıcı öz-testi (RFC 8032)"
python3 "$ROOT/scripts/ota_tool.py" selftest >/dev/null

echo "[2/4] Host fikstürleri (Python üretir, C++ doğrular)"
python3 "$ROOT/scripts/ota_tool.py" host-fixtures --out-dir "$WORK/fx"

echo "[3/4] Derleme (monocypher.c C99; kaynaklar -Wall -Wextra -Werror)"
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

echo "[4/4] Çalıştırma"
"$WORK/ota_host_test" "$WORK/fx"
