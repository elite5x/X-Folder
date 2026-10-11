#!/usr/bin/env bash
# Host testi: Android Anahtar Attestation (AVB) DER ayrıştırıcı.
#
# 39fee09 commit mesajındaki "host-tested 9/9" iddiasını depoda GERÇEK kanıta
# bağlar: sentetik DER üretilir, gerçek cihaz/TEE gerekmez. Tamamen bellek-içi
# ayrıştırma olduğu için çekirdek/root yetkisi de gerekmez.
#
# Kullanım: bash scripts/attestation_host/run.sh   (çıkış kodu != 0 → başarısız)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CPP="$HERE/../../app/src/main/cpp"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

g++ -std=c++17 -O1 -Wall -Wextra -Werror -I"$CPP/include" \
  -o "$WORK/attestation_test" "$HERE/attestation_test.cpp" "$CPP/src/key_attestation.cpp"

if "$WORK/attestation_test"; then
  echo "SONUÇ: BAŞARILI"
else
  echo "SONUÇ: BAŞARISIZ"
  exit 1
fi
