#!/usr/bin/env bash
# Host seviyesinde seccomp regresyon testi (yalnız Linux x86_64).
#
# Doğrulanan sözleşme (app/src/main/cpp/src/seccomp_policy.cpp):
#   1. 64-bit socket(AF_INET) ağ kapalıyken engellenir (EPERM).
#   2. 64-bit getpid (allowlist'te) izinli kalır (pozitif kontrol).
#   3. x32 ABI çağrısı süreci SIGSYS ile öldürür.
#   4. i386 int 0x80 socketcall süreci SIGSYS ile öldürür (arch denetimi, rapor #7).
#      Çekirdekte IA32 emülasyonu yoksa bu adım SKIP edilir.
#
# Kullanım: bash scripts/seccomp_host/run.sh   (çıkış kodu != 0 → başarısız)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CPP="$HERE/../../app/src/main/cpp"

if [ "$(uname -s)-$(uname -m)" != "Linux-x86_64" ]; then
  echo "SKIP: bu test yalnız Linux x86_64 hostta çalışır ($(uname -s)-$(uname -m))"
  exit 0
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

g++ -std=c++17 -O2 -Wall -Wextra -I"$CPP/include" -o "$WORK/harness" \
  "$HERE/harness.cpp" "$CPP/src/seccomp_policy.cpp"
as -o "$WORK/x64.o" "$HERE/x64_getpid.s" && ld -o "$WORK/x64" "$WORK/x64.o"
as -o "$WORK/x32.o" "$HERE/x32_getpid.s" && ld -o "$WORK/x32" "$WORK/x32.o"
as --32 -o "$WORK/i386.o" "$HERE/i386_socketcall.s" \
  && ld -m elf_i386 -o "$WORK/i386" "$WORK/i386.o"

fail=0

# Derlenen BPF programının kural denetimi (yorumlayıcı; çekirdek gerekmez).
g++ -std=c++17 -O1 -Wall -Wextra -Werror -I"$CPP/include" \
  -o "$WORK/policy_test" "$HERE/policy_test.cpp" "$CPP/src/seccomp_policy.cpp"
if "$WORK/policy_test"; then
  echo "PASS  BPF politika denetimi (policy_test)"
else
  echo "FAIL  BPF politika denetimi (policy_test)"
  fail=1
fi

# run <harness-args...> : harness çıkış kodunu stdout'a yazar (harness'in kendi çıktısı susturulur)
run() {
  local rc=0
  "$WORK/harness" "$@" >/dev/null 2>&1 || rc=$?
  echo "$rc"
}

expect() {  # expect <ad> <beklenen> <gerçek>
  if [ "$3" = "$2" ]; then
    echo "PASS  $1 (çıkış=$3)"
  else
    echo "FAIL  $1 (beklenen=$2, gerçek=$3)"
    fail=1
  fi
}

expect "ağ kapalıyken 64-bit socket engelli" 0 "$(run native)"
expect "64-bit getpid izinli (pozitif kontrol)" 0 "$(run exec "$WORK/x64")"
expect "x32 ABI çağrısı SIGSYS ile öldürülür" 159 "$(run exec "$WORK/x32")"

i386_rc="$(run exec "$WORK/i386")"
if [ "$i386_rc" = "121" ]; then
  echo "SKIP  i386 socketcall (çekirdekte IA32 emülasyonu yok; exec başarısız)"
else
  expect "i386 socketcall SIGSYS ile öldürülür (arch denetimi)" 159 "$i386_rc"
fi

if [ "$fail" -ne 0 ]; then
  echo "SONUÇ: BAŞARISIZ"
  exit 1
fi
echo "SONUÇ: BAŞARILI"
