# ══════════════════════════════════════════════════════════════════
#  X-Vault · Modül 1 — libxvault Native Derleme Betiği
#
#  Kullanım (Gradle üzerinden otomatik):
#    ./gradlew assembleRelease
#
#  BoringSSL'siz (yedek JNI-Cipher yolu) derleme:
#    ./gradlew assembleRelease -PxvaultBoringSsl=false
#  ya da cmake'e doğrudan:
#    -DXVAULT_USE_BORINGSSL=OFF
#
#  Çevrimdışı BoringSSL (önceden klonlanmış kaynak):
#    -DFETCHCONTENT_SOURCE_DIR_BORINGSSL=/yol/boringssl
# ══════════════════════════════════════════════════════════════════
cmake_minimum_required(VERSION 3.22.1)

project(xvault LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# ─────────────────────────────────────────────
#  Seçenekler
# ─────────────────────────────────────────────
option(XVAULT_USE_BORINGSSL
  "BoringSSL ile native AES-256-GCM (önerilen). KAPALI ise JNI-Cipher yedeği."
  ON)
set(XVAULT_BORINGSSL_TAG "master" CACHE STRING
  "BoringSSL git etiketi/dalı (tekrarlanabilir derleme için sabitleyin)")
option(XV_DESKTOP_X11
  "X11 köprü stub'unu derle (KALDIRILDI — VNC kullanın; OFF kalmalı)."
  OFF)
option(XV_DESKTOP_VNC
  "VNC tabanlı masaüstü (Xvfb + x11vnc/TigerVNC → localhost:5900)."
  ON)
option(XV_TERMINAL_PTY
  "PTY sürücüsünü derle (uçbirim öykünücüsü için fork/exec + PTY)."
  ON)

# ─────────────────────────────────────────────
#  Kaynaklar
# ─────────────────────────────────────────────
set(XVAULT_SOURCES
  src/secure_mem.cpp
  src/xvf_format.cpp
  src/memfd_ramfile.cpp
  src/random_sys.cpp
  src/keystore_bridge.cpp
  src/jni_utils.cpp
  src/jni_vault.cpp
  # X-Vault OTA modülü (ortak, arka-uçtan bağımsız)
  src/ota_format.cpp
  src/ota_trust.cpp
  src/ota_stage.cpp
  src/jni_ota.cpp
  # X-Vault Modül 4 — anti-tamper (saf tarayıcılar + JNI/bekçi)
  src/anti_tamper_scan.cpp
  src/anti_tamper.cpp
  src/crash_capture.cpp
  src/seccomp_policy.cpp
)

# X-Vault Masaüstü/GUI: X11 köprü stub'u KALDIRILDI (VNC tabanlı).
# x11_bridge.cpp artık derlenmez; VNC sunucusu proot içinde Xvfb+x11vnc
# / TigerVNC ile sağlanır (Android localhost:5900'e VNC client ile bağlanır).
# Eski bayrak -DXV_DESKTOP_X11=ON verilirse uyarı basılır ama yine de
# derlenmez (x11_bridge dependency tamamen kaldırıldı).
if(XV_DESKTOP_X11)
  message(WARNING "[xvault] desktop: XV_DESKTOP_X11 is deprecated and ignored (VNC-only build); x11_bridge NOT compiled")
endif()
if(XV_DESKTOP_VNC)
  message(STATUS "[xvault] desktop: VNC backend enabled (Xvfb + x11vnc / TigerVNC → localhost:5900)")
endif()

# X-Vault Terminal: PTY sürücüsü (posix_openpt + fork/exec).
# Kapatmak için: -DXV_TERMINAL_PTY=OFF
if(XV_TERMINAL_PTY)
  message(STATUS "[xvault] terminal: pty_bridge compiled")
  list(APPEND XVAULT_SOURCES src/pty_bridge.cpp)
endif()

# ─────────────────────────────────────────────
#  Kripto arka ucu seçimi
# ─────────────────────────────────────────────
if(XVAULT_USE_BORINGSSL)
  message(STATUS "[xvault] crypto backend: BoringSSL (native EVP)")
  include(FetchContent)

  # BoringSSL test/araçlarını derleme (süre + boyut tasarrufu)
  set(BUILD_TESTING OFF CACHE BOOL "" FORCE)

  FetchContent_Declare(
    boringssl
    GIT_REPOSITORY https://boringssl.googlesource.com/boringssl
    GIT_TAG        ${XVAULT_BORINGSSL_TAG}
    GIT_SHALLOW    TRUE
    GIT_PROGRESS   TRUE
  )
  FetchContent_MakeAvailable(boringssl)

  list(APPEND XVAULT_SOURCES src/aes_gcm_boringssl.cpp src/ota_crypto_boringssl.cpp)
  set(XVAULT_BACKEND_DEF XV_USE_BORINGSSL=1)
else()
  message(STATUS "[xvault] crypto backend: JNI Cipher fallback (no BoringSSL)")
  list(APPEND XVAULT_SOURCES src/aes_gcm_jni_fallback.cpp src/ota_crypto_jni_fallback.cpp)
  set(XVAULT_BACKEND_DEF XV_USE_BORINGSSL=0)
endif()

# X-Vault OTA: ÖRNEK (RFC 8032 TEST 1) güven-anchor'ı.
# VARSAYILAN KAPALI — herkesçe bilinen anahtar release'e girerse OTA
# imza sahteciliğine yol açar. Gradle debug derlemesinde açıkça açar;
# release'te asla tanımlanmaz.
option(XV_OTA_ALLOW_EXAMPLE_ANCHOR "Embed the public EXAMPLE OTA trust anchor (DEV ONLY)" OFF)

# X-Vault OTA: test güven-anchor'ı (yalnızca debug; Gradle
# -DXV_OTA_ENABLE_TEST_KEY=1 geçer; tanımsızsa bu blok etkisizdir).
if(XV_OTA_ALLOW_EXAMPLE_ANCHOR)
  message(WARNING "[xvault] OTA EXAMPLE anchor ETKIN (yalnizca dev/demo!)")
  add_compile_definitions(XV_OTA_ALLOW_EXAMPLE_ANCHOR=1)
endif()

if(XV_OTA_ENABLE_TEST_KEY)
  message(WARNING "[xvault] OTA TEST trust anchor ENABLED — debug/test only, NEVER ship release with this!")
  add_compile_definitions(XV_OTA_ENABLE_TEST_KEY=1)
endif()

# X-Vault Modül 4: APK imzalayan SPKI-SHA256 pini (64-hex; Gradle
# -PxvaultSignerPin=... ile gelir). Pin, platform-sertifika zincirinin
# HERKESE-AÇIK bilgisidir (gizli DEĞİLDİR — APK'dan çıkarılabilir).
# Boş bırakılırsa derleme UNPINNED olur (degraded-bulgu üretir).
set(XV_APK_SIGNER_SHA256 "" CACHE STRING
  "APK imzalayan-sertifika SPKI-SHA256 pini (64 hex karakter)")
if(XV_APK_SIGNER_SHA256)
  if(NOT XV_APK_SIGNER_SHA256 MATCHES "^[0-9a-fA-F][0-9a-fA-F]*$")
    message(FATAL_ERROR "[xvault] XV_APK_SIGNER_SHA256 hex değil: ${XV_APK_SIGNER_SHA256}")
  endif()
  string(LENGTH "${XV_APK_SIGNER_SHA256}" _pin_len)
  if(NOT _pin_len EQUAL 64)
    message(FATAL_ERROR "[xvault] XV_APK_SIGNER_SHA256 64-hex olmalı (uzunluk=${_pin_len})")
  endif()
  message(STATUS "[xvault] tamper: APK signer pin configured")
  add_compile_definitions(XV_APK_SIGNER_SHA256="${XV_APK_SIGNER_SHA256}")
else()
  message(STATUS "[xvault] tamper: NO signer pin (UNPINNED → degraded)")
endif()

add_library(xvault SHARED ${XVAULT_SOURCES})

target_include_directories(xvault PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_definitions(xvault PRIVATE
  ${XVAULT_BACKEND_DEF}
)

# Sertleştirme bayrakları: gizli semboller, stack koruması, FORTIFY,
# warnings-as-errors, exceptions/RTTI kapalı (NDK güvenilirliği).
target_compile_options(xvault PRIVATE
  -Wall -Wextra -Werror
  -fvisibility=hidden
  -fvisibility-inlines-hidden
  -fstack-protector-strong
  -fno-exceptions
  -fno-rtti
  $<$<CONFIG:Release>:-D_FORTIFY_SOURCE=2>
  $<$<CONFIG:Release>:-O2>
)

# RelRO + BIND_NOW: GOT overwrite / lazy-binding saldırılarına karşı.
target_link_options(xvault PRIVATE
  "LINKER:-z,relro,-z,now"
  "LINKER:-z,noexecstack"
)

if(XVAULT_USE_BORINGSSL)
  target_link_libraries(xvault PRIVATE crypto)
endif()

find_library(log-lib log)
target_link_libraries(xvault PRIVATE ${log-lib})
