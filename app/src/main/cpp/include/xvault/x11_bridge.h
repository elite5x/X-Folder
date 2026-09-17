// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Masaüstü/GUI — x11_bridge protokolü (NDK tarafı).
//
//  Bu başlık, gömülü X11 sunucusunun Kotlin tarafıyla sözleşmesini tanımlar.
//  Mevcut `x11_bridge.cpp` bir STUB'dur (fail-closed): gerçek sunucu
//  port edilene kadar `nativeAttach` -ENOSYS döner ve arayüz
//  yer-tutucu çizer. Gerçek gerçekleme bu ABI'yi korumak ZORUNDADIR:
//
//    nativePing()                        → XV_X11_PROTOCOL_VERSION
//    nativeAttach(surface, w, h)         → 0 OK / negatif -errno
//    nativeDetach()                      → her zaman 0 (idempotent)
//    nativePointer(action,x,y,id,buttons) → 0 OK / negatif -errno
//    nativeKey(keyCode, down)            → 0 OK / negatif -errno
//
//  JNI kaydı STATİKTİR (Java_… sembolleri): libxvault zaten bir
//  JNI_OnLoad içerir; ikinci bir OnLoad bağlama (duplicate symbol)
//  hatası verirdi. `JNIEXPORT` görünürlüğü CMake'teki
//  -fvisibility=hidden ayarını deler (gerekli!).
// ═══════════════════════════════════════════════════════════════════════════
#pragma once

#include <stdint.h>

// Köprü ABI sürümü — X11Native.PROTOCOL_VERSION ile birebir eşleşmeli.
#define XV_X11_PROTOCOL_VERSION 1

// Dönüş kodları: 0 = OK; negatif = -errno.
#define XV_X11_OK 0
#define XV_X11_ERR_NO_SERVER (-38)  // -ENOSYS: sunucu derlenmemiş.
#define XV_X11_ERR_BAD_ARG (-22)    // -EINVAL
#define XV_X11_ERR_NO_MEM (-12)     // -ENOMEM
