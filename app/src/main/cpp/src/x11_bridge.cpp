// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Masaüstü/GUI — x11_bridge STUB (fail-closed).
//
//  Gömülü X11 sunucusu port edilene kadar tüm işlemler -ENOSYS döner;
//  Kotlin tarafı (X11SurfaceView) yer-tutucu çizer. Gerçek sunucu bu
//  dosyayı DEĞİŞTİRİR (imzalar/ABI aynı kalır — bkz. x11_bridge.h).
//
//  Güvenlik notları (gerçek gerçekleme için bağlayıcı):
//   - `surface` için NewGlobalRef/DeleteGlobalRef eşleşmeli; detach
//     idempotent olmalı (çift-detach çökmemeli).
//   - Giriş olayları sınır-denetime tabi olmalı (NaN/negatif koordinat
//     sunucuya geçmemeli).
//   - TCP dinleyici KESİNLİKLE YOK: yalnızca UNIX soketi
//     (X11DisplayService.socketFile).
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/x11_bridge.h"

#include <android/log.h>
#include <jni.h>

#define LOG_TAG "XVault:X11"

extern "C" {

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_desktop_X11Native_nativePing(JNIEnv*,
                                                            jobject) {
  return XV_X11_PROTOCOL_VERSION;
}

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_desktop_X11Native_nativeAttach(JNIEnv*, jobject,
                                                              jobject, jint,
                                                              jint) {
  __android_log_write(ANDROID_LOG_WARN, LOG_TAG,
                      "nativeAttach: gomulu X11 sunucusu derlenmemis (stub)");
  return XV_X11_ERR_NO_SERVER;
}

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_desktop_X11Native_nativeDetach(JNIEnv*,
                                                              jobject) {
  // Hiçbir durum tutulmaz: detach her zaman başarılı (idempotent).
  return XV_X11_OK;
}

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_desktop_X11Native_nativePointer(JNIEnv*,
                                                               jobject, jint,
                                                               jfloat, jfloat,
                                                               jint, jint) {
  return XV_X11_ERR_NO_SERVER;
}

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_desktop_X11Native_nativeKey(JNIEnv*, jobject,
                                                           jint, jboolean) {
  return XV_X11_ERR_NO_SERVER;
}

}  // extern "C"
