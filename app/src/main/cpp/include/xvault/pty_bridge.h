// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Terminal — pty_bridge protokolü (NDK tarafı).
//
//  Yerel pseudo-terminal sürücüsü: posix_openpt + fork + execve ile
//  PRoot/Debian kabuğuna bağlanır (forkpty'ye BAĞIMLILIK YOK — biyonik
//  libutil taşınabilirliği için el-ile gerçekleme).
//
//  JNI STATİK kayıtlıdır (mevcut JNI_OnLoad'a dokunulmaz); `JNIEXPORT`
//  görünürlüğü zorunludur (-fvisibility=hidden derlemesinde).
//
//  Sözleşme (PtyNative ile birebir):
//    nativePing()              → XV_PTY_PROTOCOL_VERSION
//    nativeSpawn(argv,env,cwd,r,c) → master FD (≥0) / negatif -errno
//    nativeRead(fd,buf,off,len) → bayt (0=EOF) / negatif -errno
//    nativeWrite(fd,buf,off,len)→ yazılan bayt / negatif -errno
//    nativePoll(fd,ms)         → 1 okunabilir / 0 zaman-aşımı / -errno
//    nativeResize(fd,r,c)      → 0 OK + çocuğa SIGWINCH / -errno
//    nativeKill(fd,signo)      → 0 OK / -errno
//    nativeWait(fd)            → -EAGAIN çalışıyor / 0..255 çıkış kodu /
//                                1000+sinyo ile öldürüldü / -errno
//    nativeClose(fd)           → 0 OK / -errno (harita girdisini siler)
//
//  Güvenlik:
//   - Çocukta fork→execve arasında YALNIZCA async-signal-safe çağrılar
//     (malloc/JNI YOK; tüm diziler fork ÖNCESİ hazırlanır).
//   - argv[0] doğrudan execve edilir — KABUK YOK; cwd mutlak-yol zorunlu.
//   - SIGPIPE/SIGWINCH çocukta SIG_DFL'e döndürülür (JVM mirası temizlenir).
// ═══════════════════════════════════════════════════════════════════════════
#pragma once

#include <stdint.h>

// Köprü ABI sürümü — PtyNative.PROTOCOL_VERSION ile birebir eşleşmeli.
#define XV_PTY_PROTOCOL_VERSION 1

// Kapasiteler (fail-closed üst-sınırlar).
#define XV_PTY_ARGV_MAX 64
#define XV_PTY_ENV_MAX 128
#define XV_PTY_ARG_LEN_MAX 8192
#define XV_PTY_CWD_LEN_MAX 4096
#define XV_PTY_IO_MAX 65536
#define XV_PTY_DIM_MAX 512

// nativeWait kodları.
#define XV_PTY_RUNNING (-11)  // -EAGAIN: çocuk çalışıyor.
#define XV_PTY_EXIT_SIGNAL_BASE 1000
