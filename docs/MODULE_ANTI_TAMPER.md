# X-Vault · Modül 4 — Anti-Tamper, Anti-Debugging, Zırhlama

> NDK-tabanlı çalışma-zamanı bütünlük çekirdeği: debugger/Frida/Xposed tespiti,
> APK imzalayan-pin doğrulaması, root-sinyali degraded-modu, ölümcül-tehditte
> hassas-belleği silip çıkma (`_exit`). Kotlin tarafı durumu dinler ve kasa
> kapısını (`VaultCrypto`) kilitler.

---

## 1. Mimari

```
┌─ Kotlin ─────────────────────────────────────────────────────┐
│ XFolderApplication.onCreate → AntiTamperManager.ensureStarted│
│   │ StateFlow<TamperState> → UI                              │
│   └→ TamperGate.publish ─→ VaultCrypto.ensureInitialized kapı │
└─ JNI (self-bootstrap, RegisterNatives) ──────────────────────┘
┌─ NDK (libxvault.so) ─────────────────────────────────────────┐
│ anti_tamper.cpp  JNI + bekçi-iş-parçacığı + WipeAndExit       │
│ anti_tamper_scan.cpp  saf POSIX tarayıcılar (JNI YOK)         │
│ secure_mem.cpp  canlı-tampon kayıt-defteri (256 yuva)         │
└──────────────────────────────────────────────────────────────┘
```

### Dosya-harita

| Dosya | Rol |
|---|---|
| `cpp/include/xvault/anti_tamper.h` | Bit-tablosu, saf-ayrıştırıcılar, tarama API'si |
| `cpp/src/anti_tamper_scan.cpp` | Tüm tarama-mantığı (host-testli, ~700 satır) |
| `cpp/src/anti_tamper.cpp` | JNI + bekçi + müdahale (ince-kabuk) |
| `cpp/src/secure_mem.cpp` | `SecureTrack/Untrack/WipeAllTracked` + Allocate/Free kancaları |
| `vault/tamper/NativeTamper.kt` | JNI bildirimleri (`internal object`, örnek-metotlar) |
| `vault/tamper/TamperFinding.kt` | 16-bulgu aynası + `decode`/`levelFor` |
| `vault/tamper/SecurityLevel.kt` | `SecurityLevel` + `TamperState` (kilit-kararı) |
| `vault/tamper/AntiTamperManager.kt` | Hilt-tekili: başlatma, StateFlow, bekçi |
| `vault/tamper/TamperGate.kt` | Fail-closed kapı-payandası (hafif-bootstrap) |

### JNI sözleşmesi (`NativeTamper`)

| Metot | İmza | Anlam |
|---|---|---|
| `nativeInit` | `(String?, Boolean) → Int` | Bootstrap + harden + TRACEME + FullCheck → mandal-maske |
| `nativeCheckNow` | `() → Int` | Anlık dinamik-tarama → birleşmiş-maske |
| `nativeGetFindings` | `() → Int` | Mandal-oku (taramasız) |
| `nativeGetLevel` | `() → Int` | 0 temiz / 1 degraded / 2 fatal |
| `nativeStartWatchdog` | `(Int) → Boolean` | Periyodik-tarama (önerilen 5 sn) |

Kayıt Modül 1/OTA ile aynı desendir: mangled `nativeInit` + `call_once`
`RegisterNatives` (`JNI_OnLoad` içinde FindClass YOK).

---

## 2. Bulgu-tablosu (16 bit)

| Bit | Ad | Şiddet | Kaynak |
|---|---|---|---|
| 0 | `DEBUGGER_TRACERPID` | FATAL | `/proc/self/status` TracerPid > 0 |
| 1 | `DEBUGGER_TRACEME` | FATAL | `ptrace(TRACEME)` reddi (init'te tek-sefer) |
| 2 | `FRIDA_PORT` | FATAL | `/proc/net/tcp{,6}` içinde `:69A2` (27042) |
| 3 | `FRIDA_PROC` | FATAL | `/proc/*/comm+cmdline` + kendi iş-parçacık-adları |
| 4 | `FRIDA_MAPS` | FATAL | `/proc/self/maps` anahtar-kelimeleri |
| 5 | `FRIDA_FILES` | FATAL | Bilinen frida-server yolları |
| 6 | `XPOSED_MAPS` | FATAL | maps'te xposed/lsposed/edxposed/riru/zygisk |
| 7 | `XPOSED_FILES` | FATAL | XposedBridge.jar + yönetici-paket dizinleri |
| 8 | `ROOT_SU` | degraded | `su` yollarda/PATH'te veya `test-keys` build-tag |
| 9 | `ROOT_MAGISK` | degraded | Magisk dosya/mount izleri |
| 10 | `ROOT_KSU` | degraded | KernelSU dosya/mount izleri |
| 11 | `SIGNER_MISMATCH` | FATAL | İmzalayan-SP
...[truncated 7772 chars]