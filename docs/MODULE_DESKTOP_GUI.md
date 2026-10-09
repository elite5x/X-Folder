# Masaüstü (GUI) modülü — rootless VNC mimarisi

> **Güncelleme (2026-10-09):** X11 köprüsü ve gömülü X sunucusu stub'ı KALDIRILDI.
> Eski `DisplayService`, `X11SurfaceView`, `x11_bridge.cpp`, `ProcessBuilder` tabanlı
> GUI başlatıcı silindi. Bu belge güncel mimariyi anlatır. Lisans gerekçesi:
> [VNC_LICENSING.md](VNC_LICENSING.md).

## 1. Hedef ve kapsam

- GUI uygulamaları (`.desktop` girdileri) **izole rootfs içinde** çalışır; ekranları
  uygulamanın içinde görüntülenir.
- Root gerektirmez; PRoot (fake-root `-0`) altında çalışır.
- Ekran aktarımı **yalnızca RFB (VNC)** ile yapılır. X11 protokolü APK'ya taşınmaz.
- Ağ yoktur: masaüstü süreçleri `XV_SECCOMP_UNIX=1` ile yalnızca **AF_UNIX** soketlerine
  erişir (INET/INET6/NETLINK çekirdekte EPERM).

## 2. Bileşenler

```
┌──────────── APK (Apache-2.0) ─────────────┐        ┌──────── Guest (PRoot, GPL Xvnc ayrı süreç) ────────┐
│ DesktopScreen / VncView (çizim, girdi)     │        │                                                    │
│ VncSession  (yaşam döngüsü, soket)         │ UNIX   │ Xvnc :1  -rfbunixpath /tmp/.xv-vnc/rfb.sock        │
│ RfbClient   (RFB 3.7/3.8, Raw/CopyRect/DS) │◄──────►│   -rfbport -1 (TCP yok), -SecurityTypes None       │
│ ProotGuiLauncher (.desktop → guest argv)   │ soket  │   -nolisten tcp (X11 TCP yok), DISPLAY=:1          │
│ PtySession + native spawn (seccomp, PRoot) │        │ GUI süreçleri (DISPLAY=:1, yalnız AF_UNIX)          │
└────────────────────────────────────────────┘        └────────────────────────────────────────────────────┘
```

| Dosya | Görev |
|---|---|
| `vault/vnc/RfbProtocol.kt` | RFB sabitleri, 16 baytlık piksel biçimi, ARGB dönüşümü |
| `vault/vnc/RfbClient.kt` | El sıkışma (None), istemci mesajları, sunucu mesajları, sınırlar |
| `vault/vnc/Framebuffer.kt` | ARGB çerçeve; örtüşen CopyRect güvenli kopya |
| `vault/vnc/AndroidKeysym.kt` | Android tuş → X11 keysym (özel tablo + Unicode) |
| `vault/vnc/VncGuest.kt` | Xvnc argv, depo dosyası, soket yolu sınırı (saf) |
| `vault/vnc/VncSession.kt` | Paket kurulumu (AĞ, açık eylem), Xvnc başlatma, soket bağlantısı, GUI süreçleri |
| `vault/vnc/VncView.kt` | `Bitmap` çizimi, dokunma → fare, klavye → tuş |
| `vault/desktop/GuiAppLauncher.kt` | `.desktop` doğrulama, PATH çözümleme, başlatma |
| `vault/desktop/SandboxRuntime.kt` | Tek PRoot argv/ortam kurucusu (terminal ve GUI ortak) |

## 3. Yaşam döngüsü

1. **Kurulum (açık eylem, ağ GEREKİR):** "Masaüstünü kur" → `/etc/apk/repositories`
   (main + community, Alpine v3.22), gerekiyorsa `/etc/resolv.conf`, `apk update`,
   `apk add --no-cache tigervnc`. Komutlar `XV_SECCOMP_NET=1` ile, yalnız bu süreçte çalışır.
2. **Sunucu:** `ensureServer` → `Xvnc` gizli PTY oturumunda başlar (`XV_SECCOMP_UNIX=1`).
   Soket görünene kadar 15 sn beklenir; süreç ölürse neden raporlanır.
3. **Görüntüleyici:** `connect` → `LocalSocket` (dosya sistemi ad alanı) → RFB el sıkışı →
   okuma döngüsü (`pumpLoop`). Çerçeve güncellemeleri `frameTick` ile çizime bildirilir.
4. **GUI uygulaması:** `ProotGuiLauncher.launch` → `.desktop` argv'si doğrulanır
   (`validateExecArgv`), çıplak ad guest PATH'te çözülür (`resolveGuestExecutable`),
   Xvnc çalışıyorsa süreç `DISPLAY=:1` ile başlatılır.
5. **Kapatma:** `stop` → görüntüleyici soketi, GUI süreçleri, Xvnc (SIGHUP → SIGKILL) sırasıyla.

## 4. Güvenlik

- **Soket:** `-rfbunixmode 0600`; soket uygulamanın özel dizininde (`filesDir/sandbox/...`).
  Diğer uygulamalar bu dizine erişemez. Kimlik doğrulama: `None` (sandbox sınırı PRoot +
  seccomp'tur; guest içi süreçler soketi kullanabilir — belgelenmiş kalan risk).
- **TCP yok:** RFB TCP dinleyicisi (`-rfbport -1`) ve X11 TCP dinleyicisi (`-nolisten tcp`) kapalı.
- **Sınırlar:** çerçeve en fazla 4096×4096 ve 8 M piksel; dikdörtgen sınır kontrolü; bilinmeyen
  kodlama/mesaj → bağlantı kesilir (fail-closed). Pano metni 64 KB ile sınırlı ve otomatik
  uygulanmaz.
- **Seccomp:** masaüstü kümesi (`shm*`, `eventfd2`, `timerfd_*`, `signalfd4`) yalnızca
  UNIX kipinde açılır; `socket`/`socketpair` AF_UNIX dışını reddeder.
- **Ad alanı:** `clone` CLONE_NEW* bayraklarıyla EPERM; `clone3` ENOSYS (glibc geri çekilir).

## 5. Test durumu

| Katman | Test | Durum |
|---|---|---|
| RFB protokolü (sahte sunucu, bayt düzeyi) | `RfbClientTest` (15 durum) | Yerel JVM ✓ |
| Tuş eşleme | `AndroidKeysymTest` | Yerel JVM ✓ |
| Xvnc argv / depo / soket sınırı | `VncGuestTest` | Yerel JVM ✓ |
| GUI argv doğrulama | `GuiLaunchValidationTest` | CI (Android sınıfına bağlı) |
| Gerçek Xvnc + RFB uçtan uca | — | **Cihaz testi gerekir** |
| Görüntüleme/dokunma/klavye | — | **Cihaz testi gerekir** |

## 6. Bilinen sınırlar

- Pencere yöneticisi yoktur (pencereler süslemesiz). Gerekirse guest'e hafif bir WM
  kurulabilir; bu bir sonraki iterasyondur.
- Ses, pano (istemci→sunucu) ve sürükle-bırak yoktur.
- Kodlama yalnız Raw/CopyRect/DesktopSize; ZRLE/Tight yoktur (yerel soket üzerinde yeterli,
  daha yüksek CPU/bellek trafiği olabilir).
- Sunucu sürümü 3.7/3.8 dışındaysa bağlantı reddedilir.
