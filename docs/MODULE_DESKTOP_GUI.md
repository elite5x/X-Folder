# X-Vault · Masaüstü/GUI Modülü (PRoot Sandbox)

PRoot izole sandbox'ı içinde grafiksel uygulamaları çalıştıran ve Android
tarafında Masaüstü Ortamı sunan arayüz mimarisi. Paket:
`com.xfolder.secure.vault.desktop`.

> **Kapsam notu (dürüstlük):** gerçek bir X11 sunucusunun NDK'ya portu
> (Termux-X11 ölçeğinde binlerce satır + GPL-3.0 lisans etkisi) bu turun
> dışındadır. Bu modül, o sunucunun takılacağı **üretim mimarisini** kurar:
> `.desktop` hattı, başlatıcı, `SurfaceView` sarmalayıcısı, ekran
> yaşam-döngüsü ve NDK köprü dikişi. Sunucu gelene kadar tüm yollar
> fail-closed'dur (yer-tutucu + açık hata kodları).

## 1. Mimari

```
┌─ KONUK (PRoot sandbox) ──────────────────────────────┐
│  /usr/share/applications/*.desktop                   │
│  ~/.local/share/applications/*.desktop               │
│  GUI işlemi ◄── env DISPLAY=:0 ◄── proot-distro login │
│  X11 istemcisi ──UNIX──► /tmp/.X11-unix/X0 (bağlama)  │
└───────────────┬──────────────────────┬───────────────┘
                │ .desktop/izleme      │ soket bağlama
┌───────────────┴──────────────────────┴───────────────┐
│  HOST (Android uygulaması)                           │
│  DesktopFileWatcher → DesktopAppRepository           │
│    → DesktopViewModel → DesktopScreen (ızgara)       │
│  ProotGuiLauncher → ProcessBuilder (argv, kabuksuz)  │
│  X11DisplayService → XServerBackend                  │
│    ├─ EmbeddedX11Backend (stub → fail-closed)        │
│    └─ ExternalX11AppBackend (harici APK, intent)     │
│  X11SurfaceView ⇄ x11_bridge (libxvault, stub)       │
│  VaultWindowManager: Terminal ↔ Masaüstü             │
└──────────────────────────────────────────────────────┘
```

### Bileşen haritası

| Dosya | Rol |
|---|---|
| `DesktopEntry.kt` | freedesktop `.desktop` ayrıştırıcı + `Exec` argv bölücü (saf Kotlin) |
| `SandboxConfig.kt` | rootfs/ev/önek yapılandırması + konuk-yol hapsetme |
| `GuiIconResolver.kt` | tema-adı → aday yol listesi (saf mantık) |
| `GuiIconLoader.kt` | tavanlı bitmap kod-çözme (`png/jpg`, ≤256px) |
| `DesktopFileWatcher.kt` | `FileObserver` + 750ms gecikmeli yeniden-tara |
| `DesktopAppRepository.kt` | tara → ayrıştır → simge-çöz → `StateFlow` yayınla |
| `DisplayService.kt` | `DisplayEndpoint` (`DISPLAY`+bağlama), ekran durumu, arka-uç dikişi |
| `GuiAppLauncher.kt` | kabuksuz argv kurucular + `ProotGuiLauncher`, hata kodları |
| `DesktopViewModel.kt` | ızgara/ekran durumu + başlatma olayları |
| `WindowManagerViewModel.kt` | Terminal ↔ Masaüstü geçiş durumu |
| `X11SurfaceView.kt` | çift-kipli `SurfaceView` (native / yer-tutucu) + giriş iletimi |
| `X11Native.kt` | NDK köprü bildirimi + bulunabilirlik yoklaması |
| `ui/VaultWindowManager.kt` | alt-gezinti kabuğu + ekran geçişi |
| `ui/DesktopScreen.kt` | ızgara, canlı bölme, durum panoları |
| `ui/TerminalSlot.kt` | uçbirim yuvası + yer-tutucu |
| `GuiDesktopActivity.kt` | giriş aktivitesi (`exported=false`) |
| `di/DesktopModule.kt` | Hilt bağlantıları |
| `cpp/.../x11_bridge.{h,cpp}` | NDK stub (`-ENOSYS`, fail-closed) |

## 2. Veri akışları

### 2.1 Kurulum → simge (`apt install x` senaryosu)

1. Paket `…/applications/x.desktop` dosyasını yazar.
2. `DesktopFileWatcher` `CLOSE_WRITE` yakalar → 750ms gecikme → `refresh()`.
3. `DesktopEntryParser.parse`: tür/yerellik/`Exec` denetimi; bozuksa atlanır.
4. `tryExecSatisfied` ön-elemesi (ikili yoksa atla).
5. `GuiIconResolver.resolve` → `DesktopApp` → ızgara yeniden-derlenir.

### 2.2 Başlatma (simgeye tıklama)

1. `DesktopViewModel.launch` → `ProotGuiLauncher.launch` (IO).
2. Sıralı kapılar: sandbox kurulu mu → argv geçerli mi → uçbirim
   uygulaması mı (`NeedsTerminal`) → ekran hazır mı (`ensureReady`).
3. Konuk argv'si: `env DISPLAY=:0 <exec…>`; host argv'si (distro kipi):
   `proot-distro login <dağıtım> --bind <X-soketi> … -- <konuk…>`.
4. Ayrık işlem (`Redirect.DISCARD`) → `Started(pid)` → canlı görünüm açılır.

### 2.3 Ekran (`DISPLAY=:0`)

- Tek köprü: uygulama-özel `files/x11/X0` UNIX soketi → konukta
  `/tmp/.X11-unix/X0` bağlaması. **TCP dinleyici yoktur.**
- `ensureReady`: arka-ucu başlatır, soketi ≤10sn yoklar; hazır değilse
  `DisplayStatus.Failed` ve başlatma reddedilir.
- `DisplayEndpoint` kurucusu `DISPLAY` kalıbını (`:[0-9]{1,2}`) ve konuk
  soket yolunu zorlar (ortam-şırınga koruması).

## 3. Tehdit modeli ve hafifletmeler

| Tehdit | Hafifletme |
|---|---|
| Kötü niyetli/bozuk `.desktop` (`Exec` şırıngası) | Kabuk YOK (argv dizisi); kapanmamış tırnak/bilinmeyen `%x` → red; tavanlar (256KB/128 argv/4KB) |
| Konuk-dosya ile host-yolu okuma (`%f` sızıntısı) | `%f %F %u %U %k` v1'de düşürülür; konuk host yolunu göremez |
| `..` ile rootfs-kaçışı (simge/`TryExec`) | `guestToHost` + `validateExecArgv` `..` reddeder |
| Dizin-bombası / dev simge (bellek şişirme) | 2MB dosya tavanı, sınır-öncesi-okuma, örnekleme, `OutOfMemoryError` yakalama |
| Sahte X11 sunucusu (soket taklidi) | Soket uygulama-özel dizinde (`files/x11`, diğer uygulamalar erişemez); harici sağlayıcıda paket-adı sabitlenir |
| X11 ağ-dinleyicisi saldırı yüzeyi | TCP kasıtlı yok; yalnızca UNIX soketi |
| Ekransız kör başlatma | `ensureReady` geçmeden `launch` başarısız (`DISPLAY_NOT_READY`) |
| Girdi-şırınga (sahte dokunma/tuş) | Giriş yalnızca ön-plandaki `X11SurfaceView`'dan akar; köprü sınır-denetimi gerçek sunucuda zorunlu (başlık notu) |
| Bekçi-yorgunluğu (sürekli olay) | 750ms gecikme-birleştirme; yalnızca `*.desktop` |

**Güven varsayımları:** PRoot çekirdek-hapsetmesi ve Android UID
yalıtımı sağlam kabul edilir. Konuk kök kullanıcısı (`root`) yalnızca
konuk-içidir; host tarafında yükseltilmiş yetki kullanılmaz.

## 4. Lisans notu (Termux-X11)

Termux-X11 **GPL-3.0** lisanslıdır. Bu mimari onu koda GÖMMEZ:
harici sağlayıcı yolu (`ExternalX11AppBackend`) ayrı APK + intent +
UNIX soketiyle konuşur (süreç-seviyesi sınır). Gömülü port tercih
edilirse lisans yükümlülükleri (kaynak-açma) ayrıca değerlendirilmeli
ve `x11_bridge.cpp` stub'unun yerine konulmalıdır.

## 5. Kurulum (geliştirici)

1. Sandbox dizinini hazırlayın (`SandboxConfig.default`: `files/sandbox/<dağıtım>`):
   proot-distro ile `debian` kurun ve `files/sandbox/debian` altına taşıyın/bağlayın.
2. Konukta GUI uygulaması kurun: `proot-distro login debian -- apt install firefox-esr`.
3. X11 arka-ucunu seçin:
   - Harici: `SandboxConfig(x11ProviderPackage = "…")` verin (Hilt modülünde).
   - Gömülü: `x11_bridge.cpp` gerçek sunucuyla değiştirilene kadar
     `EmbeddedX11Backend` açık hata verir (beklenen).
4. `GuiDesktopActivity.intent(context)` ile kabuğu açın.

## 6. NDK köprü protokolü (`x11_bridge.h`)

ABI sürümü `XV_X11_PROTOCOL_VERSION = 1` (`X11Native.PROTOCOL_VERSION`
ile eşleşir). JNI **statik kayıtlıdır** (mevcut `JNI_OnLoad`'a
dokunulmaz); `JNIEXPORT` görünürlüğü zorunludur
(`-fvisibility=hidden` derlemesinde). Dönüşler: `0` OK, negatif
`-errno` (stub: tüm işlemler `-ENOSYS`, `detach` idempotent `0`).

Gerçek gerçekleme için bağlayıcı kurallar başlık-notundadır: global-ref
eşleşmesi, NaN/negatif koordinat süzgeci, TCP yasağı.

## 7. Testler

- `DesktopEntryParserTest` (saf JVM): yerellik, alıntılama/kaçış,
  alan-kodları, red kuralları, tavanlar.
- `GuiCommandBuilderTest` (saf JVM): argv sırası, bağlama bayrakları,
  `..` hapsetmesi, `DISPLAY` kalıbı, simge aday-sırası, `TryExec`.
- Çalıştırma (SDK'lı makinede): `./gradlew :app:testDebugUnitTest`.
- Enstrümantasyon (`DesktopFileWatcher`, uçtan-uca başlatma): gelecek iş
  (cihaz/emülatör gerektirir).

## 8. Bilinen sınırlar / gelecek işler

- Gömülü X sunucusu yok (stub) → canlı piksel ancak harici sağlayıcıyla.
- `%f/%u` dosya-aktarımı, `svg/xpm` simgeler, `.desktop` `Actions` yok (v1).
- Uçbirim öykünücüsü ayrı modül (`terminalContent` yuvası hazır).
- Pano/ses (`xclip`/PulseAudio) köprüsü yok.
- Çoklu-pencere yönetimi (X pencere listesi) `WindowManagerViewModel`'a eklenebilir.
