# X-Vault · Terminal + Dosya Yöneticisi Modülleri

Tam-teşekküllü uçbirim öykünücüsü (`vault/terminal`) ve dahili X-Folder
dosya yöneticisi (`vault/file`). Pencere yöneticisine üçüncü sekme
(Dosyalar) olarak takılır; uçbirim `terminalContent` yuvasını doldurur.

## 1. Terminal mimarisi

```
┌─ KONUK (PRoot) ─────────────────┐
│  /bin/bash --login (etkileşimli)│  argv doğrudan execve (KABUK YOK)
│  PTY köle (/dev/pts/N)          │
└───────────┬─────────────────────┘
            │  çekirdek PTY çifti
┌───────────┴─────────────────────┐
│  HOST · pty_bridge.cpp (NDK)    │
│   spawn/read/write/poll/resize/ │  fork→execve arası YALNIZCA
│   kill/wait/close (statik JNI)  │  async-signal-safe çağrılar
└───────────┬─────────────────────┘
            │  PtyNative (Kotlin)
┌───────────┴─────────────────────┐
│  PtySession: poll-yoklamalı     │  ~30fps kısılmış VtFrame akışı
│   okuyucu + VtScreen + yazma    │  DSR/DA geri-yazımı
└───────────┬─────────────────────┘
            │  StateFlow<VtFrame?>
┌───────────┴─────────────────────┐
│  TerminalScreen: başlık +       │
│   TerminalGrid (Canvas) +       │  gizli giriş-alanı + yapışkan
│   QuickKeyBar (Ctrl/Alt/oklar)  │  Ctrl/Alt + donanım-tuş yakalama
└─────────────────────────────────┘
```

### Bileşen haritası

| Dosya | Rol |
|---|---|
| `cpp/.../pty_bridge.{h,cpp}` | PTY üretimi + G/Ç + resize/SIGWINCH + bekleme |
| `terminal/PtyNative.kt` | JNI bildirimi + bulunabilirlik yoklaması |
| `terminal/VtScreen.kt` | VT100/XTerm tampon + ayrıştırıcı (saf Kotlin) |
| `terminal/PtySession.kt` | oturum yaşam-döngüsü + kare-kısma |
| `terminal/TerminalViewModel.kt` | Hilt VM (kabuk-kurucu + akışlar) |
| `terminal/ui/TerminalGrid.kt` | Canvas ızgara-çizici + ölçüme-göre resize |
| `terminal/ui/QuickKeyBar.kt` | hızlı-tuş çubuğu + Ctrl/Alt dönüşümü |
| `terminal/ui/TerminalScreen.kt` | ekran birleşimi + gizli klavye-alanı |

### VT100 alt-kümesi

Hedef: bash/vim/htop/top düzgün çalışır. CSI (imleç/silme/ekle-sil/
SGR 16-256-truecolor/DECSTBM/DECSET 1-6-7-25-1047/1048/1049-2004/DSR/DA/
REP/TBC), ESC (7-8/M/E/D/H/c/Z/çizgi-çizim/DECALN), OSC 0-2 başlık,
UTF-8 akış-kod-çözme, SO/SI karakter-seti. Kasıtlı YOKLAR: C1 8-bit,
SMP (>U+FFFF → �), fare-izleme, yeniden-akıtmalı resize, kaydırma-geri
hareketi, CJK çift-genişlik.

### Kabuk-kurucu

`defaultShellSpec`: proot-distro kipi `login <dağıtım> --bind …`
(komutsuz → etkileşimli); doğrudan kip
`proot -r … -w / -b … /bin/bash --login`. Ortam:
`TERM=xterm-256color LANG=C.UTF-8 HOME=/root DISPLAY=:0`. X11 soketi
mevcutsa bağlanır (uçbirimden `firefox &` çalışır).

### Kapatma

`close()`: okuyucu-iptal → SIGHUP → 250ms → (yaşıyorsa) SIGKILL →
FD-kapat. Engelleyici JNI kesilemediğinden yoklama-zaman-aşımı (250ms)
kapanma-gecikmesini sınırlar.

## 2. Dosya Yöneticisi mimarisi

```
FileManagerScreen (sekmeler + kırıntı + liste + FAB + diyaloglar)
  → FileManagerViewModel (konum/izleyici/onay + olaylar)
    → VaultFileRepository (kasa + sandbox + hapsetme)
      ├─ Kasa: files/vault/*.xvf1 — importToVault (encrypt),
      │         openVaultFile (decryptToRam → memfd → izleyici)
      └─ Sandbox: <rootfs>/… — listeleme/iniş/okuma/silme
  IsolatedViewerPane (metin/görüntü/bilgi + betik-çalıştır)
```

### Açılış-davranışları

| Tür | Davranış |
|---|---|
| Dizin | İniş (kanonik-hapsetmeli) |
| `.xvf1` | RAM'de çöz → izole izleyici (açık-veri diske yazılmaz) |
| `.desktop` (sandbox) | `LaunchDesktop` → X11'de başlat + Masaüstü sekmesi |
| Betik (sandbox) | Kaynak-izleyici + “Çalıştır” → uçbirime `cd … && …` satırı |
| Metin/görüntü | RAM-izleyici (8MB tavan, kesik-bildirimi) |

### Pencere-yöneticisi kablolaması

`VaultWindowManager`: üçüncü sekme (Dosyalar ▤); `terminalContent`
öntanımlısı gerçek `TerminalScreen`; `fileVm.events` toplayıcısı
`LaunchDesktop` → `desktopVm.launch` + `openDesktop`,
`RunInTerminal` → `terminalVm.sendLine` + `openTerminal`.

## 3. Tehdit modeli

| Tehdit | Hafifletme |
|---|---|
| Kabuk-şırıngası (çocuk-üretim) | `execve` doğrudan argv (kabuk YOK); cwd mutlak-zorunlu; tavanlar |
| fork-sonrası bellek-bozulması | Çocukta malloc/kilit/JNI yasak; diziler fork-öncesi hazır |
| Kötü VT çıktısı (bellek/yanıt-şırıngası) | Parametre/OSC tavanları; DSR/DA yanıtları sabit-kalıplı; başlık 256-karakter |
| Yapıştırma-şırıngası (gizli komut) | Parantezli-yapıştırma (2004) desteklenir; çok-karakter giriş `paste` sayılır |
| Konuk-yol kaçışı (`..`/symlink) | Normalleştirme + kanonik-içerme (`confinedGuestFile`, `childSandboxLocation`) |
| Özyinelemeli-silme felaketi | `deleteRecursively` YASAK; yalnızca düz-dosya `delete()`; dizin-reddi |
| OOM (dev dosya/resim/çıktı) | İçe-aktarma 64MB, izleyici 8MB, simge-örnekleme, kare-kısma |
| Pano-sızıntısı (kasa-sırrı) | İzleyicide metin-seçimi KAPALI (politika); kopya istenirse bilinçli eklenir |
| Klavye-günlükçü (kasa-şifresi uçbirimde) | Kapsam-dışı: cihaz-klavyesine güvenilir (sistem-tehdit-modeli) |

## 4. Testler (saf JVM)

- `VtScreenTest`: yazı/UTF-8-bölünme/SGR/imleç/silme/kaydırma/
  DECSTBM/alt-ekran/çizgi-çizim/OSC/DSR-DA/kipler/ekleme/resize.
- `FileBrowserTest`: yol-normalleştirme/tür/ad-temizliği/alıntı/
  XVF1-önizleme/boyut/kanonik-hapsetme (symlink).
- `TerminalInputTest`: Ctrl/Alt dönüşümü + kabuk-argv kurucuları.
- Çalıştırma (SDK'lı makinede): `./gradlew :app:testDebugUnitTest`.

## 5. Bilinen sınırlar / gelecek işler

- PTY/üretim enstrümantasyon testi yok (emülatör gerektirir).
- Kaydırma-geri hareketi, metin-seçimi/kopyalama, yakınlaştırma yok.
- Sürükle-bırak içe-aktarma yok (belge-seçici düğmesi var).
- Yeniden-adlandırma/dizin-silme/yeni-klasör yok (v1).
- CJK çift-genişlik ve SMP desteği yok.
- Uçbirim çan-flaşı (`bellSeq` akışı hazır, arayüzde kullanılmıyor).
