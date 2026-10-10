# VNC ve lisans araştırması (X-Vault masaüstü)

**Tarih:** 2026-10-09 · **Kapsam:** X11 köprüsünün yerine geçen rootless VNC mimarisi ·
**Durum:** Araştırma ve mimari karar. Hukuki görüş DEĞİLDİR; yayın öncesi bir hukukçu
incelemesi önerilir.

## 1. Karar özeti

| Bileşen | Nerede çalışır | Lisans | APK'ya bağlanır mı? |
|---|---|---|---|
| **Xvnc** (TigerVNC 1.15.0, Alpine `community/tigervnc`) | Guest (PRoot içinde), **ayrı süreç** | GPL-2.0 (upstream) / GPL-2.0-or-later (Alpine paketi) | **Hayır.** Kaynak APK'da yok; `apk add` ile guest'e kurulur. |
| **RFB istemcisi** (`vault/vnc/RfbClient.kt`, `VncView.kt`) | APK (Android) | **Apache-2.0** (proje lisansı), sıfırdan yazıldı | Evet — proje kodu, GPL kodu içermez. |
| **PRoot** (`libproot.so`, v5.3.0 kaynak ağacından statik derleme) | APK (`nativeLibraryDir`), exec ile çalışır | **GPL-2.0** (COPYING) | İkili olarak paketlenir (bağlanmaz, çalıştırılır). Kaynak sunumu gerekir. |
| **PRoot loader** (`libproot-loader.so`, vendor kaynak) | APK, exec ile çalışır | **GPL-2.0** (COPYING) | İkili olarak paketlenir. Kaynak `third_party/proot-loader` içinde. |
| **Monocypher** (Ed25519) | APK (JNI, statik bağlı) | BSD-2-Clause veya CC0 (ikili seçim) | Evet — izinli lisans. |

**Mimari sonuç:** GPL ile işaretli VNC sunucusu APK'ya **bağlanmaz**; iki süreç arasında
UNIX soketi üzerinde RFB protokolü konuşulur. APK tarafında yalnızca kendi Apache-2.0
istemci kodumuz vardır.

## 2. Aday VNC yazılımlarının lisansları (doğrulanmış)

Kaynak: GitHub API (`/repos/{owner}/{repo}` ve `/contents/...` uçları, 2026-10-09)
ve Alpine paket sayfası.

| Yazılım | Lisans (kaynak dosyada doğrulandı) | Not |
|---|---|---|
| TigerVNC (Xvnc, vncserver) — github.com/TigerVNC/tigervnc | **GPL-2.0** (`LICENCE.TXT`, GitHub SPDX `GPL-2.0`) | Alpine `tigervnc 1.15.0-r0` (community): **GPL-2.0-or-later** (`pkgs.alpinelinux.org/package/v3.22/community/aarch64/tigervnc`). Seçilen aday. |
| x11vnc — github.com/LibVNC/x11vnc | **GPL-2.0** (GitHub SPDX) | X ekranını (fiziksel X sunucusu) paylaşır; X bağımlıdır. Elendi. |
| LibVNCServer — github.com/libvnc/libvncserver | **GPL-2.0** (`COPYING` dosyası) | Kütüphane olarak bağlanırsa GPL bulaşır. Elendi (APK'ya bağlanmadı). |
| TurboVNC — github.com/TurboVNC/turbovnc | **GPL-2.0** (GitHub SPDX) | Aynı lisans ailesi; bu projede gereksiz. |
| noVNC — github.com/novnc/noVNC | **MPL-2.0** (`LICENSE.txt`, çekirdek kütüphane) | Web istemcisi; WebSocket köprüsü gerektirir. Elendi (yerel RFB istemcisi tercih edildi). |
| wayvnc — github.com/any1/wayvnc | **ISC** (GitHub SPDX) | Wayland kompozitörü gerektirir; Android guest'te yok. Elendi. |
| RealVNC VNC Server/Viewer | Tescilli | Kullanılmaz. |
| RFB protokol belgesi — github.com/rfbproto/rfbproto | Açık bir lisans dosyası YOK; topluluk tarafından sürdürülen belge (`README`: RealVNC yeni uzantı numaralarını tahsis eder) | Protokol belgesinden **sıfırdan** gerçekleme yapıldı; belgeden kod kopyalanmadı. Risk notu §5. |

## 3. Neden X11 köprüsü kaldırıldı

- Eski `x11_bridge.cpp` ve `EmbeddedX11Backend` bir **stub** idi (fail-closed): gömülü
  X sunucusu hiç derlenmemişti; GUI fiilen çalışmıyordu. Harici sağlayıcı
  (Termux-X11, GPL-3.0) ise ayrı paket ve ek yetki yüzeyi demekti.
- Kullanıcı gereksinimi: "root gereksinimi ve yetki karmaşası yaratan X11 yapıları
  tamamen temizlensin; rootless VNC kullanılsın."
- Guest içinde `Xvnc` bir X çekirdeği çalıştırır, ancak bu X trafiği **guest içinde**
  kalır; APK X11 protokolü konuşmaz ve X soketini host'a bağlamaz.

## 4. Yükümlülükler (yayın kontrol listesi)

1. **PRoot (GPL-2.0):** APK'da GPL-2.0 metni (`COPYING`) ve kaynak sunumu: upstream
   `proot-me/proot` **v5.3.0** etiketi (kaynak arşivi SHA-256 pinli; `app/build.gradle.kts` →
   `buildPatchedProot`, ptrace errno düzeltme yaması `third_party/proot-patches`) ve vendor
   edilmiş loader kaynağı (`third_party/proot-loader`).
2. **Loader kaynağı:** `third_party/proot-loader/COPYING` ve `VENDOR.md` (sha256 tablosu)
   deponun parçasıdır; yayın paketinde de bulunmalıdır.
3. **Monocypher:** `third_party/monocypher/LICENCE.md` (BSD-2 / CC0 seçimi) korunur.
4. **Xvnc / Alpine paketleri:** guest rootfs APK'da değildir; kullanıcı cihazına Alpine
   depolarından kurulur. Proje bir rootfs görüntüsü YAYINLARSA (örn. ön-yapılandırılmış
   imaj) o zaman GPL metinleri ve kaynak teklifi bu görüntüye de uygulanır.
5. **Uygulama içi "Açık kaynak lisansları" ekranı:** yayın öncesi eklenmelidir
   (Apache-2.0 + PRoot GPL-2.0 + Monocypher + Alpine/TigerVNC bildirimi).
6. **Bağımsız ayrım:** `Xvnc` çalıştırılırken APK'nın kendi kodu ile bağlantı kurulmaz
   (yalnızca soket). Bu sınır kod incelemesiyle korunmalıdır: `VncGuest.kt` ve
   `VncSession.kt` GPL kodunu içe aktarmaz.

## 5. Açık riskler (dürüst değerlendirme)

- **RFB belgesinin lisansı belirsiz:** açık bir lisans metni bulunmuyor. Protokol
  davranışı yalnızca uygulanmıştır (kod kopyalanmamıştır). Hukuki risk düşük ama
  sıfır değildir; RealVNC'nin patent/marka konumu hukuki incelemede değerlendirilmelidir.
- **GPL "ayrı süreç" yorumu:** UNIX soketi üzerinden iletişim, çoğu yorumda ayrı programlar
  arası "toplulaştırma" (aggregate) sayılır; ancak kesin sınır mahkeme/hukukçu
  değerlendirmesine bağlıdır.
- **Alpine paket lisansı:** GitHub'daki TigerVNC lisansı (GPL-2.0) ile Alpine paketinin
  bildirdiği lisans (GPL-2.0-or-later) farklı görünüyor; daha geniş olan
  (or-later) paket beyanı esas alınarak yükümlülükler buna göre yazıldı.

## 6. Kaynaklar

- TigerVNC lisansı ve Xvnc seçenekleri: `github.com/TigerVNC/tigervnc` (`LICENCE.TXT`,
  `unix/xserver/hw/vnc/vncExtInit.cc` — `rfbunixpath`, `rfbunixmode`; `common/rfb/ServerCore.cxx` — `AlwaysShared`).
- Alpine `tigervnc` paketi: https://pkgs.alpinelinux.org/package/v3.22/community/aarch64/tigervnc
- PRoot lisansı: `proot-me/proot` v5.3.0 `COPYING` (GPL-2.0).
- RFB belgesi: https://github.com/rfbproto/rfbproto
