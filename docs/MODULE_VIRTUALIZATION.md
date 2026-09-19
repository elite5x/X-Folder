# X-Vault Modül — Esnek Sanallaştırma Katmanı (AVF / pKVM + PRoot Fallback)

> Kıdemli Sistem Mimarı / Çekirdek-Hypervisor / Siber Güvenlik gözüyle
> tasarım kaydı. Kod: `app/src/main/java/com/xfolder/secure/vault/virt/`

## 1. Amaç

Uçbirim/sandbox iş yükünü, cihaz yeteneğine göre **mümkün olan en güçlü
izolasyon** katmanında çalıştırmak:

```
                    ┌────────────────────────────┐
                    │ HybridVirtualizationEngine │   (tek karar noktası)
                    └──────────┬─────────────────┘
              VirtProbe ───────┤────── EngineSelectionPolicy
           (yetenek ölçümü)    │        (saf politika, test edilebilir)
                    ┌──────────┴───────────┐
                    ▼                      ▼
        ┌───────────────────────┐  ┌──────────────────┐
        │ AvfEngine (pVM/pKVM)  │  │ ProotEngine      │
        │ Microdroid payload    │  │ PTY + NDK        │
        │ donanım korumalı      │  │ anti-tamper      │
        └───────────────────────┘  └──────────────────┘
                 ▲ başlatma düşerse otomatik fallback ▲
```

## 2. Karar matrisi (`EngineSelectionPolicy.select`)

| # | Cihaz | Payload | PRoot rootfs | Politika | Seçim |
|---|---|---|---|---|---|
| 1 | AVF + pKVM (API 34+) | var | — | gevşek/katı | **AVF_PROTECTED_VM** (donanım izolasyonu) |
| 2 | AVF, pKVM yok | var | — | gevşek | **AVF_NON_PROTECTED_VM** |
| 3 | AVF, pKVM yok | var | var | **katı** (`requireHardwareIsolation`) | **PROOT_FALLBACK** |
| 4 | AVF yok (API<34 / firmware yok) / payload yok | — | var | — | **PROOT_FALLBACK** (gerekçe kullanıcıya gösterilir) |
| 5 | — | — | yok | — | **NONE** (fail-closed: uçbirim açılmaz, UI gerekçeyi gösterir) |

Donanım yolundaki başlatma hatası (VM hatası, bozuk payload) da
**otomatik PRoot fallback** üretir (olay: `FellBack`).

## 3. Yetenek ölçümü (`AndroidVirtProbe`)

| Sinyal | Yöntem | Anlamı |
|---|---|---|
| API seviyesi | `Build.VERSION.SDK_INT` | VM API 34+ (Android 14); AVF çekirdeği 33+ (Android 13) |
| `android.software.virtualization_framework` | `hasSystemFeature` | AVF bildirimi |
| `android.system.virtualmachine.VirtualMachineManager` | `Class.forName` | Uygulamaya açık VM API var mı |
| `getInstance(Context)` | yansıma | virt APEX + servis erişilebilir mi |
| `getCapabilities()` → `isCapabilitySupported(CAPABILITY_PROTECTED_VM)` | yansıma | **pKVM** korumalı pVM |

Tüm ölçüm `runCatching` içindedir; **hiçbir cihazda ölçüm çökmez**.
Sonuç önbelleklenir (`invalidate()` ile tazelenir).

## 4. pVM motoru (`AvfEngine` + `AvfReflection`)

- **Neden yansıma:** `android.system.virtualmachine.*` yüzeyi
  34→35→36 sürümlerinde değişti; doğrudan sembol eski cihazda
  `NoClassDefFoundError`, ileride derleme kırılması üretir.
- **Payload dürüstlüğü:** Microdroid guest'i için `payload.apk`
  (`files/microdroid/` veya `assets/microdroid/`) ZORUNLUDUR. Yoksa motor
  `Unavailable("Microdroid payload sağlanmadı…")` döner ve PRoot'a düşer —
  **uydurma başarı yok**.
- **Kaynak hijyeni:** başarısız `run()` sonrası VM `stop()` ile bırakılır
  (sızıntı yok); eşzamanlı başlatma `Mutex` ile serileştirilir.
- Kaynak bütçesi: 256 MiB RAM / 2 vCPU (hafif Alpine/Microdroid guest).

## 5. PRoot motoru (`ProotEngine`)

Klasik yol: NDK anti-tamper korumalı süreç + PTY uçbirimi
(`pty_bridge.cpp`). Burada yalnızca **kullanılabilirlik + yaşam döngüsü**
yönetilir; gerçek süreç yönetimi mevcut PTY katmanındadır (SRP).
Rootfs yoksa `Unavailable` + kurulum yönergesi (çökme yok).

## 6. Akış / eşzamanlılık sözleşmesi

- Durum: `StateFlow<HybridVirtualizationEngine.State>` — tek yazar (motor),
  çok okuyucu (UI: rozet, Sistem Durumu ekranı).
- Olaylar: `SharedFlow<Event>` (`Selected/Started/FellBack/Unavailable`) —
  günlük/snackbar tüketimi; tampon taşarsa düşer, akış bozulmaz.
- Uçbirim veri yolu değişmedi: PTY fd → `VtFrame` (ayrı katman). Motor
  yalnızca **hangi yolda** çalışılacağını söyler.

## 7. Güvenlik değerlendirmesi

- **pKVM yolu:** guest belleği hipervizör tarafından korunur; host Android
  (ve kökleşmiş bir saldırgan) guest belleğini okuyamaz → terminal/sandbox
  sırları için en güçlü sınır.
- **PRoot yolu:** kullanıcı-ad uzayı izolasyonu; anti-tamper (native
  mandal + bekçi) ile birleşik savunma. pKVM'in yerini TUTMAZ; bu yüzden
  UI'da izolasyon seviyesi her zaman görünür (rozet + Sistem Durumu).
- **Fail-closed:** `NONE` durumunda uçbirim başlatılmaz; kök-neden UI'da.

## 8. Testler

- `EngineSelectionPolicyTest` — karar matrisinin tamamı (saf JVM).
- `BootLogTest` — açılış teşhis çekirdeği (halka tampon, arıza sayımı).
- Motor sınıfları Android bağlı olduğundan cihazda doğrulanır:
  `adb logcat -s XVault:Virt` → `pVM çalışıyor: korumalı=…` /
  `motor kullanılamıyor: …`.

## 9. Payload dağıtımı (yol haritası)

1. `payload.apk`'yı `assets/microdroid/` içine göm (APK boyutu artar) **veya**
2. ilk kurulumda `files/microdroid/payload.apk` olarak yan-yükle
   (IMA imza doğrulaması ile — bkz. `AvfReflection` SHA-256 alanı).
3. Katı politika için derleme: `-PxvaultRequireHardwareIsolation` (plan).
