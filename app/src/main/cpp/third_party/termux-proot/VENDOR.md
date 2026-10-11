# PRoot izole alan motoru — termux/proot (vendor kaydı)

> **Durum:** AKTİF motor. Daha önce kullanılan upstream `proot-me/proot` v5.3.0
> (tracer: `build_patched_proot.sh`, loader: bu dizinin komşusu
> `../proot-loader/`) **değiştirilmiştir**. Eski iki kayıt SUPERSEDED olarak
> işaretlenmiştir; tarihsel referans için durmaktadır.

- **Upstream:** https://github.com/termux/proot (proot-me/proot'un Termux
  çatallaması; "a copy of the PRoot project with patches applied to work better
  under Termux").
- **Sürüm:** `v5.1.107.96` (etiket; commit `a179d3e8a4e045aaa1fb8cc3284f23509d96d353`).
- **Kaynak arşiv:** `https://codeload.github.com/termux/proot/tar.gz/refs/tags/v5.1.107.96`
- **SHA-256 (arşiv):** `28e0a1275420680ace26bcea811441ecdd7dfabdd62bb451d89dcba15b9934ef`
  (codeload etiket arşivi; iki bağımsız indirmede kararlı doğrulandı. Dikkat:
  Termux paket tanımındaki SHA farklı indirme yöntemine ait olabilir; burada
  codeload etiket arşivi pinlenir ve `build_termux_proot.sh` fail-closed doğrular.)
- **Lisans:** GPL-2.0 (arşivdeki `COPYING`; termux/proot aynı lisansı taşır).

## Neden termux/proot?

Termux `proot-distro` bu sürümle Galaxy S25 FE'de çalışıyor; yani cihaz ptrace'e
izin veriyor ve kısıt X-Folder'a özgü, kodla çözülebilir bir durum. Upstream
v5.3.0 ise cihazda ptrace/probe kısıtına takılıyor. Motor değişimi bu boşluğu
kapatmayı hedefler. **Not:** CI'nın yeşil olması gerçek cihaz kanıtı DEĞİLDİR;
Terminal'in cihazda çalışması ayrıca doğrulanmalıdır (bkz.
`docs/MODULE_TERMINAL_FILES.md`).

## LİSANS — bağımsız ikili (ZORUNLU kısıt)

X-Folder **Apache-2.0**; termux/proot **GPL-2.0**. Çakışmayı önlemek için PRoot
**asla** `libxvault.so` (JNI) içine bağlanmaz/gömülmez. `pty_bridge.cpp` onu
**ayrı bir süreç** olarak `execve` ile çalıştırır. Derleme yalnızca
`nativeLibraryDir`'e konulan, **ayrı çalıştırılabilir statik** ikilileri üretir:

- `jniLibs/<abi>/libproot.so` — tracer (statik, `PT_INTERP` yok).
- `jniLibs/<abi>/libproot-loader.so` — loader (statik, `-Ttext=LOADER_ADDRESS`).

`CMake`/`XVAULT_SOURCES` bu ikilileri içermez (doğrulandı: CMakeLists.txt'te
proot referansı yok). GPL motor ile Apache uygulama arasında süreç sınırı korunur.

## Derleme

`scripts/build_termux_proot.sh` (gradle görevi `buildTermuxProot`) **hem tracer'ı
hem loader'ı aynı termux/proot kaynağından** üretir:

- **Tracer:** host/cross GCC, `-static` + `libtalloc` (`pkg-config`); opsiyonel
  SWIG/CARE atlanır. Her ABI için ELF doğrulanır (boyut/class/machine/**PT_INTERP
  yasağı**).
- **Loader:** NDK clang (`-nostdlib -static -Ttext=<addr>`); `buildProotLoader`
  gradle göreviyle **birebir aynı bayraklar**. `src/arch.h` derleyici
  makrolarından `ARCH_*`'ı kendiliğinden seçer; `-Ttext` ile bağlayıcı adresi
  eşleşir. Loader, tracer derlemesi `build.h`'yi ürettikten sonra aynı kaynak
  dizininden derlenir.

**Tracer↔loader uyumu (kritik):** termux/proot'ta 32-bit ARM
`LOADER_ADDRESS = 0x20000000`, upstream v5.3.0'da `0x10000000`. Bu yüzden loader
da termux/proot kaynağından derlenir; aksi halde armeabi-v7a'da tracer loader'ı
yanlış adreste yükleyip çökerdi. Kullanılan adresler:

| ABI          | `LOADER_ADDRESS` |
|--------------|------------------|
| `arm64-v8a`  | `0x2000000000`   |
| `armeabi-v7a`| `0x20000000`     |
| `x86_64`     | `0x600000000000` |

## errno (PEEKDATA) düzeltmesi

termux/proot da `PTRACE_PEEKDATA` sonrası `errno`'yu önce sıfırlamadan kontrol
eden çağrılar içerir (upstream v5.3.0 ile aynı hata; yalnızca bir kısmı guard'lı).
Statik tracer'ın libc'sinin errno'yu koruyup korumadığını çıkarım yapmak yerine
`build_termux_proot.sh` guard'ı **koşulsuz uygular + doğrular** (yalnızca satır
ekler, `mem.c` içinde): her PEEKDATA öncesi `errno = 0;`, ardından "korumasız
PEEKDATA kalmadı" doğrulaması. Seccomp politikası değişmez.

## Dosya özetleri (indirilen arşiv, sha256)

```
28e0a1275420680ace26bcea811441ecdd7dfabdd62bb451d89dcba15b9934ef  termux-proot-v5.1.107.96.tar.gz
```

## Değişiklik / güncelleme

- Sürüm yükseltmede `build_termux_proot.sh` içindeki `VERSION`, `SOURCE_URL`,
  `SOURCE_SHA256` ve `app/build.gradle.kts` içindeki `prootSourceVersion` +
  `prootSourceSha256` birlikte güncellenir; `LOADER_ADDRESS` değerleri yeni
  sürümün `src/arch.h`'sinden yeniden doğrulanır.
- CI yalnızca **derlemenin** (derlenir + bağlanır + ELF geçerli) yeşil olduğunu
  kanıtlar. Cihaz davranışı (Terminal açılır, kali-minimal proot ile boot olur)
  ayrıca test edilmelidir.
