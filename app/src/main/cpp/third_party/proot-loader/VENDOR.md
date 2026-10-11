> **⚠️ SUPERSEDED:** Bu vendored v5.3.0 loader artık kullanılmıyor. Motor
> `termux/proot` v5.1.107.96'ya taşındı; loader da **tracer ile aynı**
> termux/proot kaynağından `scripts/build_termux_proot.sh` ile derleniyor
> (termux armeabi-v7a `LOADER_ADDRESS = 0x20000000`, buradaki v5.3.0 değeri
> `0x10000000`'den farklı). Güncel kayıt: `../termux-proot/VENDOR.md`.
> Aşağıdaki içerik yalnızca tarihsel referans içindir.

# PRoot konuk yükleyicisi (loader) — vendor kaydı

- **Upstream:** https://github.com/proot-me/proot
- **Sürüm:** v5.3.0 (etiket; kaynak: `https://codeload.github.com/proot-me/proot/tar.gz/refs/tags/v5.3.0`)
- **Lisans:** GPL-2.0 (bkz. `COPYING`, aynı dizin)
- **Kapsam:** yalnız loader için gereken dosyalar (`src/loader/*`, `src/compat.h`,
  `src/arch.h`, `src/attribute.h`). PRoot'un kendisi (tracer) burada YOKTUR; APK'ya
  `libproot.so` olarak v5.3.0 kaynak ağacından derlenen statik ikili girer
  (`app/build.gradle.kts`, `buildPatchedProot`; kaynak arşivi SHA-256 pinli ve
  `third_party/proot-patches` errno yaması uygulanır).

## Neden vendor?

PRoot, konuk süreçlerini `PROOT_LOADER` ile gösterilen bir yükleyici ikilisi üzerinden
başlatır. Resmî sürüm yalnız gömülü bir kopya içerir; Android'de bu kopya `PROOT_TMP_DIR`
altına yazılıp çalıştırılamaz (uygulama veri dizininden yürütme yasağı). Yükleyici
`nativeLibraryDir/libproot-loader.so` olarak derlenir ve paketlenir. Derleme, NDK clang ile
`app/build.gradle.kts` içindeki `buildProotLoader` görevinde yapılır (ABI başına, PRoot
makefile'ındaki `LOADER_ADDRESS` değerleriyle: x86_64 `0x600000000000`, armeabi-v7a
`0x10000000`, arm64-v8a `0x2000000000`).

## Dosya özetleri (sha256)

```
8177f97513213526df2cf6184d8ff986c675afb514d4e68a404010521b880643  COPYING
675214aca7cef3589a5eb00743bd5abb5e4ab40253a6b2fc207ec41fe3830856  src/arch.h
8d5af50d52889a95860d71fdc2e930adc232560c6613a0781a9054c55fd7f8d7  src/attribute.h
d02bcde39b2cea1c06e6775122dda45110bf4131ce849ce61fa5dc71c4607a1d  src/compat.h
9e01d0f5410ae3ede1422e5c952a76a6c6a1e3999ca072e1ab09a4ebb458ed0b  src/loader/assembly-arm.h
740c522e9a16baadd1cf11f90a409cdbce61e18a799013dac4861fb227014bd7  src/loader/assembly-arm64.h
d8c04d66c9cb171de1ab65ced1dc18dcdc7658f73efd9b70e423753f0ad44698  src/loader/assembly-x86.h
79330d60a9125dbb664b5c153de708d49996fd92c4c66d060604802e005395fb  src/loader/assembly-x86_64.h
0f29fb99f5e6220d638b6d886d9bb8f90bfee68f79d3467401dec1190aa52ba0  src/loader/assembly.S
8f9c0fd970d95b49fa2d6f4eaa721d8847ac50b83233fdbfd66c5cb7bbd53610  src/loader/loader.c
dbc1be8fe03c6cbfdd24f2563aa3ecdea945de574d6795f4ce2a65f157e900a9  src/loader/script.h
```

## Doğrulama

- Ana makinede (x86_64, gcc) `loader.c` + `assembly.S` derlenir ve statik ELF bağlanır
  (`-static -nostdlib -Ttext=0x600000000000 -z,noexecstack`). Upstream kaynağındaki
  `rsp clobber` uyarısı beklenen bir durumdur (hata değildir).
- Android derlemesi CI'da (NDK 26.1.10909125) doğrulanır; loader çalışması cihazda
  test edilmelidir (bkz. docs/MODULE_TERMINAL_FILES.md).

## Değişiklik

Upstream dosyalarında DEĞİŞİKLİK YAPILMADI. Güncelleme: yeni sürüm için dosyaları aynı
yollarla değiştirin, sha256 tablosunu yenileyin ve `LOADER_ADDRESS` değerlerini
`src/arch.h` içinden doğrulayın.
