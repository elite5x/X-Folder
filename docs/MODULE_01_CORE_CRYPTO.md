# X-Vault · Modül 1 — Güvenli Çekirdek (Core Crypto)

> **Kapsam:** Android KeyStore destekli JNI köprüsü + `memfd` RAM-disk NDK modülü.
> Şifreli bir blob alınır, **RAM'de** çözülür, tüketiciye **FD** ile sunulur.
> Fiziksel depolamaya (`/tmp`, `/sdcard`, cache) açık veri **ASLA** yazılmaz.

---

## 1. Mimari Karar: Neden Envelope Encryption?

StrongBox / TEE destekli KeyStore anahtarları **non-extractable**'dır: ham anahtar
materyalini C++ tarafına "almak" teknik olarak imkânsızdır — ve bu bir kısıt değil,
**bilinçli bir güvenlik özelliğidir** (anahtar donanım sınırından çıkmaz).

Bu yüzden Modül 1 **zarf şifreleme (envelope encryption)** uygular:

```
┌─────────────────────────────────────────────────────────────────┐
│ KEK (Key Encryption Key)                                        │
│  • Android KeyStore, AES-256-GCM, StrongBox → TEE sırasıyla      │
│  • Cihav donanımından ASLA çıkmaz; yalnızca wrap/unwrap op'u    │
│  • javax.crypto üzerinden JNI ile çağrılır (tek gidiş-dönüş)    │
├─────────────────────────────────────────────────────────────────┤
│ DEK (Data Encryption Key, dosya başına)                         │
│  • C++'da getrandom() ile üretilir (256 bit)                    │
│  • mlock'lu RAM'de yaşar, iş bitince deterministik sıfırlanır   │
│  • KEK ile wrap'lenip XVF1 blob'una gömülür                     │
├─────────────────────────────────────────────────────────────────┤
│ YÜK (dosya verisi)                                              │
│  • DEK ile AES-256-GCM (BoringSSL EVP, native bellek)           │
│  • Plaintext JNI sınırını GEÇMEZ, diske YAZILMAZ                │
│  • Doğrudan memfd'ye (RAM-disk) yazılır, seal'lenir, FD döner   │
└─────────────────────────────────────────────────────────────────┘
```

**JNI sınırından geçenler** (azami dikkatle):

| Yön | Veri | Koruma |
|---|---|---|
| C++ → Java | DEK (wrap için) | `DirectByteBuffer`, kopyasız; Java okuyup anında sıfırlar |
| Java → C++ | DEK (unwrap sonucu) | C++ kopyalar kopyalamaz Java dizisi sıfırlanır |
| C++ → Java | XVF1 blob / FD | Blob şifrelidir; FD `ParcelFileDescriptor.adoptFd` ile sahiplenilir |
| **ASLA geçmez** | **Dosya plaintext'i** | BoringSSL yolunda tamamen native bellek |

---

## 2. Dosya Yapısı

```
app/src/main/cpp/
├── CMakeLists.txt                    # libxvault derleme (BoringSSL FetchContent + yedek yol)
├── include/xvault/
│   ├── status.h                      # XvStatus hata kodları (JNI sözleşmesi)
│   ├── secure_mem.h                  # SecureBuffer (mlock+wipe) + UniqueFd (RAII)
│   ├── memfd_ramfile.h               # RAM-disk ilkelleri (syscall tabanlı, minSdk 26)
│   ├── aes_gcm.h                     # AES-256-GCM arayüzü (iki arka uç, tek imza)
│   ├── xvf_format.h                  # XVF1 blob formatı (parse + serialize)
│   ├── keystore_bridge.h             # KeyStore JNI köprüsü arayüzü
│   └── jni_utils.h                   # RAII JNI yardımcıları + VaultException fırlatma
└── src/
    ├── secure_mem.cpp                # mlock/munlock, SecureZero, UniqueFd
    ├── xvf_format.cpp                # Sınır-kontrollü XVF1 codec
    ├── memfd_ramfile.cpp             # memfd_create, write, F_SEAL_*, boyut doğrulama
    ├── random_sys.cpp                # getrandom() CSPRNG (syscall, minSdk 26)
    ├── aes_gcm_boringssl.cpp         # ÖNERİLEN: EVP one-shot AES-256-GCM
    ├── aes_gcm_jni_fallback.cpp      # YEDEK: javax.crypto + DirectByteBuffer G/Ç
    ├── keystore_bridge.cpp           # ensure/wrap/unwrap JNI çağrıları
    ├── jni_utils.cpp                 # İstisna + tampon yardımcıları
    └── jni_vault.cpp                 # RegisterNatives + 7 JNI giriş noktası

app/src/main/java/com/xfolder/secure/vault/crypto/
├── VaultException.kt                 # VaultStatus (C++ mirror) + istisna türü
├── NativeVault.kt                    # external fun bildirimleri + loadLibrary
├── KeystoreManager.kt                # KEK üretimi (StrongBox→TEE) + wrap/unwrap
├── VaultFileFormat.kt                # XVF1 başlık doğrulama (saf Kotlin, testli)
├── SecureRamFile.kt                  # FD sahipliği: stream/mmap/heap-kopya tüketimi
└── VaultCrypto.kt                    # Yüksek seviyeli API (encrypt/decryptToRam)

app/src/test/.../vault/crypto/VaultFileFormatTest.kt        # Saf JVM testleri
app/src/androidTest/.../vault/crypto/VaultCryptoInstrumentedTest.kt  # Cihaz testleri
```

---

## 3. XVF1 Blob Formatı

Tüm çok baytlı tamsayılar **big-endian**; toplam boyut **tam eşitlikle** doğrulanır
(eksik/fazla bayt = `MALFORMED`).

```
offset  boyut  alan
0       4      magic: 'X' 'V' 'F' '1'
4       2      version: u16 (0x0001)
6       2      flags: u16 (bit0=strongbox, bit1=seal-ro önerisi)
8       2      alias_len: u16 (1..256)
10      N      key_alias (UTF-8)
10+N    2      wrapped_len: u16 (tipik 60)
..      M      wrapped_dek: IV(12) || CT(32) || TAG(16)
..      12     payload_iv
..      8      plain_len: u64
..      P      payload_ct (P = plain_len)
..      16     payload_tag
```

Katı kurallar: bilinmeyen flag biti → reddet; alias uyuşmazlığı → reddet;
GCM tag uyuşmazlığı → `AUTH_TAG` + tampon imhası.

---

## 4. JNI Sözleşmesi

Kotlin `NativeVault` ↔ C++ `jni_vault.cpp` (ProGuard keep'li).
Kayıt self-bootstrap ile yapılır: `nativeInit`, JNI isim-kuralıyla
(`Java_com_xfolder_..._nativeInit`) çözümlenir ve ilk çağrıda `RegisterNatives`
+ KeyStore ref önbelleğini üstlenir. `JNI_OnLoad` içinde `FindClass` YOKTUR
(Android class-loader tuzağı). Kotlin her zaman önce `nativeInit` çağırır.

| Metot | İmza | Dönüş |
|---|---|---|
| `nativeInit` | `(Z)I` | `XvStatus` int |
| `nativeEncryptToBlob` | `(ByteBuffer, String)[B` | blob / `null` + exception |
| `nativeDecryptToMemfd` | `([B, String, Z)I` | FD ≥ 0 / negatif `-status` + exception |
| `nativeCloseFd` | `(I)I` | `XvStatus` int |
| `nativeSealFd` | `(I)I` | `XvStatus` int |
| `nativeVersion` | `()String` | sürüm metni |
| `nativeMaxPlainBytes` | `()J` | RAM limiti (256 MiB) |

C++ → Kotlin geri-çağrılar (`KeystoreManager` companion `@JvmStatic`):

| Metot | İmza |
|---|---|
| `ensureMasterKey` | `(String, boolean)V` |
| `isStrongBoxBacked` | `(String)Z` |
| `wrapDek` | `(String, ByteBuffer)[B` |
| `unwrapDek` | `(String, byte[])[B` |

Hata politikası: her arızada **hem** `VaultException` fırlatılır **hem** negatif
durum kodu döndürülür; bekleyen istisna ile JNI'ya dönüş **yoktur**.

---

## 5. Derleme

```bash
# Önerilen (BoringSSL'li)
./gradlew assembleRelease

# BoringSSL'siz (JNI-Cipher yedeği — ağ kısıtlı ortamlar)
./gradlew assembleRelease -PxvaultBoringSsl=false

# Çevrimdışı BoringSSL (önceden klonlanmış kaynakla)
# local.properties veya komut satırı:
#   cmake arg: -DFETCHCONTENT_SOURCE_DIR_BORINGSSL=/yol/boringssl
```

Gereksinimler: AGP 8.4, NDK `26.1.10909125` (gradle'da sabit), CMake 3.22.1,
minSdk 26, ayrıca BoringSSL yolu için derleme makinesinde **Go + Perl**
(BoringSSL codegen gereksinimi; GitHub `ubuntu-latest` imajında mevcuttur).
`memfd_create` ve `getrandom` **syscall** ile çağrıldığından minSdk 26'da ek
uyumluluk kodu gerekmez (libc wrapper'ları API 28/30 ister).

Sertleştirme: `-fvisibility=hidden`, `-fstack-protector-strong`,
`-D_FORTIFY_SOURCE=2`, `-z relro,now`, `-z noexecstack`, `-fno-exceptions`,
`-fno-rtti`, `-Werror`.

### Host'ta çekirdek doğrulama (NDK'sız)

Saf C++ çekirdeği (format + bellek + memfd + RNG) Linux host'ta derlenip
test edilebilir:

```bash
g++ -std=c++20 -I app/src/main/cpp/include \
  app/src/main/cpp/src/secure_mem.cpp \
  app/src/main/cpp/src/xvf_format.cpp \
  app/src/main/cpp/src/memfd_ramfile.cpp \
  app/src/main/cpp/src/random_sys.cpp \
  /tmp/xvtest/main.cpp -o /tmp/xvtest/xvtest && /tmp/xvtest/xvtest
```

---

## 6. Güvenlik Notları (Tehdit Modeli)

1. **Swap'e düşme:** 32 B DEK `mlock` ZORUNLU; büyük plaintext tamponları
   `RLIMIT_MEMLOCK` (~64 KiB) nedeniyle best-effort + `MADV_DONTDUMP` +
   deterministik wipe. Android'de uygulama swap'i zaten yoktur (zRAM hariç).
2. **Core dump / ptrace:** release'de `PR_SET_DUMPABLE(0)` (Modül 4'te
   Frida/Xposed/debugger tespitiyle genişleyecek).
3. **Süreç izolasyonu:** çekirdek `:xfolder_crypto` izole sürecinde çalışır;
   DEK unwrap penceresi ana süreçten ayrıdır.
4. **Seal:** `F_SEAL_SHRINK|GROW|WRITE|SEAL` ile RAM dosyası değişmezleşir;
   ele geçirilmiş FD üzerinden veri enjeksiyonu engellenir.
5. **DoS/RAM şişmesi:** 256 MiB tek-çağrı limiti + tam-boyut doğrulaması.
6. **Alias confusion:** istenen KEK alias'ı blob'dakiyle `memcmp` ile eşleşir.
7. **Yedek yol uyarısı:** `jni-cipher-fallback` derlemesinde JCA dahili
   kopyalar oluşturabilir; üretimde BoringSSL yolu zorunludur.

---

## 7. Sonraki Modüllerle İlişki

- **Modül 2** (görüntüleyici): `SecureRamFile.fdInt` → `ContentProvider` /
  `ProxyFileDescriptor` ile salt-okunur sunum; `nativeSealFd` garantisi kullanılır.
- **Modül 3** (Alpine CLI): çözülmüş araçlar memfd'den `fexecve()` ile çalıştırılır
  (seal'li FD + `MFD_CLOEXEC`); seccomp profili bu FD'leri dışa kapatır.
- **Modül 4** (anti-tamper): `PR_SET_DUMPABLE(0)` + wipe ilkelleri (`SecureZero`,
  `SecureBuffer`) aynen yeniden kullanılır; `kTamper` kodu hazırdır.
