package com.xfolder.secure.vault.crypto

import android.annotation.TargetApi
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import dagger.hilt.android.qualifiers.ApplicationContext
import java.nio.ByteBuffer
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.inject.Inject
import javax.inject.Singleton

/**
 * X-Vault Modül 1 — donanımsal anahtar yönetimi.
 *
 *  - KEK (Key Encryption Key): Android KeyStore'da AES-256-GCM, StrongBox
 *    tercihiyle üretilir; ham materyali cihazdan ASLA çıkmaz
 *    (non-extractable — bu bir güvenlik özelliğidir).
 *  - Companion'daki `@JvmStatic` metotlar C++ tarafından JNI ile çağrılır
 *    (imzalar JNI sözleşmesidir — DEĞİŞTİRMEYİN, ProGuard keep'lidir).
 *  - Cipher örnekleri her çağrıda yeniden yaratılır (Cipher thread-safe
 *    değildir); paylaşılan durum yoktur, bu sınıf thread-safe'dir.
 */
@Singleton
class KeystoreManager @Inject constructor(
    @ApplicationContext private val appContext: Context,
) {

    companion object {
        private const val TAG = "XVault:Keystore"
        private const val PROVIDER = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128

        const val DEK_LEN = 32
        const val GCM_IV_LEN = 12
        const val GCM_TAG_LEN = 16

        /** API 26–29 zaman sınırlı kullanıcı doğrulama süresi (sn). */
        const val USER_AUTH_VALIDITY_SECONDS = 30

        /** Sarmalanmış DEK boyutu: IV(12) || CT(32) || TAG(16) = 60. */
        const val WRAPPED_DEK_LEN = GCM_IV_LEN + DEK_LEN + GCM_TAG_LEN

        // ─────────────────────────────────────────────
        //  JNI'dan çağrılan statik giriş noktaları
        //  (C++: keystore_bridge.cpp)
        // ─────────────────────────────────────────────

        /**
         * KEK'in varlığını garanti eder (yoksa üretir).
         * StrongBox yoksa/başarısızsa TEE'ye düşer.
         */
        @JvmStatic
        @Throws(VaultException::class)
        fun ensureMasterKey(keyAlias: String, preferStrongBox: Boolean) {
            require(keyAlias.isNotEmpty()) { "alias boş olamaz" }
            try {
                val ks = loadKeyStore()
                if (ks.containsAlias(keyAlias)) return
                generateAesKey(keyAlias, preferStrongBox)
            } catch (e: VaultException) {
                throw e
            } catch (e: Exception) {
                throw VaultException(VaultStatus.KEYSTORE, "ensureMasterKey: ${e.message}", e)
            }
        }

        /**
         * KEK güvenlik seviyesi (teşhis; hata → [KekSecurityLevel.UNKNOWN]).
         * API 31+: `KeyInfo.securityLevel` kesin bilgi verir. API 26–30'da
         * StrongBox ile TEE ayrımı SORGULANAMAZ → UNKNOWN (önceki sürüm
         * burada yanlışlıkla `true` döndürüyordu; artık iddia edilmez).
         */
        @JvmStatic
        fun kekSecurityLevel(keyAlias: String): KekSecurityLevel = try {
            val ks = loadKeyStore()
            if (!ks.containsAlias(keyAlias)) {
                KekSecurityLevel.MISSING
            } else {
                val key = loadKey(keyAlias)
                val factory = java.security.KeyFactory.getInstance(key.algorithm, PROVIDER)
                val info = factory.getKeySpec(
                    key,
                    android.security.keystore.KeyInfo::class.java,
                ) as android.security.keystore.KeyInfo
                when {
                    !info.isInsideSecureHardware -> KekSecurityLevel.SOFTWARE
                    Build.VERSION.SDK_INT >= Build.VERSION_CODES.S ->
                        when (info.securityLevel) {
                            KeyProperties.SECURITY_LEVEL_STRONGBOX -> KekSecurityLevel.STRONGBOX
                            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> KekSecurityLevel.TEE
                            else -> KekSecurityLevel.UNKNOWN
                        }
                    else -> KekSecurityLevel.UNKNOWN
                }
            }
        } catch (_: Exception) {
            KekSecurityLevel.UNKNOWN
        }

        /** KEK StrongBox'ta mı? Yalnız kesin kanıtta true (API 31+). */
        @JvmStatic
        fun isStrongBoxBacked(keyAlias: String): Boolean =
            kekSecurityLevel(keyAlias) == KekSecurityLevel.STRONGBOX

        /**
         * KULLANICI DOĞRULAMALI KEK (v2) — yalnız ALTYAPI. Bu anahtar bir kez
         * üretilir ve asla yeniden türetilmez (`containsAlias` korumalı). Kasa
         * akışı v2'yi HENÜZ kullanmaz: kademeli göç (docs/ANALIZ §14.4) için
         * cihaz testi gerekir; o zamana kadar v1 KEK tek etkin anahtardır.
         *
         * Özellikler: StrongBox tercihi (API 28+), `setUserAuthenticationRequired(true)`,
         * API 30+ → biyometrik-güçlü veya cihaz kimlik bilgisi, her kullanımda
         * doğrulama; API 26–29 → 30 sn zaman sınırlı (per-use API'si yok).
         * `setInvalidatedByBiometricEnrollment(true)`: yeni parmak izi kaydı
         * anahtarı geçersizleştirir (yetkisiz parmak ekleme koruması).
         */
        @JvmStatic
        @Throws(VaultException::class)
        fun ensureUserAuthKek(keyAlias: String, preferStrongBox: Boolean) {
            require(keyAlias.isNotEmpty()) { "alias boş olamaz" }
            try {
                if (loadKeyStore().containsAlias(keyAlias)) return
                generateUserAuthAesKey(keyAlias, preferStrongBox)
            } catch (e: VaultException) {
                throw e
            } catch (e: Exception) {
                throw VaultException(VaultStatus.KEYSTORE, "ensureUserAuthKek: ${e.message}", e)
            }
        }

        /**
         * DEK'i KEK ile wrap'ler.
         * @param dekDirect native belleği saran direct ByteBuffer (32 B).
         * @return IV(12) || CT(32) || TAG(16).
         */
        @JvmStatic
        @Throws(VaultException::class)
        fun wrapDek(keyAlias: String, dekDirect: ByteBuffer): ByteArray {
            val dek = ByteArray(DEK_LEN)
            try {
                // duplicate(): çağıranın position/limit'ini bozmayız.
                dekDirect.duplicate().get(dek)
                val cipher = Cipher.getInstance(TRANSFORMATION)
                cipher.init(Cipher.ENCRYPT_MODE, loadKey(keyAlias))
                val ctAndTag = cipher.doFinal(dek)
                require(ctAndTag.size == DEK_LEN + GCM_TAG_LEN) {
                    "beklenmeyen wrap çıktısı: ${ctAndTag.size}"
                }
                return cipher.iv + ctAndTag
            } catch (e: VaultException) {
                throw e
            } catch (e: Exception) {
                throw VaultException(VaultStatus.KEYSTORE, "wrapDek: ${e.message}", e)
            } finally {
                // Geçici DEK kopyasını anında imha et.
                dek.fill(0)
            }
        }

        /**
         * Sarmalanmış DEK'i çözer.
         * @return 32 baytlık DEK. DİKKAT: çağıran (C++) kopyaladıktan sonra
         * bu diziyi sıfırlamakla yükümlüdür (keystore_bridge.cpp yapar).
         */
        @JvmStatic
        @Throws(VaultException::class)
        fun unwrapDek(keyAlias: String, wrapped: ByteArray): ByteArray {
            if (wrapped.size != WRAPPED_DEK_LEN) {
                throw VaultException(VaultStatus.MALFORMED, "wrapped DEK boyutu hatalı")
            }
            try {
                val iv = wrapped.copyOfRange(0, GCM_IV_LEN)
                val ctAndTag = wrapped.copyOfRange(GCM_IV_LEN, wrapped.size)
                try {
                    val cipher = Cipher.getInstance(TRANSFORMATION)
                    cipher.init(
                        Cipher.DECRYPT_MODE,
                        loadKey(keyAlias),
                        GCMParameterSpec(GCM_TAG_BITS, iv),
                    )
                    val dek = cipher.doFinal(ctAndTag)
                    require(dek.size == DEK_LEN) { "beklenmeyen DEK boyutu: ${dek.size}" }
                    return dek
                } finally {
                    iv.fill(0)
                    ctAndTag.fill(0)
                }
            } catch (e: VaultException) {
                throw e
            } catch (e: Exception) {
                throw VaultException(VaultStatus.KEYSTORE, "unwrapDek: ${e.message}", e)
            }
        }

        /** KEK'i siler (fabrika sıfırlama / anahtar rotasyonu için). */
        @JvmStatic
        @Throws(VaultException::class)
        fun deleteMasterKey(keyAlias: String) {
            try {
                val ks = loadKeyStore()
                if (ks.containsAlias(keyAlias)) ks.deleteEntry(keyAlias)
            } catch (e: Exception) {
                throw VaultException(VaultStatus.KEYSTORE, "deleteMasterKey: ${e.message}", e)
            }
        }

        private fun generateUserAuthAesKey(keyAlias: String, preferStrongBox: Boolean) {
            val attempt = { strongBox: Boolean ->
                val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
                val builder = KeyGenParameterSpec.Builder(
                    keyAlias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .setRandomizedEncryptionRequired(true)
                    .setUserAuthenticationRequired(true)
                    .setInvalidatedByBiometricEnrollment(true)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    builder.setUserAuthenticationParameters(
                        0,
                        KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                    )
                } else {
                    builder.setUserAuthenticationValidityDurationSeconds(USER_AUTH_VALIDITY_SECONDS)
                }
                if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    setStrongBoxBacked(builder)
                }
                keyGenerator.init(builder.build())
                keyGenerator.generateKey()
            }
            if (preferStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                try {
                    attempt(true)
                    Log.i(TAG, "v2 KEK üretildi (StrongBox, kullanıcı doğrulamalı): $keyAlias")
                    return
                } catch (e: Exception) {
                    Log.w(TAG, "StrongBox v2 KEK başarısız, TEE'ye düşülüyor: ${e.message}")
                }
            }
            attempt(false)
            Log.i(TAG, "v2 KEK üretildi (TEE, kullanıcı doğrulamalı): $keyAlias")
        }

        // ── İç yardımcılar ──

        private fun loadKeyStore(): KeyStore =
            KeyStore.getInstance(PROVIDER).apply { load(null) }

        private fun loadKey(keyAlias: String): SecretKey {
            val key = loadKeyStore().getKey(keyAlias, null) as? SecretKey
                ?: throw VaultException(VaultStatus.KEYSTORE, "KEK bulunamadı: $keyAlias")
            return key
        }

        private fun generateAesKey(keyAlias: String, preferStrongBox: Boolean) {
            // Önce StrongBox dene (API 28+, cihaz destekliyorsa).
            if (preferStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                try {
                    generateAesKeyInternal(keyAlias, strongBox = true)
                    Log.i(TAG, "KEK üretildi (StrongBox): $keyAlias")
                    return
                } catch (e: Exception) {
                    // StrongBoxUnavailableException dahil: TEE'ye düş.
                    Log.w(TAG, "StrongBox kullanılamadı, TEE'ye düşülüyor: ${e.message}")
                }
            }
            generateAesKeyInternal(keyAlias, strongBox = false)
            Log.i(TAG, "KEK üretildi (TEE): $keyAlias")
        }

        private fun generateAesKeyInternal(keyAlias: String, strongBox: Boolean) {
            val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
            val builder = KeyGenParameterSpec.Builder(
                keyAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                // NOT: Modül 1'de kullanıcı kimlik doğrulaması istenmez
                // (arka plan servisi). Modül 2'de setUserAuthenticationRequired
                // + BiometricPrompt ile auth-bound varyant eklenecek.
                .setUserAuthenticationRequired(false)
            if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                setStrongBoxBacked(builder)
            }
            keyGenerator.init(builder.build())
            keyGenerator.generateKey()
        }

        @TargetApi(Build.VERSION_CODES.P)
        private fun setStrongBoxBacked(builder: KeyGenParameterSpec.Builder) {
            builder.setIsStrongBoxBacked(true)
        }

        private fun isStrongBoxDevice(): Boolean {
            // Statik bağlamda PackageManager yok; KeyInfo + API seviyesi
            // yeterli sinyaldir. Instance metodu kesin sonucu verir.
            return Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
        }
    }

    // ─────────────────────────────────────────────
    //  Instance API (uygulama katmanı için)
    // ─────────────────────────────────────────────

    /** Cihaz StrongBox Keystore özelliğini bildiriyor mu? */
    fun deviceHasStrongBox(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            appContext.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

    /**
     * Cihazda güvenli kilit (PIN/desen/parola/biyometri) var mı?
     * Kullanıcı doğrulamalı KEK'in ön koşulu (KeyguardManager.isDeviceSecure).
     */
    fun deviceHasSecureLock(): Boolean =
        appContext.getSystemService(android.app.KeyguardManager::class.java)?.isDeviceSecure == true

    /**
     * v2 (kullanıcı doğrulamalı) KEK'i hazırlar — YALNIZ güvenli kilit varsa.
     * Kasa akışı henüz bunu kullanmaz (kademeli göç; bkz. ensureUserAuthKek).
     */
    @Throws(VaultException::class)
    fun prepareUserAuthKek(keyAlias: String): Boolean {
        if (!deviceHasSecureLock()) return false
        ensureUserAuthKek(keyAlias, preferStrongBox = deviceHasStrongBox())
        return true
    }

    /** KEK mevcut mu? */
    fun hasKey(keyAlias: String): Boolean = try {
        loadKeyStore().containsAlias(keyAlias)
    } catch (_: Exception) {
        false
    }
}

/** KEK güvenlik seviyesi (teşhis; API 26–30'da STRONGBOX/TEE ayrımı yapılmaz). */
enum class KekSecurityLevel { STRONGBOX, TEE, SOFTWARE, UNKNOWN, MISSING }
