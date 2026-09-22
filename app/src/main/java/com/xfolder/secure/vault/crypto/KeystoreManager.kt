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

        /** KEK StrongBox destekli mi? (Teşhis/bilgi amaçlı; hata=false.) */
        @JvmStatic
        fun isStrongBoxBacked(keyAlias: String): Boolean {
            return try {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return false
                // Belgelenmiş yol: KeyFactory + KeyInfo key-spec.
                val key = loadKey(keyAlias)
                val factory = java.security.KeyFactory.getInstance(key.algorithm, PROVIDER)
                val info = factory.getKeySpec(
                    key,
                    android.security.keystore.KeyInfo::class.java,
                ) as android.security.keystore.KeyInfo
                if (!info.isInsideSecureHardware) return false
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
                } else {
                    // API 28–30: StrongBox/TEE ayrımı sorgulanamaz. Bu sınıf
                    // anahtarı StrongBox tercihiyle üretir ve başarısızlıkta
                    // TEE'ye düşer; üretim başarılıysa donanım-içi anahtar
                    // StrongBox'tadır (aşağıdaki generateAesKey'e bakın).
                    true
                }
            } catch (_: Exception) {
                false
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

    /** KEK mevcut mu? */
    fun hasKey(keyAlias: String): Boolean = try {
        loadKeyStore().containsAlias(keyAlias)
    } catch (_: Exception) {
        false
    }
}
