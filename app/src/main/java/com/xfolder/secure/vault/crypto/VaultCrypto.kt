package com.xfolder.secure.vault.crypto

import android.util.Log
import com.xfolder.secure.BuildConfig
import com.xfolder.secure.vault.tamper.TamperGate
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean
import javax.inject.Inject
import javax.inject.Singleton

/**
 * X-Vault Modül 1 — yüksek seviyeli kripto API'si.
 *
 * Akış (envelope encryption):
 *  - Şifrele: DEK (native, getrandom) → yük AES-256-GCM → DEK, KeyStore
 *    KEK'iyle wrap → XVF1 blob. Plaintext JNI sınırını geçmez.
 *  - Çöz: blob doğrula → DEK unwrap → BoringSSL decrypt → memfd'ye yaz →
 *    seal → FD döndür. Plaintext diske ASLA yazılmaz.
 *
 * KEK varsayılanı StrongBox tercihlidir ([KeystoreManager] TEE'ye düşer).
 */
@Singleton
class VaultCrypto @Inject constructor(
    private val keystoreManager: KeystoreManager,
) {

    companion object {
        private const val TAG = "XVault:Crypto"
        const val DEFAULT_ALIAS = "xvault_master_v1"
        const val MAX_PLAIN_BYTES: Long = 256L * 1024L * 1024L
    }

    private val initialized = AtomicBoolean(false)
    private val initLock = Any()

    /**
     * Native çekirdeği başlatır (idempotent, thread-safe).
     * @param disableCoreDumps release'de true önerilir (varsayılan:
     * !BuildConfig.DEBUG). Debug'da false bırakılır (debugger dostu).
     */
    @Throws(VaultException::class)
    fun ensureInitialized(disableCoreDumps: Boolean = !BuildConfig.DEBUG) {
        if (initialized.get()) return
        synchronized(initLock) {
            if (initialized.get()) return
            NativeVault.ensureLoaded()
            val st = NativeVault.nativeInit(disableCoreDumps)
            if (st != VaultStatus.OK) {
                throw VaultException(st, "nativeInit: ${VaultStatus.messageFor(st)}")
            }
            // Modül 4 kapısı: kurcalama-mandalı kilitliyse kasayı AÇMA.
            // (fail-closed; yönetici çalışmadıysa kapı hafif-bootstrap yapar.)
            val tamper = TamperGate.currentOrBootstrap(strict = !BuildConfig.DEBUG)
            if (tamper.isLockedDown) {
                val why = tamper.decoded.firstOrNull()?.description
                    ?: if (tamper.linkFailed) "native anti-tamper yok" else "bilinmeyen-bulgu"
                throw VaultException(
                    VaultStatus.TAMPER,
                    "kasa kilitli (güvenlik: ${tamper.level}, maske=0x" +
                        "${tamper.findingsMask.toString(16)}): $why",
                )
            }
            val nativeMax = NativeVault.nativeMaxPlainBytes()
            require(nativeMax > 0) { "native limit okunamadı" }
            initialized.set(true)
            Log.i(TAG, "VaultCrypto hazır (${NativeVault.nativeVersion()})")
        }
    }

    // ─────────────────────────────────────────────
    //  Şifreleme
    // ─────────────────────────────────────────────

    /**
     * Direct ByteBuffer'ı şifreler (sıfır heap maruziyeti — ÖNERİLEN).
     * Buffer'ın position→limit aralığı okunur; position korunur.
     */
    @Throws(VaultException::class)
    fun encrypt(plain: ByteBuffer, keyAlias: String = DEFAULT_ALIAS): ByteArray {
        ensureInitialized()
        require(keyAlias.isNotEmpty()) { "alias boş olamaz" }
        require(plain.isDirect) { "plain direct ByteBuffer olmalı (heap maruziyetini önlemek için)" }
        val len = plain.remaining()
        require(len.toLong() <= MAX_PLAIN_BYTES) { "yük çok büyük: $len" }
        // Native'e position=0 görünümlü dilim verilir.
        val slice = plain.slice()
        return NativeVault.nativeEncryptToBlob(slice, keyAlias)
            ?: throw VaultException(VaultStatus.GENERIC, "encrypt null döndü")
    }

    /**
     * ByteArray'i şifreler. Girdi zaten heap'te olduğundan bu overload
     * kaçınılmaz heap maruziyeti taşır; hassas kaynaklar için [encrypt]
     * (ByteBuffer) overload'unu tercih edin.
     */
    @Throws(VaultException::class)
    fun encrypt(plain: ByteArray, keyAlias: String = DEFAULT_ALIAS): ByteArray {
        ensureInitialized()
        require(plain.size.toLong() <= MAX_PLAIN_BYTES) { "yük çok büyük: ${plain.size}" }
        val direct = ByteBuffer.allocateDirect(plain.size)
        try {
            direct.put(plain)
            direct.flip()
            return encrypt(direct, keyAlias)
        } finally {
            // Direct tamponu sıfırla (heap'teki `plain` çağıranın sorumluluğundadır).
            direct.clear()
            while (direct.hasRemaining()) direct.put(0)
        }
    }

    // ─────────────────────────────────────────────
    //  Şifre çözme → RAM
    // ─────────────────────────────────────────────

    /**
     * XVF1 blob'unu çözüp RAM-disk dosyası döndürür.
     * Plaintext diske ASLA yazılmaz; FD seal'lenir (değişmez).
     *
     * @param sealReadOnly false geçilse bile blob FLAG_SEAL_RO taşıyorsa
     * native katman seal'i ZORUNLU uygular (katı güvenlik).
     */
    @Throws(VaultException::class)
    fun decryptToRam(
        blob: ByteArray,
        keyAlias: String = DEFAULT_ALIAS,
        sealReadOnly: Boolean = true,
    ): SecureRamFile {
        ensureInitialized()
        require(keyAlias.isNotEmpty()) { "alias boş olamaz" }
        // Erken başlık doğrulaması (derinlemesine savunma; native de doğrular).
        val header = VaultFileFormat.parseHeader(blob)
        if (header.keyAlias != keyAlias) {
            throw VaultException(VaultStatus.BAD_ARG, "key alias uyuşmazlığı")
        }
        if (header.plainLen > MAX_PLAIN_BYTES) {
            throw VaultException(VaultStatus.TOO_LARGE, "yük limiti aşıyor: ${header.plainLen}")
        }
        val fd = NativeVault.nativeDecryptToMemfd(blob, keyAlias, sealReadOnly)
        return SecureRamFile.adopt(fd, header.plainLen)
    }

    // ─────────────────────────────────────────────
    //  Anahtar bakımı
    // ─────────────────────────────────────────────

    /** KEK'in varlığını garanti eder (yoksa StrongBox→TEE sırasıyla üretir). */
    @Throws(VaultException::class)
    fun ensureMasterKey(keyAlias: String = DEFAULT_ALIAS) {
        ensureInitialized()
        KeystoreManager.ensureMasterKey(keyAlias, true)
    }

    /** KEK StrongBox'ta mı? */
    fun isStrongBoxBacked(keyAlias: String = DEFAULT_ALIAS): Boolean {
        ensureInitialized()
        return KeystoreManager.isStrongBoxBacked(keyAlias)
    }

    /** KEK'i siler (rotasyon / sıfırlama). DİKKAT: blob'lar çözülemez olur. */
    @Throws(VaultException::class)
    fun deleteMasterKey(keyAlias: String = DEFAULT_ALIAS) {
        ensureInitialized()
        KeystoreManager.deleteMasterKey(keyAlias)
    }
}
