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

    // ════════════════════════════════════════════════════════════════
    //  KURTARMA ZARFI KÖPRÜSÜ (Crypt14 modeli — bkz. RecoveryEnvelope)
    // ════════════════════════════════════════════════════════════════

    /**
     * XVF1 blob'undan (keyAlias, wrappedDek) çıkarır (başlık katı doğrulanır).
     * @throws VaultException MALFORMED — bozuk/eksik blob.
     */
    /**
     * Keystore KEK'iyle sarılmış DEK'i çözer (kurtarma-API'si için köprü).
     * Dönen dizi çağıranın sorumluluğundadır (kullanım sonrası sıfırla).
     */
    @Throws(VaultException::class)
    fun unwrapDekByKeystore(keyAlias: String, wrapped: ByteArray): ByteArray =
        KeystoreManager.unwrapDek(keyAlias, wrapped)

    @Throws(VaultException::class)
    fun extractDekParts(blob: ByteArray): Pair<String, ByteArray> {
        val header = com.xfolder.secure.vault.crypto.VaultFileFormat.parseHeader(blob)
        val offset = 4 + 2 + 2 + 2 + header.keyAlias.toByteArray(Charsets.UTF_8).size + 2
        val end = offset + header.wrappedDekLen
        if (end > blob.size) {
            throw VaultException(VaultStatus.MALFORMED, "wrapped-DEK sınırlar dışında")
        }
        return header.keyAlias to blob.copyOfRange(offset, end)
    }

    /**
     * KURTARMA YOLU (Keystore kaybı senaryosu): parola-zarfından DEK'i
     * çözüp **bulunduğu cihazın güncel Keystore anahtarıyla** yeniden sarar
     * ve XVF1 blob'unu yeniden kurar (yük baytlarına DOKUNULMAZ — aynı DEK
     * ile şifreli kalır). Böylece eski cihazdan taşınan kasa, yeni cihazda
     * parola ile canlandırılır (Crypt14 benzeri taşınabilirlik).
     *
     * @param oldBlob eski XVF1 (DEK'i eski/ölü Keystore anahtarına sarılı)
     * @param envelope `.rec` kurtarma zarfı (AAD = kasa dosya adı)
     * @param passphrase zarf parolası
     * @param aad zarfı oluştururken kullanılan kasa dosya adı
     * @return yeni XVF1 blob (güncel Keystore KEK'iyle sarmalı)
     */
    @Throws(VaultException::class)
    fun rekeyWithRecovery(
        oldBlob: ByteArray,
        envelope: ByteArray,
        passphrase: CharArray,
        aad: String,
    ): ByteArray {
        // 1) DEK'i PAROLADAN çöz (Keystore'a hiç dokunma).
        val dek = RecoveryEnvelope.unwrap(envelope, passphrase, aad)
        try {
            // 2) Eski blob başlığını doğrula (yük sınırları tutarlı mı).
            val header = com.xfolder.secure.vault.crypto.VaultFileFormat.parseHeader(oldBlob)

            // 3) DEK'i BULUNDUĞU cihazın güncel KEK'iyle sar.
            val newWrapped = KeystoreManager.wrapDek(
                DEFAULT_ALIAS,
                ByteBuffer.wrap(dek.copyOf()),
            )

            // 4) Başlığı yeniden kur: bayt-şablonu [4][2][2][2][alias][2][wrapped][payload…]
            val newAliasBytes = DEFAULT_ALIAS.toByteArray(Charsets.UTF_8)
            val out = java.io.ByteArrayOutputStream(oldBlob.size + 64)
            out.write(oldBlob, 0, 4 + 2 + 2 + 2)             // magic+ver+flags+aliasLen(eski)
            out.write(newAliasBytes)                          // yeni alias
            val wrappedLenShort = newWrapped.size
            out.write(byteArrayOf(
                ((wrappedLenShort shr 8) and 0xFF).toByte(),
                (wrappedLenShort and 0xFF).toByte(),
            ))
            out.write(newWrapped)
            val payloadOffset = 4 + 2 + 2 + 2 +
                header.keyAlias.toByteArray(Charsets.UTF_8).size + 2 +
                header.wrappedDekLen
            out.write(oldBlob, payloadOffset, oldBlob.size - payloadOffset) // IV+len+payload+tag

            val newBlob = out.toByteArray()

            // 5) Çıktıyı KENDİ doğrulayıcımızla kesinleştir (fail-closed).
            com.xfolder.secure.vault.crypto.VaultFileFormat.parseHeader(newBlob)
            return newBlob
        } finally {
            dek.fill(0)
        }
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
