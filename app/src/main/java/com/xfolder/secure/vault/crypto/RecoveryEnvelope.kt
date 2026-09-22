package com.xfolder.secure.vault.crypto

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * X-Vault — KURTARMA ZARFI (Crypt14 modeli, format-seviyesi L1).
 *
 * AMAÇ: Kasa DEK'i **ikinci bir kez**, kullanıcının PAROLASINDAN türetilen
 * anahtarla sarılır ve yan dosyaya (`.xvf1.rec`) yazılır. Böylece:
 *  • Cihaz/Keystore kaybında (telefon değişimi, Keystore sıfırlanması)
 *    kasa dosyası + bu zarf + parola ile veri KURTARILIR — TEE'ye
 *    bağımlılık yok (WhatsApp yedeği gibi taşınabilir).
 *  • Parola HİÇBİR YERE YAZILMAZ; yalnızca PBKDF2 ile türetilir.
 *  • Ana XVF1 dosyası DEĞİŞMEZ (v1 okuyucular bozulmaz); zarf silinirse
 *    yalnızca parola-yolu kapanır, normal yol çalışır.
 *
 * Zarf düzeni (big-endian):
 * ```
 *  "XVR1" 4 | ver u16=1 | kdf u8=1(PBKDF2-HMAC-SHA256) | iter u32 |
 *  saltLen u8 | salt | aadLen u16 | aad(UTF-8) | nonce 12 | ct 32 | tag 16
 * ```
 * GCM AAD = kasa dosya adı (zarf başka dosyaya taşınamaz).
 *
 * SAF KOTLIN (android.* YOK) → JVM unit testleriyle doğrulanır.
 */
object RecoveryEnvelope {

    val MAGIC = byteArrayOf('X'.code.toByte(), 'R'.code.toByte(), 'V'.code.toByte(), '1'.code.toByte())
    const val VERSION: Int = 1
    const val KDF_PBKDF2_SHA256: Int = 1

    const val DEK_LEN: Int = 32
    const val NONCE_LEN: Int = 12
    const val TAG_LEN: Int = 16
    const val MAX_AAD_LEN: Int = 512

    private const val GCM_TRANSFORMATION = "AES/GCM/NoPadding"

    /** Zarf üst-bilgisi (parolasız okunur — UI gösterimi için). */
    data class Info(
        val version: Int,
        val kdfId: Int,
        val iterations: Int,
        val saltLen: Int,
        val aad: String,
    )

    /**
     * DEK için parola-zarfı üretir.
     *
     * @param dek 32 baytlık anahtar malzemesi (kopyalanır; çağıranın kopyası
     *   değişmez — çağıran kendi kopyasını sıfırlamakla yükümlü).
     * @param passphrase kullanıcı parolası (politikaya göre doğrulanır).
     * @param aad kasa dosya adı (zarfı dosyaya bağlar).
     */
    fun create(
        dek: ByteArray,
        passphrase: CharArray,
        aad: String,
        iterations: Int = PassphraseKdfPolicy.ITERATIONS_STANDARD,
    ): ByteArray {
        require(dek.size == DEK_LEN) { "DEK ${DEK_LEN}B olmalı: ${dek.size}" }
        require(aad.isNotBlank() && aad.length <= MAX_AAD_LEN) { "aad sınır dışı" }

        val rng = SecureRandom()
        val salt = ByteArray(PassphraseKdfPolicy.MIN_SALT_BYTES).also(rng::nextBytes)
        val nonce = ByteArray(NONCE_LEN).also(rng::nextBytes)
        // Politika: parola uzunluğu + tuz + tur sayısı (fail-fast).
        PassphraseKdfPolicy.validate(passphrase, salt, iterations)
        val key = PassphraseKdf.deriveAes256Key(passphrase, salt, iterations)
        try {
            val cipher = Cipher.getInstance(GCM_TRANSFORMATION)
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(key, "AES"),
                GCMParameterSpec(TAG_LEN * 8, nonce),
            )
            cipher.updateAAD(aad.toByteArray(StandardCharsets.UTF_8))
            val ctAndTag = cipher.doFinal(dek)

            val aadBytes = aad.toByteArray(StandardCharsets.UTF_8)
            val buf = ByteBuffer.allocate(
                MAGIC.size + 2 + 1 + 4 + 1 + salt.size + 2 + aadBytes.size +
                    NONCE_LEN + ctAndTag.size,
            ).order(ByteOrder.BIG_ENDIAN)
            buf.put(MAGIC)
            buf.putShort(VERSION.toShort())
            buf.put(KDF_PBKDF2_SHA256.toByte())
            buf.putInt(iterations)
            buf.put(salt.size.toByte())
            buf.put(salt)
            buf.putShort(aadBytes.size.toShort())
            buf.put(aadBytes)
            buf.put(nonce)
            buf.put(ctAndTag)
            return buf.array()
        } catch (e: VaultException) {
            throw e
        } catch (e: Exception) {
            throw VaultException(VaultStatus.KEYSTORE, "zarf oluşturulamadı: ${e.message}", e)
        } finally {
            key.fill(0)  // türetilen ara-anahtarı imha et
        }
    }

    /**
     * Zarfı parola ile açar; DEK'i döndürür (32B).
     *
     * @throws VaultException MALFORMED (yapı bozuk) / AUTH_TAG (yanlış
     *   parola **veya** kurcalama — GCM bunları ayırt etmez, öyle kalmalı).
     */
    fun unwrap(envelope: ByteArray, passphrase: CharArray, aad: String): ByteArray {
        val parsed = parseOrThrow(envelope, expectedAad = aad)
        val key = PassphraseKdf.deriveAes256Key(
            passphrase,
            parsed.salt,
            parsed.iterations,
        )
        try {
            val cipher = Cipher.getInstance(GCM_TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(key, "AES"),
                GCMParameterSpec(TAG_LEN * 8, parsed.nonce),
            )
            cipher.updateAAD(aad.toByteArray(StandardCharsets.UTF_8))
            return cipher.doFinal(parsed.ctAndTag)
        } catch (e: VaultException) {
            throw e
        } catch (e: Exception) {
            // AEADBadTagException vb. → yanlış parola ya da kurcalama.
            throw VaultException(
                VaultStatus.AUTH_TAG,
                "kurtarma zarfı açılamadı (parola hatalı ya da zarf kurcalanmış)",
                e,
            )
        } finally {
            key.fill(0)
        }
    }

    /** Parolasız üst-bilgi okuma (UI: "kurtarma etkin, 210.000 tur"). */
    fun parseInfo(envelope: ByteArray): Info {
        val p = parseOrThrow(envelope, expectedAad = null)
        return Info(
            version = p.version,
            kdfId = p.kdfId,
            iterations = p.iterations,
            saltLen = p.salt.size,
            aad = p.aad,
        )
    }

    /** Blob kurtarma zarfı mı? (magic denetimi; asla fırlatmaz) */
    fun isEnvelope(blob: ByteArray): Boolean =
        blob.size > MAGIC.size && blob.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)

    // ────────────────────────────────────────────────────────────────
    //  İç ayrıştırıcı
    // ────────────────────────────────────────────────────────────────

    private data class Parsed(
        val version: Int,
        val kdfId: Int,
        val iterations: Int,
        val salt: ByteArray,
        val aad: String,
        val nonce: ByteArray,
        val ctAndTag: ByteArray,
    )

    private fun parseOrThrow(envelope: ByteArray, expectedAad: String?): Parsed {
        fun malformed(why: String): Nothing =
            throw VaultException(VaultStatus.MALFORMED, "XVR1: $why")

        if (!isEnvelope(envelope)) malformed("magic uyuşmazlığı")
        val buf = ByteBuffer.wrap(envelope).order(ByteOrder.BIG_ENDIAN)
        buf.position(MAGIC.size)

        if (buf.remaining() < 2 + 1 + 4 + 1 + 2) malformed("kesik başlık")
        val version = buf.short.toInt() and 0xFFFF
        if (version != VERSION) malformed("sürüm: $version")
        val kdfId = buf.get().toInt() and 0xFF
        if (kdfId != KDF_PBKDF2_SHA256) malformed("kdf: $kdfId")
        val iterations = buf.int
        if (iterations < PassphraseKdfPolicy.MIN_ITERATIONS) {
            malformed("tur sayısı politika-altı: $iterations")
        }

        val saltLen = buf.get().toInt() and 0xFF
        if (saltLen < PassphraseKdfPolicy.MIN_SALT_BYTES) malformed("saltLen: $saltLen")
        if (buf.remaining() < saltLen) malformed("kesik salt")
        val salt = ByteArray(saltLen)
        buf.get(salt)

        if (buf.remaining() < 2) malformed("kesik aadLen")
        val aadLen = buf.short.toInt() and 0xFFFF
        if (aadLen == 0 || aadLen > MAX_AAD_LEN) malformed("aadLen: $aadLen")
        if (buf.remaining() < aadLen) malformed("kesik aad")
        val aadBytes = ByteArray(aadLen)
        buf.get(aadBytes)
        val aadStr = String(aadBytes, StandardCharsets.UTF_8)
        if (expectedAad != null && aadStr != expectedAad) {
            // Zarf başka kasaya taşınmış → AAD uyuşmazlığı = AUTH (sessiz ayrım yok).
            throw VaultException(
                VaultStatus.AUTH_TAG,
                "zarf bu kasaya ait değil (AAD uyuşmazlığı)",
            )
        }

        if (buf.remaining() < NONCE_LEN + DEK_LEN + TAG_LEN) malformed("kesik gövde")
        val nonce = ByteArray(NONCE_LEN)
        buf.get(nonce)
        val ctAndTag = ByteArray(buf.remaining())
        buf.get(ctAndTag)

        return Parsed(version, kdfId, iterations, salt, aadStr, nonce, ctAndTag)
    }
}
