package com.xfolder.secure.vault.crypto

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

/**
 * X-Vault Modül 1 — XVF1 blob formatı (Kotlin görünümü).
 *
 * Native karşılığı: `app/src/main/cpp/include/xvault/xvf_format.h`.
 * Bu sınıf saf Kotlin'dir (android.* bağımlılığı YOK) → JVM unit testi yapılabilir.
 *
 * ```
 *  offset  boyut  alan
 *  0       4      magic: 'X' 'V' 'F' '1'
 *  4       2      version: u16 (0x0001)
 *  6       2      flags: u16 (bit0=strongbox, bit1=seal-ro önerisi)
 *  8       2      alias_len: u16
 *  10      N      key_alias (UTF-8)
 *  10+N    2      wrapped_len: u16 (tipik 60)
 *  ..      M      wrapped_dek: IV(12) || CT(32) || TAG(16)
 *  ..      12     payload_iv
 *  ..      8      plain_len: u64
 *  ..      P      payload_ct (P = plain_len)
 *  ..      16     payload_tag
 * ```
 */
object VaultFileFormat {

    val MAGIC = byteArrayOf('X'.code.toByte(), 'V'.code.toByte(), 'F'.code.toByte(), '1'.code.toByte())
    const val VERSION_1: Int = 1

    const val FLAG_STRONGBOX: Int = 0x01
    const val FLAG_SEAL_RO: Int = 0x02
    private const val KNOWN_FLAGS: Int = FLAG_STRONGBOX or FLAG_SEAL_RO

    const val WRAPPED_DEK_LEN: Int = 60
    const val IV_LEN: Int = 12
    const val TAG_LEN: Int = 16
    const val MAX_ALIAS_LEN: Int = 256

    /** Sabit başlık boyutu (alias + yük hariç): 4+2+2+2 +2+60 +12+8 +16. */
    const val FIXED_OVERHEAD: Int = 4 + 2 + 2 + 2 + 2 + WRAPPED_DEK_LEN + IV_LEN + 8 + TAG_LEN

    data class Header(
        val version: Int,
        val flags: Int,
        val keyAlias: String,
        val wrappedDekLen: Int,
        val plainLen: Long,
        val totalLen: Int,
    ) {
        val isStrongBox: Boolean get() = (flags and FLAG_STRONGBOX) != 0
        val sealRoRecommended: Boolean get() = (flags and FLAG_SEAL_RO) != 0
    }

    /**
     * Başlığı katı şekilde doğrular ve döndürür (şifresiz bölümler).
     * @throws VaultException bozuk/kesik/fazlalıklı blob'da (MALFORMED).
     */
    @Throws(VaultException::class)
    fun parseHeader(blob: ByteArray): Header {
        fun malformed(why: String): Nothing =
            throw VaultException(VaultStatus.MALFORMED, "XVF1: $why")

        if (blob.size < FIXED_OVERHEAD + 1) malformed("çok kısa (${blob.size})")
        val buf = ByteBuffer.wrap(blob).order(ByteOrder.BIG_ENDIAN)

        val magic = ByteArray(4)
        buf.get(magic)
        if (!magic.contentEquals(MAGIC)) malformed("magic uyuşmazlığı")

        val version = buf.short.toInt() and 0xFFFF
        if (version != VERSION_1) malformed("desteklenmeyen sürüm: $version")

        val flags = buf.short.toInt() and 0xFFFF
        if ((flags and KNOWN_FLAGS.inv()) != 0) malformed("bilinmeyen flag: $flags")

        val aliasLen = buf.short.toInt() and 0xFFFF
        if (aliasLen == 0 || aliasLen > MAX_ALIAS_LEN) malformed("alias_len: $aliasLen")
        if (buf.remaining() < aliasLen) malformed("kesik alias")
        val aliasBytes = ByteArray(aliasLen)
        buf.get(aliasBytes)
        val alias = try {
            String(aliasBytes, StandardCharsets.UTF_8)
        } catch (e: Exception) {
            malformed("alias UTF-8 değil")
        }

        val wrappedLen = buf.short.toInt() and 0xFFFF
        if (wrappedLen < IV_LEN + TAG_LEN || wrappedLen > 4096) {
            malformed("wrapped_len: $wrappedLen")
        }
        if (buf.remaining() < wrappedLen) malformed("kesik wrapped-DEK")
        buf.position(buf.position() + wrappedLen) // atla (şifreli)

        if (buf.remaining() < IV_LEN) malformed("kesik IV")
        buf.position(buf.position() + IV_LEN)

        if (buf.remaining() < 8) malformed("kesik plain_len")
        val plainLen = buf.long
        if (plainLen < 0) malformed("negatif plain_len")

        // Kesin boyut eşitliği: eksik YA DA fazlalık bayt reddedilir.
        val expected = FIXED_OVERHEAD + aliasLen + (wrappedLen - WRAPPED_DEK_LEN) + plainLen
        if (expected != blob.size.toLong()) {
            malformed("boyut uyuşmazlığı (beklenen=$expected, gerçek=${blob.size})")
        }
        if (buf.remaining() != (plainLen + TAG_LEN).toInt()) malformed("yük sınırları tutarsız")

        return Header(
            version = version,
            flags = flags,
            keyAlias = alias,
            wrappedDekLen = wrappedLen,
            plainLen = plainLen,
            totalLen = blob.size,
        )
    }

    /** Verilen alias + plaintext boyutu için beklenen toplam blob boyutu. */
    fun expectedTotalLen(aliasLen: Int, plainLen: Long): Long =
        FIXED_OVERHEAD + aliasLen + plainLen
}
