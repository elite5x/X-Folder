package com.xfolder.secure.vault.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * X-Vault Modül 1 — XVF1 format saf-JVM testleri.
 * VaultFileFormat android.* bağımlılığı taşımadığından burada çalışır.
 */
class VaultFileFormatTest {

    /** Test amaçlı XVF1 kurucu (şifreli bölümler sahte baytlarla doldurulur). */
    private fun buildBlob(
        alias: String = "xvault_master_v1",
        flags: Int = VaultFileFormat.FLAG_STRONGBOX or VaultFileFormat.FLAG_SEAL_RO,
        plainLen: Int = 16,
        wrappedLen: Int = VaultFileFormat.WRAPPED_DEK_LEN,
    ): ByteArray {
        val aliasBytes = alias.toByteArray(Charsets.UTF_8)
        val total = VaultFileFormat.FIXED_OVERHEAD + aliasBytes.size +
            (wrappedLen - VaultFileFormat.WRAPPED_DEK_LEN) + plainLen
        val buf = ByteBuffer.allocate(total).order(ByteOrder.BIG_ENDIAN)
        buf.put(VaultFileFormat.MAGIC)
        buf.putShort(VaultFileFormat.VERSION_1.toShort())
        buf.putShort(flags.toShort())
        buf.putShort(aliasBytes.size.toShort())
        buf.put(aliasBytes)
        buf.putShort(wrappedLen.toShort())
        buf.put(ByteArray(wrappedLen) { 0xA5.toByte() })
        buf.put(ByteArray(VaultFileFormat.IV_LEN) { 0x11 })
        buf.putLong(plainLen.toLong())
        buf.put(ByteArray(plainLen) { 0x5A })
        buf.put(ByteArray(VaultFileFormat.TAG_LEN) { 0x3C })
        return buf.array()
    }

    @Test
    fun `geçerli blob başlığı doğru parse edilir`() {
        val blob = buildBlob()
        val h = VaultFileFormat.parseHeader(blob)
        assertEquals(1, h.version)
        assertEquals("xvault_master_v1", h.keyAlias)
        assertEquals(60, h.wrappedDekLen)
        assertEquals(16L, h.plainLen)
        assertEquals(blob.size, h.totalLen)
        assertTrue(h.isStrongBox)
        assertTrue(h.sealRoRecommended)
    }

    @Test
    fun `boş yük desteklenir`() {
        val blob = buildBlob(plainLen = 0)
        val h = VaultFileFormat.parseHeader(blob)
        assertEquals(0L, h.plainLen)
    }

    @Test(expected = VaultException::class)
    fun `bozuk magic reddedilir`() {
        val blob = buildBlob()
        blob[0] = 'Y'.code.toByte()
        VaultFileFormat.parseHeader(blob)
    }

    @Test(expected = VaultException::class)
    fun `bilinmeyen flag reddedilir`() {
        VaultFileFormat.parseHeader(buildBlob(flags = 0x8000))
    }

    @Test(expected = VaultException::class)
    fun `kesik blob reddedilir`() {
        VaultFileFormat.parseHeader(buildBlob().copyOf(20))
    }

    @Test
    fun `fazlalık bayt reddedilir`() {
        val blob = buildBlob() + 0.toByte()
        try {
            VaultFileFormat.parseHeader(blob)
            throw AssertionError("MALFORMED bekleniyordu")
        } catch (e: VaultException) {
            assertEquals(VaultStatus.MALFORMED, e.status)
        }
    }

    @Test
    fun `boyut tutarsızlığı reddedilir`() {
        val blob = buildBlob(plainLen = 16)
        // plain_len alanını 17 yap (boyut eşitliği bozulur).
        val buf = ByteBuffer.wrap(blob).order(ByteOrder.BIG_ENDIAN)
        val aliasLen = "xvault_master_v1".toByteArray().size
        buf.putLong(10 + aliasLen + 2 + 60 + 12, 17L)
        try {
            VaultFileFormat.parseHeader(blob)
            throw AssertionError("MALFORMED bekleniyordu")
        } catch (e: VaultException) {
            assertEquals(VaultStatus.MALFORMED, e.status)
        }
    }

    @Test
    fun `beklenen boyut hesabı tutarlı`() {
        val alias = "test-alias"
        val blob = buildBlob(alias = alias, plainLen = 100)
        assertEquals(
            blob.size.toLong(),
            VaultFileFormat.expectedTotalLen(alias.toByteArray().size, 100),
        )
    }

    @Test
    fun `status mesajları boş değil`() {
        for (s in 0..15) {
            assertFalse(VaultStatus.messageFor(s).isEmpty())
        }
        assertTrue(VaultStatus.isIntegrityFailure(VaultStatus.AUTH_TAG))
        assertTrue(VaultStatus.isIntegrityFailure(VaultStatus.MALFORMED))
        assertFalse(VaultStatus.isIntegrityFailure(VaultStatus.IO))
    }
}
