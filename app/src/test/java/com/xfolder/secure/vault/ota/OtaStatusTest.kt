package com.xfolder.secure.vault.ota

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * X-Vault OTA — saf-JVM testleri (durum tablosu + bilgi sınıfı).
 */
class OtaStatusTest {

    @Test
    fun `durum kodları sabit sözleşmeyle eşleşir`() {
        assertEquals(0, OtaStatus.OK)
        assertEquals(4, OtaStatus.SIG_INVALID)
        assertEquals(5, OtaStatus.KEY_UNKNOWN)
        assertEquals(6, OtaStatus.ROLLBACK)
        assertEquals(10, OtaStatus.HASH_MISMATCH)
        assertEquals(19, OtaStatus.STATE)
    }

    @Test
    fun `tüm durum mesajları boş değil`() {
        for (s in 0..19) {
            assertFalse("status=$s", OtaStatus.messageFor(s).isEmpty())
        }
        assertTrue(OtaStatus.messageFor(999).startsWith("unknown"))
    }

    @Test
    fun `bütünlük ve yeniden-deneme sınıflandırması`() {
        assertTrue(OtaStatus.isIntegrityFailure(OtaStatus.SIG_INVALID))
        assertTrue(OtaStatus.isIntegrityFailure(OtaStatus.HASH_MISMATCH))
        assertTrue(OtaStatus.isIntegrityFailure(OtaStatus.MALFORMED))
        assertTrue(OtaStatus.isIntegrityFailure(OtaStatus.KEY_UNKNOWN))
        assertFalse(OtaStatus.isIntegrityFailure(OtaStatus.NETWORK))
        assertFalse(OtaStatus.isIntegrityFailure(OtaStatus.ROLLBACK))

        assertTrue(OtaStatus.isRetryable(OtaStatus.NETWORK))
        assertTrue(OtaStatus.isRetryable(OtaStatus.IO))
        assertFalse(OtaStatus.isRetryable(OtaStatus.SIG_INVALID))
        assertFalse(OtaStatus.isRetryable(OtaStatus.ROLLBACK))
    }

    @Test
    fun `istisna metni durum adını taşır`() {
        val e = OtaException(OtaStatus.ROLLBACK, null)
        assertTrue(e.isRetryable == false)
        assertTrue(e.toString().contains("rollback"))
        assertTrue(e.message!!.contains("rollback"))
    }

    @Test
    fun `manifest bilgisi içerik-tabanlı eşitlik ve güvenli toString`() {
        val sha = ByteArray(32) { it.toByte() }
        val a = OtaManifestInfo("k1", "t1", 7, 1, 8192L, sha, 1789560000L, 1)
        val b = OtaManifestInfo("k1", "t1", 7, 1, 8192L, sha.copyOf(), 1789560000L, 1)
        assertEquals(a, b)
        assertEquals(a.hashCode(), b.hashCode())
        assertTrue(a.isCritical)

        val other = a.copy(packageVersion = 8)
        assertFalse(a == other)

        // toString tam hash'i SIZDIRMAZ (yalnızca önek).
        val full = sha.joinToString("") { "%02x".format(it) }
        assertFalse(a.toString().contains(full))
        assertTrue(a.toString().contains(full.take(16)))
        assertTrue(a.toString().contains("ota-selftest") || a.toString().contains("t1"))
    }
}
