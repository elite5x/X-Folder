package com.xfolder.secure.vault.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * [PassphraseKdf] / [PassphraseKdfPolicy] testleri —
 * WhatsApp Crypt14 benzeri "cihaz ele geçirilse bile veri güvende" katmanı.
 */
class PassphraseKdfTest {

    @Test
    fun `tuheme deterministiktir - ayni girdi ayni anahtar`() {
        val p = "dogru-atarli-at-cesmesi".toCharArray()
        val s = ByteArray(16) { it.toByte() }
        val k1 = PassphraseKdf.deriveAes256Key(p, s, 100_000)
        val k2 = PassphraseKdf.deriveAes256Key(p, s, 100_000)
        assertArrayEquals(k1, k2)
    }

    @Test
    fun `tuz degisince anahtar degisir`() {
        val p = "dogru-atarli-at-cesmesi".toCharArray()
        val s1 = ByteArray(16) { it.toByte() }
        val s2 = ByteArray(16) { (it + 1).toByte() }
        val k1 = PassphraseKdf.deriveAes256Key(p, s1, 100_000)
        val k2 = PassphraseKdf.deriveAes256Key(p, s2, 100_000)
        // NOT: assertNotEquals kullanILMAZ — Boolean boxing'te TRUE==TRUE
        // olur ve test kendini yanlislikla dogrular;assertFalse ile net.
        assertFalse("farkli tuz farkli anahtar vermeli", k1.contentEquals(k2))
    }

    @Test
    fun `cikti 32 bayt AES-256`() {
        val k = PassphraseKdf.deriveAes256Key(
            "sifre-parola-8+".toCharArray(),
            ByteArray(16),
            100_000,
        )
        assertEquals(32, k.size)
    }

    @Test
    fun `politika - kisa parola reddedilir`() {
        assertThrows(IllegalArgumentException::class.java) {
            PassphraseKdfPolicy.validate("kisa".toCharArray(), ByteArray(16), 210_000)
        }
    }

    @Test
    fun `politika - kisa tuz reddedilir`() {
        assertThrows(IllegalArgumentException::class.java) {
            PassphraseKdfPolicy.validate("uzun-parola-1".toCharArray(), ByteArray(8), 210_000)
        }
    }

    @Test
    fun `politika - dusuk tur sayisi reddedilir`() {
        assertThrows(IllegalArgumentException::class.java) {
            PassphraseKdfPolicy.validate("uzun-parola-1".toCharArray(), ByteArray(16), 1_000)
        }
    }

    @Test
    fun `derive da politika uygular - dusuk tur ile cagri patlar`() {
        assertThrows(IllegalArgumentException::class.java) {
            PassphraseKdf.deriveAes256Key("uzun-parola-1".toCharArray(), ByteArray(16), 50_000)
        }
    }

    @Test
    fun `tier sabitleri politika sinirlarinin uzerindedir`() {
        assert(PassphraseKdfPolicy.ITERATIONS_STANDARD >= PassphraseKdfPolicy.MIN_ITERATIONS)
        assert(PassphraseKdfPolicy.ITERATIONS_HIGH >= PassphraseKdfPolicy.ITERATIONS_STANDARD)
        assert(PassphraseKdfPolicy.ITERATIONS_STANDARD >= 600_000)
    }
}
