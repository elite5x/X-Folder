package com.xfolder.secure.vault.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [RecoveryEnvelope] testleri — Crypt14 modeli, format-seviyesi L1.
 *
 * SAF JVM: javax.crypto (PBKDF2 + AES-GCM) masaüstü JVM'de de mevcuttur.
 */
class RecoveryEnvelopeTest {

    private val dek = ByteArray(32) { (it * 7 + 1).toByte() }
    private val passphrase = "guclu-parola-2026".toCharArray()
    private val aad = "belgeler.xvf1"

    private fun envelope(): ByteArray =
        RecoveryEnvelope.create(dek, passphrase, aad, iterations = 100_000)

    @Test
    fun `zarf olusturulur ve parola ile acilir - DEK ayni doner`() {
        val env = envelope()
        assertTrue(RecoveryEnvelope.isEnvelope(env))
        val out = RecoveryEnvelope.unwrap(env, passphrase, aad)
        assertArrayEquals(dek, out)
    }

    @Test
    fun `yanlis parola AUTH_TAG firlatir`() {
        val env = envelope()
        val e = assertThrows(VaultException::class.java) {
            RecoveryEnvelope.unwrap(env, "yanlis-parola-1".toCharArray(), aad)
        }
        assertEquals(VaultStatus.AUTH_TAG, e.status)
    }

    @Test
    fun `kurcalanmis zarf AUTH_TAG firlatir`() {
        val env = envelope()
        env[env.size - 1] = (env[env.size - 1].toInt() xor 0x01).toByte()
        val e = assertThrows(VaultException::class.java) {
            RecoveryEnvelope.unwrap(env, passphrase, aad)
        }
        assertEquals(VaultStatus.AUTH_TAG, e.status)
    }

    @Test
    fun `AAD uyusmazligi (baska kasaya tasinan zarf) reddedilir`() {
        val env = envelope()
        val e = assertThrows(VaultException::class.java) {
            RecoveryEnvelope.unwrap(env, passphrase, "diger.xvf1")
        }
        assertEquals(VaultStatus.AUTH_TAG, e.status)
    }

    @Test
    fun `kesik zarf MALFORMED`() {
        val env = envelope()
        val e = assertThrows(VaultException::class.java) {
            RecoveryEnvelope.unwrap(env.copyOfRange(0, 10), passphrase, aad)
        }
        assertEquals(VaultStatus.MALFORMED, e.status)
    }

    @Test
    fun `parseInfo - iterations ve aad okunur (parolasiz)`() {
        val info = RecoveryEnvelope.parseInfo(envelope())
        assertEquals(100_000, info.iterations)
        assertEquals(aad, info.aad)
        assertEquals(RecoveryEnvelope.VERSION, info.version)
    }

    @Test
    fun `magic disi blob zarf degildir`() {
        assertFalse(RecoveryEnvelope.isEnvelope(ByteArray(64)))
        assertFalse(
            RecoveryEnvelope.isEnvelope(
                "XVF1".toByteArray(Charsets.US_ASCII) + ByteArray(60),
            ),
        )
    }

    @Test
    fun `politika - kisa parola ile zarf kurulamaz`() {
        assertThrows(IllegalArgumentException::class.java) {
            RecoveryEnvelope.create(dek, "kisa".toCharArray(), aad, iterations = 100_000)
        }
    }

    @Test
    fun `politika - dusuk tur ile zarf kurulamaz`() {
        assertThrows(IllegalArgumentException::class.java) {
            RecoveryEnvelope.create(dek, passphrase, aad, iterations = 50_000)
        }
    }

    @Test
    fun `farkli parola farkli zarf uretir (rastgele tuz)`() {
        val e1 = envelope()
        val e2 = envelope()
        // Rastgele tuz/nonce → baytlar farklı; ikisi de aynı parolayla açılır.
        assertFalse(e1.contentEquals(e2))
        assertArrayEquals(dek, RecoveryEnvelope.unwrap(e1, passphrase, aad))
        assertArrayEquals(dek, RecoveryEnvelope.unwrap(e2, passphrase, aad))
    }
}
