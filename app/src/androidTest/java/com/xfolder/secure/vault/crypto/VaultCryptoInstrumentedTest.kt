package com.xfolder.secure.vault.crypto

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.nio.ByteBuffer

/**
 * X-Vault Modül 1 — cihaz/emülatör testleri (KeyStore + memfd gerektirir).
 * Çalıştırma: `./gradlew connectedCheck` (yalnızca debug varyantı;
 * release'de PR_SET_DUMPABLE(0) test enstrümantasyonunu etkileyebilir).
 */
@RunWith(AndroidJUnit4::class)
class VaultCryptoInstrumentedTest {

    private lateinit var crypto: VaultCrypto

    companion object {
        private const val TEST_ALIAS = "xvault_test_v1"
    }

    @Before
    fun setUp() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        crypto = VaultCrypto(KeystoreManager(ctx))
        crypto.ensureInitialized(disableCoreDumps = false) // test: dumpable kalsın
        crypto.ensureMasterKey(TEST_ALIAS)
    }

    @After
    fun tearDown() {
        runCatching { crypto.deleteMasterKey(TEST_ALIAS) }
    }

    @Test
    fun encrypt_decrypt_roundtrip_byteArray() {
        val plain = "X-Vault gizli belge 📄 — 256-bit zarf şifreleme".toByteArray(Charsets.UTF_8)
        val blob = crypto.encrypt(plain, TEST_ALIAS)
        // Başlık doğrulanabilir olmalı.
        val header = VaultFileFormat.parseHeader(blob)
        assertEquals(TEST_ALIAS, header.keyAlias)
        assertEquals(plain.size.toLong(), header.plainLen)

        crypto.decryptToRam(blob, TEST_ALIAS).use { ram ->
            assertEquals(plain.size.toLong(), ram.sizeBytes)
            assertTrue(ram.fdInt >= 0)
            assertArrayEquals(plain, ram.copyToHeap())
        }
    }

    @Test
    fun encrypt_decrypt_roundtrip_directBuffer() {
        val plain = ByteArray(4096) { (it * 31).toByte() }
        val direct = ByteBuffer.allocateDirect(plain.size).put(plain).flip() as ByteBuffer
        val blob = crypto.encrypt(direct, TEST_ALIAS)
        crypto.decryptToRam(blob, TEST_ALIAS).use { ram ->
            assertArrayEquals(plain, ram.copyToHeap())
        }
    }

    @Test
    fun decrypt_empty_payload() {
        val blob = crypto.encrypt(ByteArray(0), TEST_ALIAS)
        crypto.decryptToRam(blob, TEST_ALIAS).use { ram ->
            assertEquals(0L, ram.sizeBytes)
            assertEquals(0, ram.copyToHeap().size)
        }
    }

    @Test
    fun tampered_ciphertext_fails_auth() {
        val blob = crypto.encrypt("bütünlük testi".toByteArray(), TEST_ALIAS)
        // Son bayt (GCM tag içinde) bozulur → AUTH_TAG beklenir.
        blob[blob.size - 1] = (blob[blob.size - 1].toInt() xor 0xFF).toByte()
        try {
            crypto.decryptToRam(blob, TEST_ALIAS).use { }
            throw AssertionError("AUTH_TAG bekleniyordu")
        } catch (e: VaultException) {
            assertEquals(VaultStatus.AUTH_TAG, e.status)
            assertTrue(e.isIntegrityFailure)
        }
    }

    @Test
    fun wrong_alias_rejected() {
        val blob = crypto.encrypt("alias testi".toByteArray(), TEST_ALIAS)
        try {
            crypto.decryptToRam(blob, "yanlis_alias").use { }
            throw AssertionError("BAD_ARG bekleniyordu")
        } catch (e: VaultException) {
            assertEquals(VaultStatus.BAD_ARG, e.status)
        }
    }

    @Test
    fun sealed_fd_is_readable_via_stream() {
        val plain = "akış okuma testi".toByteArray(Charsets.UTF_8)
        val blob = crypto.encrypt(plain, TEST_ALIAS)
        crypto.decryptToRam(blob, TEST_ALIAS, sealReadOnly = true).use { ram ->
            val bytes = ram.openInputStream().use { it.readBytes() }
            assertArrayEquals(plain, bytes)
        }
    }

    @Test
    fun mmap_read_is_zero_copy_consistent() {
        val plain = ByteArray(1024) { it.toByte() }
        val blob = crypto.encrypt(plain, TEST_ALIAS)
        crypto.decryptToRam(blob, TEST_ALIAS).use { ram ->
            val mapped = ram.mapReadOnly()
            val out = ByteArray(mapped.remaining())
            mapped.get(out)
            assertArrayEquals(plain, out)
        }
    }
}
