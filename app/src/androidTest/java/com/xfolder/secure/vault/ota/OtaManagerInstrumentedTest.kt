package com.xfolder.secure.vault.ota

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * X-Vault OTA — cihaz/emülatör uçtan-uca testleri.
 *
 * Fikstür: `assets/ota/ota_selftest.otm1` + `.bin` (scripts/ota_tool.py ile
 * üretilmiş, test anahtarıyla imzalı: target=ota-selftest, pkg=7, min_app=1,
 * issued_at=1789560000, flags=CRITICAL).
 *
 * ÖNEMLİ: Test zarfı YALNIZCA debug derlemelerinde doğrulanır
 * (XV_OTA_ENABLE_TEST_KEY). `./gradlew connectedCheck` debug çalıştırır.
 * Zarf yerleşimi (162 bayt): magic[0..3] ver[4..5] flags[6..7] pkg[8..11]
 * min[12..15] size[16..23] sha[24..55] tlen[56..57] target[58..69]
 * klen[70..71] key_id[72..89] issued[90..97] sig[98..161].
 */
@RunWith(AndroidJUnit4::class)
class OtaManagerInstrumentedTest {

    companion object {
        private const val TARGET = "ota-selftest"
        private const val PKG_VER = 7
        private const val ISSUED_AT = 1789560000L
        // Deterministik "şimdi": saatten bağımsız (issued + 1 saat).
        private const val TEST_NOW = ISSUED_AT + 3600
        private const val APP_VER = 1
    }

    private lateinit var manager: OtaManager
    private lateinit var stateStore: OtaStateStore
    private lateinit var applier: OtaApplier
    private lateinit var workDir: File

    @Before
    fun setUp() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        stateStore = OtaStateStore(ctx)
        applier = OtaApplier(ctx)
        manager = OtaManager(ctx, stateStore, applier)
        runCatching { stateStore.clear(TARGET) }
        runCatching { File(applier.activeDir(), TARGET).delete() }
        workDir = File(ctx.cacheDir, "ota-test-${System.nanoTime()}").apply { mkdirs() }
    }

    @After
    fun tearDown() {
        runCatching { stateStore.clear(TARGET) }
        runCatching { File(applier.activeDir(), TARGET).delete() }
        runCatching { workDir.deleteRecursively() }
    }

    private fun assetBytes(name: String): ByteArray {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        return ctx.assets.open("ota/$name").use { it.readBytes() }
    }

    private fun stageFixture(manifest: ByteArray, payload: ByteArray): OtaManager.UpdateSpec {
        val manFile = File(workDir, "test.otm1").apply { writeBytes(manifest) }
        val payFile = File(workDir, "test.bin").apply { writeBytes(payload) }
        return OtaManager.UpdateSpec(
            manifestUrl = manFile.toURI().toURL().toString(), // file://
            payloadUrl = payFile.toURI().toURL().toString(),
            expectedTarget = TARGET,
        )
    }

    private fun freshSpec(): OtaManager.UpdateSpec =
        stageFixture(assetBytes("ota_selftest.otm1"), assetBytes("ota_selftest.bin"))

    // ── Mutlu yol ──

    @Test
    fun update_applies_verified_package_atomically() = runBlocking {
        val payload = assetBytes("ota_selftest.bin")
        val result = manager.update(freshSpec(), APP_VER, TEST_NOW)

        assertTrue(result is OtaManager.Result.Applied)
        val applied = result as OtaManager.Result.Applied
        assertEquals(TARGET, applied.info.target)
        assertEquals(PKG_VER, applied.info.packageVersion)
        assertEquals(8192L, applied.info.payloadSize)
        assertTrue(applied.info.isCritical)

        // Aktif dosya yükün birebiridir; sürüm commit'lenmiştir.
        assertArrayEquals(payload, applied.activeFile.readBytes())
        assertEquals(PKG_VER, stateStore.getVersion(TARGET))
    }

    @Test
    fun update_second_run_is_already_current() = runBlocking {
        manager.update(freshSpec(), APP_VER, TEST_NOW)
        val again = manager.update(freshSpec(), APP_VER, TEST_NOW)
        assertTrue(again is OtaManager.Result.AlreadyCurrent)
        assertEquals(PKG_VER, (again as OtaManager.Result.AlreadyCurrent).currentVersion)
    }

    // ── Bütünlük saldırıları ──

    @Test
    fun tampered_signature_rejected() = runBlocking {
        val man = assetBytes("ota_selftest.otm1")
        man[100] = (man[100].toInt() xor 0x01).toByte() // imza bölgesi
        try {
            manager.update(stageFixture(man, assetBytes("ota_selftest.bin")), APP_VER, TEST_NOW)
            throw AssertionError("SIG_INVALID bekleniyordu")
        } catch (e: OtaException) {
            assertEquals(OtaStatus.SIG_INVALID, e.status)
            assertTrue(e.isIntegrityFailure)
        }
        assertEquals(0, stateStore.getVersion(TARGET)) // kayıt değişmedi
    }

    @Test
    fun tampered_signed_field_rejected() = runBlocking {
        val man = assetBytes("ota_selftest.otm1")
        man[8] = (man[8].toInt() xor 0xFF).toByte() // package_version (imzalı)
        try {
            manager.update(stageFixture(man, assetBytes("ota_selftest.bin")), APP_VER, TEST_NOW)
            throw AssertionError("SIG_INVALID bekleniyordu")
        } catch (e: OtaException) {
            assertEquals(OtaStatus.SIG_INVALID, e.status)
        }
    }

    @Test
    fun tampered_payload_rejected() = runBlocking {
        val pay = assetBytes("ota_selftest.bin")
        pay[pay.size - 1] = (pay[pay.size - 1].toInt() xor 0x01).toByte() // boyut aynı
        try {
            manager.update(stageFixture(assetBytes("ota_selftest.otm1"), pay), APP_VER, TEST_NOW)
            throw AssertionError("HASH_MISMATCH bekleniyordu")
        } catch (e: OtaException) {
            assertEquals(OtaStatus.HASH_MISMATCH, e.status)
        }
        assertEquals(0, stateStore.getVersion(TARGET))
        assertTrue(!File(applier.activeDir(), TARGET).exists()) // yayın yok
    }

    @Test
    fun truncated_manifest_rejected() = runBlocking {
        val man = assetBytes("ota_selftest.otm1").copyOf(100)
        try {
            manager.update(stageFixture(man, assetBytes("ota_selftest.bin")), APP_VER, TEST_NOW)
            throw AssertionError("MALFORMED bekleniyordu")
        } catch (e: OtaException) {
            assertEquals(OtaStatus.MALFORMED, e.status)
        }
    }

    @Test
    fun unknown_key_rejected() = runBlocking {
        val man = assetBytes("ota_selftest.otm1")
        man[72] = 'y'.code.toByte() // key_id[0]: 'x'→'y' (geçerli ASCII, bilinmeyen anahtar)
        try {
            manager.update(stageFixture(man, assetBytes("ota_selftest.bin")), APP_VER, TEST_NOW)
            throw AssertionError("KEY_UNKNOWN bekleniyordu")
        } catch (e: OtaException) {
            assertEquals(OtaStatus.KEY_UNKNOWN, e.status)
        }
    }

    // ── Politika ──

    @Test
    fun rollback_rejected() = runBlocking {
        manager.update(freshSpec(), APP_VER, TEST_NOW) // v7 kuruldu
        stateStore.setApplied(TARGET, 99, "test") // kayıt ileride
        try {
            manager.update(freshSpec(), APP_VER, TEST_NOW) // v7 paketi
            throw AssertionError("ROLLBACK bekleniyordu")
        } catch (e: OtaException) {
            assertEquals(OtaStatus.ROLLBACK, e.status)
        }
        assertEquals(99, stateStore.getVersion(TARGET)) // kayıt korunur
    }

    @Test
    fun min_app_version_enforced() = runBlocking {
        try {
            manager.update(freshSpec(), appVersionCode = 0, nowEpochSec = TEST_NOW)
            throw AssertionError("MIN_APP bekleniyordu")
        } catch (e: OtaException) {
            assertEquals(OtaStatus.MIN_APP, e.status)
        }
    }

    @Test
    fun target_mismatch_rejected() = runBlocking {
        val spec = freshSpec().copy(expectedTarget = "baska-hedef")
        try {
            manager.update(spec, APP_VER, TEST_NOW)
            throw AssertionError("BAD_ARG bekleniyordu")
        } catch (e: OtaException) {
            assertEquals(OtaStatus.BAD_ARG, e.status)
        }
    }

    @Test
    fun future_manifest_rejected() = runBlocking {
        try {
            // issued_at(1789560000) referans zamandan ileride + skew dışı.
            manager.update(freshSpec(), APP_VER, nowEpochSec = ISSUED_AT - 100_000)
            throw AssertionError("MANIFEST_FUTURE bekleniyordu")
        } catch (e: OtaException) {
            assertEquals(OtaStatus.MANIFEST_FUTURE, e.status)
        }
    }
}
