package com.xfolder.secure.boot

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [BootLog] saf-çekirdek testleri.
 *
 * Kapsam: halka-tampon sınırı, arıza-sayımı, anlık görüntü kopyası ve
 * temizleme. Android bağımlılığı YOKTUR (saf JVM).
 */
class BootLogTest {

    @Test
    fun `kayit sirayi korur`() {
        val log = BootLog()
        log.record("a", ok = true)
        log.record("b", ok = false, detail = "x")
        log.record("c", ok = true)

        val names = log.snapshot().map { it.name }
        assertEquals(listOf("a", "b", "c"), names)
    }

    @Test
    fun `halka tampon eski kaydi duser`() {
        val log = BootLog(maxSteps = 2)
        log.record("a", ok = true)
        log.record("b", ok = true)
        log.record("c", ok = true)

        val names = log.snapshot().map { it.name }
        assertEquals(listOf("b", "c"), names)
        assertEquals(2, log.snapshot().size)
    }

    @Test
    fun `ariza sayimi ve hasFailure`() {
        val log = BootLog()
        assertEquals(false, log.hasFailure())

        log.record("ok-adim", ok = true)
        log.record("kotu-adim", ok = false, detail = "SIGSEGV")

        assertTrue(log.hasFailure())
        assertEquals(1, log.failures().size)
        assertEquals("kotu-adim", log.failures().first().name)
        assertEquals("SIGSEGV", log.failures().first().detail)
    }

    @Test
    fun `anlik goruntu kopyadir - dis degisiklik sizmaz`() {
        val log = BootLog()
        log.record("a", ok = true)
        val snapshot = log.snapshot()

        log.record("b", ok = false)

        assertEquals(1, snapshot.size)
        assertEquals(2, log.snapshot().size)
    }

    @Test
    fun `clear tum kayitlari siler`() {
        val log = BootLog()
        log.record("a", ok = false)
        log.clear()

        assertTrue(log.snapshot().isEmpty())
        assertFalse(log.hasFailure())
    }

    @Test
    fun `varsayilan sinir asiminda buyume yok`() {
        val log = BootLog()
        repeat(200) { log.record("s$it", ok = true) }

        assertEquals(BootLog.DEFAULT_MAX_STEPS, log.snapshot().size)
    }
}
