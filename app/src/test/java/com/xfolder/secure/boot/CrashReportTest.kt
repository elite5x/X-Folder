package com.xfolder.secure.boot

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [BootDiagnostics.composeCrashReport] saf birleşim testleri —
 * "Paylaş" düğmesinin göstereceği kanıt metni için.
 */
class CrashReportTest {

    @Test
    fun `iki kayit da yoksa null`() {
        assertNull(BootDiagnostics.composeCrashReport(null, null))
        assertNull(BootDiagnostics.composeCrashReport("", "   "))
    }

    @Test
    fun `yalnizca java kaydi`() {
        val r = BootDiagnostics.composeCrashReport(java = "java kaydı", native = null)
        assertEquals("java kaydı", r)
    }

    @Test
    fun `yalnizca native sinyal kaydi`() {
        val r = BootDiagnostics.composeCrashReport(java = null, native = "signal=SIGABRT")
        assertNotNull(r)
        assertTrue(r!!.startsWith("# native sinyal kaydı"))
        assertTrue(r.contains("SIGABRT"))
    }

    @Test
    fun `iki kayit birlesir - native bolum etiketli`() {
        val r = BootDiagnostics.composeCrashReport(
            java = "istisna: NullPointerException",
            native = "signal=SIGABRT\npid=0x1234",
        )
        assertNotNull(r)
        assertTrue(r!!.contains("istisna: NullPointerException"))
        assertTrue(r.contains("# native sinyal kaydı"))
        assertTrue(r.contains("pid=0x1234"))
    }

    @Test
    fun `bos-java + dolu-native dogru etiketlenir`() {
        val r = BootDiagnostics.composeCrashReport(java = "", native = "signal=SIGBUS")
        assertTrue(r!!.startsWith("# native"))
    }
}
