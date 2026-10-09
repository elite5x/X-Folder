package com.xfolder.secure.vault.virt

import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class InstallErrorMessageTest {
    @Test
    fun `null message reports exception type instead of null`() {
        val message = installFailureMessage(NullPointerException())
        assertEquals("NullPointerException", message)
        assertFalse(message == "null")
    }

    @Test
    fun `wrapped network cause remains visible`() {
        val message = installFailureMessage(
            IllegalStateException("rootfs install failed", IOException("HTTP 404 Not Found")),
        )
        assertTrue(message.contains("IllegalStateException: rootfs install failed"))
        assertTrue(message.contains("IOException: HTTP 404 Not Found"))
    }

    @Test
    fun `missing throwable has a useful fallback`() {
        assertTrue(installFailureMessage(null).contains("bilinmeyen hata"))
    }
}
