package com.xfolder.secure.vault.parser

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** [ParserPolicy] birim testleri. */
class ParserPolicyTest {

    @Test
    fun `boş veri reddedilir`() {
        assertNotNull(ParserPolicy.check(ByteArray(0), "a.txt"))
    }

    @Test
    fun `sınır üstü reddedilir`() {
        val big = ByteArray(ParserPolicy.MAX_SNAPSHOT_BYTES + 1)
        assertNotNull(ParserPolicy.check(big, "a.png"))
        assertNull(ParserPolicy.check(ByteArray(ParserPolicy.MAX_SNAPSHOT_BYTES), "a.png"))
    }

    @Test
    fun `uzun ad reddedilir`() {
        val longName = "x".repeat(ParserPolicy.MAX_NAME_CHARS + 1)
        assertNotNull(ParserPolicy.check(ByteArray(4), longName))
        assertNull(ParserPolicy.check(ByteArray(4), null))
    }

    @Test
    fun `ad-sınırı bağımsız denetlenir`() {
        assertNotNull(ParserPolicy.checkName("x".repeat(ParserPolicy.MAX_NAME_CHARS + 1)))
        assertNull(ParserPolicy.checkName("ok.png"))
        assertNull(ParserPolicy.checkName(null))
    }

    @Test
    fun `allowlist mime bazlıdır`() {
        assertTrue(ParserPolicy.isAllowed("image/png"))
        assertTrue(ParserPolicy.isAllowed("text/plain; charset=utf-8"))
        assertTrue(ParserPolicy.isAllowed("application/zip"))
        assertFalse(ParserPolicy.isAllowed("application/octet-stream"))
        assertFalse(ParserPolicy.isAllowed("application/pdf"))
    }
}
