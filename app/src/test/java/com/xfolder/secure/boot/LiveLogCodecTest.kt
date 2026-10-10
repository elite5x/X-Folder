package com.xfolder.secure.boot

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LiveLogCodecTest {
    @Test
    fun roundTripsTabsNewlinesAndBackslashes() {
        val entry = LiveLogEntry(
            atEpochMs = 1_797_000_000_123L,
            level = LiveLogLevel.ERROR,
            source = "terminal/runtime",
            message = "proot warning:\tfailed\\loader\nexit 1",
        )

        assertEquals(entry, LiveLogCodec.decode(LiveLogCodec.encode(entry)))
    }

    @Test
    fun rejectsMalformedDiskRows() {
        assertNull(LiveLogCodec.decode("not-a-timestamp\tERROR\tterminal\tfailed"))
        assertNull(LiveLogCodec.decode("1\tUNKNOWN\tterminal\tfailed"))
        assertNull(LiveLogCodec.decode("1\tERROR\tmissing-columns"))
    }

    @Test
    fun masksPasswordsTokensAuthorizationAndUrlCredentials() {
        val sanitized = LiveLogSanitizer.message(
            "password=hunter2 access_token=abc123 " +
                "Authorization: Bearer jwt-secret " +
                "https://alice:secret123@example.com/path",
        )

        listOf("hunter2", "abc123", "jwt-secret", "alice:secret123").forEach {
            assertFalse("secret leaked: $it", sanitized.contains(it))
        }
        assertTrue(sanitized.contains("[REDACTED]"))
    }

    @Test
    fun sanitizesLineEndingsAndCapsMessageLength() {
        val sanitized = LiveLogSanitizer.message("first\r\n" + "x".repeat(5_000))

        assertTrue(sanitized.startsWith("first\n"))
        assertEquals(4_000, sanitized.length)
    }
}
