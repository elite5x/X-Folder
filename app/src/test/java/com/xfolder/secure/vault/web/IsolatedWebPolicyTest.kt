package com.xfolder.secure.vault.web

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * İzole web alanı — politika regresyon testleri.
 *
 * Kapsam: yalnızca `https://` gezinmesi ve izleyici alan adı kesme
 * kararları. Bu iki kural, izole görünümün "izlemesiz + dosya erişimsiz"
 * sözleşmesinin çekirdeğidir.
 */
class IsolatedWebPolicyTest {

    // ── Şema politikası ──

    @Test
    fun `https ve about blank izinli`() {
        assertTrue(isAllowedNavigation("https://example.com"))
        assertTrue(isAllowedNavigation("HTTPS://EXAMPLE.COM/yol"))
        assertTrue(isAllowedNavigation("about:blank"))
    }

    @Test
    fun `tehlikeli semalar reddedilir`() {
        for (bad in listOf(
            "http://example.com",              // açık metin
            "file:///data/data/com.xfolder.secure/files/kasa.xvf", // kasa sızıntısı
            "content://com.xfolder.secure.provider/secret",
            "javascript:alert(1)",
            "data:text/html,<script>1</script>",
            "intent://x#Intent;scheme=x;end",
            "",
            "   ",
        )) {
            assertFalse("reddedilmeliydi: $bad", isAllowedNavigation(bad))
        }
        assertFalse(isAllowedNavigation(null))
    }

    // ── İzleyici alan adları ──

    @Test
    fun `bilinen izleyiciler kesilir`() {
        for (host in listOf(
            "google-analytics.com",
            "www.google-analytics.com",
            "ssl.google-analytics.com",
            "doubleclick.net",
            "ads.doubleclick.net",
            "sentry.io",
            "o1234.ingest.sentry.io",
            "connect.facebook.net",
            "GOOGLE-ANALYTICS.COM.",
        )) {
            assertTrue("kesilmeliydi: $host", isTrackerHost(host))
        }
    }

    @Test
    fun `mesru alan adlari gecer`() {
        for (host in listOf(
            "example.com",
            "myadjust.com",        // alt-dize tuzağı: engellenmemeli
            "notsentry.io.example.org",
            "github.com",
            "",
        )) {
            assertFalse("geçmeliydi: $host", isTrackerHost(host))
        }
        assertFalse(isTrackerHost(null))
    }
}
