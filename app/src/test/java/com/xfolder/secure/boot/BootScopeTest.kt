package com.xfolder.secure.boot

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [BootScope] süreç-kapsamı testleri.
 *
 * Kapsam: çoklu-süreç ayrımı (:xfolder_core / :xfolder_crypto), null/boş
 * ad → MAIN varsayımı, bilinmeyen sonek → OTHER (en-kısıtlı).
 */
class BootScopeTest {

    @Test
    fun `ana surec adı MAIN doner`() {
        assertEquals(BootScope.MAIN, BootScope.of("com.xfolder.secure", "com.xfolder.secure"))
    }

    @Test
    fun `null veya bos ad MAIN varsayilir`() {
        assertEquals(BootScope.MAIN, BootScope.of(null, "com.xfolder.secure"))
        assertEquals(BootScope.MAIN, BootScope.of("", "com.xfolder.secure"))
    }

    @Test
    fun `core sureci tanınır`() {
        assertEquals(
            BootScope.CORE_SERVICE,
            BootScope.of("com.xfolder.secure:xfolder_core", "com.xfolder.secure"),
        )
    }

    @Test
    fun `crypto sureci tanınır`() {
        assertEquals(
            BootScope.CRYPTO,
            BootScope.of("com.xfolder.secure:xfolder_crypto", "com.xfolder.secure"),
        )
    }

    @Test
    fun `bilinmeyen surec OTHER (en-kisitli) doner`() {
        assertEquals(
            BootScope.OTHER,
            BootScope.of("com.xfolder.secure:media", "com.xfolder.secure"),
        )
    }

    @Test
    fun `agir baslatma YALNIZCA ana surecte`() {
        assertTrue(BootScope.MAIN.runsHeavyInit)
        assertFalse(BootScope.CORE_SERVICE.runsHeavyInit)
        assertFalse(BootScope.CRYPTO.runsHeavyInit)
        assertFalse(BootScope.OTHER.runsHeavyInit)
    }

    @Test
    fun `cekirdek servisi yalnizca ana surec baslatir - dongu yok`() {
        assertTrue(BootScope.MAIN.startsCoreService)
        // :xfolder_core kendi başlatma döngüsüne girmemeli (çökme/pil yüzeyi).
        assertFalse(BootScope.CORE_SERVICE.startsCoreService)
        assertFalse(BootScope.CRYPTO.startsCoreService)
    }
}
