package com.xfolder.secure.vault.terminal

import com.xfolder.secure.vault.desktop.SandboxConfig
import com.xfolder.secure.vault.terminal.ui.applyKeyModifiers
import com.xfolder.secure.vault.testsupport.SandboxFixture
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * X-Vault Terminal — tuş-dönüşümü + kabuk-kurucu testleri (saf JVM).
 *
 * Kabuk testleri kök neden regresyonlarını sabitler: tek PRoot kipi, `-0`
 * (chroot öykünmesi), PROOT_LOADER/PROOT_TMP_DIR ve `proot-distro` YOK.
 */
class TerminalInputTest {

    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun `ctrl donusumu`() {
        assertEquals("\u0003", applyKeyModifiers("c", ctrl = true, alt = false))
        assertEquals("\u0003", applyKeyModifiers("C", ctrl = true, alt = false))
        assertEquals("\u001B", applyKeyModifiers("[", ctrl = true, alt = false))
        assertEquals("\u0000", applyKeyModifiers(" ", ctrl = true, alt = false))
        assertEquals("\u007F", applyKeyModifiers("?", ctrl = true, alt = false))
        assertEquals("1", applyKeyModifiers("1", ctrl = true, alt = false))
    }

    @Test
    fun `alt ve birlesik donusum`() {
        assertEquals("\u001Bf", applyKeyModifiers("f", ctrl = false, alt = true))
        assertEquals("\u001B\u0003", applyKeyModifiers("c", ctrl = true, alt = true))
        assertEquals("ab", applyKeyModifiers("ab", ctrl = false, alt = false))
    }

    @Test
    fun `kabuk tek prootkipiyle kurulur`() {
        val cfg = SandboxFixture.installed(tmp)
        val spec = defaultShellSpec(cfg, netShell = false)!!
        val argv = spec.argv
        assertEquals(cfg.prootBinary!!.absolutePath, argv[0])
        assertTrue("-0 (chroot öykünmesi) zorunlu", argv.indexOf("-0") > 0)
        assertEquals("/root", argv[argv.indexOf("-w") + 1])
        assertEquals(listOf("/bin/sh", "-l"), argv.takeLast(2))
        assertFalse("proot-distro kipi kaldırıldı", argv.any { it.contains("proot-distro") })
        assertFalse("'--' ayırıcısı PRoot'ta geçersiz", argv.contains("--"))
    }

    @Test
    fun `kabuk ortami loader ve tmp yollarini tasir`() {
        val cfg = SandboxFixture.installed(tmp)
        val env = defaultShellSpec(cfg)!!.env
        assertEquals(cfg.prootLoaderBinary!!.absolutePath, env["PROOT_LOADER"])
        assertEquals(cfg.prootTmpDir!!.absolutePath, env["PROOT_TMP_DIR"])
        assertEquals("1", env["XV_SECCOMP"])
        assertEquals("0", env["XV_SECCOMP_NET"])
    }

    @Test
    fun `ag kabugu yalnizca acik secimle acilir`() {
        val cfg = SandboxFixture.installed(tmp)
        assertEquals("0", defaultShellSpec(cfg)!!.env["XV_SECCOMP_NET"])
        assertEquals("1", defaultShellSpec(cfg, netShell = true)!!.env["XV_SECCOMP_NET"])
    }

    @Test
    fun `bash varsa login bash secilir`() {
        val cfg = SandboxFixture.installed(tmp, withBash = true)
        assertEquals(listOf("/bin/bash", "--login"), defaultShellSpec(cfg)!!.argv.takeLast(2))
    }

    @Test
    fun `proot yoksa kabuk uretilmez`() {
        val cfg = SandboxFixture.installed(tmp).copy(prootBinary = null)
        assertNull(defaultShellSpec(cfg))
    }

    @Test
    fun `kurulum yoksa kabuk uretilmez`() {
        val cfg = SandboxConfig.default(tmp.newFolder("bos"), "alpine", tmp.newFolder("n"))
        assertNull(defaultShellSpec(cfg))
    }
}
