package com.xfolder.secure.vault.terminal

import com.xfolder.secure.vault.desktop.SandboxConfig
import com.xfolder.secure.vault.terminal.ui.applyKeyModifiers
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * X-Vault Terminal — tuş-dönüşümü + kabuk-kurucu testleri (saf JVM).
 */
class TerminalInputTest {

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
    fun `distro kabuk argv`() {
        val config = SandboxConfig(
            distroName = "debian",
            rootfsDir = File("/r"),
            guestHomeDir = File("/r/root"),
            extraBinds = listOf("/s" to "/d"),
        )
        val spec = defaultShellSpec(
            config,
            display = ":0",
            extraBinds = listOf("/h/x11/X0" to "/tmp/.X11-unix/X0"),
        )!!
        assertEquals(
            listOf(
                "proot-distro", "login", "debian",
                "--bind", "/h/x11/X0:/tmp/.X11-unix/X0",
                "--bind", "/s:/d",
            ),
            spec.argv,
        )
        assertEquals("xterm-256color", spec.env["TERM"])
        assertEquals(":0", spec.env["DISPLAY"])
        assertEquals("/r", spec.cwd)
    }

    @Test
    fun `ag anahtari varsayilan kapali optin ile acik`() {
        val config = SandboxConfig(
            distroName = "debian",
            rootfsDir = File("/r"),
            guestHomeDir = File("/r/root"),
        )
        val plain = defaultShellSpec(config)!!
        assertEquals("0", plain.env["XV_SECCOMP_NET"])
        val net = defaultShellSpec(config, netShell = true)!!
        assertEquals("1", net.env["XV_SECCOMP_NET"])
        assertEquals("1", net.env["XV_SECCOMP"])
        assertEquals("1", net.env["XV_SECCOMP_PTRACE"])
    }

    @Test
    fun `dogrudan kabuk ve eksik-ikili`() {
        val config = SandboxConfig(
            distroName = "d",
            rootfsDir = File("/r"),
            guestHomeDir = File("/r/root"),
            useDirectProot = true,
            directProotBinary = File("/h/proot"),
        )
        val spec = defaultShellSpec(config)!!
        // Yeni doğrudan-mod sözleşmesi: -0 (sahte-root), --kill-on-exit,
        // asgari bağlar (/dev, /proc), çalışma-dizini = guestHome.
        // (/r gerçek değil → bash yok → busybox sh -l seçilir.)
        assertEquals(
            listOf(
                "/h/proot", "-r", "/r", "-0", "--kill-on-exit",
                "-w", "/root", "-b", "/dev", "-b", "/proc",
                "/bin/sh", "-l",
            ),
            spec.argv,
        )
        assertNull(defaultShellSpec(config.copy(directProotBinary = null)))
    }
}
