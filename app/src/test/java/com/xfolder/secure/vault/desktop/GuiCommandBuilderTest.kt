package com.xfolder.secure.vault.desktop

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * X-Vault Masaüstü — komut-kurucu/yol testleri (saf JVM).
 *
 * Kabuksuz argv inşası, bağlama sırası, `..` hapsetmesi ve simge
 * aday-sıralaması kilitlenir.
 */
class GuiCommandBuilderTest {

    @get:Rule
    val folder = TemporaryFolder()

    private fun config(
        rootfs: File = File("/r"),
        home: File = File("/r/root"),
    ) = SandboxConfig(
        distroName = "debian",
        rootfsDir = rootfs,
        guestHomeDir = home,
        extraBinds = listOf("/sdcard" to "/mnt/sd"),
    )

    private fun endpoint(hostSocket: File = File("/h/x11/X0")) =
        DisplayEndpoint(display = ":0", hostSocket = hostSocket)

    // ── Konuk/host argv ──

    @Test
    fun `konuk argv DISPLAY öneki alir`() {
        assertEquals(
            listOf("env", "DISPLAY=:0", "firefox", "--x"),
            buildGuestArgv(listOf("firefox", "--x"), ":0"),
        )
    }

    @Test
    fun `distro kipi sira login bind tire-tire konuk`() {
        val host = buildDistroHostArgv(
            config(),
            endpoint(),
            listOf("env", "DISPLAY=:0", "firefox"),
        )
        assertEquals(
            listOf(
                "proot-distro", "login", "debian",
                "--bind", "/h/x11/X0:/tmp/.X11-unix/X0",
                "--bind", "/sdcard:/mnt/sd",
                "--",
                "env", "DISPLAY=:0", "firefox",
            ),
            host,
        )
    }

    @Test
    fun `dogrudan proot kipi bayraklari`() {
        val cfg = config().copy(
            useDirectProot = true,
            directProotBinary = File("/h/proot"),
            extraBinds = emptyList(),
        )
        val host = buildDirectProotArgv(cfg, endpoint(), listOf("env", "DISPLAY=:0", "x"))
        assertEquals(
            listOf(
                "/h/proot", "-r", "/r",
                "-0", "--kill-on-exit", "-w", "/",
                "-b", "/dev", "-b", "/proc",
                "-b", "/h/x11/X0:/tmp/.X11-unix/X0",
                "env", "DISPLAY=:0", "x",
            ),
            host,
        )
    }

    @Test
    fun `dogrudan kip ikili yoksa hata verir`() {
        try {
            buildDirectProotArgv(config().copy(useDirectProot = true), endpoint(), listOf("x"))
            fail("ikili yokken kurulmamalı")
        } catch (_: IllegalArgumentException) {
            // Beklenen.
        }
    }

    // ── argv doğrulama ──

    @Test
    fun `argv dogrulama fail-closed`() {
        assertEquals(LaunchError.INVALID_EXEC, validateExecArgv(emptyList()))
        assertEquals(LaunchError.INVALID_EXEC, validateExecArgv(listOf("")))
        assertEquals(LaunchError.INVALID_EXEC, validateExecArgv(listOf("   ")))
        assertEquals(LaunchError.INVALID_EXEC, validateExecArgv(listOf("bin/x")))
        assertEquals(LaunchError.INVALID_EXEC, validateExecArgv(listOf("/a/../b")))
        assertEquals(LaunchError.INVALID_EXEC, validateExecArgv(listOf(".")))
        assertEquals(LaunchError.INVALID_EXEC, validateExecArgv(listOf("..")))
        assertEquals(
            LaunchError.INVALID_EXEC,
            validateExecArgv(listOf("x".repeat(DesktopEntryParser.MAX_ARG_CHARS + 1))),
        )
        assertNull(validateExecArgv(listOf("firefox")))
        assertNull(validateExecArgv(listOf("/usr/bin/firefox", "--kiosk")))
    }

    // ── Ekran ucu ──

    @Test
    fun `endpoint env ve bind uretir`() {
        val ep = endpoint()
        assertEquals(mapOf("DISPLAY" to ":0"), ep.env())
        assertEquals(listOf("--bind", "/h/x11/X0:/tmp/.X11-unix/X0"), ep.bindArgs())
        assertEquals(listOf("-b", "/h/x11/X0:/tmp/.X11-unix/X0"), ep.bindArgs("-b"))
    }

    @Test
    fun `gecersiz DISPLAY reddedilir`() {
        for (bad in listOf("0", ":0;evil", ":0 ", ":100", ":", ":0\n")) {
            try {
                endpoint().copy(display = bad)
                fail("kabul edilmemeli: $bad")
            } catch (_: IllegalArgumentException) {
                // Beklenen.
            }
        }
        try {
            endpoint().copy(guestSocketPath = "/etc/suistimal")
            fail("konuk soket yolu denetlenmeli")
        } catch (_: IllegalArgumentException) {
            // Beklenen.
        }
    }

    // ── Konuk yolu hapsetme ──

    @Test
    fun `guestToHost hapseder`() {
        val cfg = config()
        assertEquals(File("/r/usr/bin/x"), cfg.guestToHost("/usr/bin/x"))
        assertEquals(File("/r/x"), cfg.guestToHost("/./x"))
        assertNull(cfg.guestToHost("/a/../b"))
        assertNull(cfg.guestToHost("göreli/yol"))
        assertNull(cfg.guestToHost(""))
        assertNull(cfg.guestToHost("/"))
    }

    @Test
    fun `uygulama dizinleri sira sistem-kullanici`() {
        val dirs = config().applicationsDirs()
        assertEquals(2, dirs.size)
        assertEquals(File("/r/usr/share/applications"), dirs[0])
        assertEquals(File("/r/root/.local/share/applications"), dirs[1])
    }

    // ── Simge adayları ──

    @Test
    fun `simge aday sirasi tema Pixmaps`() {
        val cfg = config()
        val c = GuiIconResolver.candidates("firefox", cfg)
        assertTrue(c.isNotEmpty())
        // İlk aday: kullanıcı-hicolor-48.
        assertEquals(
            File("/r/root/.local/share/icons/hicolor/48x48/apps/firefox.png"),
            c.first(),
        )
        // Şartname yedeği listede.
        assertTrue(File("/r/usr/share/pixmaps/firefox.png") in c)
        // Uzantı ayıklanır.
        assertTrue(
            GuiIconResolver.candidates("x.svg", cfg).any { it.name == "x.png" },
        )
    }

    @Test
    fun `supheli simge adlari reddedilir`() {
        val cfg = config()
        assertTrue(GuiIconResolver.candidates("", cfg).isEmpty())
        assertTrue(GuiIconResolver.candidates("  ", cfg).isEmpty())
        assertTrue(GuiIconResolver.candidates("a/b", cfg).isEmpty())
        assertTrue(GuiIconResolver.candidates("../x", cfg).isEmpty())
        assertTrue(GuiIconResolver.candidates("..", cfg).isEmpty())
        assertNull(GuiIconResolver.resolve(null, cfg))
    }

    @Test
    fun `mutlak simge yolu hapsedilir`() {
        val rootfs = folder.newFolder("rootfs")
        val cfg = config(rootfs = rootfs, home = File(rootfs, "root"))
        assertEquals(
            File(rootfs, "usr/share/icon.png"),
            GuiIconResolver.candidates("/usr/share/icon.png", cfg).single(),
        )
        assertTrue(GuiIconResolver.candidates("/../etc/x.png", cfg).isEmpty())
    }

    // ── TryExec ──

    @Test
    fun `tryExec on-elemesi`() {
        val rootfs = folder.newFolder("try-rootfs")
        File(rootfs, "usr/bin").mkdirs()
        File(rootfs, "usr/bin/arac").createNewFile()
        val cfg = config(rootfs = rootfs, home = File(rootfs, "root"))
        val repo = DesktopAppRepository(cfg)
        assertTrue(repo.tryExecSatisfied(null))
        assertTrue(repo.tryExecSatisfied(""))
        assertTrue(repo.tryExecSatisfied("arac"))
        assertTrue(repo.tryExecSatisfied("/usr/bin/arac"))
        assertFalse(repo.tryExecSatisfied("yok-boyle-arac"))
        assertFalse(repo.tryExecSatisfied("/usr/bin/yok"))
        assertFalse(repo.tryExecSatisfied("a/b"))
    }
}
