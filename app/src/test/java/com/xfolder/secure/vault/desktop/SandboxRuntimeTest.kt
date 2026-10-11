package com.xfolder.secure.vault.desktop

import com.xfolder.secure.vault.virt.RootfsIntegrity
import java.io.File
import java.nio.file.Files
import java.nio.file.Paths
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * PRoot argv/ortam sözleşmesi ve ön denetim.
 *
 * Kök neden regresyonu: `-0` (fake-root) her kipte olmalı (chroot öykünmesi),
 * PROOT_LOADER/PROOT_TMP_DIR ayarlı olmalı (Android'de /tmp yok), konuk argv
 * kabuksuz ve `--` ayırıcısız olmalı (PRoot onu seçenek sanar).
 */
class SandboxRuntimeTest {

    @get:Rule
    val tmp = TemporaryFolder()

    /** Tam kurulu bir sandbox (proot, loader, rootfs, marker). */
    private fun installed(withBash: Boolean = false): SandboxConfig {
        val files = tmp.newFolder("files")
        val native = tmp.newFolder("native")
        File(native, "libproot.so").apply {
            writeText("ELF")
            setExecutable(true)
        }
        File(native, "libproot-loader.so").apply {
            writeText("ELF")
            setExecutable(true)
        }
        val cfg = SandboxConfig.default(files, "alpine", native)
        cfg.rootfsDir.mkdirs()
        File(cfg.rootfsDir, SandboxConfig.INSTALL_MARKER).writeText(
            RootfsIntegrity.markerLine("alpine-3.22.2", "aarch64", "a".repeat(64)),
        )
        File(cfg.rootfsDir, "bin").mkdirs()
        File(cfg.rootfsDir, "bin/busybox").apply {
            writeText("sh")
            setExecutable(true)
        }
        Files.createSymbolicLink(Paths.get(cfg.rootfsDir.path, "bin/sh"), Paths.get("/bin/busybox"))
        File(cfg.rootfsDir, "etc").mkdirs()
        File(cfg.rootfsDir, "lib").mkdirs()
        File(cfg.rootfsDir, "lib/ld-musl-aarch64.so.1").writeText("ld")
        if (withBash) {
            File(cfg.rootfsDir, "bin/bash").apply {
                writeText("bash")
                setExecutable(true)
            }
        }
        return cfg
    }

    @Test
    fun argvZorunluBayraklariVeSiraIcerir() {
        val cfg = installed()
        val argv = SandboxRuntime.prootArgv(cfg, listOf("/bin/sh", "-l"))
        assertEquals(cfg.prootBinary!!.absolutePath, argv[0])
        assertEquals(cfg.rootfsDir.absolutePath, argv[argv.indexOf("-r") + 1])
        val fake0 = argv.indexOf("-0")
        assertTrue("-0 (fake-root) zorunlu", fake0 > 0)
        assertTrue(argv.contains("--kill-on-exit"))
        assertTrue(argv.contains("--link2symlink"))
        assertEquals("/root", argv[argv.indexOf("-w") + 1])
        assertEquals("-b", argv[argv.indexOf("/dev") - 1])
        assertEquals("-b", argv[argv.indexOf("/proc") - 1])
        // Konuk argv en sonda, `--` ayırıcısı YOK.
        assertEquals(listOf("/bin/sh", "-l"), argv.takeLast(2))
        assertFalse("PRoot '--' seçeneğini bilinmeyen sayar", argv.contains("--"))
        assertTrue("-0 konuk komuttan önce", fake0 < argv.indexOf("/bin/sh"))
    }

    @Test
    fun verboseTraceIsOptInAndDoesNotChangeGuestArgv() {
        val cfg = installed()
        val plain = SandboxRuntime.prootArgv(cfg, listOf("/bin/sh", "-l"))
        val traced = SandboxRuntime.prootArgv(
            cfg,
            listOf("/bin/sh", "-l"),
            verboseLevel = 1,
        )

        assertFalse(plain.contains("-v"))
        val verbose = traced.indexOf("-v")
        assertTrue(verbose > 0)
        assertEquals("1", traced[verbose + 1])
        assertEquals(listOf("/bin/sh", "-l"), traced.takeLast(2))
    }

    @Test
    fun optInSyscallTraceDoesNotChangeSeccompOrNetworkPolicy() {
        val cfg = installed()
        val command = SandboxRuntime.terminalShell(cfg, traceSyscalls = true)!!
        val verbose = command.argv.indexOf("-v")

        assertTrue("ayrıntılı iz yalnız açık opt-in ile açılır", verbose > 0)
        assertEquals(
            SandboxRuntime.PROOT_SYSCALL_TRACE_VERBOSE_LEVEL.toString(),
            command.argv[verbose + 1],
        )
        assertEquals("1", command.env["XV_SECCOMP"])
        assertEquals("1", command.env["XV_SECCOMP_PTRACE"])
        assertEquals("0", command.env["XV_SECCOMP_NET"])
        assertEquals("0", command.env["XV_SECCOMP_UNIX"])
        // PRoot'un kendi SECCOMP_RET_TRACE filtresi konukta ACIK kalmali:
        // Android seccomp'u statx/openat2/faccessat2/clone3'yu KILL_PROCESS
        // ile oldurur; filtre bu syscall'lari calistirilmadan tracer'a
        // bildirip eski karsiligina cevirir. Uygulama filtresi zaten ayri
        // (tracer) surecte kuruluyor -> cakisma yok.
        assertNull(
            "PROOT_NO_SECCOMP konukta PRoot filtresini kapatir, konulmamali",
            command.env["PROOT_NO_SECCOMP"],
        )
    }

    @Test
    fun sysBaglanmaz() {
        val cfg = installed()
        val argv = SandboxRuntime.prootArgv(cfg, listOf("/bin/sh"))
        assertFalse(argv.contains("/sys"))
        // Her -b çifti (dev, proc) dışında yok.
        assertEquals(2, argv.count { it == "-b" })
    }

    @Test
    fun guvensizCwdVeBosArgvReddedilir() {
        val cfg = installed()
        assertThrows(IllegalArgumentException::class.java) {
            SandboxRuntime.prootArgv(cfg, listOf("/bin/sh"), guestCwd = "/../etc")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SandboxRuntime.prootArgv(cfg, emptyList())
        }
    }

    @Test
    fun ekBaglamalarDenetimdenGecer() {
        val cfg = installed()
        val files = cfg.bindAllowRoots.first()
        val work = File(files, "work").apply { mkdirs() }
        val argv = SandboxRuntime.prootArgv(
            cfg,
            listOf("/bin/sh"),
            extraBinds = listOf(
                "/system" to "/s",          // sistem kökü → reddedilir
                "/data" to "/d",            // reddedilir
                work.absolutePath to "/work", // uygulama alanı → kabul
                work.absolutePath to "/../x", // kaçış hedefi → reddedilir
            ),
        )
        assertFalse(argv.contains("/system:/s"))
        assertFalse(argv.contains("/data:/d"))
        assertFalse(argv.any { it.endsWith(":/../x") })
        assertTrue(argv.contains("${work.absolutePath}:/work"))
    }

    @Test
    fun ortamProotYollariniVeGuvenlikBayraklariniIcerir() {
        val cfg = installed()
        val env = SandboxRuntime.prootEnv(cfg, GuestNet.NONE)
        assertEquals(cfg.prootLoaderBinary!!.absolutePath, env["PROOT_LOADER"])
        assertEquals(cfg.prootTmpDir!!.absolutePath, env["PROOT_TMP_DIR"])
        assertEquals("1", env["XV_SECCOMP"])
        assertEquals("0", env["XV_SECCOMP_NET"])
        assertEquals("0", env["XV_SECCOMP_UNIX"])
        // PRoot'un kendi seccomp filtresi konukta etkin kalir (bkz.
        // SandboxRuntime kdoc); PROOT_NO_SECCOMP bilincli olarak bos.
        assertNull("PROOT_NO_SECCOMP konulmamali", env["PROOT_NO_SECCOMP"])
        assertEquals("/root", env["HOME"])
    }

    @Test
    fun aginKipleriDogruBayragaCevrilir() {
        val cfg = installed()
        val full = SandboxRuntime.prootEnv(cfg, GuestNet.FULL)
        assertEquals("1", full["XV_SECCOMP_NET"])
        assertEquals("0", full["XV_SECCOMP_UNIX"])
        val unix = SandboxRuntime.prootEnv(cfg, GuestNet.UNIX_SOCKETS)
        assertEquals("0", unix["XV_SECCOMP_NET"])
        assertEquals("1", unix["XV_SECCOMP_UNIX"])
    }

    @Test
    fun ekOrtamGuvenlikAnahtarlariniEzemez() {
        val cfg = installed()
        val env = SandboxRuntime.prootEnv(
            cfg,
            GuestNet.NONE,
            extra = mapOf(
                "XV_SECCOMP" to "0",
                "PROOT_LOADER" to "/tmp/evil",
                "FOO" to "bar",
            ),
        )
        assertEquals("1", env["XV_SECCOMP"])
        assertEquals(cfg.prootLoaderBinary!!.absolutePath, env["PROOT_LOADER"])
        assertEquals("bar", env["FOO"])
    }

    @Test
    fun komutCwdHostRootfsTur() {
        val cfg = installed()
        val cmd = SandboxRuntime.command(cfg, listOf("/bin/sh"), GuestNet.NONE, display = ":1")
        assertEquals(cfg.rootfsDir.absolutePath, cmd.cwd)
        assertEquals(":1", cmd.env["DISPLAY"])
        assertEquals(cfg.prootBinary!!.absolutePath, cmd.argv[0])
    }

    @Test
    fun kurulumYoksaTerminalKabuguYok() {
        val files = tmp.newFolder("empty")
        val cfg = SandboxConfig.default(files, "alpine", tmp.newFolder("n2"))
        assertNull(SandboxRuntime.terminalShell(cfg))
    }

    @Test
    fun bashYoksaShKullanilir() {
        val cmd = SandboxRuntime.terminalShell(installed(withBash = false))
        assertNotNull(cmd)
        assertEquals(listOf("/bin/sh", "-l"), cmd!!.argv.takeLast(2))
    }

    @Test
    fun bashVarsaLoginBashKullanilir() {
        val cmd = SandboxRuntime.terminalShell(installed(withBash = true))
        assertEquals(listOf("/bin/bash", "--login"), cmd!!.argv.takeLast(2))
    }

    @Test
    fun preflightTamSaglikliKabulEder() {
        val pre = SandboxRuntime.preflight(installed())
        assertTrue(pre.details.toString(), pre.ok)
    }

    @Test
    fun preflightEksikYukleyiciyiBildirir() {
        val cfg = installed()
        cfg.prootLoaderBinary!!.delete()
        val pre = SandboxRuntime.preflight(cfg)
        assertTrue(pre.problems.contains(PreflightProblem.LOADER_MISSING))
    }

    @Test
    fun preflightProotYoksaBildirir() {
        val cfg = installed().copy(prootBinary = null)
        assertTrue(SandboxRuntime.preflight(cfg).problems.contains(PreflightProblem.PROOT_MISSING))
    }

    @Test
    fun preflightMarkerYoksaKurulumEksik() {
        val cfg = installed()
        File(cfg.rootfsDir, SandboxConfig.INSTALL_MARKER).delete()
        assertTrue(
            SandboxRuntime.preflight(cfg).problems.contains(PreflightProblem.ROOTFS_NOT_INSTALLED),
        )
    }

    @Test
    fun preflightKirikRootfsBozukBildirir() {
        val cfg = installed()
        File(cfg.rootfsDir, "lib/ld-musl-aarch64.so.1").delete()
        assertTrue(SandboxRuntime.preflight(cfg).problems.contains(PreflightProblem.ROOTFS_BROKEN))
    }

    @Test
    fun cipliProgramPathIleCozulur() {
        val cfg = installed()
        assertEquals("/bin/sh", SandboxRuntime.resolveGuestExecutable(cfg, "sh"))
        assertNull(SandboxRuntime.resolveGuestExecutable(cfg, "yok-boyle-bir-program"))
        assertNull(SandboxRuntime.resolveGuestExecutable(cfg, "../sh"))
        assertEquals("/usr/bin/x", SandboxRuntime.resolveGuestExecutable(cfg, "/usr/bin/x"))
        assertNull(SandboxRuntime.resolveGuestExecutable(cfg, "/usr/../etc/x"))
    }
}
