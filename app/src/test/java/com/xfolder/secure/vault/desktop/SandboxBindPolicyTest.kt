package com.xfolder.secure.vault.desktop

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * PRoot bağlama (bind) politikası — güvenlik regresyon testleri.
 *
 * Kapsam: `SandboxConfig.isBindAllowed` / `isSafeGuestPath` /
 * `effectiveExtraBinds` ve `SandboxRuntime.prootArgv` bağlama denetimi.
 * Bu testler, sandbox kaçışına yol açan regresyonları yakalar.
 */
class SandboxBindPolicyTest {

    @get:Rule
    val folder = TemporaryFolder()

    private fun allowlistedConfig(extra: List<Pair<String, String>> = emptyList()): SandboxConfig {
        val files = folder.newFolder("files")
        val root = File(files, "sandbox/debian")
        return SandboxConfig(
            distroName = "debian",
            rootfsDir = root,
            guestHomeDir = File(root, "root"),
            extraBinds = extra,
            bindAllowRoots = listOf(files),
        )
    }

    // ── Allowlist dolu iken: yalnızca alt-ağaç ──

    @Test
    fun `allowlist icindeki yol kabul edilir`() {
        val cfg = allowlistedConfig()
        val inside = File(folder.root, "files/kasa").apply { mkdirs() }
        assertTrue(cfg.isBindAllowed(inside.absolutePath))
    }

    @Test
    fun `allowlist disindaki mutlak yollar reddedilir`() {
        val cfg = allowlistedConfig()
        for (bad in listOf("/", "/data", "/system", "/sdcard", "/proc/self/root")) {
            assertFalse("reddedilmeliydi: $bad", cfg.isBindAllowed(bad))
        }
    }

    @Test
    fun `ust dizin kacisi reddedilir`() {
        val cfg = allowlistedConfig()
        assertFalse(cfg.isBindAllowed("/data/../../"))
        assertFalse(cfg.isBindAllowed(folder.root.absolutePath + "/files/../secret"))
    }

    @Test
    fun `goreli ve bos yollar reddedilir`() {
        val cfg = allowlistedConfig()
        assertFalse(cfg.isBindAllowed(""))
        assertFalse(cfg.isBindAllowed("data/x"))
        assertFalse(cfg.isBindAllowed("./x"))
    }

    // ── Allowlist boş iken: kötüye-kullanım listesi ──

    @Test
    fun `allowlist bos iken sistem kokleri reddedilir`() {
        val cfg = SandboxConfig(
            rootfsDir = File("/r"),
            guestHomeDir = File("/r/root"),
        )
        for (bad in SandboxConfig.DENIED_HOST_BIND_ROOTS) {
            assertFalse("reddedilmeliydi: $bad", cfg.isBindAllowed(bad))
            assertFalse("alt dizin de reddedilmeliydi: $bad", cfg.isBindAllowed("$bad/x"))
        }
        // Zararsız kullanıcı alanı geçer (geriye dönük uyum).
        assertTrue(cfg.isBindAllowed("/sdcard"))
    }

    // ── Konuk yolu kuralları ──

    @Test
    fun `konuk yolu kurallari`() {
        val cfg = allowlistedConfig()
        assertTrue(cfg.isSafeGuestPath("/mnt/sd"))
        assertTrue(cfg.isSafeGuestPath("/"))
        assertFalse(cfg.isSafeGuestPath("mnt/sd"))
        assertFalse(cfg.isSafeGuestPath("/mnt/../etc"))
        assertFalse(cfg.isSafeGuestPath("/" + "a".repeat(SandboxConfig.MAX_GUEST_PATH)))
    }

    // ── argv'ye giren nihai liste ──

    @Test
    fun `effectiveExtraBinds yalnizca dogrulanmis ciftleri dondurur`() {
        val files = folder.newFolder("files2")
        val good = File(files, "kasa").apply { mkdirs() }
        val cfg = SandboxConfig(
            rootfsDir = File(files, "sandbox/debian"),
            guestHomeDir = File(files, "sandbox/debian/root"),
            extraBinds = listOf(
                good.absolutePath to "/mnt/kasa",
                "/" to "/host",                 // kök → RED
                "/proc" to "/proc",             // çekirdek arayüzü → RED
                good.absolutePath to "/../etc", // konukta kaçış → RED
                "goreli" to "/mnt/x",           // mutlak değil → RED
            ),
            bindAllowRoots = listOf(files),
        )
        assertEquals(
            listOf(good.absolutePath to "/mnt/kasa"),
            cfg.effectiveExtraBinds,
        )
    }

    @Test
    fun `default yapilandirmasi filesDir ile katı allowlist kurar`() {
        val files = folder.newFolder("files3")
        val cfg = SandboxConfig.default(files)
        assertEquals(listOf(files), cfg.bindAllowRoots)
        assertTrue(cfg.isBindAllowed(File(files, "x11/X0").absolutePath))
        assertFalse(cfg.isBindAllowed("/data/data/com.xfolder.secure"))
    }

    // ── Ek bağlama argv'si (PRoot -b; tek kaynak SandboxRuntime) ──

    @Test
    fun `prootArgv yalnizca allowlist icindeki ek baglamalari uretir`() {
        val files = folder.newFolder("files4")
        val native = folder.newFolder("native4")
        File(native, "libproot.so").apply { writeText("ELF"); setExecutable(true) }
        val cfg = SandboxConfig.default(files, "alpine", native)
        val inside = File(files, "shared").apply { mkdirs() }
        val argv = com.xfolder.secure.vault.desktop.SandboxRuntime.prootArgv(
            cfg,
            listOf("/bin/sh"),
            extraBinds = listOf(
                "/h/x11/X0" to "/tmp/.X11-unix/X0",  // allowlist dışı → yok
                inside.absolutePath to "/mnt/shared",   // allowlist içi → var
            ),
        )
        assertFalse(argv.any { it.startsWith("/h/x11") })
        assertTrue(argv.contains("${inside.absolutePath}:/mnt/shared"))
    }
}
