package com.xfolder.secure.vault.virt

import java.io.File
import java.nio.file.Files
import java.nio.file.Paths
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Rootfs bütünlük denetimi ve konuk yol çözücüsü.
 *
 * Kritik: Alpine `bin/sh` MUTLAK bağdır (`/bin/busybox`). Çözücü bunu
 * rootfs İÇİNDE çözmeli; host'taki /bin/busybox'a asla bakmamalı.
 */
class RootfsIntegrityTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private val marker = RootfsIntegrity.markerLine(
        "alpine-3.22.2", "aarch64", "6bf491907b705caa5fc65773fbbc1d0954530b6c455d4446f670a4c1fdcea489",
    )

    /** Asgari sağlam Alpine benzeri yapı. */
    private fun healthyRootfs(): File {
        val root = tmp.newFolder("rootfs")
        File(root, ".xv-rootfs-ok").writeText(marker)
        File(root, "bin").mkdirs()
        File(root, "bin/busybox").apply { writeText("ELF"); setExecutable(true) }
        Files.createSymbolicLink(Paths.get(root.path, "bin/sh"), Paths.get("/bin/busybox"))
        File(root, "etc").mkdirs()
        File(root, "lib").mkdirs()
        File(root, "lib/ld-musl-aarch64.so.1").writeText("ld")
        return root
    }

    @Test
    fun saglamRootfsKabulEdilir() {
        val check = RootfsIntegrity.check(healthyRootfs())
        assertEquals(RootfsStatus.OK, check.status)
        assertTrue(check.ok)
    }

    @Test
    fun mutlakBagHostBusyboxaDegilRootfsIcineCozulur() {
        val root = healthyRootfs()
        // Host'ta /bin/busybox yok; yine de rootfs içindeki hedef bulunduğu için OK.
        val resolved = GuestPath.resolve(root, "/bin/sh")
        assertEquals(File(root, "bin/busybox").canonicalPath, resolved?.canonicalPath)
    }

    @Test
    fun kurulumIsaretiYoksaMarkerMissing() {
        val root = healthyRootfs()
        File(root, ".xv-rootfs-ok").delete()
        assertEquals(RootfsStatus.MARKER_MISSING, RootfsIntegrity.check(root).status)
    }

    @Test
    fun dizinYoksaMissing() {
        val missing = File(tmp.root, "yok")
        assertEquals(RootfsStatus.MISSING, RootfsIntegrity.check(missing).status)
    }

    @Test
    fun bozukIsaretBicimiLayoutBroken() {
        val root = healthyRootfs()
        File(root, ".xv-rootfs-ok").writeText("alpine=3.22.2 arch=aarch64\n")
        assertEquals(RootfsStatus.LAYOUT_BROKEN, RootfsIntegrity.check(root).status)
    }

    @Test
    fun asiriBuyukIsaretReddedilir() {
        val root = healthyRootfs()
        File(root, ".xv-rootfs-ok").writeText("x".repeat(600))
        assertEquals(RootfsStatus.LAYOUT_BROKEN, RootfsIntegrity.check(root).status)
    }

    @Test
    fun shYoksaLayoutBroken() {
        val root = healthyRootfs()
        File(root, "bin/busybox").delete()
        assertEquals(RootfsStatus.LAYOUT_BROKEN, RootfsIntegrity.check(root).status)
    }

    @Test
    fun sarkanBagLayoutBroken() {
        val root = healthyRootfs()
        // /bin/sh → /bin/busybox ama busybox yok (kırık mutlak bağ).
        File(root, "bin/busybox").delete()
        val check = RootfsIntegrity.check(root)
        assertEquals(RootfsStatus.LAYOUT_BROKEN, check.status)
        assertTrue(check.detail.contains("/bin/sh"))
        assertTrue(check.detail.contains("bin/sh=bağ→/bin/busybox"))
    }

    @Test
    fun dongüAşılırVeNullDoner() {
        val root = healthyRootfs()
        File(root, "bin/sh").delete()
        Files.createSymbolicLink(Paths.get(root.path, "bin/sh"), Paths.get("/bin/sh"))
        assertNull(GuestPath.resolve(root, "/bin/sh"))
        assertEquals(RootfsStatus.LAYOUT_BROKEN, RootfsIntegrity.check(root).status)
    }

    @Test
    fun ustDizineKacisRootfsSinirindaKalir() {
        val root = healthyRootfs()
        File(root, "bin/sh").delete()
        // Göreli kaçış: ../../../../etc/passwd rootfs dışına çıkamaz.
        Files.createSymbolicLink(Paths.get(root.path, "bin/sh"), Paths.get("../../../../etc/passwd"))
        val resolved = GuestPath.resolve(root, "/bin/sh")
        assertTrue(resolved != null && resolved.canonicalPath.startsWith(root.canonicalPath))
    }

    @Test
    fun dynamicLoaderYoksaLayoutBroken() {
        val root = healthyRootfs()
        File(root, "lib/ld-musl-aarch64.so.1").delete()
        val check = RootfsIntegrity.check(root)
        assertEquals(RootfsStatus.LAYOUT_BROKEN, check.status)
        assertTrue(check.detail.contains("ld-"))
    }

    @Test
    fun markerSatiriDistroAdiniTemizler() {
        val line = RootfsIntegrity.markerLine("Kali Linux/2026", "x86 64", "ABC")
        assertTrue(MARKER_CHECK.matches(line.trim()))
        assertTrue(line.contains("distro=Kali_Linux_2026"))
        assertTrue(line.contains("sha256=none"))
    }

    @Test
    fun gecerliSha256MarkereYazilir() {
        val line = RootfsIntegrity.markerLine("alpine", "aarch64", "A".repeat(64))
        assertTrue(line.contains("sha256=" + "a".repeat(64)))
    }

    @Test
    fun guestPathBilesenleriBosVeNoktalariAtlar() {
        assertEquals(listOf("usr", "bin", "sh"), GuestPath.splitComponents("//usr/./bin//sh/"))
        assertFalse(GuestPath.splitComponents("/").any())
    }

    private companion object {
        val MARKER_CHECK = Regex(
            """xv-rootfs v1 distro=[A-Za-z0-9._-]{1,64} arch=[a-z0-9_]{1,16} sha256=([0-9a-f]{64}|none)""",
        )
    }
}
