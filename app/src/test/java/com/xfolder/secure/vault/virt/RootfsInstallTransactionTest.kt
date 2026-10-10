package com.xfolder.secure.vault.virt

import java.io.File
import java.nio.file.Files
import java.nio.file.Paths
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class RootfsInstallTransactionTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun promotionValidatesNewRootAndRetiresPreviousOnlyAfterSuccess() {
        val parent = tmp.newFolder("promote")
        val root = File(parent, "alpine")
        val staging = RootfsInstallTransaction.stagingPath(root).apply { mkdirs() }
        createRootfs(root.apply { mkdirs() }, "old")
        createRootfs(staging, "new")

        val backupCleaned = RootfsInstallTransaction.promote(root, staging)

        assertTrue(backupCleaned)
        assertTrue(RootfsIntegrity.check(root).ok)
        assertTrue(File(root, ".xv-rootfs-ok").readText().contains("distro=new"))
        assertFalse(staging.exists())
        assertFalse(File(parent, "alpine.previous").exists())
    }

    @Test
    fun invalidStagingNeverReplacesActiveRoot() {
        val parent = tmp.newFolder("invalid-stage")
        val root = File(parent, "alpine").apply { mkdirs() }
        createRootfs(root, "keep-me")
        val staging = RootfsInstallTransaction.stagingPath(root).apply { mkdirs() }
        File(staging, "partial").writeText("incomplete")

        val result = runCatching { RootfsInstallTransaction.promote(root, staging) }

        assertTrue(result.isFailure)
        assertTrue(RootfsIntegrity.check(root).ok)
        assertTrue(File(root, ".xv-rootfs-ok").readText().contains("distro=keep-me"))
    }

    @Test
    fun recoversPreviousRootIfProcessStoppedBetweenRenames() {
        val parent = tmp.newFolder("restore")
        val root = File(parent, "alpine")
        val previous = File(parent, "alpine.previous").apply { mkdirs() }
        createRootfs(previous, "previous")
        File(RootfsInstallTransaction.stagingPath(root), "partial")
            .apply { parentFile?.mkdirs(); writeText("incomplete") }

        val action = RootfsInstallTransaction.recover(root)

        assertEquals(RootfsInstallTransaction.RecoveryAction.RESTORED_PREVIOUS, action)
        assertTrue(RootfsIntegrity.check(root).ok)
        assertTrue(File(root, ".xv-rootfs-ok").readText().contains("distro=previous"))
        assertFalse(previous.exists())
    }

    @Test
    fun promotesValidatedStagingIfNoOldRootExists() {
        val parent = tmp.newFolder("stage-recovery")
        val root = File(parent, "alpine")
        val staging = RootfsInstallTransaction.stagingPath(root).apply { mkdirs() }
        createRootfs(staging, "new")

        val action = RootfsInstallTransaction.recover(root)

        assertEquals(RootfsInstallTransaction.RecoveryAction.PROMOTED_STAGING, action)
        assertTrue(RootfsIntegrity.check(root).ok)
        assertFalse(staging.exists())
    }

    @Test
    fun validActiveRootWinsAndStaleDirectoriesAreCleaned() {
        val parent = tmp.newFolder("cleanup")
        val root = File(parent, "alpine").apply { mkdirs() }
        createRootfs(root, "active")
        val previous = File(parent, "alpine.previous").apply { mkdirs() }
        createRootfs(previous, "stale")
        File(RootfsInstallTransaction.stagingPath(root), "partial")
            .apply { parentFile?.mkdirs(); writeText("incomplete") }

        val action = RootfsInstallTransaction.recover(root)

        assertEquals(RootfsInstallTransaction.RecoveryAction.STALE_FILES_CLEANED, action)
        assertTrue(RootfsIntegrity.check(root).ok)
        assertTrue(File(root, ".xv-rootfs-ok").readText().contains("distro=active"))
        assertFalse(previous.exists())
        assertFalse(RootfsInstallTransaction.stagingPath(root).exists())
    }

    private fun createRootfs(root: File, distro: String) {
        File(root, ".xv-rootfs-ok").writeText(RootfsIntegrity.markerLine(distro, "aarch64", null))
        val bin = File(root, "bin").apply { mkdirs() }
        File(bin, "busybox").apply { writeText("ELF placeholder"); setExecutable(true) }
        Files.createSymbolicLink(Paths.get(bin.path, "sh"), Paths.get("/bin/busybox"))
        File(root, "etc").mkdirs()
        File(root, "lib").mkdirs()
        File(root, "lib/ld-linux-aarch64.so.1").writeText("loader")
    }
}
