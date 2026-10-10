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

class RootfsArchiveLayoutTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun tekUstDizinYalnizcaGecerliRootfsIseDuzlestirilir() {
        val stage = tmp.newFolder("stage")
        val wrapper = File(stage, "kali-arm64")
        createRootfs(wrapper)

        val unwrapped = RootfsArchiveLayout.unwrapSingleRootfsDirectory(stage)

        assertEquals("kali-arm64", unwrapped)
        assertTrue(RootfsIntegrity.checkLayout(stage).ok)
        assertTrue(Files.isSymbolicLink(Paths.get(stage.path, "bin/sh")))
        assertFalse(wrapper.exists())
    }

    @Test
    fun kokteOlaniVeyaKarismikArsiviDuzlestirmez() {
        val alreadyRooted = tmp.newFolder("already-rooted")
        createRootfs(alreadyRooted)
        assertNull(RootfsArchiveLayout.unwrapSingleRootfsDirectory(alreadyRooted))

        val mixed = tmp.newFolder("mixed")
        val wrapper = File(mixed, "kali-arm64")
        createRootfs(wrapper)
        File(mixed, "README.txt").writeText("not part of the rootfs")

        assertNull(RootfsArchiveLayout.unwrapSingleRootfsDirectory(mixed))
        assertTrue(File(wrapper, "bin/sh").exists() || Files.isSymbolicLink(Paths.get(wrapper.path, "bin/sh")))
    }

    @Test
    fun tekBozukDiziniDuzlestirmez() {
        val stage = tmp.newFolder("malformed-stage")
        val wrapper = File(stage, "not-a-rootfs").apply { mkdirs() }
        File(wrapper, "notes.txt").writeText("incomplete")

        assertNull(RootfsArchiveLayout.unwrapSingleRootfsDirectory(stage))
        assertTrue(File(wrapper, "notes.txt").isFile)
        assertFalse(File(stage, "notes.txt").exists())
    }

    @Test
    fun sembolikBagSarmalayiciyiTakipEtmez() {
        val stage = tmp.newFolder("stage-link")
        val target = tmp.newFolder("target-rootfs")
        createRootfs(target)
        Files.createSymbolicLink(Paths.get(stage.path, "kali-arm64"), target.toPath())

        assertNull(RootfsArchiveLayout.unwrapSingleRootfsDirectory(stage))
        assertTrue(Files.isSymbolicLink(Paths.get(stage.path, "kali-arm64")))
    }

    private fun createRootfs(root: File) {
        val bin = File(root, "bin").apply { mkdirs() }
        File(bin, "busybox").apply {
            writeText("ELF placeholder")
            setExecutable(true)
        }
        Files.createSymbolicLink(Paths.get(bin.path, "sh"), Paths.get("/bin/busybox"))
        File(root, "etc").mkdirs()
        File(root, "lib").mkdirs()
        File(root, "lib/ld-musl-aarch64.so.1").writeText("loader")
    }
}
