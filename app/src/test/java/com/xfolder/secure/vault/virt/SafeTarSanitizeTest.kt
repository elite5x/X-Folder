package com.xfolder.secure.vault.virt

import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** [SafeTar.sanitizePath] ad-hapsetme testleri (saf JVM; java.nio). */
class SafeTarSanitizeTest {

    @Test
    fun `alpine kok girdisi nokta-cizgi kabul`() {
        val root = Files.createTempDirectory("rootfs")
        // Alpine minirootfs tar'ının İLK girdisi "./" — cihazda kurulumu
        // öldüren yanlış-pozitif (run: "güvensiz dizin adı: ./").
        assertEquals(root, SafeTar.sanitizePath(root, "./"))
        assertEquals(root, SafeTar.sanitizePath(root, "."))
        assertEquals(root, SafeTar.sanitizePath(root, "././"))
    }

    @Test
    fun `nokta-cizgi oneki soyulur`() {
        val root = Files.createTempDirectory("rootfs")
        assertEquals(
            root.resolve("bin/sh"),
            SafeTar.sanitizePath(root, "./bin/sh"),
        )
    }

    @Test
    fun `kacis ve mutlak adlar reddedilir`() {
        val root = Files.createTempDirectory("rootfs")
        assertNull(SafeTar.sanitizePath(root, "../etc/passwd"))
        assertNull(SafeTar.sanitizePath(root, "/etc/passwd"))
        assertNull(SafeTar.sanitizePath(root, "bin/./x"))
        val backslashPath = SafeTar.sanitizePath(root, "a\\b")
        if (root.fileSystem.separator == "\\") {
            assertNull(backslashPath)
        } else {
            assertEquals(root.resolve("a\\b"), backslashPath)
        }
    }
}
