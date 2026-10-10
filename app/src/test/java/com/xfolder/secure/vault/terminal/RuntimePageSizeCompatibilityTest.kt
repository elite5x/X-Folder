package com.xfolder.secure.vault.terminal

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RuntimePageSizeCompatibilityTest {
    @Test
    fun reportsRuntimePageSizeAndAcceptsSixteenKiBAlignedElfOnBothPageSizes() {
        val elf = createElf64(alignment = 16 * 1024L)

        val fourKiB = RuntimePageSizeCompatibility.inspect(4096, elf, elf)
        val sixteenKiB = RuntimePageSizeCompatibility.inspect(16384, elf, elf)

        assertTrue(fourKiB.alignmentConfirmed)
        assertTrue(fourKiB.logLine().contains("4 KiB"))
        assertTrue(sixteenKiB.alignmentConfirmed)
        assertTrue(sixteenKiB.logLine().contains("16 KiB"))
    }

    @Test
    fun identifiesFourKiBOnlyElfAgainstActualSixteenKiBPageSize() {
        val elf = createElf64(alignment = 4096L)

        val fourKiB = RuntimePageSizeCompatibility.inspect(4096, elf, elf)
        val sixteenKiB = RuntimePageSizeCompatibility.inspect(16384, elf, elf)

        assertTrue(fourKiB.alignmentConfirmed)
        assertFalse(sixteenKiB.alignmentConfirmed)
        assertTrue(sixteenKiB.hasAlignmentMismatch)
        assertTrue(sixteenKiB.logLine().contains("ELF-hizalaması-uyumsuz-olabilir"))
    }

    @Test
    fun unknownPageSizeDoesNotInferCompatibilityFromApiVersionOrElf() {
        val elf = createElf64(alignment = 16 * 1024L)

        val report = RuntimePageSizeCompatibility.inspect(null, elf, elf)

        assertFalse(report.alignmentConfirmed)
        assertFalse(report.hasAlignmentMismatch)
        assertTrue(report.logLine().contains("sayfa-boyutu-bilinmiyor"))
    }

    @Test
    fun alsoChecksTheSelectedGuestExecutableAlignment() {
        val elf = createElf64(alignment = 16 * 1024L)

        val report = RuntimePageSizeCompatibility.inspect(
            pageSizeBytes = 16 * 1024,
            prootBinary = elf,
            loaderBinary = elf,
            additionalBinaries = listOf("konuk:/bin/bash" to elf),
        )

        assertTrue(report.alignmentConfirmed)
        assertTrue(report.logLine().contains("konuk:/bin/bash PT_LOAD=1"))
    }

    private fun createElf64(alignment: Long): File {
        val bytes = ByteBuffer.allocate(64 + 56).order(ByteOrder.LITTLE_ENDIAN)
        bytes.put(byteArrayOf(0x7f, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()))
        bytes.position(4)
        bytes.put(2) // ELFCLASS64
        bytes.put(1) // ELFDATA2LSB
        bytes.put(1) // EV_CURRENT
        bytes.putLong(32, 64L) // e_phoff
        bytes.putShort(52, 64.toShort()) // e_ehsize
        bytes.putShort(54, 56.toShort()) // e_phentsize
        bytes.putShort(56, 1.toShort()) // e_phnum
        bytes.putInt(64, 1) // PT_LOAD
        bytes.putLong(64 + 8, 0L) // p_offset
        bytes.putLong(64 + 16, 16 * 1024L) // p_vaddr (page-congruent)
        bytes.putLong(64 + 48, alignment) // p_align

        val file = File.createTempFile("x-folder-elf-test", ".bin")
        file.deleteOnExit()
        file.writeBytes(bytes.array())
        return file
    }
}
