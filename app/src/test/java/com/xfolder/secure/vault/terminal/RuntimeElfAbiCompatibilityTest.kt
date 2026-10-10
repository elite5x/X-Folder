package com.xfolder.secure.vault.terminal

import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class RuntimeElfAbiCompatibilityTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun identifiesMatchingAarch64GuestAndRuntimeBinaries() {
        val rootfs = tmp.newFolder("rootfs")
        File(rootfs, "bin").mkdirs()
        File(rootfs, "bin/bash").writeBytes(elfHeader(elfClass = 2, machine = 183))
        val nativeElf = tmp.newFile("native.elf").apply {
            writeBytes(elfHeader(elfClass = 2, machine = 183))
        }

        val report = RuntimeElfAbiCompatibility.inspect(
            rootfs = rootfs,
            guestPath = "/bin/bash",
            seccompLibrary = nativeElf,
            prootBinary = nativeElf,
            loaderBinary = nativeElf,
        )

        assertTrue(report.complete)
        assertFalse(report.hasMismatch)
        assertTrue(report.guestMatchesSeccompAbi == true)
        assertTrue(report.logLine().contains("EM_AARCH64(183,LE)"))
        assertTrue(report.logLine().contains("guest-seccomp=uyumlu"))
    }

    @Test
    fun reportsGuestArchitectureMismatchAsDiagnostic() {
        val rootfs = tmp.newFolder("rootfs")
        File(rootfs, "bin").mkdirs()
        File(rootfs, "bin/sh").writeBytes(elfHeader(elfClass = 1, machine = 40))
        val nativeElf = tmp.newFile("native.elf").apply {
            writeBytes(elfHeader(elfClass = 2, machine = 183))
        }

        val report = RuntimeElfAbiCompatibility.inspect(
            rootfs = rootfs,
            guestPath = "/bin/sh",
            seccompLibrary = nativeElf,
            prootBinary = nativeElf,
            loaderBinary = nativeElf,
        )

        assertTrue(report.hasMismatch)
        assertTrue(report.guestMatchesSeccompAbi == false)
        assertTrue(report.logLine().contains("guest-seccomp=UYUMSUZ"))
    }

    @Test
    fun missingOrInvalidElfIsUnknownNotAnAbiMismatch() {
        val rootfs = tmp.newFolder("rootfs")
        File(rootfs, "bin").mkdirs()
        File(rootfs, "bin/sh").writeText("not an ELF, but long enough for the header read")
        val nativeElf = tmp.newFile("native.elf").apply {
            writeBytes(elfHeader(elfClass = 2, machine = 183))
        }

        val report = RuntimeElfAbiCompatibility.inspect(
            rootfs = rootfs,
            guestPath = "/bin/sh",
            seccompLibrary = nativeElf,
            prootBinary = nativeElf,
            loaderBinary = nativeElf,
        )

        assertFalse(report.complete)
        assertFalse(report.hasMismatch)
        assertNull(report.guestMatchesSeccompAbi)
        assertTrue(report.logLine().contains("konuk:/bin/sh=bilinmiyor(not-elf)"))
    }

    private fun elfHeader(elfClass: Int, machine: Int, littleEndian: Boolean = true): ByteArray {
        val bytes = ByteArray(64)
        bytes[0] = 0x7f.toByte()
        bytes[1] = 'E'.code.toByte()
        bytes[2] = 'L'.code.toByte()
        bytes[3] = 'F'.code.toByte()
        bytes[4] = elfClass.toByte()
        bytes[5] = (if (littleEndian) 1 else 2).toByte()
        bytes[6] = 1 // EV_CURRENT
        if (littleEndian) {
            bytes[18] = machine.toByte()
            bytes[19] = (machine ushr 8).toByte()
        } else {
            bytes[18] = (machine ushr 8).toByte()
            bytes[19] = machine.toByte()
        }
        return bytes
    }
}
