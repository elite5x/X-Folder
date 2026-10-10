package com.xfolder.secure.vault.terminal

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TerminalDiagnosticScannerTest {
    @Test
    fun capturesProotSignalWarningEvenWhenSplitAcrossPtyReads() {
        val found = mutableListOf<String>()
        val scanner = TerminalDiagnosticScanner(found::add)

        scanner.feed("proot warning: signal 11 rece".toByteArray(), 0, 29)
        val rest = "ived from process 0\r\n".toByteArray()
        scanner.feed(rest, 0, rest.size)

        assertEquals(1, found.size)
        assertEquals("proot warning: signal 11 received from process 0", found.single())
    }

    @Test
    fun stripsAnsiColorAndIgnoresOrdinaryOutputAndEchoedCommands() {
        val found = mutableListOf<String>()
        val scanner = TerminalDiagnosticScanner(found::add)
        val ordinary = "echo error: this is user output\r\nhello\r\n".toByteArray()
        scanner.feed(ordinary, 0, ordinary.size)
        val warning = "\u001B[31mproot warning: signal 11 received from process 0\u001B[0m\r\n"
            .toByteArray()
        scanner.feed(warning, 0, warning.size)

        assertEquals(1, found.size)
        assertTrue(found.single().startsWith("proot warning:"))
    }

    @Test
    fun debugModeKeepsOnlySafeProotLifecycleTraceLines() {
        val found = mutableListOf<String>()
        val scanner = TerminalDiagnosticScanner(found::add)
        val output = (
            "proot info: verbose level = 1\n" +
                "proot info: exe = /data/user/0/private/rootfs\n" +
                "proot info: vpid 1: terminated with signal 11\n"
            ).toByteArray()
        scanner.feed(output, 0, output.size)

        assertEquals(
            listOf(
                "proot info: verbose level = 1",
                "proot info: vpid 1: terminated with signal 11",
            ),
            found,
        )
    }

    @Test
    fun flushCapturesACompleteErrorWithoutNewlineAndCapsEventsPerSession() {
        val found = mutableListOf<String>()
        val scanner = TerminalDiagnosticScanner(found::add, maxDiagnostics = 1)
        val first = "cannot link executable: missing runtime".toByteArray()
        scanner.feed(first, 0, first.size)
        scanner.flush()
        val second = "proot error: another failure\n".toByteArray()
        scanner.feed(second, 0, second.size)

        assertEquals(1, found.size)
        assertTrue(found.single().contains("cannot link executable"))
    }

    @Test
    fun optInEmitsOnlyTheRecentSyscallTailWhenTraceeDies() {
        val found = mutableListOf<String>()
        val scanner = TerminalDiagnosticScanner(
            onDiagnostic = found::add,
            captureProotSyscallTail = true,
        )
        val output = (
            "proot info: vpid 1: sysenter start: openat(0xffffff9c,0x1000) = 0x0\n" +
                "proot info: vpid 1: sysenter start: read(0x3,0x2000) = 0x8\n" +
                "proot info: vpid 1: terminated with signal 31\n"
            ).toByteArray()
        scanner.feed(output, 0, output.size)

        assertEquals(3, found.size)
        assertTrue(found[0].contains("syscall trace before failure: vpid 1: sysenter start: openat"))
        assertTrue(found[1].contains("syscall trace before failure: vpid 1: sysenter start: read"))
        assertEquals("proot info: vpid 1: terminated with signal 31", found[2])
    }

    @Test
    fun syscallTraceIsIgnoredUnlessExplicitlyArmed() {
        val found = mutableListOf<String>()
        val scanner = TerminalDiagnosticScanner(found::add)
        val output = (
            "proot info: vpid 1: sysenter start: openat(0xffffff9c,0x1000) = 0x0\n" +
                "proot info: vpid 1: terminated with signal 31\n"
            ).toByteArray()
        scanner.feed(output, 0, output.size)

        assertEquals(listOf("proot info: vpid 1: terminated with signal 31"), found)
    }
}
