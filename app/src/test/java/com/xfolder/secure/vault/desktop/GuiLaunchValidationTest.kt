package com.xfolder.secure.vault.desktop

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Masaüstü uygulama argv doğrulaması (fail-closed). Kabuk YOK: her girdi
 * doğrudan execve edilir; mutlak olmayan / `..` içeren programlar reddedilir.
 */
class GuiLaunchValidationTest {

    @Test
    fun mutlakYolKabul() {
        assertNull(validateExecArgv(listOf("/usr/bin/xterm", "-e", "htop")))
    }

    @Test
    fun ciplakAdKabulEdilirCozumlemeAyrica() {
        assertNull(validateExecArgv(listOf("firefox")))
    }

    @Test
    fun bosArgvReddedilir() {
        assertEquals(LaunchError.INVALID_EXEC, validateExecArgv(emptyList()))
    }

    @Test
    fun bosProgramReddedilir() {
        assertEquals(LaunchError.INVALID_EXEC, validateExecArgv(listOf("  ")))
    }

    @Test
    fun goreliYolReddedilir() {
        assertEquals(LaunchError.INVALID_EXEC, validateExecArgv(listOf("bin/sh")))
    }

    @Test
    fun ustDizinKacisiReddedilir() {
        assertEquals(LaunchError.INVALID_EXEC, validateExecArgv(listOf("/usr/../../etc/passwd")))
    }

    @Test
    fun noktaProgramlariReddedilir() {
        assertEquals(LaunchError.INVALID_EXEC, validateExecArgv(listOf(".")))
        assertEquals(LaunchError.INVALID_EXEC, validateExecArgv(listOf("..")))
    }

    @Test
    fun asiriUzunArgumanReddedilir() {
        val huge = "x".repeat(DesktopEntryParser.MAX_ARG_CHARS + 1)
        assertEquals(LaunchError.INVALID_EXEC, validateExecArgv(listOf("/bin/true", huge)))
    }
}
