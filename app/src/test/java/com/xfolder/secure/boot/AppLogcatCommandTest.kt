package com.xfolder.secure.boot

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppLogcatCommandTest {
    @Test
    fun appWideSnapshotAlwaysUsesXFolderUidFilter() {
        val arguments = AppLogcatCommand.forUid(uid = 10_123)

        assertTrue(arguments.contains("-b"))
        assertTrue(arguments.contains("all"))
        assertTrue(arguments.contains("--uid=10123"))
        assertFalse(arguments.contains("-c"))
        assertFalse(arguments.any { it == "--pid" || it.startsWith("--pid=") })
    }

    @Test
    fun compatibilityFallbackAlwaysUsesAnExplicitXFolderPid() {
        val arguments = AppLogcatCommand.forPid(pid = 7_654)

        assertTrue(arguments.contains("--pid=7654"))
        assertFalse(arguments.contains("-c"))
        assertFalse(arguments.any { it == "--uid" || it.startsWith("--uid=") })
    }

    @Test(expected = IllegalArgumentException::class)
    fun uidFilterRejectsInvalidUid() {
        AppLogcatCommand.forUid(uid = -1)
    }

    @Test(expected = IllegalArgumentException::class)
    fun pidFallbackRejectsInvalidPid() {
        AppLogcatCommand.forPid(pid = 0)
    }
}
