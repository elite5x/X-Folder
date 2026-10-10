package com.xfolder.secure.vault.vnc

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Guest VNC sözleşmesi: Xvnc argv'si (yalnız UNIX soketi, TCP kapalı),
 * depo dosyası (community deposu şart) ve soket yolu UNIX sınırı.
 */
class VncGuestTest {

    @Test
    fun xvncArgvYalnizUnixSoketiVeTcpKapali() {
        val argv = VncGuest.xvncArgv("/usr/bin/Xvnc", 1280, 720)
        assertEquals("/usr/bin/Xvnc", argv[0])
        assertEquals(VncGuest.DISPLAY, argv[1])
        assertEquals("-rfbport", argv[2])
        assertEquals("-1", argv[3])  // TCP RFB dinleyicisi KAPALI
        assertEquals(VncGuest.GUEST_SOCKET, argv[argv.indexOf("-rfbunixpath") + 1])
        assertEquals("None", argv[argv.indexOf("-SecurityTypes") + 1])
        assertEquals("tcp", argv[argv.indexOf("-nolisten") + 1])  // X11 TCP kapalı
        assertTrue(argv.contains("-AlwaysShared"))
        assertEquals("1280x720", argv[argv.indexOf("-geometry") + 1])
    }

    @Test
    fun xvncArgvGeometriyiSinirlar() {
        val argv = VncGuest.xvncArgv("/usr/bin/Xvnc", 99999, 10)
        assertEquals("2560x240", argv[argv.indexOf("-geometry") + 1])
    }

    @Test
    fun argvKabuksuzVeBosluksuz() {
        val argv = VncGuest.xvncArgv("/usr/bin/Xvnc", 800, 600)
        assertFalse(argv.any { it.contains(' ') || it.contains(';') || it.contains('|') })
    }

    @Test
    fun depoDosyasiCommunityIcerir() {
        val repo = VncGuest.repositoriesFile()
        assertTrue(repo.contains("/v3.22/main"))
        assertTrue(repo.contains("/v3.22/community"))
        assertTrue(repo.startsWith("https://"))
    }

    @Test
    fun paketListesiTigervncIcerir() {
        assertEquals(listOf("tigervnc"), VncGuest.PACKAGES)
        assertEquals(listOf("/sbin/apk", "add", "--no-cache", "tigervnc"), VncGuest.apkAddArgv())
    }

    @Test
    fun soketYoluUnixSiniriniDogrular() {
        assertTrue(VncGuest.socketPathFits(File("/data/user/0/com.xfolder.secure.vault/files/sandbox/alpine/tmp/.xv-vnc/rfb.sock")))
        val uzun = File("/" + "a".repeat(120) + "/rfb.sock")
        assertFalse(VncGuest.socketPathFits(uzun))
    }

    @Test
    fun guestSoketiTmpAltinda() {
        assertTrue(VncGuest.GUEST_SOCKET.startsWith(VncGuest.GUEST_SOCKET_DIR + "/"))
        assertTrue(VncGuest.GUEST_SOCKET_DIR.startsWith("/tmp/"))
    }
}
