package com.xfolder.secure.vault.vnc

import com.xfolder.secure.vault.virt.GuestDistro
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Guest VNC sözleşmesi: Xvnc argv'si (yalnız UNIX soketi, TCP kapalı),
 * depo dosyası (community deposu şart) ve soket yolu UNIX sınırı.
 */
class VncGuestTest {

    @get:Rule
    val tmp = TemporaryFolder()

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
        assertEquals(
            listOf("/sbin/apk", "add", "--no-cache", "tigervnc"),
            VncGuest.addArgv(GuestDistro.ALPINE),
        )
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

    // ── KÖK NEDEN regresyonu: depo dalı rootfs sürümünden okunmalı ──
    // Sabit "v3.22" kullanıldığında rootfs başka bir Alpine sürümüyse
    // apk indeksini eşleştiremez → "update başarısız (kod=1)" → Xvnc
    // kurulamaz → VNC hiç açılmaz.
    @Test
    fun alpineBranchRootfsSurumundenOkunur() {
        val root = tmp.newFolder("rootfs")
        File(root, "etc").mkdirs()
        File(root, "etc/alpine-release").writeText("3.19.1\n")
        assertEquals("v3.19", VncGuest.alpineBranch(root))
    }

    @Test
    fun alpineBranchRcSonEkiniVeEksikDosyayiTolerEder() {
        val root = tmp.newFolder("rootfs2")
        File(root, "etc").mkdirs()
        File(root, "etc/alpine-release").writeText("3.20.2-r0\n")
        assertEquals("v3.20", VncGuest.alpineBranch(root))

        // Dosya hiç yok → sabite düşer; çökmez.
        val bos = tmp.newFolder("rootfs3")
        assertEquals(VncGuest.ALPINE_BRANCH, VncGuest.alpineBranch(bos))
    }

    @Test
    fun repositoriesFileDalIcerirVeCommunitySart() {
        val r = VncGuest.repositoriesFile("v3.19")
        assertTrue(r.contains("/v3.19/main"))
        // tigervnc community deposundadır — main tek başına yetmez.
        assertTrue(r.contains("/v3.19/community"))
    }
}
