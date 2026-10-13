package com.xfolder.secure.vault.virt

import com.xfolder.secure.vault.vnc.VncGuest
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Konuk dağıtımı tespiti — "Desktop UI Alpine'a mı bağlı?" sorusunun
 * regresyon testi.
 *
 * X-Folder başlangıçta yalnızca Alpine ile çalışıyordu (SandboxManager sabit
 * Alpine CDN, VncGuest sabit `/sbin/apk`). Kali/Debian rootfs'i kurulduğunda
 * masaüstü kurulumu `/sbin/apk`'yi arıyor ve başarısız oluyordu.
 * [GuestDistro.detect] bu sabitliği kaldırır: dağıtım rootfs'in KENDİSİNDEN
 * okunur ve paket yöneticisi buna göre seçilir.
 */
class GuestDistroTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun rootfsWith(vararg files: Pair<String, String>): File {
        val root = tmp.newFolder()
        for ((path, content) in files) {
            val f = File(root, path)
            f.parentFile?.mkdirs()
            f.writeText(content)
        }
        return root
    }

    @Test
    fun alpineMinirootfsTaninir() {
        val root = rootfsWith("/etc/alpine-release" to "3.19.1\n")
        assertEquals(GuestDistro.ALPINE, GuestDistro.detect(root))
        assertTrue(GuestDistro.ALPINE.usesApk)
    }

    @Test
    fun osReleaseIdOncelikli() {
        val root = rootfsWith(
            "/etc/os-release" to
                "NAME=\"Debian GNU/Linux\"\nVERSION=\"12 (bookworm)\"\nID=debian\n",
            // Debian imi de var: os-release ID'si kazanmalı.
            "/etc/debian_version" to "12.5\n",
        )
        assertEquals(GuestDistro.DEBIAN, GuestDistro.detect(root))
    }

    @Test
    fun kaliDebianImleriniTasimisOlsaBileKaliOlarakTaninir() {
        // Kali hem ID=kali yazar hem Debian imlerini taşır. Kali DEBİAN'DAN
        // ÖNCE değerlendirilmeli, yoksa apt kaynağı Kali yerine Debian'e
        // yazılır ve tigervnc sürümü uyuşmaz.
        val root = rootfsWith(
            "/etc/os-release" to
                "PRETTY_NAME=\"Kali GNU/Linux Rolling\"\nNAME=\"Kali GNU/Linux\"\nID=kali\n",
            "/etc/debian_version" to "kali-rolling\n",
        )
        assertEquals(GuestDistro.KALI, GuestDistro.detect(root))
        assertTrue(GuestDistro.KALI.usesApt)
    }

    @Test
    fun kaliIdDebianKalmisSaMetindenYakalanir() {
        // Bazı türevler ID=debian bırakır; PRETTY_NAME kendini duyurur.
        val root = rootfsWith(
            "/etc/os-release" to
                "PRETTY_NAME=\"Kali GNU/Linux Rolling\"\nID=debian\n",
        )
        assertEquals(GuestDistro.KALI, GuestDistro.detect(root))
    }

    @Test
    fun ubuntuTaninir() {
        val root = rootfsWith(
            "/etc/os-release" to "NAME=\"Ubuntu\"\nVERSION=\"24.04 LTS\"\nID=ubuntu\n",
        )
        assertEquals(GuestDistro.UBUNTU, GuestDistro.detect(root))
    }

    @Test
    fun bilinmeyenRootfsDesteklenmeyenIsaretlenir() {
        val root = rootfsWith()  // hiç dağıtım imzası yok
        val d = GuestDistro.detect(root)
        assertEquals(GuestDistro.UNKNOWN, d)
        assertFalse(d.isSupported)
        assertTrue(VncGuest.desktopPackages(d).isEmpty())
    }

    @Test
    fun fromIdBuyukKucukHarfVeBoslukToleransli() {
        assertEquals(GuestDistro.KALI, GuestDistro.fromId("  KALI "))
        assertEquals(GuestDistro.DEBIAN, GuestDistro.fromId("debian"))
        assertEquals(GuestDistro.UNKNOWN, GuestDistro.fromId("arch"))
    }

    @Test
    fun paketYoneticisiVeArgvDagitimaGoreSecilir() {
        // Alpine → apk
        assertEquals(listOf("/sbin/apk", "update"), VncGuest.updateArgv(GuestDistro.ALPINE))
        assertTrue(VncGuest.addArgv(GuestDistro.ALPINE).contains("/sbin/apk"))
        assertTrue(VncGuest.addArgv(GuestDistro.ALPINE).contains("tigervnc"))

        // Kali/Debian/Ubuntu → apt (ESKİ KOD sabit /sbin/apk kullanıyordu)
        for (d in listOf(GuestDistro.KALI, GuestDistro.DEBIAN, GuestDistro.UBUNTU)) {
            assertEquals(listOf("apt-get", "update"), VncGuest.updateArgv(d))
            val add = VncGuest.addArgv(d)
            assertEquals("apt-get", add[0])
            assertTrue("install", add.contains("install"))
            assertTrue(add.contains("tigervnc-standalone-server"))
            assertFalse("apt dalinda apk komutu olmamali", add.contains("/sbin/apk"))
        }
    }

    @Test
    fun debianSourcesDalinaGoreAynaSecimi() {
        assertTrue(VncGuest.debianSources(GuestDistro.KALI).contains("http.kali.org"))
        assertTrue(VncGuest.debianSources(GuestDistro.DEBIAN).contains("deb.debian.org"))
        assertTrue(VncGuest.debianSources(GuestDistro.UBUNTU).contains("archive.ubuntu.com"))
    }
}
