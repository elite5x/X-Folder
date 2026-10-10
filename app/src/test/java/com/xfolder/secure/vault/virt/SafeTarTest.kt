package com.xfolder.secure.vault.virt

import com.xfolder.secure.vault.virt.SafeTar.TarPolicyException
import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.nio.file.Path
import org.tukaani.xz.LZMA2Options
import org.tukaani.xz.XZOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * SafeTar birim testleri: yol-sağlamalaştırmayı ve tar/gzip/XZ çıkarımını
 * Android'siz doğrular (CI `-x test` olduğu için yerel/isteğe bağlı çalışır;
 * derlenebilirliği CI güvence altına alır).
 */
class SafeTarTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun root(): Path = tmp.newFolder("root").toPath()

    // ── Yol sağlamalaştırma ──────────────────────────────────────────

    @Test
    fun `gezinti yollari reddedilir`() {
        val r = root()
        assertNull(SafeTar.sanitizePath(r, "../escape"))
        assertNull(SafeTar.sanitizePath(r, "a/../../escape"))
        assertNull(SafeTar.sanitizePath(r, "/etc/passwd"))
        assertNull(SafeTar.sanitizePath(r, ""))
        assertNull(SafeTar.sanitizePath(r, "a/.."))
    }

    @Test
    fun `normal ve nokta-on-ekli yollar cozulur`() {
        val r = root()
        assertEquals(r.resolve("bin/sh").toString(), SafeTar.sanitizePath(r, "bin/sh")!!.toString())
        assertEquals(r.resolve("etc/os-release").toString(), SafeTar.sanitizePath(r, "./etc/os-release")!!.toString())
    }

    // ── tar/gzip/XZ çıkarımı ─────────────────────────────────────────

    @Test
    fun `systemd escape karakterli dosya adlari posix uzerinde cikarilir`() {
        val r = root()
        val name = "kali-arm64/usr/lib/systemd/system/systemd-systemd\\x2dmute\\x2dconsole.slice"
        if (r.fileSystem.separator == "\\") {
            assertNull(SafeTar.sanitizePath(r, name))
            return
        }

        val content = "unit".toByteArray()
        SafeTar.extract(tarEntry(name, '0', content).inputStream(), r)
        val extracted = r.resolve(name)
        assertTrue(Files.isRegularFile(extracted))
        assertEquals(content.toList(), Files.readAllBytes(extracted).toList())
    }

    /** Minimal tar bayt-dizisi üretici (yalnızca test amaçlı). */
    private fun tarEntry(name: String, type: Char, content: ByteArray, link: String? = null, mode: Int = "644".toInt(8)): ByteArray {
        val header = ByteArray(512)
        name.toByteArray(Charsets.UTF_8).copyInto(header, 0, 0, minOf(100, name.length))
        mode.toString(8).padStart(7, '0').toByteArray().copyInto(header, 100)
        "0000000".toByteArray().copyInto(header, 108) // uid
        "0000000".toByteArray().copyInto(header, 116) // gid
        content.size.toString(8).padStart(11, '0').toByteArray().copyInto(header, 124)
        "00000000000".toByteArray().copyInto(header, 136) // mtime
        "        ".toByteArray().copyInto(header, 148) // checksum alanı (boşluk)
        header[156] = type.code.toByte()
        link?.toByteArray(Charsets.UTF_8)?.copyInto(header, 157, 0, minOf(100, link.length))
        "ustar\u000000".toByteArray(Charsets.ISO_8859_1).copyInto(header, 257)
        var sum = 0L
        for (b in header) sum += b.toLong() and 0xff
        sum.toString(8).padStart(6, '0').toByteArray().copyInto(header, 148)
        header[154] = 0
        header[155] = ' '.code.toByte()
        val out = ArrayList<ByteArray>(3)
        out.add(header)
        if (content.isNotEmpty()) {
            out.add(content)
            val pad = ((512 - (content.size % 512)) % 512)
            if (pad > 0) out.add(ByteArray(pad))
        }
        return out.reduce { a, b -> a + b }
    }

    @Test
    fun `sembolik-bag-uzerinden-dosya-yazma-reddedilir`() {
        val r = root()
        val outside = tmp.newFolder("outside-file").toPath()
        val tar = tarEntry("etc", '2', ByteArray(0), link = outside.toString()) +
            tarEntry("etc/pwned.txt", '0', "yazildi".toByteArray())
        val baos = java.io.ByteArrayOutputStream()
        java.util.zip.GZIPOutputStream(baos).use { it.write(tar) }
        try {
            SafeTar.extract(baos.toByteArray().inputStream(), r)
            fail("sembolik bağ üzerinden yazma reddedilmeliydi")
        } catch (_: TarPolicyException) {
            // beklenen
        }
        assertTrue(!Files.exists(outside.resolve("pwned.txt")))
    }

    @Test
    fun `sembolik-bag-altina-dizin-olusturma-reddedilir`() {
        val r = root()
        val outside = tmp.newFolder("outside-dir").toPath()
        val tar = tarEntry("link", '2', ByteArray(0), link = outside.toString()) +
            tarEntry("link/sub", '5', ByteArray(0), mode = "755".toInt(8))
        val baos = java.io.ByteArrayOutputStream()
        java.util.zip.GZIPOutputStream(baos).use { it.write(tar) }
        try {
            SafeTar.extract(baos.toByteArray().inputStream(), r)
            fail("sembolik bağ altında dizin oluşturma reddedilmeliydi")
        } catch (_: TarPolicyException) {
            // beklenen
        }
        assertTrue(!Files.exists(outside.resolve("sub")))
    }

    @Test
    fun `sembolik-bag olusturma hatasi sessizce yutulmaz`() {
        val r = root()
        val tar = tarEntry("bin", '0', "not-a-directory".toByteArray()) +
            tarEntry("bin/sh", '2', ByteArray(0), link = "dash")

        try {
            SafeTar.extract(tar.inputStream(), r)
            fail("sembolik bağ oluşturma hatası görünür olmalı")
        } catch (e: TarPolicyException) {
            assertTrue(e.message.orEmpty().contains("sembolik bağ oluşturulamadı"))
            assertTrue(e.message.orEmpty().contains("bin/sh"))
        }
    }

    @Test
    fun `dosya-dizin-sembolik-bag cikarimi`() {
        val r = root()
        val content = "#!/bin/sh\necho merhaba\n".toByteArray()
        val tar = tarEntry("bin", '5', ByteArray(0), mode = "755".toInt(8)) +
            tarEntry("bin/sh", '0', content, mode = "755".toInt(8)) +
            tarEntry("etc/mtab", '2', ByteArray(0), link = "/proc/mounts")
        val baos = java.io.ByteArrayOutputStream()
        java.util.zip.GZIPOutputStream(baos).use { it.write(tar) }
        SafeTar.extract(baos.toByteArray().inputStream(), r)

        assertTrue(Files.isDirectory(r.resolve("bin")))
        assertTrue(Files.isRegularFile(r.resolve("bin/sh")))
        assertEquals(content.size.toLong(), Files.size(r.resolve("bin/sh")))
        val perms = Files.getPosixFilePermissions(r.resolve("bin/sh"))
        assertTrue(perms.contains(java.nio.file.attribute.PosixFilePermission.OWNER_EXECUTE))
        assertTrue(Files.isSymbolicLink(r.resolve("etc/mtab")))
        assertEquals("/proc/mounts", Files.readSymbolicLink(r.resolve("etc/mtab")).toString())
    }

    @Test
    fun `gezinti girdisi istisna firlatir`() {
        val r = root()
        val tar = tarEntry("../evil", '0', "kötü".toByteArray())
        val baos = java.io.ByteArrayOutputStream()
        java.util.zip.GZIPOutputStream(baos).use { it.write(tar) }
        try {
            SafeTar.extract(baos.toByteArray().inputStream(), r)
            fail("TarPolicyException beklenirdi")
        } catch (e: TarPolicyException) {
            assertNotNull(e.message)
        }
    }

    @Test
    fun `xz tar rootfs magic ile taninir ve acilir`() {
        val r = root()
        val content = "PRETTY_NAME=Kali GNU/Linux".toByteArray()
        val tar = tarEntry("./etc/os-release", '0', content)
        val compressed = ByteArrayOutputStream()
        XZOutputStream(compressed, LZMA2Options(1)).use { it.write(tar) }

        val xzBytes = compressed.toByteArray()
        assertEquals(0xFD.toByte(), xzBytes[0])
        SafeTar.extract(xzBytes.inputStream(), r)

        assertTrue(Files.isRegularFile(r.resolve("etc/os-release")))
        assertEquals(content.toList(), Files.readAllBytes(r.resolve("etc/os-release")).toList())
    }

    @Test
    fun `sikistirilmamis tar da kabul edilir`() {
        val r = root()
        val content = "rootfs".toByteArray()
        SafeTar.extract(tarEntry("etc/issue", '0', content).inputStream(), r)
        assertEquals(content.toList(), Files.readAllBytes(r.resolve("etc/issue")).toList())
    }

    @Test
    fun `html hata yaniti gzip diye denenmez ve acik hata verir`() {
        val r = root()
        try {
            SafeTar.extract("<html>404 not found</html>".byteInputStream(), r)
            fail("bozuk arşiv reddedilmeliydi")
        } catch (e: TarPolicyException) {
            assertTrue(e.message.orEmpty().contains("HTML/hata sayfası"))
        }
    }

    @Test
    fun `ustar prefix birlesir`() {
        val r = root()
        // prefix="deep/" name="dir/file" → deep/dir/file
        val header = tarEntry("dir/file", '0', "x".toByteArray())
        "deep/".toByteArray().copyInto(header, 345)
        // checksum prefix değişimiyle yeniden hesaplanmalı
        var sum = 0L
        for (i in 0 until 512) sum += (if (i in 148 until 156) ' '.code.toLong() else header[i].toLong() and 0xff)
        sum.toString(8).padStart(6, '0').toByteArray().copyInto(header, 148)
        header[154] = 0
        header[155] = ' '.code.toByte()
        val baos = java.io.ByteArrayOutputStream()
        java.util.zip.GZIPOutputStream(baos).use { it.write(header + ByteArray(1024 - header.size)) }
        SafeTar.extract(baos.toByteArray().inputStream(), r)
        assertTrue(Files.isRegularFile(r.resolve("deep/dir/file")))
    }
}
