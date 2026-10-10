package com.xfolder.secure.vault.file

import com.xfolder.secure.vault.desktop.SandboxConfig
import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * X-Folder — gezgin-yolu/tür/ad testleri (saf JVM).
 *
 * Hapsetme (`..`/symlink kaçışı), tür-sezimi ve ad-temizliği kilitlenir.
 */
class FileBrowserTest {

    @get:Rule
    val folder = TemporaryFolder()

    @Test
    fun `konuk-yolu normallestirme`() {
        assertEquals("/tmp", normalizeGuestPath("/", "tmp"))
        assertEquals("/", normalizeGuestPath("/tmp", ".."))
        assertEquals("/etc", normalizeGuestPath("/", "../etc"))
        assertEquals("/a/c", normalizeGuestPath("/a/b", "../c"))
        assertEquals("/a/b/c", normalizeGuestPath("/", "a//b/./c"))
        assertEquals("/", normalizeGuestPath("/a", "../../.."))
        assertEquals("/x", normalizeGuestPath("/a/b", "/x"))
    }

    @Test
    fun `tur sezimi`() {
        assertEquals(VaultKind.DIRECTORY, kindOf("d", true))
        assertEquals(VaultKind.ENCRYPTED, kindOf("a.xvf1", false))
        assertEquals(VaultKind.DESKTOP_APP, kindOf("f.desktop", false))
        assertEquals(VaultKind.SCRIPT, kindOf("r.sh", false))
        assertEquals(VaultKind.SCRIPT, kindOf("x.py", false))
        assertEquals(VaultKind.TEXT, kindOf("t.txt", false))
        assertEquals(VaultKind.TEXT, kindOf("M.MD", false))
        assertEquals(VaultKind.IMAGE, kindOf("i.png", false))
        assertEquals(VaultKind.ARCHIVE, kindOf("bundle.zip", false))
        assertEquals(VaultKind.ARCHIVE, kindOf("application.apk", false))
        assertEquals(VaultKind.OTHER, kindOf("z.bin", false))
    }

    @Test
    fun `kasa adi zaman damgasindan geri alinir ve uzanti korunur`() {
        assertEquals(
            "XFolder-debug-APK (1).zip",
            vaultDisplayName("XFolder-debug-APK (1).zip-1791577723156.xvf1"),
        )
        assertEquals("readme.txt", vaultDisplayName("readme.txt.xvf1"))
    }

    @Test
    fun `dosya-adi temizligi`() {
        assertEquals("c", sanitizeFileName("a/b\\c"))
        assertEquals("etc", sanitizeFileName("../../../etc"))
        assertEquals("", sanitizeFileName(""))
        assertEquals("", sanitizeFileName("  "))
        assertEquals("ad_.txt", sanitizeFileName("ad!.txt"))
        assertEquals("ğiş.txt", sanitizeFileName("ğiş.txt"))
        assertEquals(64, sanitizeFileName("a".repeat(100)).length)
    }

    @Test
    fun `kabuk-alintisi ve calistirma-satiri`() {
        assertEquals("'ab'", shellQuote("ab"))
        assertEquals("'a'\\''b'", shellQuote("a'b"))
        assertEquals(
            "cd '/tmp' && sh 'r.sh'",
            buildRunCommand("/tmp", "r.sh"),
        )
        assertEquals(
            "cd '/x' && python3 'a.py'",
            buildRunCommand("/x", "a.py"),
        )
        assertEquals(
            "cd 'run' && ./'x'",
            buildRunCommand("run", "x"),
        )
    }

    @Test
    fun `xvf1 onizleme acik-boyutu okur`() {
        val blob = fakeXvf1(alias = "k", plainLen = 12_345L)
        assertEquals(12_345L, peekXvf1PlainLen(blob))
        assertNull(peekXvf1PlainLen("BOZUK".toByteArray()))
        assertNull(peekXvf1PlainLen(blob.copyOf(20)))
    }

    @Test
    fun `boyut bicimi`() {
        assertEquals("0 B", VaultFileRepository.formatSize(0))
        assertEquals("512 B", VaultFileRepository.formatSize(512))
        assertEquals("1 KB", VaultFileRepository.formatSize(1024))
        assertEquals("2 KB", VaultFileRepository.formatSize(1536))
        assertEquals("3 MB", VaultFileRepository.formatSize(3L * 1024 * 1024))
    }

    @Test
    fun `alt-dizin inisi hapsedilir`() {
        val rootfs = folder.newFolder("rootfs")
        File(rootfs, "sub").mkdir()
        val outside = folder.newFolder("outside")
        // Symlink kaçışı (dosya-sistemi izin vermezse atla).
        var linkOk = false
        try {
            Files.createSymbolicLink(
                File(rootfs, "kacis").toPath(),
                outside.toPath(),
            )
            linkOk = true
        } catch (_: Exception) {
            linkOk = false
        }
        val config = SandboxConfig(
            distroName = "d",
            rootfsDir = rootfs,
            guestHomeDir = File(rootfs, "root"),
        )
        assertEquals(
            BrowserLocation.Sandbox("/sub"),
            childSandboxLocation(config, BrowserLocation.Sandbox("/"), "sub"),
        )
        assertNull(childSandboxLocation(config, BrowserLocation.Sandbox("/"), ".."))
        assertNull(childSandboxLocation(config, BrowserLocation.Sandbox("/"), "a/b"))
        assumeTrue("symlink kurulamadı — kaçış denetimi atlandı", linkOk)
        assertNull(childSandboxLocation(config, BrowserLocation.Sandbox("/"), "kacis"))
    }

    // ─────────────────────────────────────────────

    /** En küçük geçerli XVF1 iskeleti (önizleme-hesabı için yeterli). */
    private fun fakeXvf1(alias: String, plainLen: Long): ByteArray {
        val aliasBytes = alias.toByteArray(Charsets.UTF_8)
        val out = mutableListOf<Byte>()
        fun bytes(vararg b: Int) = out.addAll(b.map { it.toByte() })
        fun u16(v: Int) {
            bytes((v shr 8) and 0xFF, v and 0xFF)
        }
        fun u64(v: Long) {
            for (i in 7 downTo 0) bytes(((v shr (i * 8)) and 0xFF).toInt())
        }
        bytes('X'.code, 'V'.code, 'F'.code, '1'.code)
        u16(1) // sürüm
        u16(0) // flags
        u16(aliasBytes.size)
        out.addAll(aliasBytes.toList())
        u16(60) // wrapped
        repeat(60) { out.add(0) }
        repeat(12) { out.add(0) } // iv
        u64(plainLen)
        return out.toByteArray()
    }
}
