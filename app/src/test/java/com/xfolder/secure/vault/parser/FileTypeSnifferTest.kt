package com.xfolder.secure.vault.parser

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** [FileTypeSniffer] birim testleri (saf mantık; CI `-x test` derlemeyi doğrular). */
class FileTypeSnifferTest {

    private fun png(w: Int = 3, h: Int = 2): ByteArray {
        val sig = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
        val len = byteArrayOf(0, 0, 0, 13)
        val ihdr = "IHDR".toByteArray(Charsets.US_ASCII)
        val dims = byteArrayOf(
            (w ushr 24).toByte(), (w ushr 16).toByte(), (w ushr 8).toByte(), w.toByte(),
            (h ushr 24).toByte(), (h ushr 16).toByte(), (h ushr 8).toByte(), h.toByte(),
        )
        return sig + len + ihdr + dims + ByteArray(17)
    }

    private fun jpeg(w: Int = 3, h: Int = 2): ByteArray = byteArrayOf(
        0xFF.toByte(), 0xD8.toByte(), // SOI
        0xFF.toByte(), 0xC0.toByte(), 0x00, 0x0B, // SOF0, len=11
        0x08, // precision
        (h ushr 8).toByte(), h.toByte(),
        (w ushr 8).toByte(), w.toByte(),
        0x01, 0x01, 0x11, 0x00, // 1 bileşen
        0xFF.toByte(), 0xD9.toByte(), // EOI
    )

    private fun gif(w: Int = 3, h: Int = 2): ByteArray = byteArrayOf(
        'G'.code.toByte(), 'I'.code.toByte(), 'F'.code.toByte(), '8'.code.toByte(),
        '9'.code.toByte(), 'a'.code.toByte(),
        w.toByte(), 0, h.toByte(), 0,
    )

    private fun bmp(w: Int = 3, h: Int = 2): ByteArray =
        byteArrayOf('B'.code.toByte(), 'M'.code.toByte()) + ByteArray(16) +
            byteArrayOf(w.toByte(), 0, 0, 0, h.toByte(), 0, 0, 0)

    private fun webp(w: Int = 3, h: Int = 2): ByteArray =
        "RIFF".toByteArray(Charsets.US_ASCII) + ByteArray(4) +
            "WEBP".toByteArray(Charsets.US_ASCII) +
            "VP8X".toByteArray(Charsets.US_ASCII) + ByteArray(4) + ByteArray(4) +
            byteArrayOf((w - 1).toByte(), 0, 0, (h - 1).toByte(), 0, 0)

    @Test
    fun `png tanınır ve boyut okunur`() {
        val r = FileTypeSniffer.sniff(png(3, 2))
        assertEquals(FileTypeSniffer.Kind.PNG, r.kind)
        assertEquals("image/png", r.mime)
        assertEquals(3, r.width)
        assertEquals(2, r.height)
    }

    @Test
    fun `jpeg SOF taraması boyut verir`() {
        val r = FileTypeSniffer.sniff(jpeg(4, 5))
        assertEquals(FileTypeSniffer.Kind.JPEG, r.kind)
        assertEquals(4, r.width)
        assertEquals(5, r.height)
    }

    @Test
    fun `gif bmp webp boyutlari`() {
        assertEquals(3, FileTypeSniffer.sniff(gif()).width)
        assertEquals(2, FileTypeSniffer.sniff(gif()).height)
        assertEquals(3, FileTypeSniffer.sniff(bmp()).width)
        assertEquals(2, FileTypeSniffer.sniff(bmp()).height)
        assertEquals(3, FileTypeSniffer.sniff(webp()).width)
        assertEquals(2, FileTypeSniffer.sniff(webp()).height)
        assertEquals(FileTypeSniffer.Kind.WEBP, FileTypeSniffer.sniff(webp()).kind)
    }

    @Test
    fun `pdf ve zip magic`() {
        assertEquals(
            FileTypeSniffer.Kind.PDF,
            FileTypeSniffer.sniff("%PDF-1.7 her şey".toByteArray()).kind,
        )
        assertEquals(
            FileTypeSniffer.Kind.ZIP,
            FileTypeSniffer.sniff(byteArrayOf(0x50, 0x4B, 0x03, 0x04, 1, 2)).kind,
        )
    }

    @Test
    fun `zip ve apk arşivinde güvenli ad listesi döner`() {
        val output = ByteArrayOutputStream()
        ZipOutputStream(output).use { zip ->
            zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zip.write(byteArrayOf(1, 2, 3, 4))
            zip.closeEntry()
            zip.putNextEntry(ZipEntry("classes.dex"))
            zip.write(byteArrayOf(5, 6, 7, 8))
            zip.closeEntry()
        }

        val result = FileTypeSniffer.sniff(output.toByteArray())
        assertEquals(FileTypeSniffer.Kind.ZIP, result.kind)
        assertEquals("application/zip", result.mime)
        assertTrue(ParserPolicy.isAllowed(result.mime))
        val sample = result.textSample.orEmpty()
        assertTrue(sample.contains("AndroidManifest.xml"))
        assertTrue(sample.contains("classes.dex"))
        assertTrue(sample.contains("çıkarılmadan"))
    }

    @Test
    fun `metin tanınır ve örnek döner`() {
        val r = FileTypeSniffer.sniff("merhaba dünya — X-Vault".toByteArray())
        assertEquals(FileTypeSniffer.Kind.TEXT, r.kind)
        assertNotNull(r.textSample)
        assertTrue(r.textSample!!.startsWith("merhaba"))
    }

    @Test
    fun `ikili çöp UNKNOWN döner`() {
        val garbage = ByteArray(64) { (it * 7 % 251).toByte() }
        garbage[0] = 0
        val r = FileTypeSniffer.sniff(garbage)
        assertEquals(FileTypeSniffer.Kind.UNKNOWN, r.kind)
        assertFalse(ParserPolicy.isAllowed(r.mime))
    }

    @Test
    fun `bozuk header çökmez`() {
        val cut = png().copyOf(12) // IHDR'den kesik
        val r = FileTypeSniffer.sniff(cut)
        assertEquals(FileTypeSniffer.Kind.PNG, r.kind)
        assertNull(r.width)
    }
}
