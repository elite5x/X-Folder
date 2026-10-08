package com.xfolder.secure.vault.vnc

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * RFB istemcisi — sahte (bayt düzeyinde) sunucuya karşı protokol doğrulaması.
 * Sunucu betiği ağ sırasıdır; istemcinin yazdığı baytlar da denetlenir.
 */
class RfbClientTest {

    private class Recorder : RfbClient.Listener {
        val sizes = ArrayList<String>()
        var updates = 0
        var bells = 0
        val cutTexts = ArrayList<String>()

        override fun onResize(fb: Framebuffer) {
            sizes += "${fb.width}x${fb.height}"
        }

        override fun onUpdate(fb: Framebuffer, rects: Int) {
            updates++
        }

        override fun onBell() {
            bells++
        }

        override fun onCutText(text: String) {
            cutTexts += text
        }
    }

    private fun script(block: DataOutputStream.() -> Unit): ByteArray {
        val bos = ByteArrayOutputStream()
        DataOutputStream(bos).use { it.block() }
        return bos.toByteArray()
    }

    private fun pfBytes(pf: PixelFormat): ByteArray = ByteArray(16).also { pf.writeTo(it, 0) }

    /** Sunucunun ServerInit'ine kadar olan el sıkışma (None güvenliği, geometri, ad). */
    private fun DataOutputStream.handshake(w: Int, h: Int, name: String = "test") {
        write("RFB 003.008\n".toByteArray(Charsets.US_ASCII))
        writeByte(1)            // güvenlik türü sayısı
        writeByte(1)            // None
        writeInt(0)             // SecurityResult: tamam
        writeShort(w)
        writeShort(h)
        write(pfBytes(PixelFormat.ARGB_32))
        writeInt(name.length)
        write(name.toByteArray(Charsets.ISO_8859_1))
    }

    private fun DataOutputStream.rawPixelsLE(vararg argb: Int) {
        for (p in argb) {
            writeByte(p and 0xff)
            writeByte((p ushr 8) and 0xff)
            writeByte((p ushr 16) and 0xff)
            writeByte(0)
        }
    }

    @Test
    fun elSikismaVeGuncellemeTamDogru() {
        val server = script {
            handshake(4, 3, "test")
            // Güncelleme 1: raw (2x1 kırmızı+yeşil) + copyrect (satır 0 → satır 1).
            writeByte(0)
            writeByte(0)
            writeShort(2)
            writeShort(0); writeShort(0); writeShort(2); writeShort(1); writeInt(0)
            rawPixelsLE(0xFFFF0000.toInt(), 0xFF00FF00.toInt())
            writeShort(0); writeShort(1); writeShort(2); writeShort(1); writeInt(1)
            writeShort(0); writeShort(0)
            // Güncelleme 2: yeni boyut 2x2 (DesktopSize) + tam raw mavi.
            writeByte(0)
            writeByte(0)
            writeShort(2)
            writeShort(0); writeShort(0); writeShort(2); writeShort(2); writeInt(-223)
            writeShort(0); writeShort(0); writeShort(2); writeShort(2); writeInt(0)
            rawPixelsLE(0xFF0000FF.toInt(), 0xFF0000FF.toInt(), 0xFF0000FF.toInt(), 0xFF0000FF.toInt())
            // Bell + pano metni.
            writeByte(2)
            writeByte(3); writeByte(0); writeByte(0); writeByte(0)
            writeInt(2)
            write("hi".toByteArray(Charsets.ISO_8859_1))
        }
        val out = ByteArrayOutputStream()
        val rec = Recorder()
        val client = RfbClient(ByteArrayInputStream(server), out, rec)
        client.handshake()

        assertEquals("test", client.serverName)
        assertEquals(4, client.width)
        assertEquals(3, client.height)
        assertEquals(listOf("4x3"), rec.sizes)

        assertTrue(client.pumpOne())
        val fb = client.framebuffer!!
        assertEquals(0xFFFF0000.toInt(), fb.pixels[0])
        assertEquals(0xFF00FF00.toInt(), fb.pixels[1])
        assertEquals(0xFFFF0000.toInt(), fb.pixels[4])  // copyrect satır 1
        assertEquals(0xFF00FF00.toInt(), fb.pixels[5])
        assertEquals(1, rec.updates)

        assertTrue(client.pumpOne())
        assertEquals("2x2", rec.sizes.last())
        assertEquals(2, client.width)
        assertEquals(2, client.height)
        assertTrue(client.framebuffer!!.pixels.all { it == 0xFF0000FF.toInt() })

        // Bell ve pano metni ayrı sunucu mesajlarıdır (her pumpOne bir mesaj işler).
        assertTrue(client.pumpOne())
        assertEquals(1, rec.bells)
        assertTrue(client.pumpOne())
        assertEquals(listOf("hi"), rec.cutTexts)

        assertFalse("EOF → false", client.pumpOne())
    }

    @Test
    fun istemciBaytlariDogruSirada() {
        val server = script {
            handshake(4, 3)
            writeByte(0); writeByte(0); writeShort(0)   // boş güncelleme
        }
        val out = ByteArrayOutputStream()
        val client = RfbClient(ByteArrayInputStream(server), out, Recorder())
        client.handshake()
        client.pumpOne()
        val bytes = out.toByteArray()

        // Sürüm yanıtı + güvenlik seçimi + paylaşılan oturum.
        assertArrayEquals("RFB 003.008\n".toByteArray(Charsets.US_ASCII), bytes.copyOfRange(0, 12))
        assertEquals(1, bytes[12].toInt())
        assertEquals(1, bytes[13].toInt())
        // SetPixelFormat (20 bayt): tür 0, pad, ARGB_32 biçimi.
        assertEquals(0, bytes[14].toInt())
        assertArrayEquals(pfBytes(PixelFormat.ARGB_32), bytes.copyOfRange(18, 34))
        // SetEncodings (4 + 3*4): tür 2, sayı 3, raw, copyrect, desktop-size (-223).
        assertEquals(2, bytes[34].toInt())
        assertEquals(3, ((bytes[36].toInt() and 0xff) shl 8) or (bytes[37].toInt() and 0xff))
        assertEquals(0, bytes[41].toInt())
        assertEquals(1, bytes[45].toInt())
        assertEquals(-223, java.nio.ByteBuffer.wrap(bytes, 46, 4).int)
        // FramebufferUpdateRequest (tam): tür 3, incremental=0, w=4, h=3.
        assertEquals(3, bytes[50].toInt())
        assertEquals(0, bytes[51].toInt())
        assertEquals(4, bytes[57].toInt())   // w = 4 (2 bayt, big-endian)
        assertEquals(3, bytes[59].toInt())   // h = 3
        // Güncellemeden sonra artımlı istek (incremental=1) eklenir.
        assertEquals(3, bytes[60].toInt())
        assertEquals(1, bytes[61].toInt())
        assertEquals(70, bytes.size)
    }

    @Test
    fun girdiMesajlariDogruKodlanir() {
        val server = script { handshake(4, 3) }
        val out = ByteArrayOutputStream()
        val client = RfbClient(ByteArrayInputStream(server), out, Recorder())
        client.handshake()
        val before = out.size()

        client.pointer(1, 100, 100)  // sınırlara kırpılır → (3,2)
        client.key(true, 0x61)
        client.key(false, 0x0100_20ac)
        val bytes = out.toByteArray().copyOfRange(before, out.size())

        assertArrayEquals(byteArrayOf(5, 1, 0, 3, 0, 2), bytes.copyOfRange(0, 6))
        assertArrayEquals(byteArrayOf(4, 1, 0, 0, 0, 0, 0, 0x61), bytes.copyOfRange(6, 14))
        assertArrayEquals(byteArrayOf(4, 0, 0, 0, 0x01, 0x00, 0x20, 0xac.toByte()), bytes.copyOfRange(14, 22))
    }

    @Test
    fun sunucuNoneDisindaGuvenlikIsterseReddedilir() {
        val server = script {
            write("RFB 003.008\n".toByteArray(Charsets.US_ASCII))
            writeByte(1)
            writeByte(2)   // yalnız VncAuth
        }
        val client = RfbClient(ByteArrayInputStream(server), ByteArrayOutputStream(), Recorder())
        val e = assertThrows(RfbException::class.java) { client.handshake() }
        assertTrue(e.message!!.contains("None"))
    }

    @Test
    fun desteklenmeyenSurumReddedilir() {
        val server = script { write("RFB 003.003\n".toByteArray(Charsets.US_ASCII)) }
        val client = RfbClient(ByteArrayInputStream(server), ByteArrayOutputStream(), Recorder())
        assertThrows(RfbException::class.java) { client.handshake() }
    }

    @Test
    fun sunucuGuvenlikHatasiNedeniniIletir() {
        val server = script {
            write("RFB 003.008\n".toByteArray(Charsets.US_ASCII))
            writeByte(1)
            writeByte(1)
            writeInt(1)
            val reason = "erişim yok".toByteArray(Charsets.UTF_8)
            writeInt(reason.size)
            write(reason)
        }
        val client = RfbClient(ByteArrayInputStream(server), ByteArrayOutputStream(), Recorder())
        val e = assertThrows(RfbException::class.java) { client.handshake() }
        assertTrue(e.message!!.contains("erişim yok"))
    }

    @Test
    fun sinirsizMasaustuBoyutuReddedilir() {
        val server = script { handshake(5000, 10) }
        val client = RfbClient(ByteArrayInputStream(server), ByteArrayOutputStream(), Recorder())
        assertThrows(RfbException::class.java) { client.handshake() }
    }

    @Test
    fun cerceveDisindaDikdortgenReddedilir() {
        val server = script {
            handshake(4, 3)
            writeByte(0); writeByte(0); writeShort(1)
            writeShort(3); writeShort(0); writeShort(2); writeShort(1); writeInt(0)  // x+w = 5 > 4
            rawPixelsLE(0, 0)
        }
        val client = RfbClient(ByteArrayInputStream(server), ByteArrayOutputStream(), Recorder())
        client.handshake()
        assertThrows(RfbException::class.java) { client.pumpOne() }
    }

    @Test
    fun desteklenmeyenKodlamaReddedilir() {
        val server = script {
            handshake(4, 3)
            writeByte(0); writeByte(0); writeShort(1)
            writeShort(0); writeShort(0); writeShort(1); writeShort(1); writeInt(16)   // ZRLE
        }
        val client = RfbClient(ByteArrayInputStream(server), ByteArrayOutputStream(), Recorder())
        client.handshake()
        assertThrows(RfbException::class.java) { client.pumpOne() }
    }

    @Test
    fun bilinmeyenSunucuMesajiReddedilir() {
        val server = script {
            handshake(4, 3)
            writeByte(200)
        }
        val client = RfbClient(ByteArrayInputStream(server), ByteArrayOutputStream(), Recorder())
        client.handshake()
        assertThrows(RfbException::class.java) { client.pumpOne() }
    }

    @Test
    fun asiriPikselFormatiReddedilir() {
        // trueColour=0 (palet) desteklenmez.
        val bad = ByteArray(16)
        PixelFormat.ARGB_32.writeTo(bad, 0)
        bad[3] = 0
        assertThrows(IllegalArgumentException::class.java) { PixelFormat.read(bad, 0) }
    }

    @Test
    fun rgb565PikselOkuma() {
        val pf = PixelFormat(16, 16, false, true, 31, 63, 31, 11, 5, 0)
        val buf = byteArrayOf(0x00, 0xF8.toByte(), 0xE0.toByte(), 0x07, 0x1F, 0x00)
        assertEquals(0xFFFF0000.toInt(), pf.readPixel(buf, 0))
        assertEquals(0xFF00FF00.toInt(), pf.readPixel(buf, 2))
        assertEquals(0xFF0000FF.toInt(), pf.readPixel(buf, 4))
    }

    @Test
    fun cerceveKopyalamaOrtusenBolgeyiDogruKopyalar() {
        val yatay = Framebuffer.create(4, 1)
        yatay.pixels.indices.forEach { yatay.pixels[it] = it + 1 }
        yatay.copyRect(0, 0, 1, 0, 3, 1)  // [1,2,3,4] → [1,1,2,3]
        assertEquals(listOf(1, 1, 2, 3), yatay.pixels.toList())

        val dikey = Framebuffer.create(1, 3)
        dikey.pixels[0] = 10; dikey.pixels[1] = 20; dikey.pixels[2] = 30
        dikey.copyRect(0, 0, 0, 1, 1, 2)  // [10,20,30] → [10,10,20]
        assertEquals(listOf(10, 10, 20), dikey.pixels.toList())
    }

    @Test
    fun cerceveBoyutSinirlari() {
        assertThrows(IllegalArgumentException::class.java) { Framebuffer.create(0, 10) }
        assertThrows(IllegalArgumentException::class.java) { Framebuffer.create(4097, 1) }
        assertThrows(IllegalArgumentException::class.java) { Framebuffer.create(4096, 4096) }
        assertEquals(4 * 3, Framebuffer.create(4, 3).pixels.size)
    }

    @Test
    fun setPixelFormatMesajiBicimi() {
        // Sunucu biçimi değil, istemci biçimi (ARGB_32) kullanılır: SetPixelFormat bayt düzeni.
        val msg = RfbClient.setPixelFormatMessage(PixelFormat.ARGB_32)
        assertEquals(20, msg.size)
        assertEquals(0, msg[0].toInt())
        assertEquals(32, msg[4].toInt())
        assertEquals(24, msg[5].toInt())
    }
}
