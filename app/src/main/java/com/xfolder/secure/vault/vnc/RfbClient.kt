package com.xfolder.secure.vault.vnc

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

/** Protokol ihlali veya desteklenmeyen özellik (bağlantı kapatılır). */
class RfbException(message: String) : IOException(message)

/**
 * RFB 3.7/3.8 istemcisi (saf JVM — Android bağımlılığı YOK, bu yüzden yerel
 * JUnit testleriyle sahte sunucuya karşı doğrulanır).
 *
 * Kapsam: None güvenlik türü, true-colour 32 bpp, kodlamalar Raw / CopyRect /
 * DesktopSize. Sunucunun önermediği ya da desteklemediği her şey protokol
 * hatası olarak REDDEDİLİR (fail-closed).
 *
 * İş parçacığı modeli: [pumpOne] tek okuyucu iş parçacığında çağrılır;
 * [pointer]/[key] başka bir iş parçacığından gelebilir (yazmalar kilitlidir).
 */
class RfbClient(
    input: InputStream,
    output: OutputStream,
    private val listener: Listener,
) {
    /** Olay dinleyicisi (çağrılar okuyucu iş parçacığındadır). */
    interface Listener {
        /** Çerçeve yeniden boyutlandı (yeni tampon). */
        fun onResize(fb: Framebuffer) {}

        /** Bir FramebufferUpdate tamamlandı ([rects] dikdörtgen işlendi). */
        fun onUpdate(fb: Framebuffer, rects: Int) {}

        fun onBell() {}

        /** Sunucudan gelen pano metni (Latin-1 olarak çözülmüş; otomatik uygulanmaz). */
        fun onCutText(text: String) {}
    }

    private val inp = DataInputStream(BufferedInputStream(input, 64 * 1024))
    private val out = BufferedOutputStream(output, 8 * 1024)
    private val writeLock = Any()

    @Volatile
    private var fb: Framebuffer? = null

    @Volatile
    var width: Int = 0
        private set

    @Volatile
    var height: Int = 0
        private set

    /** Sunucunun masaüstü adı (ServerInit). */
    var serverName: String = ""
        private set

    private var needFullUpdate = true

    /** Geçerli çerçeve (el sıkışmadan önce null). */
    val framebuffer: Framebuffer? get() = fb

    /**
     * RFB el sıkışması: sürüm, güvenlik (None), ClientInit, ServerInit,
     * ardından istemci biçimi + kodlamalar + ilk tam çerçeve isteği.
     */
    fun handshake(shared: Boolean = true) {
        val version = String(readFully(12), Charsets.US_ASCII)
        val match = VERSION_RE.matchEntire(version)
            ?: throw RfbException("geçersiz RFB sürüm dizgisi")
        val minor = match.groupValues[1].toInt()
        if (minor < 7) throw RfbException("desteklenmeyen RFB sürümü: 3.$minor (en az 3.7)")
        writeAscii(if (minor >= 8) Rfb.VERSION_38 else Rfb.VERSION_37)

        val count = inp.readUnsignedByte()
        if (count == 0) {
            throw RfbException("sunucu bağlantıyı reddetti: ${readReason()}")
        }
        val types = IntArray(count) { inp.readUnsignedByte() }
        if (Rfb.SEC_NONE !in types) {
            throw RfbException(
                "yalnız None güvenlik türü destekleniyor (sunucu: ${types.joinToString()})",
            )
        }
        send(byteArrayOf(Rfb.SEC_NONE.toByte()))
        val result = readU32()
        if (result != 0L) {
            val reason = if (minor >= 8) readReason() else "neden belirtilmedi"
            throw RfbException("güvenlik el sıkışı başarısız: $reason")
        }

        send(byteArrayOf(if (shared) 1 else 0))
        val w = inp.readUnsignedShort()
        val h = inp.readUnsignedShort()
        // Sunucu biçimi doğrulanır (geçersizse PixelFormat init hata verir).
        PixelFormat.read(readFully(16), 0)
        val nameLen = readU32()
        if (nameLen > Rfb.MAX_NAME_BYTES) throw RfbException("masaüstü adı çok uzun: $nameLen")
        serverName = String(readFully(nameLen.toInt()), Charsets.ISO_8859_1)

        val frame = try {
            Framebuffer.create(w, h)
        } catch (e: IllegalArgumentException) {
            throw RfbException(e.message ?: "geçersiz masaüstü boyutu")
        }
        width = w
        height = h
        fb = frame

        send(setPixelFormatMessage(PixelFormat.ARGB_32))
        send(setEncodingsMessage(intArrayOf(Rfb.ENC_RAW, Rfb.ENC_COPYRECT, Rfb.ENC_DESKTOP_SIZE)))
        listener.onResize(frame)
        needFullUpdate = false
        requestFull()
    }

    /**
     * Bir sunucu mesajı okur ve işler.
     * @return bağlantı kapandıysa false (temiz EOF), mesaj işlendiyse true.
     * @throws RfbException protokol ihlali; [IOException] ağ hatası.
     */
    fun pumpOne(): Boolean {
        val type = try {
            inp.read()
        } catch (_: EOFException) {
            -1
        }
        if (type < 0) return false
        when (type) {
            Rfb.MSG_SRV_FB_UPDATE -> handleUpdate()
            Rfb.MSG_SRV_COLOUR_MAP -> {
                skip(1)
                skip(2)
                val n = inp.readUnsignedShort()
                if (n > Rfb.MAX_COLOUR_ENTRIES) throw RfbException("çok fazla renk girdisi: $n")
                skip(n * 6)
            }
            Rfb.MSG_SRV_BELL -> listener.onBell()
            Rfb.MSG_SRV_CUT_TEXT -> {
                skip(3)
                val len = readU32()
                if (len > Rfb.MAX_CUT_TEXT_BYTES) throw RfbException("pano metni çok büyük: $len")
                listener.onCutText(String(readFully(len.toInt()), Charsets.ISO_8859_1))
            }
            else -> throw RfbException("bilinmeyen sunucu mesajı: $type")
        }
        return true
    }

    /** Tam çerçeve isteği (ilk ve boyut değişiminden sonra). */
    fun requestFull() {
        val f = fb ?: return
        send(fbUpdateRequestMessage(false, 0, 0, f.width, f.height))
    }

    /** Artımlı çerçeve isteği (sunucu yalnız değişenleri gönderir). */
    fun requestIncremental() {
        val f = fb ?: return
        send(fbUpdateRequestMessage(true, 0, 0, f.width, f.height))
    }

    /** Fare olayı (x,y çerçeve koordinatı; sınırlara kırpılır). */
    fun pointer(buttonMask: Int, x: Int, y: Int) {
        val f = fb ?: return
        val cx = x.coerceIn(0, f.width - 1)
        val cy = y.coerceIn(0, f.height - 1)
        val m = ByteArray(6)
        m[0] = Rfb.MSG_POINTER_EVENT.toByte()
        m[1] = (buttonMask and 0xff).toByte()
        putU16(m, 2, cx)
        putU16(m, 4, cy)
        send(m)
    }

    /** Tuş olayı (X11 keysym; bkz. [AndroidKeysym]). */
    fun key(down: Boolean, keysym: Int) {
        if (fb == null) return
        val m = ByteArray(8)
        m[0] = Rfb.MSG_KEY_EVENT.toByte()
        m[1] = if (down) 1 else 0
        m[4] = (keysym ushr 24).toByte()
        m[5] = (keysym ushr 16).toByte()
        m[6] = (keysym ushr 8).toByte()
        m[7] = keysym.toByte()
        send(m)
    }

    // ── Sunucu mesajı işleyicileri ───────────────────────────────

    private fun handleUpdate() {
        skip(1)
        val n = inp.readUnsignedShort()
        if (n > Rfb.MAX_RECTS) throw RfbException("çok fazla dikdörtgen: $n")
        var current = fb ?: throw RfbException("çerçeve henüz yok")
        for (i in 0 until n) {
            val x = inp.readUnsignedShort()
            val y = inp.readUnsignedShort()
            val w = inp.readUnsignedShort()
            val h = inp.readUnsignedShort()
            val enc = inp.readInt()
            when (enc) {
                Rfb.ENC_RAW -> {
                    requireRect(current, x, y, w, h)
                    readRaw(current, x, y, w, h)
                }
                Rfb.ENC_COPYRECT -> {
                    val sx = inp.readUnsignedShort()
                    val sy = inp.readUnsignedShort()
                    requireRect(current, x, y, w, h)
                    requireRect(current, sx, sy, w, h)
                    current.copyRect(sx, sy, x, y, w, h)
                }
                Rfb.ENC_DESKTOP_SIZE -> {
                    val next = try {
                        Framebuffer.create(w, h)
                    } catch (e: IllegalArgumentException) {
                        throw RfbException(e.message ?: "geçersiz masaüstü boyutu")
                    }
                    current = next
                    fb = next
                    width = w
                    height = h
                    needFullUpdate = true
                    listener.onResize(next)
                }
                else -> throw RfbException("desteklenmeyen kodlama: $enc")
            }
        }
        listener.onUpdate(current, n)
        if (needFullUpdate) {
            needFullUpdate = false
            requestFull()
        } else {
            requestIncremental()
        }
    }

    /** Ham piksel satırları: satır başına bir tampon, bellek ayırımı yok. */
    private fun readRaw(frame: Framebuffer, x: Int, y: Int, w: Int, h: Int) {
        if (w == 0 || h == 0) return
        val bpp = PixelFormat.ARGB_32.bytesPerPixel
        val row = ByteArray(w * bpp)
        for (r in 0 until h) {
            inp.readFully(row)
            val base = (y + r) * frame.width + x
            for (c in 0 until w) {
                frame.pixels[base + c] = PixelFormat.ARGB_32.readPixel(row, c * bpp)
            }
        }
    }

    private fun requireRect(frame: Framebuffer, x: Int, y: Int, w: Int, h: Int) {
        if (!frame.contains(x, y, w, h)) {
            throw RfbException("dikdörtgen çerçeve dışında: ${x},${y} ${w}x$h")
        }
    }

    // ── Yardımcılar (ağ sırası, tam okuma) ───────────────────────

    private fun readReason(): String {
        val len = readU32()
        if (len > Rfb.MAX_REASON_BYTES) throw RfbException("neden metni çok büyük")
        return String(readFully(len.toInt()), Charsets.UTF_8)
    }

    private fun readU32(): Long = inp.readInt().toLong() and 0xffffffffL

    private fun readFully(n: Int): ByteArray {
        require(n >= 0) { "negatif uzunluk" }
        val b = ByteArray(n)
        inp.readFully(b)
        return b
    }

    private fun skip(n: Int) {
        if (n <= 0) return
        var left = n
        val scratch = ByteArray(minOf(left, 4096))
        while (left > 0) {
            val chunk = minOf(left, scratch.size)
            inp.readFully(scratch, 0, chunk)
            left -= chunk
        }
    }

    private fun writeAscii(s: String) = send(s.toByteArray(Charsets.US_ASCII))

    private fun send(bytes: ByteArray) {
        synchronized(writeLock) {
            out.write(bytes)
            out.flush()
        }
    }

    companion object {
        private val VERSION_RE = Regex("""RFB 003\.(\d{3})\n""")

        /** SetPixelFormat (20 bayt). */
        internal fun setPixelFormatMessage(pf: PixelFormat): ByteArray {
            val m = ByteArray(20)
            m[0] = Rfb.MSG_SET_PIXEL_FORMAT.toByte()
            pf.writeTo(m, 4)
            return m
        }

        /** SetEncodings (4 + 4n bayt). */
        internal fun setEncodingsMessage(encodings: IntArray): ByteArray {
            val m = ByteArray(4 + 4 * encodings.size)
            m[0] = Rfb.MSG_SET_ENCODINGS.toByte()
            putU16(m, 2, encodings.size)
            for ((i, e) in encodings.withIndex()) {
                val o = 4 + 4 * i
                m[o] = (e ushr 24).toByte()
                m[o + 1] = (e ushr 16).toByte()
                m[o + 2] = (e ushr 8).toByte()
                m[o + 3] = e.toByte()
            }
            return m
        }

        /** FramebufferUpdateRequest (10 bayt). */
        internal fun fbUpdateRequestMessage(incremental: Boolean, x: Int, y: Int, w: Int, h: Int): ByteArray {
            val m = ByteArray(10)
            m[0] = Rfb.MSG_FB_UPDATE_REQUEST.toByte()
            m[1] = if (incremental) 1 else 0
            putU16(m, 2, x)
            putU16(m, 4, y)
            putU16(m, 6, w)
            putU16(m, 8, h)
            return m
        }

        private fun putU16(out: ByteArray, off: Int, v: Int) {
            out[off] = (v ushr 8).toByte()
            out[off + 1] = v.toByte()
        }
    }
}
