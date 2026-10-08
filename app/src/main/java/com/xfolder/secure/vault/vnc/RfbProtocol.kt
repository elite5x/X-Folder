package com.xfolder.secure.vault.vnc

/**
 * RFB (VNC) protokol sabitleri — X-Vault'un KENDİ istemci gerçeklemesi.
 *
 * Kaynak: RFB topluluk belgesi (github.com/rfbproto/rfbproto, rfbproto.rst),
 * RFB 3.7/3.8. Bu dosyada GPL kodu YOKTUR; istemci Apache-2.0 olarak yazılmıştır.
 * Sunucu tarafı (TigerVNC Xvnc, GPL-2.0) ayrı bir guest sürecidir ve APK'ya
 * bağlanmaz (bkz. docs/VNC_LICENSING.md).
 *
 * Tüm çok-baytlı tamsayılar ağ sırasıdır (big-endian), piksel biçiminden bağımsız.
 */
object Rfb {
    const val VERSION_37: String = "RFB 003.007\n"
    const val VERSION_38: String = "RFB 003.008\n"

    /** Güvenlik türleri. Yalnız None desteklenir (yerel soket + app-özel dizin). */
    const val SEC_NONE: Int = 1
    const val SEC_VNC_AUTH: Int = 2

    // İstemci → sunucu.
    const val MSG_SET_PIXEL_FORMAT: Int = 0
    const val MSG_SET_ENCODINGS: Int = 2
    const val MSG_FB_UPDATE_REQUEST: Int = 3
    const val MSG_KEY_EVENT: Int = 4
    const val MSG_POINTER_EVENT: Int = 5
    const val MSG_CLIENT_CUT_TEXT: Int = 6

    // Sunucu → istemci.
    const val MSG_SRV_FB_UPDATE: Int = 0
    const val MSG_SRV_COLOUR_MAP: Int = 1
    const val MSG_SRV_BELL: Int = 2
    const val MSG_SRV_CUT_TEXT: Int = 3

    // Kodlamalar (istemcinin desteklediği tek küme).
    const val ENC_RAW: Int = 0
    const val ENC_COPYRECT: Int = 1
    const val ENC_DESKTOP_SIZE: Int = -223

    /** Savunma sınırları (bellek tükenmesini ve aşırı çerçeveyi reddeder). */
    const val MAX_DIM: Int = 4096
    const val MAX_PIXELS: Long = 8_388_608L  // ~32 MB ARGB
    const val MAX_NAME_BYTES: Long = 1024L
    const val MAX_REASON_BYTES: Long = 4096L
    const val MAX_CUT_TEXT_BYTES: Long = 65_536L
    const val MAX_RECTS: Int = 4096
    const val MAX_COLOUR_ENTRIES: Int = 256
}

/**
 * RFB piksel biçimi (16 bayt). İstemci her zaman [ARGB_32] ister; sunucunun
 * kendi biçimi yalnızca doğrulanır. Gerçek renk (true-colour) desteklenir.
 */
data class PixelFormat(
    val bitsPerPixel: Int,
    val depth: Int,
    val bigEndian: Boolean,
    val trueColour: Boolean,
    val redMax: Int,
    val greenMax: Int,
    val blueMax: Int,
    val redShift: Int,
    val greenShift: Int,
    val blueShift: Int,
) {
    init {
        require(bitsPerPixel == 8 || bitsPerPixel == 16 || bitsPerPixel == 32) {
            "desteklenmeyen bpp: $bitsPerPixel"
        }
        require(depth in 1..bitsPerPixel) { "geçersiz depth: $depth" }
        require(trueColour) { "yalnız gerçek renk (true-colour) desteklenir" }
        val bits = bitsPerPixel
        for ((max, shift) in listOf(redMax to redShift, greenMax to greenShift, blueMax to blueShift)) {
            require(max > 0 && (max and (max + 1)) == 0) { "maksimum değer 2^k-1 olmalı: $max" }
            require(shift in 0 until bits) { "kaydırma aralık dışı: $shift" }
            require(shift + Integer.bitCount(max) <= bits) { "kanal piksel dışına taşıyor" }
        }
    }

    val bytesPerPixel: Int get() = bitsPerPixel / 8

    /** 16 baytlık RFB biçimini [out] içine yazar. */
    fun writeTo(out: ByteArray, off: Int) {
        out[off] = bitsPerPixel.toByte()
        out[off + 1] = depth.toByte()
        out[off + 2] = (if (bigEndian) 1 else 0).toByte()
        out[off + 3] = (if (trueColour) 1 else 0).toByte()
        putU16(out, off + 4, redMax)
        putU16(out, off + 6, greenMax)
        putU16(out, off + 8, blueMax)
        out[off + 10] = redShift.toByte()
        out[off + 11] = greenShift.toByte()
        out[off + 12] = blueShift.toByte()
        out[off + 13] = 0
        out[off + 14] = 0
        out[off + 15] = 0
    }

    /** Ham pikseli (bpp bayt) ARGB int'e çevirir. */
    fun readPixel(buf: ByteArray, off: Int): Int {
        val n = bytesPerPixel
        var v = 0L
        if (bigEndian) {
            for (i in 0 until n) v = (v shl 8) or (buf[off + i].toLong() and 0xffL)
        } else {
            for (i in n - 1 downTo 0) v = (v shl 8) or (buf[off + i].toLong() and 0xffL)
        }
        val r = scale((v ushr redShift).toInt() and redMax, redMax)
        val g = scale((v ushr greenShift).toInt() and greenMax, greenMax)
        val b = scale((v ushr blueShift).toInt() and blueMax, blueMax)
        return (0xFF shl 24) or (r shl 16) or (g shl 8) or b
    }

    companion object {
        /** İstemcinin istediği biçim: 32 bpp, little-endian, BGRX bellekte (0xAARRGGBB değeri). */
        val ARGB_32: PixelFormat = PixelFormat(
            bitsPerPixel = 32,
            depth = 24,
            bigEndian = false,
            trueColour = true,
            redMax = 255,
            greenMax = 255,
            blueMax = 255,
            redShift = 16,
            greenShift = 8,
            blueShift = 0,
        )

        /** 16 baytlık RFB biçimini okur ve doğrular. */
        fun read(buf: ByteArray, off: Int): PixelFormat = PixelFormat(
            bitsPerPixel = buf[off].toInt() and 0xff,
            depth = buf[off + 1].toInt() and 0xff,
            bigEndian = buf[off + 2].toInt() != 0,
            trueColour = buf[off + 3].toInt() != 0,
            redMax = getU16(buf, off + 4),
            greenMax = getU16(buf, off + 6),
            blueMax = getU16(buf, off + 8),
            redShift = buf[off + 10].toInt() and 0xff,
            greenShift = buf[off + 11].toInt() and 0xff,
            blueShift = buf[off + 12].toInt() and 0xff,
        )

        private fun scale(c: Int, max: Int): Int =
            if (max == 255) c else ((c * 255L + max / 2) / max).toInt()

        private fun putU16(out: ByteArray, off: Int, v: Int) {
            out[off] = (v ushr 8).toByte()
            out[off + 1] = v.toByte()
        }

        private fun getU16(buf: ByteArray, off: Int): Int =
            ((buf[off].toInt() and 0xff) shl 8) or (buf[off + 1].toInt() and 0xff)
    }
}
