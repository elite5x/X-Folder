package com.xfolder.secure.vault.vnc

/**
 * ARGB çerçeve tamponu (sunucu masaüstünün yerel kopyası).
 *
 * Boyutlar [Rfb.MAX_DIM] ve [Rfb.MAX_PIXELS] ile sınırlıdır: sunucu bu
 * sınırları aşan bir masaüstü bildiremez (bellek tükenmesi koruması).
 */
class Framebuffer private constructor(val width: Int, val height: Int) {

    /** Satır-önce ARGB pikseller (`index = y * width + x`). */
    val pixels: IntArray = IntArray(width * height)

    /** Dikdörtgen tamamen çerçeve içinde mi? (negatif/taşma → false.) */
    fun contains(x: Int, y: Int, w: Int, h: Int): Boolean =
        x >= 0 && y >= 0 && w >= 0 && h >= 0 &&
            x.toLong() + w <= width && y.toLong() + h <= height

    /**
     * (sx,sy) bölgesini (dx,dy) konumuna kopyalar; kaynak ve hedef ÖRTÜŞEBİLİR.
     * Satır yönü örtüşmeye göre seçilir → geçici bellek ayrılmaz.
     */
    fun copyRect(sx: Int, sy: Int, dx: Int, dy: Int, w: Int, h: Int) {
        require(contains(sx, sy, w, h)) { "kaynak dikdörtgen çerçeve dışında" }
        require(contains(dx, dy, w, h)) { "hedef dikdörtgen çerçeve dışında" }
        if (w == 0 || h == 0) return
        // Aşağı kaydırma (dy > sy) veya aynı satırda sağa kaydırma → alttan üste.
        val bottomUp = dy > sy || (dy == sy && dx > sx)
        if (bottomUp) {
            for (r in h - 1 downTo 0) copyRow(sx, sy + r, dx, dy + r, w)
        } else {
            for (r in 0 until h) copyRow(sx, sy + r, dx, dy + r, w)
        }
    }

    private fun copyRow(sx: Int, sy: Int, dx: Int, dy: Int, w: Int) {
        // System.arraycopy aynı dizide örtüşen aralıkları doğru kopyalar.
        System.arraycopy(pixels, sy * width + sx, pixels, dy * width + dx, w)
    }

    companion object {
        /** Yeni boş (siyah, opak) çerçeve. Sınır ihlalinde [IllegalArgumentException]. */
        fun create(width: Int, height: Int): Framebuffer {
            require(width in 1..Rfb.MAX_DIM && height in 1..Rfb.MAX_DIM) {
                "geçersiz masaüstü boyutu: ${width}x$height"
            }
            require(width.toLong() * height <= Rfb.MAX_PIXELS) {
                "çözünürlük sınırı aşıldı: ${width}x$height"
            }
            return Framebuffer(width, height).also { it.pixels.fill(0xFF000000.toInt()) }
        }
    }
}
