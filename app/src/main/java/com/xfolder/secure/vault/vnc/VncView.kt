package com.xfolder.secure.vault.vnc

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Rect
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.View
import android.view.inputmethod.BaseInputConnection
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection

/**
 * Uzak masaüstü çizicisi + girdi yakalayıcı.
 *
 * - [showFrame]: çerçeve kopyası (ana iş parçacığında) → `Bitmap` → oranı
 *   koruyarak ortalanmış çizim.
 * - Dokunma: parmak = sol tuş (mask=1); sürükleme hareketi tuş basılıyken
 *   hareket olarak iletilir; bırakma mask=0 gönderir.
 * - Klavye: donanım tuşları [AndroidKeysym] ile; yazılım klavyesi metni
 *   karakter başına basma/bırakma olarak gönderilir.
 *
 * Koordinatlar uzak çerçeve (sunucu) piksellerine dönüştürülür.
 */
class VncView(context: Context) : View(context) {

    /** Fare olayı: (buton maskesi, uzak x, uzak y). */
    var onPointer: ((Int, Int, Int) -> Unit)? = null

    /** Tuş olayı: (aşağı mı, X11 keysym). */
    var onKey: ((Boolean, Int) -> Unit)? = null

    private var bitmap: Bitmap? = null
    private val paint = Paint(Paint.FILTER_BITMAP_FLAG)
    private val srcRect = Rect()
    private val dstRect = Rect()
    private var buttonMask = 0

    init {
        isFocusable = true
        isFocusableInTouchMode = true
    }

    /** Yeni çerçeve (boyut değiştiyse tampon yeniden oluşturulur). */
    fun showFrame(fb: Framebuffer) {
        val current = bitmap
        if (current == null || current.width != fb.width || current.height != fb.height) {
            current?.recycle()
            bitmap = Bitmap.createBitmap(fb.width, fb.height, Bitmap.Config.ARGB_8888)
        }
        bitmap?.setPixels(fb.pixels, 0, fb.width, 0, 0, fb.width, fb.height)
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val bmp = bitmap ?: return
        if (width <= 0 || height <= 0) return
        val scale = minOf(width.toFloat() / bmp.width, height.toFloat() / bmp.height)
        val dw = (bmp.width * scale).toInt().coerceAtLeast(1)
        val dh = (bmp.height * scale).toInt().coerceAtLeast(1)
        val left = (width - dw) / 2
        val top = (height - dh) / 2
        dstRect.set(left, top, left + dw, top + dh)
        srcRect.set(0, 0, bmp.width, bmp.height)
        canvas.drawBitmap(bmp, srcRect, dstRect, paint)
    }

    /** Görünüm koordinatını uzak çerçeve koordinatına çevirir (çerçeve dışı → kırpılır). */
    private fun toRemote(x: Float, y: Float): Pair<Int, Int>? {
        val bmp = bitmap ?: return null
        if (dstRect.width() <= 0 || dstRect.height() <= 0) return null
        val rx = ((x - dstRect.left) * bmp.width / dstRect.width()).toInt()
            .coerceIn(0, bmp.width - 1)
        val ry = ((y - dstRect.top) * bmp.height / dstRect.height()).toInt()
            .coerceIn(0, bmp.height - 1)
        return rx to ry
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        val p = toRemote(event.x, event.y) ?: return false
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                requestFocus()
                buttonMask = 1
                onPointer?.invoke(buttonMask, p.first, p.second)
            }
            MotionEvent.ACTION_MOVE -> onPointer?.invoke(buttonMask, p.first, p.second)
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                buttonMask = 0
                onPointer?.invoke(0, p.first, p.second)
            }
            else -> return false
        }
        return true
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean = sendKey(true, keyCode, event)

    override fun onKeyUp(keyCode: Int, event: KeyEvent): Boolean = sendKey(false, keyCode, event)

    private fun sendKey(down: Boolean, keyCode: Int, event: KeyEvent): Boolean {
        val sym = AndroidKeysym.map(keyCode, event.unicodeChar) ?: return false
        onKey?.invoke(down, sym)
        return true
    }

    override fun onCheckIsTextEditor(): Boolean = true

    /** Yazılım klavyesi (IME): metin basma/bırakma; geri silme keysym olarak. */
    override fun onCreateInputConnection(outAttrs: EditorInfo): InputConnection {
        outAttrs.inputType = EditorInfo.TYPE_NULL
        return object : BaseInputConnection(this, true) {
            override fun commitText(text: CharSequence?, newCursorPosition: Int): Boolean {
                text?.forEach { ch ->
                    val sym = AndroidKeysym.unicodeKeysym(ch.code) ?: return@forEach
                    onKey?.invoke(true, sym)
                    onKey?.invoke(false, sym)
                }
                return true
            }

            override fun deleteSurroundingText(beforeLength: Int, afterLength: Int): Boolean {
                repeat(beforeLength) {
                    onKey?.invoke(true, AndroidKeysym.XK_BACKSPACE)
                    onKey?.invoke(false, AndroidKeysym.XK_BACKSPACE)
                }
                return true
            }
        }
    }
}
