package com.xfolder.secure.vault.desktop

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.text.InputType
import android.util.AttributeSet
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.inputmethod.BaseInputConnection
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection

/**
 * X-Vault Masaüstü — X11 giriş lavabosu (giriş olayları hedefi).
 *
 * Varsayılan gerçekleme [NativeX11InputSink] NDK köprüsüne iletir
 * (sunucu yoksa çağrı `-ENOSYS` döner ve yoksayılır).
 */
interface X11InputSink {
    fun pointer(action: Int, x: Float, y: Float, pointerId: Int, buttons: Int)
    fun key(keyCode: Int, down: Boolean)
}

/** NDK köprüsüne ileten lavabo (arıza-yoksaymalı). */
object NativeX11InputSink : X11InputSink {
    override fun pointer(action: Int, x: Float, y: Float, pointerId: Int, buttons: Int) {
        runCatching {
            X11Native.nativePointer(action, x, y, pointerId, buttons)
        }
    }

    override fun key(keyCode: Int, down: Boolean) {
        runCatching {
            X11Native.nativeKey(keyCode, down)
        }
    }
}

/**
 * X-Vault Masaüstü — çizim hedefi soyutlaması.
 *
 * Gerçek X sunucusu derlenmediğinde [StubX11Renderer] durum
 * yer-tutucusu çizer; sunucu tarafı `Surface`'i doğrudan
 * sahiplendiğinde çiziciye gerek kalmaz.
 */
interface X11Renderer {
    fun attachSurface(surface: Surface)
    fun detachSurface()
    fun redraw()
}

/**
 * Yer-tutucu çizici: koyu zemin + ızgara + durum metni.
 * ([statusText] her [redraw]'da yeniden okunur.)
 */
class StubX11Renderer(
    private val statusText: () -> String = { "X11 sunucusu bağlı değil" },
) : X11Renderer {

    private var surface: Surface? = null
    private val lock = Any()

    private val bgPaint = Paint().apply { color = Color.rgb(0x1A, 0x1D, 0x24) }
    private val gridPaint = Paint().apply {
        color = Color.rgb(0x2E, 0x33, 0x40)
        strokeWidth = 1f
    }
    private val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.rgb(0x9A, 0xA3, 0xB2)
        textAlign = Paint.Align.CENTER
    }
    private val titlePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.rgb(0xE0, 0xE4, 0xEA)
        textAlign = Paint.Align.CENTER
    }

    override fun attachSurface(surface: Surface) {
        synchronized(lock) { this.surface = surface }
        redraw()
    }

    override fun detachSurface() {
        synchronized(lock) { this.surface = null }
    }

    override fun redraw() {
        val s = synchronized(lock) { surface } ?: return
        if (!s.isValid) return
        var canvas: Canvas? = null
        var locked = false
        try {
            canvas = s.lockCanvas(null)
            locked = true
            val w = canvas.width.toFloat()
            val h = canvas.height.toFloat()
            if (w <= 0f || h <= 0f) return
            canvas.drawRect(0f, 0f, w, h, bgPaint)
            // Izgara (64px adımlı).
            var x = 0f
            while (x <= w) {
                canvas.drawLine(x, 0f, x, h, gridPaint)
                x += 64f
            }
            var y = 0f
            while (y <= h) {
                canvas.drawLine(0f, y, w, y, gridPaint)
                y += 64f
            }
            // Başlık + durum (ekrana göre ölçekli).
            val unit = minOf(w, h)
            titlePaint.textSize = unit / 12f
            textPaint.textSize = unit / 22f
            val cx = w / 2f
            canvas.drawText("X-VAULT DESKTOP", cx, h / 2f - unit / 24f, titlePaint)
            for ((idx, line) in statusText().lines().take(4).withIndex()) {
                canvas.drawText(line, cx, h / 2f + unit / 24f + idx * unit / 18f, textPaint)
            }
        } catch (_: Exception) {
            // Kilitlenemeyen yüzey: sessiz çık (yeniden denenecek).
        } finally {
            if (locked && canvas != null) {
                try {
                    s.unlockCanvasAndPost(canvas)
                } catch (_: Exception) {
                    // Yoksay.
                }
            }
        }
    }
}

/**
 * X-Vault Masaüstü — X11 `SurfaceView` sarmalayıcısı.
 *
 * Çift-kipli çalışır:
 *  1. **Native kip** ([nativeBridgeEnabled] + köprü `attach` 0 dönerse):
 *     `Surface` NDK sunucusuna devredilir; dokunma/tuş olayları
 *     [inputSink] üzerinden köprüye akar.
 *  2. **Yer-tutucu kip** (köprü yok/başarısız): [X11Renderer] (varsayılan
 *     [StubX11Renderer]) durum ekranı çizer; giriş yine [inputSink]'e
 *     gider (sunucu gelince hazır).
 *
 * Compose tarafında `AndroidView(factory = { X11SurfaceView(it) })`
 * ile gömülür (bkz. `DesktopScreen`).
 */
class X11SurfaceView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0,
) : SurfaceView(context, attrs, defStyleAttr), SurfaceHolder.Callback {

    /** Giriş hedefi (varsayılan: NDK köprüsü). */
    var inputSink: X11InputSink? = NativeX11InputSink

    /** false ise native `attach` denenmez (doğrudan yer-tutucu). */
    var nativeBridgeEnabled: Boolean = true

    private var renderer: X11Renderer = StubX11Renderer()
    private var nativeAttached = false

    init {
        holder.addCallback(this)
        isFocusable = true
        isFocusableInTouchMode = true
    }

    /** Yer-tutucu çiziciyi değiştirir (yüzey sağsa hemen bağlanır). */
    fun setRenderer(r: X11Renderer) {
        renderer.detachSurface()
        renderer = r
        val s = holder.surface
        if (s != null && s.isValid && !nativeAttached) {
            renderer.attachSurface(s)
        }
    }

    override fun surfaceCreated(h: SurfaceHolder) {
        attachAll(h.surface)
    }

    override fun surfaceChanged(h: SurfaceHolder, format: Int, width: Int, height: Int) {
        if (!nativeAttached) renderer.redraw()
    }

    override fun surfaceDestroyed(h: SurfaceHolder) {
        detachAll()
    }

    private fun attachAll(surface: Surface) {
        nativeAttached = false
        if (nativeBridgeEnabled && X11Native.isBridgePresent) {
            val rc = runCatching {
                X11Native.nativeAttach(surface, width, height)
            }.getOrDefault(Int.MIN_VALUE)
            nativeAttached = rc == 0
        }
        if (!nativeAttached) {
            renderer.attachSurface(surface)
        }
    }

    private fun detachAll() {
        if (nativeAttached) {
            runCatching { X11Native.nativeDetach() }
            nativeAttached = false
        }
        renderer.detachSurface()
    }

    // ─────────────────────────────────────────────
    //  Giriş iletimi (dokunma + donanım tuşu + IME)
    // ─────────────────────────────────────────────

    override fun onTouchEvent(event: MotionEvent): Boolean {
        if (event.actionMasked == MotionEvent.ACTION_DOWN && !isFocused) {
            requestFocus()
        }
        val sink = inputSink ?: return false
        sink.pointer(
            event.actionMasked,
            event.x,
            event.y,
            event.getPointerId(event.actionIndex),
            event.buttonState,
        )
        return true
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
        inputSink?.key(keyCode, true)
        return true
    }

    override fun onKeyUp(keyCode: Int, event: KeyEvent): Boolean {
        inputSink?.key(keyCode, false)
        return true
    }

    override fun onCreateInputConnection(outAttrs: EditorInfo): InputConnection {
        outAttrs.inputType = InputType.TYPE_CLASS_TEXT
        outAttrs.imeOptions = EditorInfo.IME_FLAG_NO_FULLSCREEN
        return BaseInputConnection(this, true)
    }
}
