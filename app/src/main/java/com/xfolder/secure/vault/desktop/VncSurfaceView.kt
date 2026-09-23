package com.xfolder.secure.vault.desktop

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Rect
import android.text.InputType
import android.util.AttributeSet
import android.util.Log
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.inputmethod.BaseInputConnection
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/**
 * X-Vault Masaüstü — VNC `SurfaceView` sarmalayıcısı.
 *
 * Proot içinde çalışan `Xvfb :1 + x11vnc -rfbport 5900` sunucusuna
 * `127.0.0.1:5900` üzerinden RFB 3.8 ile bağlanır, ham (raw) kareleri
 * çözer ve `Surface` üzerinde `Bitmap` olarak çizer.
 *
 * Çift-kipli çalışır:
 *  1. **VNC kip**: port açıksa RFB el sıkışması + `FramebufferUpdate` döngüsü,
 *     dokunma/tuş → `PointerEvent`/`KeyEvent` olarak iletilir.
 *  2. **Yer-tutucu kip**: bağlantı yoksa [StubVncRenderer] durum ekranı çizer.
 *
 * Compose tarafında `AndroidView(factory = { VncSurfaceView(it) })` ile
 * gömülür (bkz. `DesktopScreen`).
 */

// ──────────────────────────────────────────────────────────────────────────
//  Giriş lavabosu
// ──────────────────────────────────────────────────────────────────────────

interface VncInputSink {
    fun pointer(action: Int, x: Float, y: Float, pointerId: Int, buttons: Int)
    fun key(keyCode: Int, down: Boolean)
}

// ──────────────────────────────────────────────────────────────────────────
//  Çizim hedefi soyutlaması
// ──────────────────────────────────────────────────────────────────────────

interface VncRenderer {
    fun attachSurface(surface: Surface)
    fun detachSurface()
    fun redraw()
    fun updateFramebuffer(bitmap: Bitmap?)
}

/**
 * Yer-tutucu çizici: koyu zemin + ızgara + durum metni + VNC bilgisi.
 */
class StubVncRenderer(
    private val statusText: () -> String = { "VNC bağlı değil — localhost:5900" },
) : VncRenderer {

    private var surface: Surface? = null
    private var bitmap: Bitmap? = null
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

    override fun updateFramebuffer(bitmap: Bitmap?) {
        synchronized(lock) { this.bitmap = bitmap }
        if (bitmap != null) redraw()
    }

    override fun redraw() {
        val s = synchronized(lock) { surface } ?: return
        val bmp = synchronized(lock) { bitmap }
        if (!s.isValid) return
        var canvas: Canvas? = null
        var locked = false
        try {
            canvas = s.lockCanvas(null)
            locked = true
            val w = canvas.width.toFloat()
            val h = canvas.height.toFloat()
            if (w <= 0f || h <= 0f) return

            // VNC frame'i varsa onu çiz (ölçekli)
            if (bmp != null && !bmp.isRecycled) {
                canvas.drawColor(Color.BLACK)
                val src = Rect(0, 0, bmp.width, bmp.height)
                val dst = Rect(0, 0, canvas.width, canvas.height)
                canvas.drawBitmap(bmp, src, dst, null)
                return
            }

            // Yoksa yer-tutucu
            canvas.drawRect(0f, 0f, w, h, bgPaint)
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
            val unit = minOf(w, h)
            titlePaint.textSize = unit / 12f
            textPaint.textSize = unit / 22f
            val cx = w / 2f
            canvas.drawText("X-VAULT DESKTOP  •  VNC", cx, h / 2f - unit / 24f, titlePaint)
            for ((idx, line) in statusText().lines().take(4).withIndex()) {
                canvas.drawText(line, cx, h / 2f + unit / 24f + idx * unit / 18f, textPaint)
            }
            // Alt bilgi
            textPaint.textSize = unit / 28f
            canvas.drawText("127.0.0.1:5900  DISPLAY=:1  (Xvfb + x11vnc / TigerVNC)", cx, h - unit / 16f, textPaint)
        } catch (_: Exception) {
        } finally {
            if (locked && canvas != null) {
                try { s.unlockCanvasAndPost(canvas) } catch (_: Exception) { }
            }
        }
    }
}

// ──────────────────────────────────────────────────────────────────────────
//  Ham RFB istemcisi (minimal, raw-encoding)
// ──────────────────────────────────────────────────────────────────────────

private class VncRfbClient(
    private val host: String,
    private val port: Int,
    private val onFramebuffer: (Bitmap) -> Unit,
    private val onStatus: (String) -> Unit,
) {
    private var socket: Socket? = null
    private var input: DataInputStream? = null
    private var output: DataOutputStream? = null
    private var framebuffer: Bitmap? = null
    private var fbWidth: Int = 0
    private var fbHeight: Int = 0
    private var running = AtomicBoolean(false)

    fun connectAndLoop() {
        running.set(true)
        try {
            onStatus("VNC bağlanıyor $host:$port …")
            val s = Socket()
            s.tcpNoDelay = true
            s.connect(InetSocketAddress(host, port), 4000)
            socket = s
            input = DataInputStream(s.getInputStream())
            output = DataOutputStream(s.getOutputStream())
            Log.i("XVault:VNC", "VNC socket bağlandı $host:$port")
            doHandshake()
            loopUpdates()
        } catch (e: Exception) {
            Log.w("XVault:VNC", "VNC döngü hatası: ${e.message}")
            onStatus("VNC hata: ${e.message}")
        } finally {
            closeSilently()
            running.set(false)
        }
    }

    fun disconnect() {
        running.set(false)
        closeSilently()
    }

    fun sendPointer(mask: Int, x: Int, y: Int) {
        try {
            val out = output ?: return
            synchronized(out) {
                out.writeByte(5) // PointerEvent
                out.writeByte(mask)
                out.writeShort(x)
                out.writeShort(y)
                out.flush()
            }
        } catch (_: Exception) { }
    }

    fun sendKey(down: Boolean, keysym: Int) {
        try {
            val out = output ?: return
            synchronized(out) {
                out.writeByte(4) // KeyEvent
                out.writeByte(if (down) 1 else 0)
                out.writeShort(0) // padding
                out.writeInt(keysym)
                out.flush()
            }
        } catch (_: Exception) { }
    }

    fun requestUpdate(incremental: Boolean) {
        try {
            val out = output ?: return
            synchronized(out) {
                out.writeByte(3) // FramebufferUpdateRequest
                out.writeByte(if (incremental) 1 else 0)
                out.writeShort(0) // x
                out.writeShort(0) // y
                out.writeShort(fbWidth)
                out.writeShort(fbHeight)
                out.flush()
            }
        } catch (_: Exception) { }
    }

    private fun doHandshake() {
        val inp = input!!
        val out = output!!

        // 1) Server version (12 bytes)
        val serverVer = ByteArray(12)
        inp.readFully(serverVer)
        val verStr = String(serverVer, Charsets.US_ASCII)
        Log.i("XVault:VNC", "Server ver: $verStr")
        // Client version: RFB 003.008\n
        out.write("RFB 003.008\n".toByteArray(Charsets.US_ASCII))
        out.flush()

        // 2) Security (RFB 3.8): numTypes + types
        val numTypes = inp.readUnsignedByte()
        if (numTypes == 0) {
            // Hata — ardından reason string
            val len = inp.readInt()
            val msg = ByteArray(len)
            inp.readFully(msg)
            throw IllegalStateException("VNC security fail: ${String(msg)}")
        }
        val types = ByteArray(numTypes)
        inp.readFully(types)
        // None (1) tercih et
        val chosen: Int = if (types.contains(1.toByte())) 1 else types[0].toInt() and 0xFF
        if (chosen != 1) {
            Log.w("XVault:VNC", "Sunucu None dışı security istedi: $chosen — deneniyor")
        }
        out.writeByte(chosen)
        out.flush()

        if (chosen != 1) {
            // VncAuth (2) → şifreli; biz None bekliyoruz
            // Basitçe başarısız say
            throw IllegalStateException("VNC auth gerekli (type $chosen), şifre yok")
        }

        // SecurityResult (4 bytes)
        val secRes = inp.readInt()
        if (secRes != 0) {
            throw IllegalStateException("VNC SecurityResult $secRes")
        }

        // 3) ClientInit (1 byte shared)
        out.writeByte(1)
        out.flush()

        // 4) ServerInit
        fbWidth = inp.readUnsignedShort()
        fbHeight = inp.readUnsignedShort()
        // pixelFormat 16 bytes
        val bpp = inp.readUnsignedByte()
        val depth = inp.readUnsignedByte()
        val bigEndian = inp.readUnsignedByte()
        val trueColor = inp.readUnsignedByte()
        val redMax = inp.readUnsignedShort()
        val greenMax = inp.readUnsignedShort()
        val blueMax = inp.readUnsignedShort()
        val redShift = inp.readUnsignedByte()
        val greenShift = inp.readUnsignedByte()
        val blueShift = inp.readUnsignedByte()
        inp.skipBytes(3) // padding
        val nameLen = inp.readInt()
        val nameBytes = ByteArray(nameLen.coerceIn(0, 1024))
        if (nameLen > 0) inp.readFully(nameBytes)
        val name = String(nameBytes, Charsets.UTF_8)
        Log.i("XVault:VNC", "ServerInit ${fbWidth}x$fbHeight bpp=$bpp depth=$depth name=$name")

        if (fbWidth <= 0 || fbWidth > 4096 || fbHeight <= 0 || fbHeight > 4096) {
            throw IllegalStateException("Geçersiz FB boyutu $fbWidth x $fbHeight")
        }

        framebuffer = Bitmap.createBitmap(fbWidth, fbHeight, Bitmap.Config.ARGB_8888)
        onStatus("VNC hazır ${fbWidth}x$fbHeight — $name")

        // 5) SetPixelFormat (32bpp little-endian)
        synchronized(out) {
            out.writeByte(0) // type
            out.writeByte(0); out.writeByte(0); out.writeByte(0) // padding
            out.writeByte(32) // bitsPerPixel
            out.writeByte(24) // depth
            out.writeByte(0)  // bigEndian = 0 (little)
            out.writeByte(1)  // trueColor
            out.writeShort(255) // redMax
            out.writeShort(255)
            out.writeShort(255)
            out.writeByte(16) // redShift
            out.writeByte(8)  // greenShift
            out.writeByte(0)  // blueShift
            out.writeByte(0); out.writeByte(0); out.writeByte(0) // padding
            out.flush()
        }

        // 6) SetEncodings (raw only)
        synchronized(out) {
            out.writeByte(2) // type
            out.writeByte(0) // padding
            out.writeShort(1) // numEncodings
            out.writeInt(0) // Raw
            out.flush()
        }

        // İlk tam güncelleme isteği
        requestUpdate(false)
    }

    private fun loopUpdates() {
        val inp = input!!
        while (running.get()) {
            val msgType = try { inp.readUnsignedByte() } catch (_: Exception) { break }
            when (msgType) {
                0 -> handleFramebufferUpdate(inp)
                1 -> handleSetColourMap(inp) // ignore
                2 -> { /* Bell */ }
                3 -> handleServerCutText(inp)
                else -> {
                    Log.w("XVault:VNC", "Bilinmeyen msg $msgType")
                    break
                }
            }
            // Sonraki incremental güncelleme isteği
            if (running.get()) requestUpdate(true)
        }
    }

    private fun handleFramebufferUpdate(inp: DataInputStream) {
        inp.readUnsignedByte() // padding
        val numRects = inp.readUnsignedShort()
        for (r in 0 until numRects) {
            val x = inp.readUnsignedShort()
            val y = inp.readUnsignedShort()
            val w = inp.readUnsignedShort()
            val h = inp.readUnsignedShort()
            val enc = inp.readInt()
            if (enc != 0) {
                Log.w("XVault:VNC", "Desteklenmeyen encoding $enc, atlanıyor")
                // Bilinmeyen encoding boyutu kestirilemez → döngü kırılır
                // Raw dışı için basitçe bağlantıyı yenile
                return
            }
            val bytesPerPixel = 4
            val dataLen = w * h * bytesPerPixel
            val pixelBytes = ByteArray(dataLen)
            inp.readFully(pixelBytes)

            val bmp = framebuffer ?: continue
            // Raw → Bitmap'e yaz (little-endian BGRA → ARGB)
            // pixelBytes düzeni: B,G,R,pad (little)
            var idx = 0
            for (py in 0 until h) {
                for (px in 0 until w) {
                    val b = pixelBytes[idx].toInt() and 0xFF
                    val g = pixelBytes[idx + 1].toInt() and 0xFF
                    val rr = pixelBytes[idx + 2].toInt() and 0xFF
                    idx += 4
                    val color = (0xFF shl 24) or (rr shl 16) or (g shl 8) or b
                    val bx = x + px
                    val by = y + py
                    if (bx in 0 until fbWidth && by in 0 until fbHeight) {
                        bmp.setPixel(bx, by, color)
                    }
                }
            }
        }
        framebuffer?.let { onFramebuffer(it) }
    }

    private fun handleSetColourMap(inp: DataInputStream) {
        inp.readUnsignedByte() // padding
        val first = inp.readUnsignedShort()
        val num = inp.readUnsignedShort()
        // her renk 6 byte
        inp.skipBytes(num * 6)
    }

    private fun handleServerCutText(inp: DataInputStream) {
        inp.skipBytes(3) // padding
        val len = inp.readInt()
        if (len > 0) inp.skipBytes(len.coerceAtMost(1024 * 1024))
    }

    private fun closeSilently() {
        try { input?.close() } catch (_: Exception) { }
        try { output?.close() } catch (_: Exception) { }
        try { socket?.close() } catch (_: Exception) { }
        input = null; output = null; socket = null
    }
}

// ──────────────────────────────────────────────────────────────────────────
//  VNC SurfaceView
// ──────────────────────────────────────────────────────────────────────────

/**
 * VNC `SurfaceView` — `127.0.0.1:5900`'e bağlanır, RFB akışını çizer.
 *
 * Kullanım:
 * ```
 * VncSurfaceView(context).apply {
 *   host = "127.0.0.1"
 *   port = 5900
 * }
 * ```
 */
class VncSurfaceView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0,
) : SurfaceView(context, attrs, defStyleAttr), SurfaceHolder.Callback {

    /** VNC istemcisinin bağlanacağı adres (varsayılan localhost:5900). */
    var host: String = "127.0.0.1"
    var port: Int = 5900

    /** Dışarıdan enjekte edilebilir durum metni (yeniden çizim tetikler). */
    var statusText: String = "VNC bekleniyor — $host:$port"
        set(v) {
            field = v
            renderer.redraw()
        }

    private var renderer: VncRenderer = StubVncRenderer { statusText }
    private var client: VncRfbClient? = null
    private var clientThread: Thread? = null
    private var bitmapRef: Bitmap? = null

    /** Giriş lavabosu — VNC Pointer/Key'e iletir. */
    var inputSink: VncInputSink? = object : VncInputSink {
        override fun pointer(action: Int, x: Float, y: Float, pointerId: Int, buttons: Int) {
            val c = client ?: return
            val bmp = bitmapRef ?: return
            // View koordinatlarını framebuffer'e ölçekle
            val scaleX = bmp.width.toFloat() / width.coerceAtLeast(1)
            val scaleY = bmp.height.toFloat() / height.coerceAtLeast(1)
            val fbX = (x * scaleX).toInt().coerceIn(0, bmp.width - 1)
            val fbY = (y * scaleY).toInt().coerceIn(0, bmp.height - 1)
            val mask = when (action) {
                MotionEvent.ACTION_DOWN, MotionEvent.ACTION_MOVE -> 1 // sol tuş
                else -> 0
            }
            c.sendPointer(mask, fbX, fbY)
        }

        override fun key(keyCode: Int, down: Boolean) {
            val c = client ?: return
            val keysym = androidKeyToKeysym(keyCode) ?: return
            c.sendKey(down, keysym)
        }
    }

    init {
        holder.addCallback(this)
        isFocusable = true
        isFocusableInTouchMode = true
    }

    fun setRenderer(r: VncRenderer) {
        renderer.detachSurface()
        renderer = r
        val s = holder.surface
        if (s != null && s.isValid) renderer.attachSurface(s)
    }

    fun connect() {
        if (client != null) return
        statusText = "VNC bağlanıyor $host:$port …"
        val c = VncRfbClient(
            host = host,
            port = port,
            onFramebuffer = { bmp ->
                bitmapRef = bmp
                // UI thread'de yeniden çiz
                post {
                    renderer.updateFramebuffer(bmp)
                    renderer.redraw()
                }
            },
            onStatus = { msg ->
                post {
                    statusText = msg
                    renderer.redraw()
                }
            },
        )
        client = c
        clientThread = thread(name = "vnc-client", isDaemon = true) {
            c.connectAndLoop()
            post {
                if (client === c) {
                    statusText = "VNC bağlantısı koptu — yeniden bağlanmak için dokunun"
                    renderer.updateFramebuffer(null)
                    renderer.redraw()
                }
            }
        }
    }

    fun disconnect() {
        client?.disconnect()
        client = null
        clientThread?.interrupt()
        clientThread = null
        bitmapRef = null
        renderer.updateFramebuffer(null)
        statusText = "VNC durdu — $host:$port"
        renderer.redraw()
    }

    // ── SurfaceHolder.Callback ───────────────────────────────────────────

    override fun surfaceCreated(holder: SurfaceHolder) {
        renderer.attachSurface(holder.surface)
        connect()
    }

    override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
        renderer.redraw()
    }

    override fun surfaceDestroyed(holder: SurfaceHolder) {
        disconnect()
        renderer.detachSurface()
    }

    // ── Giriş iletimi ────────────────────────────────────────────────────

    override fun onTouchEvent(event: MotionEvent): Boolean {
        if (event.actionMasked == MotionEvent.ACTION_DOWN && !isFocused) requestFocus()
        val sink = inputSink ?: return false
        sink.pointer(event.actionMasked, event.x, event.y, event.getPointerId(event.actionIndex), event.buttonState)
        return true
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
        // Öncelik: unicode karakter (IME + donanım klavye) → keysym olarak gönder
        val uni = event.unicodeChar
        if (uni != 0) {
            val keysym = if (uni < 256) uni else (0x01000000 or uni)
            client?.sendKey(true, keysym)
            // keyUp ayrıca gelecek
            return true
        }
        inputSink?.key(keyCode, true)
        return true
    }

    override fun onKeyUp(keyCode: Int, event: KeyEvent): Boolean {
        val uni = event.unicodeChar
        if (uni != 0) {
            val keysym = if (uni < 256) uni else (0x01000000 or uni)
            client?.sendKey(false, keysym)
            return true
        }
        inputSink?.key(keyCode, false)
        return true
    }

    override fun onCreateInputConnection(outAttrs: EditorInfo): InputConnection {
        outAttrs.inputType = InputType.TYPE_CLASS_TEXT
        outAttrs.imeOptions = EditorInfo.IME_FLAG_NO_FULLSCREEN
        return object : BaseInputConnection(this, true) {
            override fun commitText(text: CharSequence, newCursorPosition: Int): Boolean {
                // IME'den gelen metni VNC'ye keysym olarak akıt
                val c = this@VncSurfaceView.client
                if (c != null) {
                    for (ch in text) {
                        val code = ch.code
                        val keysym = if (code < 256) code else (0x01000000 or code)
                        c.sendKey(true, keysym)
                        c.sendKey(false, keysym)
                    }
                }
                return true
            }

            override fun deleteSurroundingText(beforeLength: Int, afterLength: Int): Boolean {
                val c = this@VncSurfaceView.client
                if (c != null && beforeLength > 0) {
                    repeat(beforeLength) {
                        c.sendKey(true, 0xFF08) // BackSpace
                        c.sendKey(false, 0xFF08)
                    }
                }
                return true
            }

            override fun sendKeyEvent(event: KeyEvent): Boolean {
                // Donanım tuş olaylarını da VNC'ye ilet
                if (event.action == KeyEvent.ACTION_DOWN) {
                    this@VncSurfaceView.onKeyDown(event.keyCode, event)
                } else if (event.action == KeyEvent.ACTION_UP) {
                    this@VncSurfaceView.onKeyUp(event.keyCode, event)
                }
                return true
            }
        }
    }

    // ── Android → X keysym minimal eşlemesi ──────────────────────────────

    private fun androidKeyToKeysym(keyCode: Int): Int? = when (keyCode) {
        KeyEvent.KEYCODE_ENTER, KeyEvent.KEYCODE_DPAD_CENTER -> 0xFF0D // Return
        KeyEvent.KEYCODE_DEL -> 0xFF08 // BackSpace
        KeyEvent.KEYCODE_FORWARD_DEL -> 0xFFFF // Delete
        KeyEvent.KEYCODE_TAB -> 0xFF09
        KeyEvent.KEYCODE_ESCAPE -> 0xFF1B
        KeyEvent.KEYCODE_DPAD_LEFT -> 0xFF51
        KeyEvent.KEYCODE_DPAD_UP -> 0xFF52
        KeyEvent.KEYCODE_DPAD_RIGHT -> 0xFF53
        KeyEvent.KEYCODE_DPAD_DOWN -> 0xFF54
        KeyEvent.KEYCODE_SPACE -> 0x20
        else -> {
            // Harf/rakam için ASCII
            val c = KeyEvent.keyCodeToString(keyCode)
            // Basit: a-z → ASCII
            // KeyEvent'ten unicode almak daha doğru ama burada sadeleştiriyoruz
            null // bilinmeyen tuşlar yoksayılır; IME üzerinden gelir
        }
    }
}
