package com.xfolder.secure.vault.parser

import android.app.Service
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import android.util.Log

/**
 * X-Vault L3.1 — İZOLE-AYRIŞTIRICI SERVİSİ.
 *
 * `android:isolatedProcess="true"`: OS, bu sürece 0 izin, 0 ağ, uygulama
 * dizinlerine erişim YOK verir (uid=isolated + seccomp + SELinux
 * `isolated_app`). Ayrıştırma burada yapılır → kötücül/malformlu girdi
 * ana süreci/veriyi etkileyemez (çökse bile yalnızca bu süreç ölür;
 * ana uygulama "ayrıştırıcı kullanılamaz" ile devam eder).
 *
 * Protokol (Messenger):
 *  - İstek : what=[MSG_PARSE_STREAM], data=Bundle{pfd, name?}, replyTo=çağıran
 *  - Yanıt : what=[MSG_RESULT], data=Bundle{ok, mime?, kind?, width?, height?,
 *            textSample?, error?}
 *
 * GARANTİ: handle() tamamen runCatching içindedir → servis süreci
 * bilinçli olarak ASLA fırlatmaz (fail-closed yanıt, çökme değil).
 * L3.2: ParcelFileDescriptor akışı + FileManager önizleme bağlantısı.
 */
class IsolatedParserService : Service() {

    private val handler = Handler(Looper.getMainLooper()) { msg ->
        handle(msg)
        true
    }
    private val messenger = Messenger(handler)

    override fun onBind(intent: Intent?): IBinder = messenger.binder

    private fun handle(msg: Message) {
        val replyTo = msg.replyTo ?: return
        val out = Bundle()
        try {
            when (msg.what) {
                MSG_PARSE -> handleSnapshot(msg, out)
                MSG_PARSE_STREAM -> handleStream(msg, out)
                else -> {
                    out.putBoolean("ok", false)
                    out.putString("error", "bilinmeyen istek: ${msg.what}")
                }
            }
        } catch (t: Throwable) {
            Log.w(TAG, "izole ayrıştırma hatası", t)
            out.clear()
            out.putBoolean("ok", false)
            out.putString("error", t.message ?: t.javaClass.simpleName)
        }
        runCatching {
            replyTo.send(Message.obtain(null, MSG_RESULT).apply { data = out })
        }
    }

    /** Eski yol: Bundle içindeki doğrudan byte[] (≤ MAX_SNAPSHOT_BYTES). */
    private fun handleSnapshot(msg: Message, out: Bundle) {
        val args = msg.data
        val bytes = args?.getByteArray("bytes")
        val name = args?.getString("name")
        val policyError = bytes?.let { ParserPolicy.check(it, name) } ?: "veri yok"
        if (policyError != null) {
            out.putBoolean("ok", false)
            out.putString("error", policyError)
            return
        }
        writeSniff(FileTypeSniffer.sniff(bytes!!), out)
    }

    /**
     * L3.2 yolu: okuma-uç PFD (anonim boru). Yalnızca İLK
     * MAX_SNAPSHOT_BYTES baytı RAM'e alınır → dosya boyutundan bağımsız
     * bellek-sınırı; kalan baytlar okunmaz (yazar tarafı EPIPE alır —
     * istemci yutar).
     */
    private fun handleStream(msg: Message, out: Bundle) {
        val args = msg.data
        val name = args.getString("name")
        val pfd = androidx.core.os.BundleCompat.getParcelable(
            args,
            "pfd",
            ParcelFileDescriptor::class.java,
        )
        if (pfd == null) {
            out.putBoolean("ok", false)
            out.putString("error", "PFD yok")
            return
        }
        val nameError = ParserPolicy.checkName(name)
        if (nameError != null) {
            runCatching { pfd.close() }
            out.putBoolean("ok", false)
            out.putString("error", nameError)
            return
        }
        val head = readHead(pfd)
        if (head.isEmpty()) {
            out.putBoolean("ok", false)
            out.putString("error", "boş veri")
            return
        }
        writeSniff(FileTypeSniffer.sniff(head), out)
    }

    private fun writeSniff(r: FileTypeSniffer.SniffResult, out: Bundle) {
        if (ParserPolicy.isAllowed(r.mime)) {
            out.putBoolean("ok", true)
            out.putString("mime", r.mime)
            out.putString("kind", r.kind.name)
            r.width?.let { out.putInt("width", it) }
            r.height?.let { out.putInt("height", it) }
            r.textSample?.let { out.putString("textSample", it) }
            out.putBoolean("hasWidth", r.width != null)
            out.putBoolean("hasHeight", r.height != null)
        } else {
            out.putBoolean("ok", false)
            out.putString("error", "tür desteklenmiyor: ${r.mime}")
        }
    }

    /** Borudan en fazla MAX_SNAPSHOT_BYTES okur; fd sahibiyle kapanır. */
    private fun readHead(pfd: ParcelFileDescriptor): ByteArray =
        ParcelFileDescriptor.AutoCloseInputStream(pfd).use { input ->
            val cap = ParserPolicy.MAX_SNAPSHOT_BYTES
            val buf = ByteArray(8192)
            val acc = java.io.ByteArrayOutputStream(minOf(cap, 1 shl 16))
            var total = 0
            while (total < cap) {
                val n = input.read(buf, 0, minOf(buf.size, cap - total))
                if (n < 0) break
                acc.write(buf, 0, n)
                total += n
            }
            acc.toByteArray()
        }

    companion object {
        private const val TAG = "XVault:Parser"

        /** İstek: ayrıştır (data=Bundle{bytes, name?}); geriye dönük yol. */
        const val MSG_PARSE: Int = 1

        /** Yanıt: sonuç (data=Bundle{ok, mime, kind, …}). */
        const val MSG_RESULT: Int = 2

        /** İstek: akışla ayrıştır (data=Bundle{pfd, name?}) — L3.2. */
        const val MSG_PARSE_STREAM: Int = 3
    }
}
