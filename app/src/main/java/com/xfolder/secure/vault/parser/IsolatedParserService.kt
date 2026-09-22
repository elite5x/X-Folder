package com.xfolder.secure.vault.parser

import android.app.Service
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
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
 *  - İstek : what=[MSG_PARSE], obj=Bundle{bytes, name?}, replyTo=çağıran
 *  - Yanıt : what=[MSG_RESULT], obj=Bundle{ok, mime?, kind?, width?, height?,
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
            if (msg.what != MSG_PARSE) {
                out.putBoolean("ok", false)
                out.putString("error", "bilinmeyen istek: ${msg.what}")
            } else {
                val args = msg.obj as? Bundle
                val bytes = args?.getByteArray("bytes")
                val name = args?.getString("name")
                val policyError = bytes?.let { ParserPolicy.check(it, name) } ?: "veri yok"
                if (policyError != null) {
                    out.putBoolean("ok", false)
                    out.putString("error", policyError)
                } else {
                    val r = FileTypeSniffer.sniff(bytes!!)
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
            }
        } catch (t: Throwable) {
            Log.w(TAG, "izole ayrıştırma hatası", t)
            out.clear()
            out.putBoolean("ok", false)
            out.putString("error", t.message ?: t.javaClass.simpleName)
        }
        runCatching {
            replyTo.send(Message.obtain(null, MSG_RESULT).apply { obj = out })
        }
    }

    companion object {
        private const val TAG = "XVault:Parser"

        /** İstek: ayrıştır (obj=Bundle{bytes, name?}). */
        const val MSG_PARSE: Int = 1

        /** Yanıt: sonuç (obj=Bundle{ok, mime, kind, …}). */
        const val MSG_RESULT: Int = 2
    }
}
