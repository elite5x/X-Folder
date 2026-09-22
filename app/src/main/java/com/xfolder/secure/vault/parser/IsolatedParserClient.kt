package com.xfolder.secure.vault.parser

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import android.util.Log
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * X-Vault L3.2 — İzole-ayrıştırıcı İSTEMCİSİ (ana-süreç tarafı).
 *
 * Veri ASLA Binder byte[]'i olarak taşınmaz: `ParcelFileDescriptor.createPipe`
 * ile anonim boru kurulur; baytlar [IsolatedParserService.MSG_PARSE_STREAM]
 * ile okuma-uç PFD'si gönderilir, servis yalnızca İLK
 * [ParserPolicy.MAX_SNAPSHOT_BYTES] baytı okuyup snif'ler → dosya boyutundan
 * bağımsız, bellek-sınırlı, tek-yönlü akış. İzole süreç (0 izin, 0 ağ)
 * veriyi yalnızca okuyabilir; saklayamaz/dışarı taşıyamaz.
 *
 * Kullanım (FileManagerViewModel): `RamDocument.bytes` → [preview] →
 * [PreviewMeta] (mime/kind/genişlik/yükseklik/metin-örneği).
 *
 * Kısıtlar (v1): her çağrı bağlanır/ayrılır; eşzamanlı tek çağrı
 * varsayılır (UI tek diyaloğu vardır). Zaman-aşımı: bağlanma 8 s,
 * yanıt 10 s.
 */
class IsolatedParserClient @Inject constructor(
    @ApplicationContext private val context: Context,
) {

    /** Başarılı önizleme meta-verisi (dims/text okunabildiyse dolu). */
    data class PreviewMeta(
        val mime: String,
        val kind: String,
        val width: Int? = null,
        val height: Int? = null,
        val textSample: String? = null,
    )

    /**
     * [bytes]'ı izole sürece boruyla akıtır ve snif sonucunu döner.
     * Failure = politika red'i / bağlanamama / zaman-aşımı / servis hatası.
     */
    suspend fun preview(name: String?, bytes: ByteArray): Result<PreviewMeta> = runCatching {
        val nameErr = ParserPolicy.checkName(name)
        check(nameErr == null) { nameErr!! }
        check(bytes.isNotEmpty()) { "boş veri" }

        val service = withTimeout(BIND_TIMEOUT_MS) { bind() }

        val replyThread = HandlerThread("xv-parser-reply").apply { start() }
        try {
            val deferred = CompletableDeferred<Bundle>()
            val handler = Handler(replyThread.looper) { msg ->
                (msg.obj as? Bundle)?.let { deferred.complete(it) }
                true
            }
            val pair = ParcelFileDescriptor.createPipe()
            val msg = Message.obtain(null, IsolatedParserService.MSG_PARSE_STREAM).apply {
                obj = Bundle().apply {
                    putString("name", name)
                    putParcelable("pfd", pair[0])
                }
                replyTo = Messenger(handler)
            }
            service.send(msg)

            // Yazar: boru 64K → büyük girdide bloklanır; okuyucu erken
            // kapanırsa (sınır-üstü) EPIPE normaldir → yutulur. Kararı
            // hep servis yanıtı verir.
            withContext(Dispatchers.IO) {
                try {
                    ParcelFileDescriptor.AutoCloseOutputStream(pair[1]).use {
                        it.write(bytes)
                    }
                } catch (_: Exception) {
                    runCatching { pair[1].close() }
                }
            }

            val bundle = withTimeout(REPLY_TIMEOUT_MS) { deferred.await() }
            if (!bundle.getBoolean("ok")) {
                error(bundle.getString("error") ?: "ayrıştırma başarısız")
            }
            PreviewMeta(
                mime = bundle.getString("mime") ?: "?",
                kind = bundle.getString("kind") ?: "?",
                width = if (bundle.getBoolean("hasWidth")) bundle.getInt("width") else null,
                height = if (bundle.getBoolean("hasHeight")) bundle.getInt("height") else null,
                textSample = bundle.getString("textSample"),
            )
        } catch (e: TimeoutCancellationException) {
            throw IllegalStateException("izole-ayrıştırıcı zaman aşımı", e)
        } finally {
            replyThread.quitSafely()
        }
    }.onFailure {
        Log.w(TAG, "izole önizleme başarısız", it)
    }

    /** Servise bağlanır; bağlantı askıdan çıkmadan kapanamaz. */
    private suspend fun bind(): Messenger = suspendCancellableCoroutine { cont ->
        var boundOnce = false
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                boundOnce = true
                if (service != null) cont.resume(Messenger(service))
                else cont.resumeWithException(IllegalStateException("bağlayıcı null"))
            }

            override fun onServiceDisconnected(name: ComponentName?) = Unit
        }
        val ok = try {
            context.bindService(
                Intent(context, IsolatedParserService::class.java),
                conn,
                Context.BIND_AUTO_CREATE,
            )
        } catch (e: Exception) {
            cont.resumeWithException(e)
            false
        }
        if (!ok && !boundOnce) {
            cont.resumeWithException(IllegalStateException("izole-ayrıştırıcı bağlanamadı"))
        }
    }

    private companion object {
        const val TAG = "XVault:ParserClient"
        const val BIND_TIMEOUT_MS = 8_000L
        const val REPLY_TIMEOUT_MS = 10_000L
    }
}
