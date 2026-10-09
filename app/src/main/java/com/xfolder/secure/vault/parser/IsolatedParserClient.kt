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
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.inject.Inject
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * X-Vault L3.2 — İzole-ayrıştırıcı İSTEMCİSİ (ana-süreç tarafı).
 *
 * Baytlar Binder Bundle'ına konmaz: anonim PFD borusundan aktarılır.
 * İstek/yanıt metaverisi [Message.data] Bundle'ında taşınır (uzak Messenger
 * için Parcelable sözleşmesi). Her çağrı sonunda servis bağlantısı ve iki
 * boru ucu kapatılır.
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

    private data class BoundService(
        val messenger: Messenger,
        val release: () -> Unit,
    )

    /** [bytes]'ı izole sürece boruyla akıtır ve snif sonucunu döner. */
    suspend fun preview(name: String?, bytes: ByteArray): Result<PreviewMeta> {
        return try {
            ParserPolicy.checkName(name)?.let { throw IllegalArgumentException(it) }
            require(bytes.isNotEmpty()) { "boş veri" }

            val bound = withTimeout(BIND_TIMEOUT_MS) { bind() }
            try {
                val replyThread = HandlerThread("xv-parser-reply").apply { start() }
                try {
                    val deferred = CompletableDeferred<Bundle>()
                    val handler = Handler(replyThread.looper) { msg ->
                        if (msg.what == IsolatedParserService.MSG_RESULT) {
                            deferred.complete(msg.data ?: Bundle())
                        } else {
                            deferred.completeExceptionally(
                                IllegalStateException("beklenmeyen ayrıştırıcı yanıtı: ${msg.what}"),
                            )
                        }
                        true
                    }
                    val pipe = ParcelFileDescriptor.createPipe()
                    try {
                        val request = Message.obtain(
                            null,
                            IsolatedParserService.MSG_PARSE_STREAM,
                        ).apply {
                            data = Bundle().apply {
                                putString("name", name)
                                putParcelable("pfd", pipe[0])
                            }
                            replyTo = Messenger(handler)
                        }
                        bound.messenger.send(request)
                        // Servis Binder üzerinden kendi FD kopyasını aldı.
                        runCatching { pipe[0].close() }

                        try {
                            withContext(Dispatchers.IO) {
                                ParcelFileDescriptor.AutoCloseOutputStream(pipe[1]).use { output ->
                                    output.write(bytes)
                                }
                            }
                        } catch (cancelled: CancellationException) {
                            throw cancelled
                        } catch (_: IOException) {
                            // İzole servis snapshot sınırında boruyu kapatabilir (EPIPE).
                            // Kararı aşağıdaki yanıt bundle'ı verir.
                        }

                        val result = withTimeout(REPLY_TIMEOUT_MS) { deferred.await() }
                        if (!result.getBoolean("ok")) {
                            throw IllegalStateException(
                                result.getString("error") ?: "ayrıştırma başarısız",
                            )
                        }
                        Result.success(
                            PreviewMeta(
                                mime = result.getString("mime") ?: "?",
                                kind = result.getString("kind") ?: "?",
                                width = if (result.getBoolean("hasWidth")) {
                                    result.getInt("width")
                                } else {
                                    null
                                },
                                height = if (result.getBoolean("hasHeight")) {
                                    result.getInt("height")
                                } else {
                                    null
                                },
                                textSample = result.getString("textSample"),
                            ),
                        )
                    } finally {
                        pipe.forEach { fd -> runCatching { fd.close() } }
                    }
                } finally {
                    replyThread.quitSafely()
                }
            } finally {
                bound.release()
            }
        } catch (timeout: TimeoutCancellationException) {
            if (!currentCoroutineContext().isActive) throw timeout
            val failure = IllegalStateException("izole-ayrıştırıcı zaman aşımı", timeout)
            Log.w(TAG, "izole önizleme zaman aşımı", failure)
            return Result.failure(failure)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Throwable) {
            Log.w(TAG, "izole önizleme başarısız", failure)
            return Result.failure(failure)
        }
    }

    /** Servise bağlanır; çağıran [BoundService.release] ile mutlaka ayırmalıdır. */
    private suspend fun bind(): BoundService = suspendCancellableCoroutine { cont ->
        val bound = AtomicBoolean(false)
        val released = AtomicBoolean(false)
        val connectionRef = AtomicReference<ServiceConnection?>()
        fun release() {
            if (bound.get() && released.compareAndSet(false, true)) {
                connectionRef.get()?.let { connection ->
                    runCatching { context.unbindService(connection) }
                }
            }
        }
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                if (service == null) {
                    if (cont.isActive) {
                        cont.resumeWithException(IllegalStateException("ayrıştırıcı bağlayıcısı null"))
                    }
                    release()
                    return
                }
                val result = BoundService(Messenger(service), ::release)
                if (cont.isActive) cont.resume(result) else release()
            }

            override fun onServiceDisconnected(name: ComponentName?) = Unit
        }
        connectionRef.set(connection)

        val ok = try {
            context.bindService(
                Intent(context, IsolatedParserService::class.java),
                connection,
                Context.BIND_AUTO_CREATE,
            )
        } catch (failure: Throwable) {
            if (cont.isActive) cont.resumeWithException(failure)
            return@suspendCancellableCoroutine
        }
        if (!ok) {
            if (cont.isActive) {
                cont.resumeWithException(IllegalStateException("izole-ayrıştırıcı bağlanamadı"))
            }
            return@suspendCancellableCoroutine
        }

        bound.set(true)
        cont.invokeOnCancellation { release() }
        if (!cont.isActive) release()
    }

    private companion object {
        const val TAG = "XVault:ParserClient"
        const val BIND_TIMEOUT_MS = 8_000L
        const val REPLY_TIMEOUT_MS = 10_000L
    }
}
