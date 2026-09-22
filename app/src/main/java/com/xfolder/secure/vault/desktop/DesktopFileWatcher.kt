package com.xfolder.secure.vault.desktop

import android.os.FileObserver
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * X-Vault Masaüstü — `.desktop` dosya bekçisi.
 *
 * [SandboxConfig.applicationsDirs] dizinlerini izler: kullanıcı PRoot
 * içinde `apt install`/`apk add` ile grafiksel uygulama kurduğunda oluşan
 * `.desktop` dosyasını yakalar ve [onBurst] geri-çağrısını (gecikmeli,
 * art-arda patlamaları birleştirerek) tetikler; depo yeniden tarar.
 *
 *  - Yalnızca `*.desktop` olayları dikkate alınır (dergi/geçici dosya yok).
 *  - Dizinler düz taranır (şartnamede alt-dizin yoktur); mevcut olmayan
 *    dizin sessizce atlanır (sandbox kurulmamış olabilir).
 *  - Geri-çağrı, verilen [scope]'ta çalışır (arayüzde `viewModelScope`).
 *
 * NOT: `FileObserver(File, …)` API 29+ gerektirir; minSdk 26 için
 * kullanımdışı `String` kurucusu kasıtlı kullanılır.
 */
class DesktopFileWatcher(
    private val dirs: List<File>,
    private val scope: CoroutineScope,
    private val debounceMs: Long = 750L,
    private val onBurst: () -> Unit,
) {

    companion object {
        private const val MASK: Int =
            FileObserver.CREATE or FileObserver.DELETE or
                FileObserver.MOVED_FROM or FileObserver.MOVED_TO or
                FileObserver.CLOSE_WRITE or FileObserver.MODIFY or
                FileObserver.MOVE_SELF or FileObserver.DELETE_SELF
    }

    @Suppress("DEPRECATION")
    private inner class DirObserver(dir: File) :
        FileObserver(dir.absolutePath, MASK) {
        override fun onEvent(event: Int, path: String?) {
            // Dizin-seviyesi olaylarda path null olabilir → yine de tara.
            if (path != null && !path.endsWith(".desktop")) return
            schedule()
        }
    }

    private val lock = Any()
    private var observers: List<DirObserver> = emptyList()
    private var pending: Job? = null
    private var started = false

    /** İzlemeyi başlatır (idempotent). */
    fun start() {
        synchronized(lock) {
            if (started) return
            started = true
            val fresh = ArrayList<DirObserver>(dirs.size)
            for (dir in dirs) {
                try {
                    if (!dir.isDirectory) continue
                    val obs = DirObserver(dir)
                    obs.startWatching()
                    fresh.add(obs)
                } catch (_: Exception) {
                    // İzlenemeyen dizin: atla (yeniden-tara yine de çalışır).
                }
            }
            observers = fresh
        }
    }

    /** İzlemeyi durdurur, bekleyen geri-çağrıyı iptal eder (idempotent). */
    fun stop() {
        synchronized(lock) {
            if (!started) return
            started = false
            pending?.cancel()
            pending = null
            for (obs in observers) {
                try {
                    obs.stopWatching()
                } catch (_: Exception) {
                    // Yoksay.
                }
            }
            observers = emptyList()
        }
    }

    private fun schedule() {
        synchronized(lock) {
            if (!started) return
            pending?.cancel()
            pending = scope.launch {
                delay(debounceMs)
                try {
                    onBurst()
                } catch (_: Exception) {
                    // Depo kendi hatasını yönetir.
                }
            }
        }
    }
}
