package com.xfolder.secure.vault.terminal

import com.xfolder.secure.vault.desktop.GuestCommand
import com.xfolder.secure.vault.desktop.SandboxConfig
import com.xfolder.secure.vault.desktop.SandboxRuntime
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** Terminal kabuk tanımı (argv + ortam + çalışma dizini); kabuk YOKTUR. */
typealias ShellSpec = GuestCommand

/**
 * Terminal kabuk kurucusu. Asıl sözleşme [SandboxRuntime] içindedir: tek
 * PRoot kipi (`-0`, PROOT_LOADER, PROOT_TMP_DIR, seccomp bayrakları).
 * @return ön koşul eksikse null (neden için [SandboxRuntime.preflight]).
 */
fun defaultShellSpec(
    config: SandboxConfig,
    netShell: Boolean = false,
): ShellSpec? = SandboxRuntime.terminalShell(config, netShell)

/**
 * X-Vault Terminal — tek PTY oturumu.
 *
 * Yaşam-döngüsü: [open] (üret + okuyucu-döngü başlat) → [write]/[resize] →
 * [close] (SIGHUP → bekle → SIGKILL → kapat). Okuyucu `poll(250ms)` ile
 * yoklar: engelleyici JNI çağrıları kesilemediğinden kapatma-gecikmesi
 * ≤250ms ile sınırlıdır (sinyal/read-kesme YOK).
 *
 * Ekran kareleri ~30fps'e kısılır ([EMIT_MIN_MS]); DSR/DA yanıtları
 * ayrıştırıcıdan geri-yazılır.
 */
class PtySession(
    initialCols: Int = 80,
    initialRows: Int = 24,
    private val captureProotSyscallTail: Boolean = false,
    private val onDiagnostic: ((String) -> Unit)? = null,
) {

    sealed interface Status {
        data object Starting : Status
        data object Running : Status
        data class Exited(val code: Int, val bySignal: Boolean) : Status
        data class Failed(val message: String) : Status
    }

    companion object {
        private const val READ_CHUNK = 8_192
        private const val POLL_MS = 250
        private const val EMIT_MIN_MS = 34L
        private const val EXIT_WAIT_ROUNDS = 20
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val diagnosticScanner = onDiagnostic?.let { callback ->
        TerminalDiagnosticScanner(
            onDiagnostic = { line -> runCatching { callback(line) } },
            captureProotSyscallTail = captureProotSyscallTail,
        )
    }
    private val screenLock = Any()
    private var screen: VtScreen? = null

    private val _frame = MutableStateFlow<VtFrame?>(null)
    val frame: StateFlow<VtFrame?> = _frame.asStateFlow()

    private val _title = MutableStateFlow("Terminal")
    val title: StateFlow<String> = _title.asStateFlow()

    private val _status = MutableStateFlow<Status>(Status.Starting)
    val status: StateFlow<Status> = _status.asStateFlow()

    /** Zil sayacı (arayüz değişimde flaş yapar). */
    private val _bellSeq = MutableStateFlow(0)
    val bellSeq: StateFlow<Int> = _bellSeq.asStateFlow()

    /** Parantezli-yapıştırma kipi açık mı? (yapıştırma sarılır.) */
    val bracketedPaste: Boolean
        get() = synchronized(screenLock) { screen?.bracketedPaste == true }

    @Volatile
    private var fd: Int = -1
    private val writeMutex = Mutex()
    private var seq = 0L
    private var lastEmitMs = 0L
    private var trailingJob: Job? = null
    private var readerJob: Job? = null
    private val closed = AtomicBoolean(false)

    /** Bionic/libc PEEKDATA wrapper returned data but left the errno sentinel set. */
    @Volatile
    var ptracePeekPreservesErrno: Boolean = false
        private set

    private val callbacks = object : VtCallbacks {
        override fun onTitle(title: String) {
            _title.value = title
        }

        override fun onBell() {
            _bellSeq.value = _bellSeq.value + 1
        }

        override fun onRespond(bytes: ByteArray) {
            scope.launch { write(bytes) }
        }
    }

    /**
     * Oturumu açar (engelleyici üretim IO'da yapılır).
     * @return false ise [status] `Failed` olmuştur.
     */
    suspend fun open(spec: ShellSpec, cols: Int, rows: Int): Boolean =
        withContext(Dispatchers.IO) {
            if (closed.get()) return@withContext false
            if (!PtyNative.isAvailable) {
                _status.value = Status.Failed("PTY köprüsü kullanılamıyor")
                return@withContext false
            }
            ptracePeekPreservesErrno = false
            val probeDetail = IntArray(3)
            val ptraceProbe: Int = try {
                PtyNative.nativeProbePtraceDetail(probeDetail)
            } catch (_: UnsatisfiedLinkError) {
                // Ayrıntılı girişi olmayan eski yerel kitaplık: basit sözleşmeye
                // düş (errno yine kesindir; yalnız aşama etiketi olmaz).
                try {
                    PtyNative.nativeProbePtrace()
                } catch (t: Throwable) {
                    _status.value = Status.Failed(
                        "PRoot ptrace ön-denetimi çağrılamadı: " +
                            "${t.javaClass.simpleName}: ${t.message ?: "?"}",
                    )
                    return@withContext false
                }
            } catch (t: Throwable) {
                // Gerçek istisnayı -EIO'ya çevirip "cihaz politikası engelliyor
                // olabilir" DEME — kök nedeni doğrudan göster.
                _status.value = Status.Failed(
                    "PRoot ptrace ön-denetimi çağrılamadı: " +
                        "${t.javaClass.simpleName}: ${t.message ?: "?"}",
                )
                return@withContext false
            }
            if (ptraceProbe < 0) {
                val stage = probeDetail[0]
                val raw = probeDetail[1]
                val err = -ptraceProbe
                val stageLabel =
                    if (stage == PtyNative.PTRACE_STAGE_OK) "bilinmiyor"
                    else PtyNative.ptraceStageName(stage)
                // Ön-denetim artık ÖLÜMCÜL DEĞİL (Termux ön-kontrol yapmadan
                // doğrudan proot'u çalıştırır). Probe'un kendi PEEKDATA'sı
                // (ebeveyn-yığıt adresi) cihazda EIO verebiliyor; bu proot'un
                // GERÇEK yeteneğini yansıtmaz. Yine de proot'u dene; başarısız
                // olursa proot'un KENDİ hatası görünsün (daha doğru teşhis).
                android.util.Log.w(
                    "PtySession",
                    "ptrace ön-denetimi başarısız (aşama=$stageLabel errno=$err " +
                        "ham=$raw) — yine de proot deneniyor",
                )
            }
            ptracePeekPreservesErrno = ptraceProbe == 1
            val w = cols.coerceIn(VtScreen.MIN_DIM, VtScreen.MAX_DIM)
            val h = rows.coerceIn(VtScreen.MIN_DIM, VtScreen.MAX_DIM)
            synchronized(screenLock) {
                screen = VtScreen(w, h, callbacks = callbacks)
            }
            val envArray = spec.env.map { (k, v) -> "$k=$v" }.toTypedArray()
            val newFd = PtyNative.nativeSpawn(
                spec.argv.toTypedArray(), envArray, spec.cwd, h, w,
            )
            if (newFd < 0) {
                _status.value = Status.Failed("kabuk üretilemedi (errno ${-newFd})")
                return@withContext false
            }
            fd = newFd
            _status.value = Status.Running
            emitNow()
            readerJob = scope.launch { readerLoop() }
            true
        }

    /** Ham bayt yazar (yazmalar serileştirilir). */
    suspend fun write(data: ByteArray): Boolean {
        if (data.isEmpty() || data.size > 1024 * 1024) return false
        return writeMutex.withLock {
            val f = fd
            if (closed.get() || f < 0) return false
            // Native tam-yazım döngüsü yapar; kısmi dönüşte kalanı sür.
            var off = 0
            while (off < data.size) {
                val rc = PtyNative.nativeWrite(f, data, off, data.size - off)
                if (rc <= 0) return false
                off += rc
            }
            true
        }
    }

    /**
     * Metin yazar. [paste] true ve uygulama parantezli-yapıştırmayı
     * açtıysa (`CSI ? 2004 h`) çıktı sarılır.
     */
    suspend fun writeText(text: String, paste: Boolean = false): Boolean {
        if (text.isEmpty()) return true
        val wrapped = if (paste && bracketedPaste) {
            "\u001B[200~$text\u001B[201~"
        } else {
            text
        }
        return write(wrapped.toByteArray(Charsets.UTF_8))
    }

    /** Pencere boyutu (VT tamponu + TIOCSWINSZ + SIGWINCH). */
    fun resize(cols: Int, rows: Int) {
        scope.launch {
            val w = cols.coerceIn(VtScreen.MIN_DIM, VtScreen.MAX_DIM)
            val h = rows.coerceIn(VtScreen.MIN_DIM, VtScreen.MAX_DIM)
            synchronized(screenLock) { screen?.resize(w, h) }
            val f = fd
            if (!closed.get() && f >= 0) {
                runCatching { PtyNative.nativeResize(f, h, w) }
            }
            emitNow()
        }
    }

    /** Oturumu kapatır (idempotent, engellemez). */
    fun close() {
        if (!closed.compareAndSet(false, true)) return
        readerJob?.cancel()
        trailingJob?.cancel()
        val f = fd
        fd = -1
        scope.launch {
            try {
                if (f >= 0) {
                    runCatching { PtyNative.nativeKill(f, PtyNative.SIGHUP) }
                    delay(250)
                    readerJob?.join()
                    diagnosticScanner?.flush()
                    val w = runCatching { PtyNative.nativeWait(f) }
                        .getOrDefault(PtyNative.WAIT_RUNNING)
                    if (w == PtyNative.WAIT_RUNNING) {
                        runCatching { PtyNative.nativeKill(f, PtyNative.SIGKILL) }
                    }
                    runCatching { PtyNative.nativeClose(f) }
                }
            } finally {
                val cur = _status.value
                if (cur is Status.Running || cur is Status.Starting) {
                    _status.value = Status.Exited(-1, false)
                }
                scope.cancel()
            }
        }
    }

    // ─────────────────────────────────────────────
    //  Okuyucu-döngü
    // ─────────────────────────────────────────────

    private suspend fun readerLoop() {
        val buf = ByteArray(READ_CHUNK)
        try {
            while (!closed.get()) {
                val f = fd
                if (f < 0) break
                val p = PtyNative.nativePoll(f, POLL_MS)
                if (p < 0) {
                    if (!closed.get()) finishIoFailure(f, p)
                    break
                }
                if (p == PtyNative.POLL_TIMEOUT) {
                    if (checkExited()) break
                    continue
                }
                val n = PtyNative.nativeRead(f, buf, 0, buf.size)
                if (n < 0) {
                    if (!closed.get()) finishIoFailure(f, n)
                    break
                }
                if (n == PtyNative.READ_EOF) {
                    diagnosticScanner?.flush()
                    finishEof()
                    break
                }
                diagnosticScanner?.feed(buf, 0, n)
                synchronized(screenLock) { screen?.feed(buf, 0, n) }
                emitThrottled()
            }
        } catch (e: CancellationException) {
            throw e // close() yolu — sessiz çık.
        } catch (_: Exception) {
            finishFailed()
        }
    }

    /** Çocuk öldü mü? Öldüyse durumu işler ve true döner. */
    private fun checkExited(): Boolean {
        val f = fd
        if (f < 0) return true
        val w = runCatching { PtyNative.nativeWait(f) }
            .getOrDefault(PtyNative.WAIT_RUNNING)
        if (w == PtyNative.WAIT_RUNNING) return false
        applyWaitCode(w)
        return true
    }

    private suspend fun finishEof() {
        // EOF sonrası çıkış-kodunu kısaca bekle (biçilme yarışı).
        repeat(EXIT_WAIT_ROUNDS) {
            val f = fd
            if (f < 0) return
            val w = runCatching { PtyNative.nativeWait(f) }
                .getOrDefault(PtyNative.WAIT_RUNNING)
            if (w != PtyNative.WAIT_RUNNING) {
                applyWaitCode(w)
                return
            }
            delay(50)
        }
        _status.value = Status.Exited(-1, false)
    }

    /** PTY master HUP/EIO'daysa çalışan rozeti bırakma; önce waitpid ile çıkışı ölç. */
    private suspend fun finishIoFailure(f: Int, ioError: Int) {
        if (closed.get() || fd != f) return
        diagnosticScanner?.flush()
        val naturalExit = waitForExitCode(f, EXIT_WAIT_ROUNDS)
        if (naturalExit != null) {
            applyWaitCode(naturalExit)
            return
        }
        if (closed.get() || fd != f) return

        _status.value = Status.Failed(
            "PTY bağlantısı koptu (errno ${-ioError}); çocuk süreç sonlandırıldı",
        )
        runCatching { PtyNative.nativeKill(f, PtyNative.SIGHUP) }
        if (waitForExitCode(f, 5) == null && !closed.get() && fd == f) {
            runCatching { PtyNative.nativeKill(f, PtyNative.SIGKILL) }
            waitForExitCode(f, 5)
        }
        if (fd == f) {
            runCatching { PtyNative.nativeClose(f) }
            fd = -1
        }
    }

    private suspend fun waitForExitCode(f: Int, rounds: Int): Int? {
        repeat(rounds) {
            if (closed.get() || fd != f) return null
            val code = runCatching { PtyNative.nativeWait(f) }
                .getOrDefault(PtyNative.WAIT_RUNNING)
            if (code != PtyNative.WAIT_RUNNING) return code
            delay(50)
        }
        return null
    }

    private fun finishFailed() {
        diagnosticScanner?.flush()
        if (_status.value is Status.Running) {
            _status.value = Status.Failed("okuma arızası")
        }
    }

    private fun applyWaitCode(w: Int) {
        diagnosticScanner?.flush()
        _status.value = if (w >= PtyNative.EXIT_SIGNAL_BASE) {
            Status.Exited(w - PtyNative.EXIT_SIGNAL_BASE, true)
        } else if (w >= 0) {
            Status.Exited(w, false)
        } else {
            Status.Exited(-1, false)
        }
        runCatching {
            val f = fd
            if (f >= 0) PtyNative.nativeClose(f)
        }
        fd = -1
    }

    private suspend fun emitThrottled() {
        val now = System.currentTimeMillis()
        if (now - lastEmitMs >= EMIT_MIN_MS) {
            emitNow()
        } else if (trailingJob?.isActive != true) {
            trailingJob = scope.launch {
                delay(EMIT_MIN_MS)
                emitNow()
            }
        }
    }

    private fun emitNow() {
        val f = synchronized(screenLock) {
            val s = screen ?: return
            s.snapshot(++seq)
        }
        lastEmitMs = System.currentTimeMillis()
        _frame.value = f
    }
}
