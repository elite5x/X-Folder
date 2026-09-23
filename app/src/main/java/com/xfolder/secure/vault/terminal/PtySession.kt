package com.xfolder.secure.vault.terminal

import com.xfolder.secure.vault.desktop.SandboxConfig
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

/**
 * Üretilecek kabuk tanımı (argv + ortam + çalışma dizini).
 * Kabuk YOKTUR: [argv] doğrudan `execve` edilir.
 */
data class ShellSpec(
    val argv: List<String>,
    val env: Map<String, String>,
    val cwd: String,
)

/**
 * Sandbox kabuk-kurucusu (saf mantık — JVM testiyle doğrulanır).
 *
 *  - proot-distro kipi: `login <dağıtım> --bind …` (komutsuz →
 *    etkileşimli kabuk).
 *  - Doğrudan kip: `proot -r … -w / -b … /bin/bash --login`.
 *
 * @param extraBinds X11 soketi gibi ek bağlamalar (varsa).
 * @return yanlış-yapılandırmada null (örn. proot ikilisi yok).
 */
fun defaultShellSpec(
    config: SandboxConfig,
    display: String = ":0",
    extraBinds: List<Pair<String, String>> = emptyList(),
    netShell: Boolean = false,
): ShellSpec? {
    val argv = ArrayList<String>(16)
    if (config.useDirectProot) {
        val proot = config.directProotBinary ?: return null
        argv.add(proot.absolutePath)
        argv.add("-r")
        argv.add(config.rootfsDir.absolutePath)
        // Sahte-root: Alpine apk/init root kimliği bekler (uid eşlemesi yok).
        argv.add("-0")
        // Oturum kapanınca iz konuk süreçlerini öldür (temiz yaşam-döngüsü).
        argv.add("--kill-on-exit")
        argv.add("-w")
        argv.add(guestHome(config))
        // Çekirdek dosya-sistemi bağları (asgari yüzey): /dev null/urandom/tty
        // için; /proc ps/procfs için. /sys ve host kökleri ASLA bağlanmaz.
        argv.add("-b")
        argv.add("/dev")
        argv.add("-b")
        argv.add("/proc")
        for ((h, g) in extraBinds) {
            argv.add("-b")
            argv.add("$h:$g")
        }
        for ((h, g) in config.extraBinds) {
            argv.add("-b")
            argv.add("$h:$g")
        }
        // Kabuk: bash varsa login-bash, yoksa busybox sh (Alpine varsayılanı).
        val bash = try {
            File(config.rootfsDir, "bin/bash").isFile
        } catch (_: Exception) {
            false
        }
        argv.add(if (bash) "/bin/bash" else "/bin/sh")
        argv.add(if (bash) "--login" else "-l")
    } else {
        argv.addAll(config.loginPrefix)
        for ((h, g) in extraBinds) {
            argv.add("--bind")
            argv.add("$h:$g")
        }
        for ((h, g) in config.extraBinds) {
            argv.add("--bind")
            argv.add("$h:$g")
        }
        // Komut YOK → proot-distro etkileşimli kabuk açar.
    }
    val env = mutableMapOf(
        "TERM" to "xterm-256color",
        "LANG" to "C.UTF-8",
        "HOME" to "/root",
        "PATH" to "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "DISPLAY" to display,
        // Çekirdek saldırı-yüzeyi daraltma: çocuk kabuk seccomp-BPF
        // allowlist'i ile çalışır (ptrace/mount/bpf/process_vm… çekirdeğe
        // ulaşamaz; bkz. cpp/src/seccomp_policy.cpp).
        "XV_SECCOMP" to "1",
        // İZOLE ALAN varsayılanı AĞSIZDIR: socket/connect çekirdek düzeyinde
        // reddedilir (EPERM). Yalnızca kullanıcı opt-in'iyle (Sistem Durumu →
        // Geliştirici Kabuğu) '1' olur; seccomp mount/bpf/process_vm'i
        // YİNE engeller. ADR §yol-haritası: "ağlı geliştirici kabuğu".
        "XV_SECCOMP_NET" to (if (netShell) "1" else "0"),
        // PRoot izleyici istisnası: proot konuk süreçlerini ptrace ile
        // yönetir; yalnızca ptrace izne açılır (gerisi engelli kalır).
        "XV_SECCOMP_PTRACE" to "1",
    )
    // PRoot temp dizini: “can't create temporary directory: Permission denied” fix
    config.prootTmpDir?.let { tmp ->
        try { File(tmp.absolutePath).mkdirs() } catch (_: Exception) {}
        env["PROOT_TMP_DIR"] = tmp.absolutePath
    }
    return ShellSpec(argv, env, config.rootfsDir.absolutePath)
}

/** Konuk-içi HOME (guestHomeDir'in rootfs'e göreli hâli; yoksa /root). */
private fun guestHome(config: SandboxConfig): String = try {
    val root = config.rootfsDir.absolutePath.trimEnd('/')
    val home = config.guestHomeDir.absolutePath
    if (root.isNotEmpty() && home.startsWith("$root/")) home.substring(root.length) else "/root"
} catch (_: Exception) {
    "/root"
}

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
                if (p < 0) break // FD kapandı.
                if (p == PtyNative.POLL_TIMEOUT) {
                    if (checkExited()) break
                    continue
                }
                val n = PtyNative.nativeRead(f, buf, 0, buf.size)
                if (n < 0) break // Hata/kapanış.
                if (n == PtyNative.READ_EOF) {
                    finishEof()
                    break
                }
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

    private fun finishFailed() {
        if (_status.value is Status.Running) {
            _status.value = Status.Failed("okuma arızası")
        }
    }

    private fun applyWaitCode(w: Int) {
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
