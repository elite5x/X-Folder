package com.xfolder.secure.vault.terminal

/**
 * X-Vault Terminal — NDK PTY köprüsü (`pty_bridge.cpp`, `libxvault` içi).
 *
 * JNI sözleşmesi (statik kayıt — mevcut `JNI_OnLoad`'a dokunulmaz).
 * Tüm FD döndüren/alan çağrılar fail-closed'dur: negatif dönüş
 * `-errno`'dur (bkz. `pty_bridge.h`).
 *
 * Sinyo numaraları (Linux ARM/x86 ABI — NDK hedeflerinin tümü):
 * [SIGHUP], [SIGINT], [SIGKILL], [SIGTERM].
 */
object PtyNative {

    /** Köprü ABI sürümü (C++ `XV_PTY_PROTOCOL_VERSION` ile eşleşir). */
    const val PROTOCOL_VERSION: Int = 1

    /** [nativeWait]: çocuk çalışıyor (`-EAGAIN`). */
    const val WAIT_RUNNING: Int = -11

    /** [nativeWait]: `1000+sinyo` kodlarının tabanı. */
    const val EXIT_SIGNAL_BASE: Int = 1000

    /** [nativeRead]: 0 = EOF (çocuk kapattı). */
    const val READ_EOF: Int = 0

    /** [nativePoll]: 0 = zaman-aşımı. */
    const val POLL_TIMEOUT: Int = 0

    const val SIGHUP: Int = 1
    const val SIGINT: Int = 2
    const val SIGKILL: Int = 9
    const val SIGTERM: Int = 15

    init {
        try {
            System.loadLibrary("xvault")
        } catch (_: UnsatisfiedLinkError) {
            // isAvailable false verecek; oturum açık hata üretir.
        } catch (_: Exception) {
            // Aynısı.
        }
    }

    /** Köprü çağrılabilir mi? (Kitaplık + ABI sürüm yoklaması.) */
    val isAvailable: Boolean by lazy {
        try {
            nativePing() == PROTOCOL_VERSION
        } catch (_: UnsatisfiedLinkError) {
            false
        } catch (_: Exception) {
            false
        }
    }

    external fun nativePing(): Int

    /** Çekirdeğin gerçek bellek sayfa boyutunu döndürür; hata için negatif errno. */
    external fun nativeSystemPageSizeBytes(): Int

    /**
     * Kısa ömürlü test sürecinde TRACEME/PEEKDATA/POKEDATA yeteneğini denetler.
     * 0 = geçti; 1 = PEEKDATA geçti ama önceki errno korunuyor; negatif = -errno.
     */
    external fun nativeProbePtrace(): Int

    /**
     * PTY üretir ve çocuğu başlatır (fork + execve, kabuk YOK).
     * @return master FD (≥0) ya da negatif `-errno`.
     */
    external fun nativeSpawn(
        argv: Array<String>,
        env: Array<String>,
        cwd: String,
        rows: Int,
        cols: Int,
    ): Int

    /** Engelleyici okuma. @return bayt (0=EOF) ya da negatif `-errno`. */
    external fun nativeRead(fd: Int, buf: ByteArray, offset: Int, len: Int): Int

    /** @return yazılan bayt ya da negatif `-errno`. */
    external fun nativeWrite(fd: Int, buf: ByteArray, offset: Int, len: Int): Int

    /** @return 1 okunabilir/kapanış, 0 zaman-aşımı, negatif `-errno`. */
    external fun nativePoll(fd: Int, timeoutMs: Int): Int

    /** TIOCSWINSZ + çocuğa SIGWINCH. @return 0 ya da negatif `-errno`. */
    external fun nativeResize(fd: Int, rows: Int, cols: Int): Int

    /** Çocuğa sinyal. @return 0 ya da negatif `-errno`. */
    external fun nativeKill(fd: Int, signo: Int): Int

    /** WNOHANG bekleme (bkz. dönüş kodları). */
    external fun nativeWait(fd: Int): Int

    /** FD'yi kapatır (harita girdisini siler). */
    external fun nativeClose(fd: Int): Int
}
