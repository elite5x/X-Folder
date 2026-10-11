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

    // ── nativeProbePtraceDetail aşama kodları ───────────────────────────
    // Native `XV_PTRACE_STAGE_*` sabitleriyle BİREBİR aynıdır. Amaç: ön
    // denetimin neden başarısız olduğunu tek bir belirsiz "errno" yerine
    // HANGİ aşamada ve HANGİ gerçek errno ile bildirmek.
    const val PTRACE_STAGE_OK = 0
    const val PTRACE_STAGE_FORK = 1
    const val PTRACE_STAGE_SECCOMP = 2
    const val PTRACE_STAGE_TRACEME = 3
    const val PTRACE_STAGE_STOP = 4
    const val PTRACE_STAGE_WAIT = 5
    const val PTRACE_STAGE_PEEK = 6
    const val PTRACE_STAGE_POKE = 7
    const val PTRACE_STAGE_VERIFY = 8

    /** Aşama kodunu kullanıcıya gösterilebilir Türkçe etikete çevirir. */
    fun ptraceStageName(stage: Int): String = when (stage) {
        PTRACE_STAGE_OK -> "tamam"
        PTRACE_STAGE_FORK -> "fork (süreç oluşturma)"
        PTRACE_STAGE_SECCOMP -> "seccomp filtresi kurulumu"
        PTRACE_STAGE_TRACEME -> "PTRACE_TRACEME"
        PTRACE_STAGE_STOP -> "SIGSTOP (kendi-kendine durdurma)"
        PTRACE_STAGE_WAIT -> "süreç durdurma/bekleme"
        PTRACE_STAGE_PEEK -> "PEEKDATA (bellek okuma)"
        PTRACE_STAGE_POKE -> "POKEDATA (bellek yazma)"
        PTRACE_STAGE_VERIFY -> "PEEKDATA (yazma doğrulama)"
        else -> "bilinmeyen($stage)"
    }

    /** Yaygın errno değerlerini anlaşılır Türkçe etiketlerle eşler. */
    fun errnoName(errno: Int): String = when (errno) {
        1 -> "EPERM (izin reddedildi)"
        2 -> "ENOENT (dosya/dizin yok)"
        3 -> "ESRCH (süreç bulunamadı)"
        5 -> "EIO (G/Ç hatası)"
        11 -> "EAGAIN (kaynak geçici olarak yok)"
        12 -> "ENOMEM (bellek yetersiz)"
        13 -> "EACCES (erişim reddedildi)"
        14 -> "EFAULT (geçersiz adres)"
        16 -> "EBUSY (meşgul)"
        22 -> "EINVAL (geçersiz argüman)"
        28 -> "ENOSPC (kapasite/alan dolu)"
        38 -> "ENOSYS (çağrı desteklenmiyor)"
        else -> "errno $errno"
    }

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
     * 0 = geçti; 1 = PEEKDATA geçti ama önceki errno korunuyor; negatif = başarısız
     * aşamanın GERÇEK -errno'su (artık farklı nedenler sahte -EIO'ya yığılmaz).
     */
    external fun nativeProbePtrace(): Int

    /**
     * Ayrıntılı ptrace ön-denetimi. [out] (en az 3 uzunlukta) doldurulur:
     * `out[0]`=aşama ([PTRACE_STAGE_OK]…[PTRACE_STAGE_VERIFY]),
     * `out[1]`=ham sonuç (ptrace/waitpid/çıkış kodu), `out[2]`=o aşamadaki errno.
     * Dönüş [nativeProbePtrace] ile aynıdır (0/1/negatif gerçek -errno).
     * Böylece kök neden (örn. seccomp kurulumu mu, yoksa ptrace mi) gizlenmeden
     * kullanıcıya gösterilebilir.
     */
    external fun nativeProbePtraceDetail(out: IntArray): Int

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
