package com.xfolder.secure.vault.desktop

import com.xfolder.secure.vault.virt.GuestPath
import com.xfolder.secure.vault.virt.RootfsStatus
import java.io.File

/**
 * Konuk komutu: argv (KABUKSUZ, doğrudan execve), ortam ve host çalışma dizini.
 * Terminal ve masaüstü süreçleri bu sözleşmeyi paylaşır.
 */
data class GuestCommand(
    val argv: List<String>,
    val env: Map<String, String>,
    val cwd: String,
)

/** Konuk ağ kipi. Seccomp yüzeyini belirler (bkz. seccomp_policy.h). */
enum class GuestNet {
    /** Ağ ve yerel soket YOK (varsayılan terminal). */
    NONE,

    /** Yalnız AF_UNIX (VNC sunucusu ve GUI istemcileri). */
    UNIX_SOCKETS,

    /** Tam ağ — yalnız kullanıcı opt-in geliştirici kabuğu / paket kurulumu. */
    FULL,
}

/** Başlatma öncesi tespit edilen sorunlar (kullanıcıya somut neden gösterilir). */
enum class PreflightProblem {
    PROOT_MISSING,
    LOADER_MISSING,
    TMP_UNUSABLE,
    ROOTFS_MISSING,
    ROOTFS_NOT_INSTALLED,
    ROOTFS_BROKEN,
}

data class PreflightResult(
    val problems: List<PreflightProblem>,
    val details: List<String>,
) {
    val ok: Boolean get() = problems.isEmpty()
}

/**
 * PRoot komut ve ortam kurucusu (tek kaynak).
 *
 * Kök neden notları (PRoot 5.3.0 kaynağıyla doğrulandı):
 *  - Konuk `chroot()` çağrısını PRoot YALNIZCA fake-root (`-0`) kipinde
 *    öykünür; `-0` yoksa çekirdek gerçek `chroot()`'u çalıştırır → EPERM.
 *    Bu yüzden `-0` HER kipte zorunludur.
 *  - PRoot konuk `execve`'lerini loader üzerinden yapar. Loader gömülü
 *    olarak `PROOT_TMP_DIR` (yoksa `/tmp`) altına yazılıp çalıştırılır;
 *    Android'de `/tmp` yoktur ve veri dizininden yürütme engellidir →
 *    `PROOT_LOADER` (nativeLibraryDir) ve `PROOT_TMP_DIR` ZORUNLUDUR.
 *  - PRoot seçenekleri ilk konumsal argümanda durur; `--` ayırıcısı
 *    kullanılmaz (PRoot onu seçenek sanar).
 *  - `process_vm_readv/writev` seccomp'ta reddedilir; PRoot ptrace bellek
 *    erişimine düşer. Vendored PRoot 5.3.0 tracer'ı, libc'nin önceki errno'yu
 *    koruyabildiği durumlarda PEEKDATA başarısının sahte EFAULT sayılmaması
 *    için her PEEKDATA öncesi errno=0 yamasıyla derlenir. Seccomp değişmez.
 *    `PROOT_NO_SECCOMP=1` BİLİNÇLİ OLARAK KONULUR. PRoot'un KENDİ seccomp
 *    filtresi (SECCOMP_RET_TRACE) KAPATILIR; nedeni iki katlı:
 *    (a) Bu filtre kurulduğunda konuğun İLK execve'si EFAULT ile dönüyor
 *        (`execve("/usr/bin/bash"): Bad addresses`). Cihazda ölçüldü: filtre
 *        açıkken kabuk hiç açılmıyor, kapalıyken açılıp PTY işlemleri
 *        yapıyordu. Filtre kapalıyken aynı execve ptrace yoluyla sorunsuz
 *        çevrilir — yani bu yapılandırmada proot'un seccomp yolu bozuk.
 *    (b) Android seccomp'unun KILL_PROCESS yaptığı yeni syscall'lar
 *        (`statx`, `openat2`, `faccessat2`) zaten BU uygulamanın
 *        allowlist'inde izinlidir (seccomp_policy.cpp `kBaseAllow`),
 *        `clone3`/`rseq` → ENOSYS. Konukta PRoot filtresine gerek kalmaz.
 *    Uygulamanın allowlist filtresi (xvault::SeccompApply) YALNIZCA TRACER
 *    süreçte kurulur (pty_bridge.cpp:502, execve öncesi); konuk onu fork
 *    yoluyla miras alır. İki filtre farklı süreçlerde → çakışma olmaz.
 *    NOT: PRoot'un syscall'ları "void" ederken registera yazdığı
 *    SYSCALL_AVOIDER (-1) değeri de bu allowlist'te izinlidir; aksi halde
 *    konuk SIGSYS(31) ile susuyordu (bkz. seccomp_policy.cpp).
 */
object SandboxRuntime {
    const val GUEST_HOME: String = "/root"
    const val GUEST_TERM: String = "xterm-256color"
    const val GUEST_PATH: String =
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

    /** PRoot level that prints syscall entry and post-translation registers. */
    const val PROOT_SYSCALL_TRACE_VERBOSE_LEVEL: Int = 5

    /** Konuk PRoot argv'si: `proot -r … -0 … <guestArgv>` (kabuksuz). */
    fun prootArgv(
        config: SandboxConfig,
        guestArgv: List<String>,
        guestCwd: String = GUEST_HOME,
        extraBinds: List<Pair<String, String>> = emptyList(),
        verboseLevel: Int? = null,
    ): List<String> {
        val proot = requireNotNull(config.prootBinary) { "proot ikilisi tanımlı değil" }
        require(guestArgv.isNotEmpty()) { "boş konuk komutu" }
        require(config.isSafeGuestPath(guestCwd)) { "geçersiz konuk çalışma dizini" }
        val out = ArrayList<String>(guestArgv.size + 18)
        out.add(proot.absolutePath)
        verboseLevel?.let { out.addAll(listOf("-v", it.coerceIn(0, 9).toString())) }
        out.add("-r")
        out.add(config.rootfsDir.absolutePath)
        out.add("-0")                // fake-root: guest chroot()/chown öykünmesi
        out.add("--kill-on-exit")    // oturum kapanınca tüm konuk süreçleri öldür
        out.add("--link2symlink")    // sert bağ kısıtı olan depolamada güvenli
        out.add("-w")
        out.add(guestCwd)
        // Çekirdek dosya-sistemi bağları (asgari yüzey). /sys ve host
        // kökleri ASLA bağlanmaz (Alpine + Xvnc için gerekmez).
        out.add("-b")
        out.add("/dev")
        out.add("-b")
        out.add("/proc")
        for ((h, g) in extraBinds + config.effectiveExtraBinds) {
            if (config.isBindAllowed(h) && config.isSafeGuestPath(g)) {
                out.add("-b")
                out.add("$h:$g")
            }
        }
        out.addAll(guestArgv)
        return out
    }

    /**
     * Ortam sözleşmesi. Güvenlik bayrakları (XV_*) ve PRoot ayarları
     * [extra] ile ezilemez.
     */
    fun prootEnv(
        config: SandboxConfig,
        net: GuestNet,
        display: String? = null,
        extra: Map<String, String> = emptyMap(),
    ): Map<String, String> {
        val env = LinkedHashMap<String, String>()
        env["TERM"] = GUEST_TERM
        env["LANG"] = "C.UTF-8"
        env["HOME"] = GUEST_HOME
        env["PATH"] = GUEST_PATH
        if (display != null) env["DISPLAY"] = display
        // Çekirdek saldırı-yüzeyi: seccomp allowlist (her zaman açık).
        env["XV_SECCOMP"] = "1"
        env["XV_SECCOMP_PTRACE"] = "1"  // yalnız PRoot izleyici istisnası
        env["XV_SECCOMP_NET"] = if (net == GuestNet.FULL) "1" else "0"
        env["XV_SECCOMP_UNIX"] = if (net == GuestNet.UNIX_SOCKETS) "1" else "0"
        // PRoot ayarları.
        config.prootLoaderBinary?.let { env["PROOT_LOADER"] = it.absolutePath }
        config.prootTmpDir?.let { env["PROOT_TMP_DIR"] = it.absolutePath }
        // PRoot'un kendi seccomp filtresini KAPAT (bkz. yukarıdaki kdoc):
        // filtre açıkken konuğun ilk execve'si EFAULT alıyor, kapalıyken
        // ptrace yoluyla sorunsuz çevriliyor. Yeni syscall'lar zaten
        // uygulamanın allowlist'inde izinli.
        env["PROOT_NO_SECCOMP"] = "1"
        for ((k, v) in extra) {
            if (k.startsWith("XV_") || k.startsWith("PROOT_")) continue
            env[k] = v
        }
        return env
    }

    /** Tam komut: argv + ortam + host çalışma dizini (rootfs). */
    fun command(
        config: SandboxConfig,
        guestArgv: List<String>,
        net: GuestNet,
        guestCwd: String = GUEST_HOME,
        display: String? = null,
        extraBinds: List<Pair<String, String>> = emptyList(),
        extraEnv: Map<String, String> = emptyMap(),
        verboseLevel: Int? = null,
    ): GuestCommand = GuestCommand(
        argv = prootArgv(config, guestArgv, guestCwd, extraBinds, verboseLevel),
        env = prootEnv(config, net, display, extraEnv),
        cwd = config.rootfsDir.absolutePath,
    )

    /**
     * Seçilen etkileşimli konuk kabuğunun rootfs içindeki mutlak yolu.
     * Kurulu rootfs'te Bash yoksa PRoot'un kullanacağı `/bin/sh` döner.
     */
    fun terminalShellGuestPath(config: SandboxConfig): String =
        if (GuestPath.resolve(config.rootfsDir, "/bin/bash")?.isFile == true) {
            "/bin/bash"
        } else {
            "/bin/sh"
        }

    /**
     * Etkileşimli kabuk: `/bin/bash --login` (varsa) yoksa `/bin/sh -l`.
     * PRoot ya da rootfs hazır değilse null (çağıran [preflight] ile nedeni verir).
     */
    fun terminalShell(
        config: SandboxConfig,
        netShell: Boolean = false,
        traceSyscalls: Boolean = false,
    ): GuestCommand? {
        if (config.prootBinary == null || !config.isInstalled()) return null
        val shellPath = terminalShellGuestPath(config)
        val shell = if (shellPath == "/bin/bash") {
            listOf(shellPath, "--login")
        } else {
            listOf(shellPath, "-l")
        }
        // Ayrıntı seviyesi YALNIZCA kullanıcı açıkça isterse (Sistem Durumu →
        // "PRoot syscall tanılaması"). BuildConfig.DEBUG ile otomatik açmak
        // cihazda her komutta onlarca "proot info: vpid … exited" satırı
        // basıyordu — kullanıcı buna "abuk subuk çıktı" dedi.
        val verboseLevel = if (traceSyscalls) PROOT_SYSCALL_TRACE_VERBOSE_LEVEL else null
        return command(
            config,
            shell,
            net = if (netShell) GuestNet.FULL else GuestNet.NONE,
            verboseLevel = verboseLevel,
        )
    }

    /** Başlatmadan önce tüm ön koşulları denetler. Asla fırlatmaz. */
    fun preflight(config: SandboxConfig): PreflightResult {
        val problems = ArrayList<PreflightProblem>()
        val details = ArrayList<String>()

        val proot = config.prootBinary
        if (proot == null || !proot.isFile || !proot.canExecute()) {
            problems += PreflightProblem.PROOT_MISSING
            details += "PRoot ikilisi çalıştırılamıyor: ${proot?.path ?: "tanımsız"}"
        }
        val loader = config.prootLoaderBinary
        if (loader == null || !loader.isFile || !loader.canExecute()) {
            problems += PreflightProblem.LOADER_MISSING
            details += "PRoot yükleyicisi çalıştırılamıyor: ${loader?.path ?: "tanımsız"}"
        }
        val tmp = config.prootTmpDir
        val tmpOk = tmp != null && runCatching {
            (tmp.isDirectory || tmp.mkdirs()) && tmp.canWrite()
        }.getOrDefault(false)
        if (!tmpOk) {
            problems += PreflightProblem.TMP_UNUSABLE
            details += "PRoot geçici dizini yazılabilir değil: ${tmp?.path ?: "tanımsız"}"
        }
        val check = config.rootfsCheck()
        when (check.status) {
            RootfsStatus.OK -> Unit
            RootfsStatus.MISSING -> {
                problems += PreflightProblem.ROOTFS_MISSING
                details += check.detail
            }
            RootfsStatus.MARKER_MISSING -> {
                problems += PreflightProblem.ROOTFS_NOT_INSTALLED
                details += check.detail
            }
            RootfsStatus.LAYOUT_BROKEN -> {
                problems += PreflightProblem.ROOTFS_BROKEN
                details += check.detail
            }
        }
        // Çalışma dizinleri: PRoot -w (/root) ve soket dizini (/tmp) olmadan
        // başlatma başarısız olur; eksikse oluştur (yalnız rootfs OK iken).
        if (problems.isEmpty()) {
            runCatching {
                File(config.rootfsDir, "root").let { if (!it.isDirectory) it.mkdirs() }
                File(config.rootfsDir, "tmp").let { if (!it.isDirectory) it.mkdirs() }
            }
        }
        return PreflightResult(problems, details)
    }

    /** Rootfs içinde guest PATH üzerinden çıplak bir program adını çözer (kabuksuz). */
    fun resolveGuestExecutable(config: SandboxConfig, name: String): String? {
        if (name.isBlank() || name.contains('/')) {
            return if (name.startsWith("/") && name.split('/').none { it == ".." }) name else null
        }
        for (dir in GUEST_PATH.split(':')) {
            val candidate = GuestPath.resolve(config.rootfsDir, "$dir/$name") ?: continue
            if (candidate.isFile && candidate.canExecute()) return "$dir/$name"
        }
        return null
    }

    /** Test ve tanılama için: host dosyası konuk yolu ile aynı rootfs altında mı? */
    internal fun isInsideRootfs(config: SandboxConfig, file: File): Boolean {
        val root = config.rootfsDir.absoluteFile.path.trimEnd('/') + "/"
        return file.absoluteFile.path.startsWith(root)
    }
}
