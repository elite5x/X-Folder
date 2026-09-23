package com.xfolder.secure.vault.desktop

import java.io.File
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * X-Vault Masaüstü — başlatma hata kodları.
 */
enum class LaunchError(val code: Int, val message: String) {
    SANDBOX_MISSING(1, "sandbox kurulu değil"),
    BACKEND_MISSING(2, "sandbox çalıştırıcısı bulunamadı"),
    DISPLAY_NOT_READY(3, "X11 ekranı hazır değil"),
    INVALID_EXEC(4, "geçersiz çalıştırılabilir"),
    SPAWN_FAILED(5, "işlem başlatılamadı"),
}

/** Başlatma sonucu (arayüz bunları tüketir). */
sealed interface LaunchResult {
    /**
     * Konuk işlemi başlatıldı (ayrık; çıktı yoksayılır).
     * @param pid işlem kimliği; platform vermiyorsa -1 (bilinmiyor).
     */
    data class Started(val pid: Long, val appName: String) : LaunchResult

    /** Terminal uygulaması: GUI yerine uçbirimde açılmalı. */
    data class NeedsTerminal(val app: DesktopApp) : LaunchResult

    data class Failed(val error: LaunchError, val detail: String?) : LaunchResult
}

/**
 * İşlem-üretim soyutlaması (testlerde sahte-gerçekleme takılır).
 * @return üretilen işlemin PID'si; platform PID'yi vermiyorsa -1
 *         (`PID_UNKNOWN`).
 */
interface GuiProcessRunner {
    fun spawn(argv: List<String>, env: Map<String, String>, workDir: File?): Long
}

/** PID çıkarılamadığında dönen değer (yalnızca bilgilendirici). */
private const val PID_UNKNOWN: Long = -1L

/**
 * İşlem PID'si — en-iyi-çaba.
 *
 * `java.lang.Process.pid()` platform **37.2**'de eklendi; `compileSdk = 37`
 * ile derlenirken ÇÖZÜMLENMEZ ("Unresolved reference 'pid'"). Bu yüzden
 * yansıma ile çağrılır: destekleyen platformlarda gerçek PID, aksi hâlde
 * [PID_UNKNOWN] döner. Değer yalnızca bilgilendirici UI olayı taşır —
 * süreç yönetimi PID'ye BAĞLI DEĞİLDİR.
 */
private fun Process.bestEffortPid(): Long = try {
    when (val v = javaClass.getMethod("pid").invoke(this)) {
        is Long -> v
        is Int -> v.toLong()
        else -> PID_UNKNOWN
    }
} catch (_: Throwable) {
    PID_UNKNOWN
}

/** `ProcessBuilder` gerçeklemesi (çıktılar /dev/null — GUI sessizdir). */
class ProcessBuilderRunner @Inject constructor() : GuiProcessRunner {
    override fun spawn(argv: List<String>, env: Map<String, String>, workDir: File?): Long {
        // NOT: Android'in android.jar'ında `ProcessBuilder.Redirect.DISCARD` YOK
        // (JDK 9 eklentisi) → `/dev/null` dosyasına yönlendirme kullanılır;
        // `redirectOutput(File)` / `redirectError(File)` API 1'den beri var.
        val devNull = File("/dev/null")
        val pb = ProcessBuilder(argv)
            .directory(workDir)
            .redirectOutput(devNull)
            .redirectError(devNull)
        pb.environment().putAll(env)
        return pb.start().bestEffortPid()
    }
}

// ─────────────────────────────────────────────
//  Saf komut-kurucular (saf-JVM testleriyle doğrulanır).
//  KRİTİK: hiçbir yerde kabuk yoktur — her şey argv dizisidir.
// ─────────────────────────────────────────────

/** Konuk argv'si: `env DISPLAY=:0 <exec…>` (konuk-içi ortam, kabuksuz). */
fun buildGuestArgv(execArgv: List<String>, display: String): List<String> =
    listOf("env", "DISPLAY=$display") + execArgv

/** VNC konuk argv'si — aynı sözleşme, VNC display'i (`:1`) kullanılır. */
fun buildVncGuestArgv(execArgv: List<String>, vncDisplay: String): List<String> =
    buildGuestArgv(execArgv, vncDisplay)

/**
 * Host argv'si (proot-distro kipi):
 * `proot-distro login <dağıtım> --bind X … -- env DISPLAY=:0 <exec…>`.
 *
 * @deprecated X11 soket bind'i artık kullanılmıyor — VNC (TCP) için
 * [buildVncDistroHostArgv] kullanın. Geriye dönük test uyumu için korunur.
 */
@Deprecated("VNC kullanın")
fun buildDistroHostArgv(
    config: SandboxConfig,
    endpoint: DisplayEndpoint,
    guestArgv: List<String>,
): List<String> {
    val out = ArrayList<String>(config.loginPrefix.size + guestArgv.size + 8)
    out.addAll(config.loginPrefix)
    out.addAll(endpoint.bindArgs("--bind", config.bindAllowRoots))
    for ((h, g) in config.effectiveExtraBinds) {
        out.add("--bind")
        out.add("$h:$g")
    }
    out.add("--")
    out.addAll(guestArgv)
    return out
}

/**
 * VNC host argv'si (proot-distro kipi) — X11 soket bind'i YOK,
 * yalnızca extraBinds + konuk argv. VNC TCP `localhost:5900` üzerinden
 * çalışır, bağlama gerektirmez.
 */
fun buildVncDistroHostArgv(
    config: SandboxConfig,
    @Suppress("UNUSED_PARAMETER") vncEndpoint: VncEndpoint,
    guestArgv: List<String>,
): List<String> {
    val out = ArrayList<String>(config.loginPrefix.size + guestArgv.size + 8)
    out.addAll(config.loginPrefix)
    for ((h, g) in config.effectiveExtraBinds) {
        out.add("--bind")
        out.add("$h:$g")
    }
    out.add("--")
    out.addAll(guestArgv)
    return out
}

/**
 * Host argv'si (doğrudan proot kipi) — uçbirim yoluyla AYNI sözleşme:
 * `proot -r <rootfs> -0 --kill-on-exit -w / -b /dev -b /proc -b X …
 * env DISPLAY=:0 <exec…>`.
 *
 * `-0` (sahte-root) GUI uygulamaları için gerekli (/etc, /usr/lib yazmaları);
 * `--kill-on-exit` iz/takılı süreç bırakmaz; `/dev`+`/proc` GUI'nin
 * temel cihaz/bilgi düğümleri içindir (X11 soketi ayrı bind edilir).
 *
 * @deprecated VNC (TCP) için [buildVncDirectProotArgv] kullanın.
 */
@Deprecated("VNC kullanın")
fun buildDirectProotArgv(
    config: SandboxConfig,
    endpoint: DisplayEndpoint,
    guestArgv: List<String>,
): List<String> {
    val proot = requireNotNull(config.directProotBinary) {
        "doğrudan kip için directProotBinary gerekli"
    }
    val out = ArrayList<String>(guestArgv.size + 10)
    out.add(proot.absolutePath)
    out.add("-r")
    out.add(config.rootfsDir.absolutePath)
    out.add("-0")
    out.add("--kill-on-exit")
    out.add("-w")
    out.add("/")
    out.add("-b")
    out.add("/dev")
    out.add("-b")
    out.add("/proc")
    out.addAll(endpoint.bindArgs("-b", config.bindAllowRoots))
    for ((h, g) in config.effectiveExtraBinds) {
        out.add("-b")
        out.add("$h:$g")
    }
    out.addAll(guestArgv)
    return out
}

/**
 * VNC host argv'si (doğrudan proot kipi) — X11 bind'i YOK, yalnızca
 * `/dev`+`/proc`+extraBinds. DISPLAY `VncEndpoint.display` ile verilir.
 */
fun buildVncDirectProotArgv(
    config: SandboxConfig,
    @Suppress("UNUSED_PARAMETER") vncEndpoint: VncEndpoint,
    guestArgv: List<String>,
): List<String> {
    val proot = requireNotNull(config.directProotBinary) {
        "doğrudan kip için directProotBinary gerekli"
    }
    val out = ArrayList<String>(guestArgv.size + 10)
    out.add(proot.absolutePath)
    out.add("-r")
    out.add(config.rootfsDir.absolutePath)
    out.add("-0")
    out.add("--kill-on-exit")
    out.add("-w")
    out.add("/")
    out.add("-b")
    out.add("/dev")
    out.add("-b")
    out.add("/proc")
    // X11 soket bind'i kaldırıldı — VNC TCP localhost:5900 kullanır
    for ((h, g) in config.effectiveExtraBinds) {
        out.add("-b")
        out.add("$h:$g")
    }
    out.addAll(guestArgv)
    return out
}

/**
 * Çalıştırılabilir doğrulaması (fail-closed):
 *  - Boş argv / boş program → [LaunchError.INVALID_EXEC].
 *  - `/` içeren program GÖRECELİ olamaz (`bin/x` yasak, `/bin/x` serbest).
 *  - Mutlak yolda `..` bileşeni yasaktır (hapsetme).
 *  - Çıplak adlar (`firefox`) konuk PATH'inde aranır (proot içinde çözülür).
 */
fun validateExecArgv(argv: List<String>): LaunchError? {
    if (argv.isEmpty() || argv.size > DesktopEntryParser.MAX_ARGV) {
        return LaunchError.INVALID_EXEC
    }
    val prog = argv[0]
    if (prog.isBlank() || prog.length > DesktopEntryParser.MAX_ARG_CHARS) {
        return LaunchError.INVALID_EXEC
    }
    if ('/' in prog) {
        if (!prog.startsWith("/")) return LaunchError.INVALID_EXEC
        if (prog.split('/').contains("..")) return LaunchError.INVALID_EXEC
    } else if (prog == "." || prog == "..") {
        return LaunchError.INVALID_EXEC
    }
    if (argv.any { it.length > DesktopEntryParser.MAX_ARG_CHARS }) {
        return LaunchError.INVALID_EXEC
    }
    return null
}

/**
 * PRoot konuk-GUI başlatıcısı (tekil) — VNC tabanlı.
 *
 * Akış: sandbox kurulu mu? → argv geçerli mi? → terminal uygulaması mı?
 * → VNC ekran hazır mı ([VncDisplayService.ensureReady] → localhost:5900)
 * → ayrık proot işlem üret. X11 soket bind'i yoktur; DISPLAY=:1 VNC
 * sunucusuna (Xvfb :1 + x11vnc/TigerVNC) işaret eder.
 * Herhangi bir adım başarısızsa [LaunchResult.Failed].
 */
@Singleton
class ProotGuiLauncher @Inject constructor(
    private val config: SandboxConfig,
    private val vncService: VncDisplayService,
    private val runner: GuiProcessRunner,
) {

    suspend fun launch(app: DesktopApp): LaunchResult =
        withContext(Dispatchers.IO) {
            if (!config.isInstalled()) {
                return@withContext LaunchResult.Failed(
                    LaunchError.SANDBOX_MISSING, config.distroName,
                )
            }
            validateExecArgv(app.execArgv)?.let {
                return@withContext LaunchResult.Failed(it, app.sourceName)
            }
            if (app.terminalApp) {
                return@withContext LaunchResult.NeedsTerminal(app)
            }
            val status = vncService.ensureReady()
            val ready = status as? VncStatus.Ready
                ?: return@withContext LaunchResult.Failed(
                    LaunchError.DISPLAY_NOT_READY,
                    (status as? VncStatus.Failed)?.error?.message,
                )
            val endpoint = ready.endpoint
            val guest = buildVncGuestArgv(app.execArgv, endpoint.display)
            val host = try {
                if (config.useDirectProot) {
                    buildVncDirectProotArgv(config, endpoint, guest)
                } else {
                    buildVncDistroHostArgv(config, endpoint, guest)
                }
            } catch (e: Exception) {
                return@withContext LaunchResult.Failed(
                    LaunchError.BACKEND_MISSING, e.message,
                )
            }
            try {
                val env = endpoint.env().toMutableMap()
                config.prootTmpDir?.let { tmp ->
                    try { java.io.File(tmp.absolutePath).mkdirs() } catch (_: Exception) {}
                    env["PROOT_TMP_DIR"] = tmp.absolutePath
                }
                val pid = runner.spawn(host, env, config.rootfsDir)
                LaunchResult.Started(pid, app.name)
            } catch (e: Exception) {
                LaunchResult.Failed(LaunchError.SPAWN_FAILED, e.message)
            }
        }
}
