package com.xfolder.secure.vault.desktop

import java.io.File
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * X-Vault Masaüstü — arayüz uygulama modeli (ölümsüz, sıralanabilir).
 *
 * @param id dosya adı (`firefox.desktop`) — ızgara anahtarı.
 * @param execArgv Doğrulanmış konuk argv'si (kabuksuz çalıştırılır).
 * @param iconFile Çözülmüş host-tarafı simge dosyası (null → yer-tutucu).
 */
data class DesktopApp(
    val id: String,
    val name: String,
    val comment: String?,
    val execArgv: List<String>,
    val iconFile: File?,
    val categories: List<String>,
    val terminalApp: Boolean,
    val sourceName: String,
)

/**
 * X-Vault Masaüstü — uygulama deposu (tekil).
 *
 * [SandboxConfig.applicationsDirs] dizinlerini tarar, her `.desktop`
 * dosyasını [DesktopEntryParser] ile ayrıştırır, simgesini
 * [GuiIconResolver] ile çözer ve adı-sıralı listeyi [apps] akışında
 * yayınlar. [DesktopFileWatcher] kurulumları anında yakalar
 * (`apt install` → bekçi patlaması → [refresh]).
 *
 * Aynı dosya adı iki dizinde de varsa KULLANICI dizini kazanır
 * (sistem önce taranır, `associateBy` son-değeri tutar).
 */
@Singleton
class DesktopAppRepository @Inject constructor(
    private val config: SandboxConfig,
) {

    companion object {
        /** `TryExec` çıplak-ad araması yapılan konuk dizinleri. */
        internal val COMMON_BIN_DIRS = listOf("usr/bin", "bin", "usr/local/bin")
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    private val _apps = MutableStateFlow<List<DesktopApp>>(emptyList())
    val apps: StateFlow<List<DesktopApp>> = _apps.asStateFlow()

    private val watcher = DesktopFileWatcher(
        dirs = config.applicationsDirs(),
        scope = scope,
        onBurst = { scope.launch { refresh() } },
    )

    /** Dizinleri baştan tarar (IO iş parçacığında). */
    suspend fun refresh() = withContext(Dispatchers.IO) {
        val out = ArrayList<DesktopApp>(64)
        for (dir in config.applicationsDirs()) {
            val files = try {
                dir.listFiles { f -> f.isFile && f.name.endsWith(".desktop") }
                    ?.sortedBy { it.name }
                    ?: continue
            } catch (_: Exception) {
                continue
            }
            for (f in files) {
                try {
                    parseDesktopFile(f)?.let { out.add(it) }
                } catch (_: Exception) {
                    // Bozuk tek dosya taramayı öldürmez.
                }
            }
        }
        _apps.value = out
            .associateBy { it.id } // Aynı id: son (kullanıcı) kazanır.
            .values
            .sortedWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.name })
    }

    /** Bekçiyi başlatır (arayüz görünürken çağrılır). */
    fun startWatching() = watcher.start()

    /** Bekçiyi durdurur. */
    fun stopWatching() = watcher.stop()

    private fun parseDesktopFile(f: File): DesktopApp? {
        val len = try {
            if (!f.isFile) return null
            f.length()
        } catch (_: Exception) {
            return null
        }
        if (len <= 0 || len > DesktopEntryParser.MAX_FILE_CHARS) return null
        val text = try {
            f.readText(Charsets.UTF_8)
        } catch (_: Exception) {
            return null
        }
        val e = DesktopEntryParser.parse(text, f.name) ?: return null
        if (!tryExecSatisfied(e.tryExec)) return null
        return DesktopApp(
            id = f.name,
            name = e.name,
            comment = e.comment,
            execArgv = e.execArgv,
            iconFile = GuiIconResolver.resolve(e.icon, config),
            categories = e.categories,
            terminalApp = e.terminalApp,
            sourceName = f.name,
        )
    }

    /**
     * Şartname `TryExec`: ikili yoksa giriş atlanır. Konuk-mutlak yol
     * doğrudan, çıplak ad [COMMON_BIN_DIRS] içinde aranarak denetlenir
     * (host-tarafı yaklaşık denetim — NTP değil, yalnızca ön-eleme).
     */
    internal fun tryExecSatisfied(tryExec: String?): Boolean {
        if (tryExec.isNullOrBlank()) return true
        return try {
            if (tryExec.startsWith("/")) {
                config.guestToHost(tryExec)?.isFile == true
            } else {
                if ('/' in tryExec || tryExec == "." || tryExec == "..") return false
                COMMON_BIN_DIRS.any { File(config.rootfsDir, "$it/$tryExec").isFile }
            }
        } catch (_: Exception) {
            false
        }
    }
}
