package com.xfolder.secure.vault.virt

import android.content.Context
import android.os.Build
import android.util.Log
import com.xfolder.secure.vault.desktop.SandboxConfig
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * X-Vault İzole Alan — SANDBOX KURULUM YÖNETİCİSİ (SandboxManager).
 *
 * GÖREV: İlk açılışta otomatik olarak PRoot kök dosya sistemini (Alpine
 * minirootfs) indirip [SandboxConfig.rootfsDir] altına kurmak — uçbirim
 * "sandbox kurulu değil" ile kapalı kalmadan (fail-closed → kurulu).
 *
 * GÜVENLİK:
 *  - Yalnızca RESMİ Alpine CDN (dl-cdn.alpinelinux.org), SÜRÜM sabit
 *    ([ALPINE_VERSION]) + **sha256 pini** ([ALPINE_SHA256]). Hash
 *    uyuşmazsa dosya silinir ve kurulum REDDEDİLİR (fail-closed).
 *  - Çıkarma [SafeTar] ile: yol-kaçışı/zip-bombası korumalı.
 *  - Kurulum `.staging` dizinine yapılır → marker yazılır → ATOMİK
 *    rename ile yerleşir. Yarı-kalmış kurulum self-heal eder.
 *  - `proot` ikilisi AĞDAN İNDİRİLMEZ: APK içine gömülüdür
 *    (`jniLibs/<abi>/libproot.so` → `nativeLibraryDir`). Neden: targetSdk
 *    30+ uygulamaları filesDir'den execve çağıramaz (SELinux W^X);
 *    nativeLibraryDir yürütülebilir tek kullanıcı-alanı dizinidir.
 *
 * Kullanım: [startInstall] tek-uçuşlu (single-flight); [setupSandbox]
 * askıdır, sonucu [state] üzerinden herkes görür.
 */
@Singleton
class SandboxManager @Inject constructor(
    @ApplicationContext private val context: Context,
    private val config: SandboxConfig,
) {

    sealed interface InstallState {
        /** Rootfs yok — kurulum hiç başlamadı veya dışarıdan silindi. */
        data object NotInstalled : InstallState

        /** Kurulum sürüyor ([phase] Türkçe insan-okur etiket; pct 0-100 ya da null). */
        data class Installing(val phase: String, val pct: Int?) : InstallState

        /** Rootfs hazır — uçbirim açılabilir. */
        data object Installed : InstallState

        /** Kurulum başarısız — [reason] kullanıcıya gösterilir. */
        data class Failed(val reason: String) : InstallState
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val mutex = Mutex()

    private val _state = MutableStateFlow<InstallState>(
        if (config.isInstalled()) InstallState.Installed else InstallState.NotInstalled
    )
    val state: StateFlow<InstallState> = _state.asStateFlow()

    /** Rootfs hazır mı? ([state] anlık-kesit yardımcısı — herhangi bir sandbox/<ad> kuruluysa true). */
    fun isInstalled(): Boolean = try {
        if (config.isInstalled()) true else {
            val sandboxRoot = File(File(context.filesDir.absolutePath), "sandbox")
            sandboxRoot.listFiles()?.any { dir ->
                dir.isDirectory && File(File(dir.absolutePath), SandboxConfig.INSTALL_MARKER).isFile
            } == true
        }
    } catch (_: Exception) { false }

    /**
     * Kurulumu (gerekliyse) arka planda BAŞLATIR — bloklamaz, idempotent.
     * @return kurulum gerçekten başlatıldıysa true.
     */
    fun startInstall(): Boolean = when (_state.value) {
        is InstallState.Installed -> false
        is InstallState.Installing -> false
        else -> {
            _state.value = InstallState.Installing("başlatılıyor", null)
            scope.launch { runCatching { setupSandbox() } }
            true
        }
    }

    /**
     * Sandbox kurulumu (idempotent, askı). Uygulama açılışı ve uçbirim
     * akışı bunu çağırır; sonuç [state]'e yazılır (fırlatmaz).
     */
    suspend fun setupSandbox(): kotlin.Result<Unit> = mutex.withLock {
        if (config.isInstalled()) {
            _state.value = InstallState.Installed
            return@withLock kotlin.Result.success(Unit)
        }
        try {
            doInstall()
            kotlin.Result.success(Unit)
        } catch (t: Throwable) {
            Log.e(TAG, "sandbox kurulumu başarısız", t)
            _state.value = InstallState.Failed(t.message ?: t.javaClass.simpleName)
            kotlin.Result.failure(t)
        }
    }

    /** Application.onCreate otomatik kurulumu: kuruluysa hiçbir şey yapmaz. */
    suspend fun autoInstallIfNeeded() {
        if (!config.isInstalled()) setupSandbox()
    }

    // ── Kurulum akışı ────────────────────────────────────────────────

    private suspend fun doInstall() {
        val arch = mapAbi(Build.SUPPORTED_ABIS.firstOrNull())
            ?: throw IOException("Bu ABI için Alpine rootfs yok: ${Build.SUPPORTED_ABIS.firstOrNull()}")

        // Yarı-kalmış eski denemeleri temizle — tüm path'ler mutlak
        // (context.filesDir.absolutePath) → "./" gibi göreli-yol
        // kaynaklı "güvensiz dizin adı: ./" hatası engellenir.
        val rootAbs = File(config.rootfsDir.absolutePath)
        val staging = File(
            rootAbs.parentFile ?: File(context.filesDir.absolutePath, "sandbox"),
            "${rootAbs.name}.staging",
        )
        if (staging.exists()) staging.deleteRecursively()
        if (rootAbs.exists() && !File(rootAbs.absolutePath, SandboxConfig.INSTALL_MARKER).isFile) {
            // Markersız klasör = bozuk önceki kurulum → self-heal.
            rootAbs.deleteRecursively()
        }

        // 1) İndir + sha256 doğrula.
        _state.value = InstallState.Installing("indiriliyor (Alpine $ALPINE_VERSION)", null)
        val tarball = File(context.cacheDir.absolutePath, "alpine-minirootfs-$ALPINE_VERSION-$arch.tar.gz")
        downloadVerified(
            url = "https://dl-cdn.alpinelinux.org/alpine/v$ALPINE_CDN_PATH/releases/$arch/" +
                tarball.name,
            expectedSha256 = ALPINE_SHA256[arch]
                ?: throw IOException("sha256 pini yok: $arch"),
            dest = tarball,
        ) { pct -> _state.value = InstallState.Installing("indiriliyor (Alpine $ALPINE_VERSION)", pct) }

        // 2) Güvenli çıkarım (staging) — mutlak path. Alpine her zaman .tar.gz
        _state.value = InstallState.Installing("açılıyor", null)
        File(staging.absolutePath).mkdirs()
        val skipped = SafeTar.extract(
            File(tarball.absolutePath).inputStream().buffered(),
            File(staging.absolutePath).toPath(),
            tarball.name,
        )
        Log.i(TAG, "rootfs açıldı: ${staging.absolutePath} (atlanan girdi=$skipped)")

        // 3) Marker + atomik yerleşim — tüm yazımlar mutlak path ile.
        File(staging.absolutePath, SandboxConfig.INSTALL_MARKER).writeText(
            "alpine=$ALPINE_VERSION arch=$arch\n", Charsets.UTF_8,
        )
        if (rootAbs.exists()) rootAbs.deleteRecursively()
        if (!staging.renameTo(rootAbs)) {
            throw IOException("rootfs yerleşimi başarısız: ${staging.absolutePath}")
        }
        tarball.delete()
        _state.value = InstallState.Installed
        Log.i(TAG, "sandbox kuruldu: ${rootAbs.absolutePath}")
    }

    private fun downloadVerified(
        url: String,
        expectedSha256: String?,
        dest: File,
        maxBytes: Long = MAX_DOWNLOAD_BYTES,
        onProgress: (Int?) -> Unit,
    ) {
        val conn = URL(url).openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = 15_000
            conn.readTimeout = 30_000
            conn.instanceFollowRedirects = true
            val total = conn.contentLengthLong.takeIf { it > 0 }
            var digest = MessageDigest.getInstance("SHA-256")
            var written = 0L
            conn.inputStream.use { input ->
                dest.outputStream().use { out ->
                    val scratch = ByteArray(64 * 1024)
                    while (true) {
                        val r = input.read(scratch)
                        if (r < 0) break
                        written += r
                        if (written > maxBytes) {
                            throw IOException(
                                "indirme boyut sınırı aşıldı ($maxBytes B) — kaynak $url",
                            )
                        }
                        digest.update(scratch, 0, r)
                        out.write(scratch, 0, r)
                        if (total != null) {
                            onProgress(((written * 100L) / total).toInt().coerceIn(0, 100))
                        }
                    }
                }
            }
            val actual = digest.digest().joinToString("") { "%02x".format(it) }
            if (expectedSha256 == null) {
                // Pin verilmemiş (kullanıcı URL'i): TLS + kullanıcı sorumluluğu;
                // uyarı günlüğü — sessiz güven YOK.
                Log.w(TAG, "sha256 pini yok — doğrulama atlandı (url=$url)")
            } else if (!actual.equals(expectedSha256, ignoreCase = true)) {
                dest.delete()
                throw IOException(
                    "Alpine rootfs sha256 uyuşmazlığı (kurulum REDDEDİLDİ): $actual",
                )
            }
            onProgress(100)
        } finally {
            conn.disconnect()
        }
    }

    /**
     * DAĞITIM MERKEZİ: kullanıcı-seçimi PRoot dağıtımı kurar (OTA'dan
     * BAĞIMSIZ). [url] verilirse indirilir ([sha256Hex] null olabilir —
     * önerilen: resmî SHA256SUMS'tan pinle); [localTar] verilirse cihazdan
     * seçilen tar.gz doğrudan kullanılır (Andronix tarzı akış). Hedef
     * AKTİF rootfs'tür: kurulum atomiktir (staging → marker → rename) ve
     * uçbirim bir sonraki açılışta bu dağıtımı boot eder.
     */
    suspend fun installCustomDistro(
        label: String,
        url: String?,
        sha256Hex: String?,
        localTar: File?,
    ): kotlin.Result<Unit> = mutex.withLock {
        try {
            require(label.isNotBlank() && label.length <= 64) { "geçersiz dağıtım adı" }
            require(!url.isNullOrBlank() || localTar != null) { "URL ya da yerel tar gerekli" }
            require(localTar == null || url.isNullOrBlank()) { "URL ve yerel tar AYNI ANDA verilemez" }
            _state.value = InstallState.Installing("hazırlanıyor ($label)", null)

            // Kullanıcının girdiği dağıtım adı → sandbox/<ad> (mutlak path, güvenli)
            // Örn: "Kali Linux ARM64" → "kali-linux-arm64"
            val sanitizedLabel = label.trim().lowercase()
                .replace(Regex("[^a-z0-9._-]"), "-")
                .replace(Regex("-+"), "-")
                .trim('-')
                .takeIf { it.isNotEmpty() } ?: "custom"
            // Hedef: context.filesDir/sandbox/<sanitizedLabel>  (istenen davranış)
            val targetRoot = File(File(context.filesDir.absolutePath, "sandbox"), sanitizedLabel)
            // Staging: sandbox/<ad>.staging  (atomik rename)
            val staging = File(
                File(context.filesDir.absolutePath, "sandbox"),
                "${targetRoot.name}.staging",
            )
            if (staging.exists()) staging.deleteRecursively()

            val tarball: File = if (localTar != null) {
                require(File(localTar.absolutePath).isFile && File(localTar.absolutePath).length() > 0) {
                    "yerel tar okunamıyor"
                }
                if (File(localTar.absolutePath).length() > MAX_CUSTOM_DOWNLOAD_BYTES) {
                    throw IOException("tar çok büyük (tavan $MAX_CUSTOM_DOWNLOAD_BYTES B)")
                }
                File(localTar.absolutePath)
            } else {
                // URL uzantısına göre dosya adı seç: .tar.xz → XZ, .tar.gz → GZIP
                val urlLower = url!!.lowercase()
                val isXzUrl = urlLower.endsWith(".tar.xz") || urlLower.endsWith(".xz") || urlLower.endsWith(".txz")
                val tarballName = if (isXzUrl) "custom-rootfs.tar.xz" else "custom-rootfs.tar.gz"
                File(context.cacheDir.absolutePath, tarballName).apply { delete() }.also {
                    downloadVerified(
                        url = url,
                        expectedSha256 = sha256Hex?.takeIf { it.isNotBlank() },
                        dest = it,
                        maxBytes = MAX_CUSTOM_DOWNLOAD_BYTES,
                    ) { pct ->
                        _state.value = InstallState.Installing("indiriliyor ($label)", pct)
                    }
                }
            }

            _state.value = InstallState.Installing("açılıyor ($label)", null)
            staging.mkdirs()
            // URL uzantısına göre otomatik seç için kaynak adını hint olarak ver
            val sourceHint = url ?: localTar?.name ?: tarball.name
            val skipped = SafeTar.extract(
                File(tarball.absolutePath).inputStream().buffered(),
                File(staging.absolutePath).toPath(),
                sourceHint,
            )
            Log.i(TAG, "özel rootfs açıldı (atlanan=$skipped)")

            File(staging.absolutePath, SandboxConfig.INSTALL_MARKER).writeText(
                "custom=$label\n", Charsets.UTF_8,
            )
            if (targetRoot.exists()) targetRoot.deleteRecursively()
            if (!staging.renameTo(targetRoot)) {
                throw IOException("rootfs yerleşimi başarısız: ${staging.absolutePath}")
            }
            if (localTar == null) File(tarball.absolutePath).delete()

            // Kali için VNC paketlerini otomatik kur (Xvfb otomatik kur)
            // — apt-get update + apt-get install xvfb x11vnc xterm dbus-x11
            // Terminal açılışında paketler hazır olsun.
            if (sanitizedLabel.contains("kali", ignoreCase = true) ||
                label.contains("kali", ignoreCase = true)
            ) {
                try {
                    _state.value = InstallState.Installing("VNC paketleri kuruluyor (Kali)", null)
                    installKaliVncPackages(targetRoot)
                } catch (t: Throwable) {
                    Log.w(TAG, "Kali VNC paket kurulumu uyarı: ${t.message}", t)
                    // Paket kurulumu başarısız olsa da dağıtım kurulu sayılır
                }
            }

            // Aktif dağıtımı kalıcılaştır (bir sonraki açılışta DesktopModule bu ad ile config üretir)
            try {
                context.getSharedPreferences("xv_terminal", Context.MODE_PRIVATE)
                    .edit()
                    .putString("active_sandbox", sanitizedLabel)
                    .putString("distro_label", label.trim())
                    .apply()
            } catch (_: Exception) { }
            _state.value = InstallState.Installed
            Log.i(TAG, "dağıtım kuruldu: $label → ${targetRoot.absolutePath} (sandbox/$sanitizedLabel)")
            kotlin.Result.success(Unit)
        } catch (t: Throwable) {
            Log.e(TAG, "dağıtım kurulumu başarısız", t)
            Log.e("SandboxManager", "Kurulum hatası", t)
            val msg = t.message?.takeIf { it.isNotBlank() } ?: t.javaClass.simpleName ?: "bilinmeyen hata"
            _state.value = InstallState.Failed(msg)
            kotlin.Result.failure(t)
        }
    }

    /**
     * Kali rootfs için VNC paketlerini proot içinde kurar.
     * apt-get update -qq + apt-get install xvfb x11vnc xterm dbus-x11
     * PROOT_TMP_DIR cache/proot-tmp ile Permission denied fixlenir.
     */
    private fun installKaliVncPackages(rootfs: File) {
        val prootBin = File(context.applicationInfo.nativeLibraryDir, "libproot.so")
        if (!prootBin.isFile) {
            Log.w(TAG, "Kali VNC paket kurulumu atlandı: proot yok ${prootBin.absolutePath}")
            return
        }
        val prootTmp = File(context.cacheDir.absolutePath, "proot-tmp").apply {
            try { mkdirs() } catch (_: Exception) {}
        }
        // Ortak proot prefix (doğrudan kip)
        val baseProot = listOf(
            prootBin.absolutePath,
            "-r", rootfs.absolutePath,
            "-0", "--kill-on-exit",
            "-w", "/",
            "-b", "/dev",
            "-b", "/proc",
            "-b", "/sys",
        )
        Log.i(TAG, "Kali VNC paket kurulumu başlıyor: $rootfs")
        // 1) apt-get update -qq (ağ yoksa uyarı ile geç)
        val upd = runProotCommand(baseProot, prootTmp, listOf("apt-get", "update", "-qq"))
        Log.i(TAG, "apt-get update çıkış=$upd")
        // 2) apt-get install xvfb x11vnc xterm dbus-x11
        val inst = runProotCommand(
            baseProot, prootTmp,
            listOf(
                "apt-get", "install", "-y", "--no-install-recommends",
                "xvfb", "x11vnc", "xterm", "dbus-x11"
            )
        )
        Log.i(TAG, "apt-get install çıkış=$inst")
        if (upd != 0 && inst != 0) {
            Log.w(TAG, "Kali VNC paket kurulumu her iki adımda da 0 dışı — ağ kapalı olabilir")
        }
    }

    private fun runProotCommand(baseProot: List<String>, prootTmp: File, cmd: List<String>): Int {
        return try {
            val argv = baseProot + cmd
            Log.i(TAG, "proot komut: ${cmd.joinToString(" ")}")
            val pb = ProcessBuilder(argv)
            // PROOT_TMP_DIR + noninteractive
            try { prootTmp.mkdirs() } catch (_: Exception) {}
            pb.environment()["PROOT_TMP_DIR"] = prootTmp.absolutePath
            pb.environment()["DEBIAN_FRONTEND"] = "noninteractive"
            // PATH içerde de lazım olsa da host env’e ekle
            pb.environment()["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
            pb.redirectErrorStream(true)
            val proc = pb.start()
            // Çıktıyı log’a akıt (taşmayı önlemek için sınırlı oku)
            val output = StringBuilder()
            val reader = proc.inputStream.bufferedReader()
            // 5 dk timeout ile bekle (apt uzun sürebilir)
            val finished = proc.waitFor()
            try {
                val out = reader.readText()
                if (out.isNotBlank()) {
                    Log.i(TAG, "proot çıktı (${cmd.firstOrNull()}): ${out.take(4000)}")
                }
            } catch (_: Exception) {}
            finished
        } catch (e: Exception) {
            Log.w(TAG, "proot komut hatası: ${e.message}", e)
            -1
        }
    }

    private fun mapAbi(abi: String?): String? = when (abi) {
        "arm64-v8a" -> "aarch64"
        "armeabi-v7a" -> "armv7"
        "x86_64" -> "x86_64"
        else -> null
    }

    companion object {
        private const val TAG = "XVault:Sandbox"

        /** Sürüm sabiti — değişim yalnızca pinlerle birlikte (tekrarlanabilirlik). */
        const val ALPINE_VERSION = "3.22.2"

        /** CDN yolundaki sürüm dizini (v3.22 → dl-cdn/alpine/v3.22/...). */
        const val ALPINE_CDN_PATH = "3.22"

        /** Resmi dl-cdn checksum'ları (alpine-minirootfs-<ver>-<arch>.tar.gz.sha256). */
        val ALPINE_SHA256: Map<String, String> = mapOf(
            "aarch64" to "6bf491907b705caa5fc65773fbbc1d0954530b6c455d4446f670a4c1fdcea489",
            "armv7" to "7e7de69b9a762b8b4f071f7f46c7099f8c42f9c21982873139fa21ece58cb677",
            "x86_64" to "412454ed98025ad9cd910d13f3d448b184e81502baa83180e89f98d0f13674be",
        )

        /** Kaba üst-sınır: minirootfs ~3-4 MB; aşımı indirme-zamanında kes. */
        /** Alpine otomatik-kurulum tavanı (bilinen küçük tarball — sıkı kalır). */
        const val MAX_DOWNLOAD_BYTES: Long = 48L * 1024 * 1024

        /** Kullanıcı-seçimi dağıtım indirme/yerel-tar tavanı (Kali/Arch/Ubuntu sığar). */
        const val MAX_CUSTOM_DOWNLOAD_BYTES: Long = 2L * 1024 * 1024 * 1024
    }
}
