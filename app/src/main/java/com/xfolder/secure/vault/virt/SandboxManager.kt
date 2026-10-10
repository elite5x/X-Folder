package com.xfolder.secure.vault.virt

import android.content.Context
import android.os.Build
import android.util.Log
import com.xfolder.secure.boot.LiveLogRepository
import com.xfolder.secure.vault.desktop.SandboxConfig
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardOpenOption
import java.security.MessageDigest
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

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
    private val liveLogs: LiveLogRepository,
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
    /** Son bütünlük denetimi (UI ayrıntısı için). */
    fun rootfsCheck(): RootfsCheck = config.rootfsCheck()
    val state: StateFlow<InstallState> = _state.asStateFlow()

    /** Rootfs hazır mı? ([state] anlık-kesit yardımcısı.) */
    fun isInstalled(): Boolean = config.isInstalled()

    /**
     * Kurulumu (gerekliyse) arka planda BAŞLATIR — bloklamaz, idempotent.
     * @return kurulum gerçekten başlatıldıysa true.
     */
    fun startInstall(force: Boolean = false): Boolean = when (_state.value) {
        is InstallState.Installing -> false
        is InstallState.Installed -> if (!force && config.isInstalled()) {
            liveLogs.info("sandbox", "Etkin rootfs mevcut; yeniden indirme atlandı")
            scope.launch {
                mutex.withLock {
                    runCatching { RootfsInstallTransaction.recover(config.rootfsDir) }
                        .onSuccess(::logRecovery)
                        .onFailure { failure ->
                            Log.w(TAG, "rootfs artıkları denetlenemedi", failure)
                            liveLogs.warning(
                                "sandbox",
                                "Rootfs kurtarma/artık denetimi başarısız: ${installFailureMessage(failure)}",
                            )
                        }
                }
            }
            false
        } else {
            _state.value = InstallState.Installing("başlatılıyor", null)
            scope.launch { runCatching { setupSandbox(force) } }
            true
        }
        else -> {
            _state.value = InstallState.Installing("başlatılıyor", null)
            scope.launch { runCatching { setupSandbox(force) } }
            true
        }
    }

    /**
     * Sandbox kurulumu (idempotent, askı). Uygulama açılışı ve uçbirim
     * akışı bunu çağırır; sonuç [state]'e yazılır (fırlatmaz).
     */
    suspend fun setupSandbox(force: Boolean = false): kotlin.Result<Unit> =
        withContext(Dispatchers.IO) {
            mutex.withLock {
                try {
                    logRecovery(RootfsInstallTransaction.recover(config.rootfsDir))
                    val rootfsCheck = config.rootfsCheck()
                    liveLogs.info("sandbox", "Rootfs kurulum öncesi denetim: ${rootfsCheck.status} — ${rootfsCheck.detail}")
                    if (!force && rootfsCheck.ok) {
                        _state.value = InstallState.Installed
                        return@withLock kotlin.Result.success(Unit)
                    }
                    doInstall()
                    kotlin.Result.success(Unit)
                } catch (t: Throwable) {
                    if (t is CancellationException) {
                        _state.value = if (runCatching { config.isInstalled() }.getOrDefault(false)) {
                            InstallState.Installed
                        } else {
                            InstallState.NotInstalled
                        }
                        throw t
                    }
                    Log.e(TAG, "sandbox kurulumu başarısız", t)
                    liveLogs.error("sandbox", "Alpine rootfs kurulumu başarısız: ${installFailureMessage(t)}", t)
                    _state.value = InstallState.Failed(installFailureMessage(t))
                    kotlin.Result.failure(t)
                }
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

        // Yarı-kalmış staging'i temizle; etkin rootfs indirme ve doğrulama
        // başarıyla bitene dek korunur.
        val staging = RootfsInstallTransaction.stagingPath(config.rootfsDir)
        if (!RootfsInstallTransaction.clearStaging(config.rootfsDir)) {
            throw IOException("eski staging rootfs temizlenemedi: ${staging.path}")
        }

        // 1) İndir + sha256 doğrula.
        _state.value = InstallState.Installing("indiriliyor (Alpine $ALPINE_VERSION)", null)
        val tarball = File(context.cacheDir, "alpine-minirootfs-$ALPINE_VERSION-$arch.tar.gz")
        downloadVerified(
            url = "https://dl-cdn.alpinelinux.org/alpine/v$ALPINE_CDN_PATH/releases/$arch/" +
                tarball.name,
            expectedSha256 = ALPINE_SHA256[arch]
                ?: throw IOException("sha256 pini yok: $arch"),
            dest = tarball,
        ) { pct -> _state.value = InstallState.Installing("indiriliyor (Alpine $ALPINE_VERSION)", pct) }

        // 2) Güvenli çıkarım (staging).
        _state.value = InstallState.Installing("açılıyor", null)
        staging.mkdirs()
        val skipped = tarball.inputStream().buffered().use { archive ->
            SafeTar.extract(archive, staging.toPath())
        }
        Log.i(TAG, "rootfs açıldı: ${staging.path} (atlanan girdi=$skipped)")

        // 3) Marker + atomik yerleşim.
        // Yapısal denetim: yerleşmeden önce staging geçerli olmalı.
        File(staging, SandboxConfig.INSTALL_MARKER).writeText(
            RootfsIntegrity.markerLine("alpine-$ALPINE_VERSION", arch, ALPINE_SHA256[arch]),
            Charsets.UTF_8,
        )
        val stagingCheck = RootfsIntegrity.check(staging)
        if (!stagingCheck.ok) {
            staging.deleteRecursively()
            throw IOException("rootfs yapısı doğrulanamadı: ${stagingCheck.detail}")
        }
        val previousCleaned = RootfsInstallTransaction.promote(config.rootfsDir, staging)
        if (!previousCleaned) {
            liveLogs.warning("sandbox", "Yeni rootfs kuruldu; önceki rootfs yedeği temizlenemedi")
        }
        tarball.delete()
        _state.value = InstallState.Installed
        Log.i(TAG, "sandbox kuruldu: ${config.rootfsDir.path}")
        liveLogs.info("sandbox", "Alpine $ALPINE_VERSION rootfs kuruldu")
    }

    private fun downloadVerified(
        url: String,
        expectedSha256: String?,
        dest: File,
        maxBytes: Long = MAX_DOWNLOAD_BYTES,
        onProgress: (Int?) -> Unit,
    ) {
        val conn = URL(url).openConnection() as HttpURLConnection
        var completed = false
        try {
            conn.connectTimeout = 15_000
            conn.readTimeout = 30_000
            conn.instanceFollowRedirects = true
            val responseCode = conn.responseCode
            if (responseCode !in 200..299) {
                throw IOException(
                    "rootfs HTTP indirme hatası: $responseCode " +
                        (conn.responseMessage ?: "yanıt metni yok"),
                )
            }
            val total = conn.contentLengthLong.takeIf { it > 0 }
            val digest = MessageDigest.getInstance("SHA-256")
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
            val byteEvidence = "HTTP=$responseCode bytes=$written content-length=${total ?: "bilinmiyor"}"
            if (expectedSha256 == null) {
                // Pin verilmemiş (kullanıcı URL'i): TLS + kullanıcı sorumluluğu;
                // uyarı günlüğü — sessiz güven YOK.
                Log.w(TAG, "sha256 pini yok — doğrulama atlandı (url=$url)")
                liveLogs.warning("distro", "SHA-256 pini yok; indirilen arşiv bütünlüğü doğrulanmadan kabul ediliyor")
                liveLogs.warning("distro-download", "$byteEvidence SHA-256=pinsiz")
            } else if (!actual.equals(expectedSha256, ignoreCase = true)) {
                liveLogs.error("distro-download", "$byteEvidence SHA-256=uyuşmadı")
                throw IOException(
                    "rootfs sha256 uyuşmazlığı (kurulum REDDEDİLDİ): $actual",
                )
            } else {
                liveLogs.info("distro-download", "$byteEvidence SHA-256=eşleşti")
            }
            onProgress(100)
            completed = true
        } finally {
            conn.disconnect()
            if (!completed) dest.delete()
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
    ): kotlin.Result<Unit> = withContext(Dispatchers.IO) {
        mutex.withLock {
            var stagingToClean: File? = null
            var downloadedTar: File? = null
            try {
                require(label.isNotBlank() && label.length <= 64) { "geçersiz dağıtım adı" }
                require(!url.isNullOrBlank() || localTar != null) { "URL ya da yerel tar gerekli" }
                require(localTar == null || url.isNullOrBlank()) {
                    "URL ve yerel tar AYNI ANDA verilemez"
                }
                logRecovery(RootfsInstallTransaction.recover(config.rootfsDir))
                _state.value = InstallState.Installing("hazırlanıyor ($label)", null)

                val staging = RootfsInstallTransaction.stagingPath(config.rootfsDir)
                stagingToClean = staging
                if (!RootfsInstallTransaction.clearStaging(config.rootfsDir)) {
                    throw IOException("eski staging rootfs temizlenemedi: ${staging.path}")
                }

                val tarball: File = if (localTar != null) {
                    require(localTar.isFile && localTar.length() > 0) { "yerel tar okunamıyor" }
                    if (localTar.length() > MAX_CUSTOM_DOWNLOAD_BYTES) {
                        throw IOException("tar çok büyük (tavan $MAX_CUSTOM_DOWNLOAD_BYTES B)")
                    }
                    liveLogs.warning(
                        "distro-download",
                        "Yerel rootfs arşivi bytes=${localTar.length()} SHA-256=pinsiz",
                    )
                    localTar
                } else {
                    val downloadFile = File(context.cacheDir, "custom-rootfs.archive").apply { delete() }
                    downloadedTar = downloadFile
                    downloadVerified(
                        url = url!!,
                        expectedSha256 = sha256Hex?.takeIf { it.isNotBlank() },
                        dest = downloadFile,
                        maxBytes = MAX_CUSTOM_DOWNLOAD_BYTES,
                    ) { pct ->
                        _state.value = InstallState.Installing("indiriliyor ($label)", pct)
                    }
                    downloadFile
                }

                _state.value = InstallState.Installing("açılıyor ($label)", null)
                staging.mkdirs()
                val skipped = tarball.inputStream().buffered().use { archive ->
                    SafeTar.extract(archive, staging.toPath())
                }
                Log.i(TAG, "özel rootfs açıldı (atlanan=$skipped)")

                val markerPath = File(staging, SandboxConfig.INSTALL_MARKER).toPath()
                // Arşiv içindeki marker güvenilir değildir; varsa (symlink olsa
                // bile hedefini izlemeyerek) sil ve yalnızca biz oluşturduktan
                // sonra kurulum doğrulamasına geç.
                Files.deleteIfExists(markerPath)
                val wrapper = RootfsArchiveLayout.unwrapSingleRootfsDirectory(staging)
                if (wrapper != null) {
                    val safeWrapper = wrapper
                        .filter { it.isLetterOrDigit() || it in "._-" }
                        .take(80)
                    liveLogs.info("distro", "Rootfs arşivinin tek üst dizini açıldı: $safeWrapper")
                }
                Files.deleteIfExists(markerPath)
                Files.write(
                    markerPath,
                    RootfsIntegrity.markerLine("custom-$label", "custom", null)
                        .toByteArray(Charsets.UTF_8),
                    StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE,
                    LinkOption.NOFOLLOW_LINKS,
                )
                val customCheck = RootfsIntegrity.check(staging)
                if (!customCheck.ok) {
                    staging.deleteRecursively()
                    throw IOException("dağıtım yapısı doğrulanamadı: ${customCheck.detail}")
                }
                val previousCleaned = RootfsInstallTransaction.promote(config.rootfsDir, staging)
                if (!previousCleaned) {
                    liveLogs.warning("distro", "Yeni rootfs kuruldu; önceki rootfs yedeği temizlenemedi")
                }
                if (localTar == null) {
                    tarball.delete()
                    downloadedTar = null
                }
                _state.value = InstallState.Installed
                Log.i(TAG, "dağıtım kuruldu: $label")
                liveLogs.info("distro", "Dağıtım kuruldu: $label")
                kotlin.Result.success(Unit)
            } catch (t: Throwable) {
                stagingToClean?.let { runCatching { it.deleteRecursively() } }
                downloadedTar?.let { runCatching { it.delete() } }
                if (t is CancellationException) {
                    _state.value = if (runCatching { config.isInstalled() }.getOrDefault(false)) {
                        InstallState.Installed
                    } else {
                        InstallState.NotInstalled
                    }
                    throw t
                }
                Log.e(TAG, "dağıtım kurulumu başarısız", t)
                liveLogs.error("distro", "Dağıtım kurulumu başarısız: ${installFailureMessage(t)}", t)
                _state.value = InstallState.Failed(installFailureMessage(t))
                kotlin.Result.failure(t)
            }
        }
    }

    private fun logRecovery(action: RootfsInstallTransaction.RecoveryAction) {
        when (action) {
            RootfsInstallTransaction.RecoveryAction.NONE -> Unit
            RootfsInstallTransaction.RecoveryAction.RESTORED_PREVIOUS ->
                liveLogs.warning("sandbox", "Kesilen rootfs değişimi kurtarıldı; önceki kurulum geri yüklendi")
            RootfsInstallTransaction.RecoveryAction.PROMOTED_STAGING ->
                liveLogs.warning("sandbox", "Yarım kalmış kurulumun doğrulanmış rootfs'i tamamlandı")
            RootfsInstallTransaction.RecoveryAction.STALE_FILES_CLEANED ->
                liveLogs.info("sandbox", "Yarım kalmış rootfs kurulum artıkları temizlendi")
            RootfsInstallTransaction.RecoveryAction.CLEANUP_PENDING ->
                liveLogs.warning("sandbox", "Rootfs kurulum artıkları tamamen temizlenemedi")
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
