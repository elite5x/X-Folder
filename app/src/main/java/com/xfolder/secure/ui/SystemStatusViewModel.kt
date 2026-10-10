package com.xfolder.secure.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.xfolder.secure.boot.AppProcessLogReader
import com.xfolder.secure.boot.AppProcessLogSnapshot
import com.xfolder.secure.boot.BootDiagnostics
import com.xfolder.secure.boot.BootState
import com.xfolder.secure.boot.LiveLogRepository
import com.xfolder.secure.boot.LiveLogState
import com.xfolder.secure.vault.virt.HybridVirtualizationEngine
import com.xfolder.secure.vault.virt.installFailureMessage
import com.xfolder.secure.vault.terminal.TerminalPrefs
import com.xfolder.secure.vault.file.BrowserLocation
import com.xfolder.secure.vault.file.VaultFileRepository
import com.xfolder.secure.vault.crypto.PassphraseKdf
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import dagger.hilt.android.lifecycle.HiltViewModel
import javax.inject.Inject
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Sistem Durumu ekranı görünüm-modeli.
 *
 * Kaynakları akış (flow) olarak toplar; UI yalnızca [uiState]'i gözler.
 * Tüm işlemler `viewModelScope` içindedir → yapılandırma değişiminde
 * sızıntı olmaz, iş yarıda kalırsa iptal edilir.
 */
@HiltViewModel
class SystemStatusViewModel @Inject constructor(
    private val boot: BootDiagnostics,
    private val virtEngine: HybridVirtualizationEngine,
    private val probe: com.xfolder.secure.vault.virt.VirtProbe,
    private val payloads: com.xfolder.secure.vault.virt.PayloadProvider,
    private val battery: com.xfolder.secure.power.BatteryOptimizationHelper,
    private val vaultRepo: VaultFileRepository,
    private val terminalPrefs: TerminalPrefs,
    private val otaManager: com.xfolder.secure.vault.ota.OtaManager,
    private val apkInstaller: com.xfolder.secure.vault.ota.ApkInstaller,
    private val sandboxManager: com.xfolder.secure.vault.virt.SandboxManager,
    private val liveLogs: LiveLogRepository,
    private val appProcessLogReader: AppProcessLogReader,
) : ViewModel() {

    data class UiState(
        val boot: BootState = BootState(),
        val virt: HybridVirtualizationEngine.State = HybridVirtualizationEngine.State(),
        val payloadAvailable: Boolean = false,
        val battery: com.xfolder.secure.power.BatteryReport? = null,
    )

    private val _uiState = MutableStateFlow(UiState())
    val uiState: StateFlow<UiState> = _uiState.asStateFlow()

    /** Seçilmiş X-Folder tanılama olayları; dosya okuma/yazma arka plandadır. */
    val liveLogState: StateFlow<LiveLogState> = liveLogs.state

    private val _appProcessLogState = MutableStateFlow(AppProcessLogSnapshot())
    /** Android logcat'ten yalnızca X-Folder UID/PID kayıtlarının anlık görüntüsü. */
    val appProcessLogState: StateFlow<AppProcessLogSnapshot> = _appProcessLogState.asStateFlow()

    fun displayLiveLogs(): String = liveLogs.displayText()

    fun exportLiveLogs(): String = liveLogs.exportText()

    fun refreshAppProcessLogs() {
        if (_appProcessLogState.value.loading) return
        _appProcessLogState.value = _appProcessLogState.value.copy(loading = true, error = null)
        viewModelScope.launch {
            val snapshot = try {
                withContext(Dispatchers.IO) { appProcessLogReader.readSnapshot() }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                AppProcessLogSnapshot(
                    error = "X-Folder logcat okunamadı: ${failure.javaClass.simpleName}",
                    updatedAtEpochMs = System.currentTimeMillis(),
                )
            }
            _appProcessLogState.value = snapshot.copy(loading = false)
        }
    }

    fun exportAppProcessLogs(): String {
        val snapshot = _appProcessLogState.value
        return buildString {
            appendLine("# X-Folder Android logcat · yalnız uygulama UID/PID filtresi")
            appendLine("# Sürüm ${com.xfolder.secure.BuildConfig.VERSION_NAME} (${com.xfolder.secure.BuildConfig.VERSION_CODE})")
            appendLine("# Filtre: ${snapshot.filterDescription.ifBlank { "henüz okunmadı" }}")
            appendLine("# Aktif X-Folder PID'leri: ${snapshot.runningPids.joinToString().ifBlank { "bilinmiyor" }}")
            if (snapshot.truncated) appendLine("# Not: boyut sınırı nedeniyle eski satırlar kesildi.")
            snapshot.error?.let { appendLine("# Hata: $it") }
            append(snapshot.text)
        }
    }

    fun clearLiveLogs() {
        liveLogs.clear()
        liveLogs.info("diagnostics", "Kullanıcı tanılama kayıtlarını temizledi")
        viewModelScope.launch(Dispatchers.IO) { boot.clearCrash() }
    }

    // ── Geliştirici kabuğu (ağ) opt-in'i ────────────────────────────

    private val _devNetShell = MutableStateFlow(false)
    val devNetShell: StateFlow<Boolean> = _devNetShell.asStateFlow()
    val prootTraceNextSession: StateFlow<Boolean> = terminalPrefs.prootTraceNextSession

    init {
        // Başlangıç görüntüsünü derle (bayat veri gösterme).
        _uiState.value = UiState(
            boot = boot.state.value,
            virt = virtEngine.state.value,
            payloadAvailable = payloads.payload() != null,
            battery = runCatching { battery.report() }.getOrNull(),
        )

        viewModelScope.launch {
            boot.state.collect { s -> _uiState.value = _uiState.value.copy(boot = s) }
        }
        viewModelScope.launch {
            virtEngine.state.collect { s -> _uiState.value = _uiState.value.copy(virt = s) }
        }
        viewModelScope.launch {
            terminalPrefs.devNetShell.collect { _devNetShell.value = it }
        }
    }


    /** Ağlı geliştirici kabuğu — yalnız YENİ oturumlara düşer. */
    fun setDevNetShell(enabled: Boolean) {
        terminalPrefs.setDevNetShell(enabled)
    }

    /** Bir sonraki Terminal oturumu için tek kullanımlık PRoot syscall tanılaması. */
    fun setProotTraceNextSession(enabled: Boolean) {
        terminalPrefs.setProotTraceNextSession(enabled)
    }

    // ── OTA GÜNCELLEMELERİ — yerleşik kaynak, tek düğme (rapor §10.2) ──

    /**
     * [report]: son denetimin kararı (güncelleme yoksa null). Yalnız
     * "Uygula" düğmesi bunu kullanır; kullanıcı kaynak/URL girmez.
     */
    data class OtaUi(
        val busy: Boolean = false,
        val message: String? = null,
        val isError: Boolean = false,
        val report: com.xfolder.secure.vault.ota.OtaCheckReport? = null,
    )

    private val _ota = MutableStateFlow(OtaUi())
    val ota: StateFlow<OtaUi> = _ota.asStateFlow()

    /** "Güncellemeleri Denetle": imzalı indeks doğrulanır; hiçbir şey uygulanmaz. */
    fun checkOta() {
        if (_ota.value.busy) return
        liveLogs.info("ota", "Güncelleme denetimi başlatıldı")
        _ota.value = OtaUi(busy = true)
        viewModelScope.launch {
            _ota.value = try {
                val r = otaManager.checkUpdates()
                val description = describeReport(r)
                liveLogs.info("ota", description)
                OtaUi(
                    message = description,
                    report = if (r.hasUpdates) r else null,
                )
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (t: com.xfolder.secure.vault.ota.OtaException) {
                liveLogs.error("ota", "Güncelleme denetimi başarısız: ${t.message ?: "bilinmeyen hata"}", t)
                OtaUi(message = "denetim başarısız: ${t.message ?: "bilinmeyen hata"}", isError = true)
            } catch (t: Throwable) {
                liveLogs.error("ota", "Güncelleme denetimi başarısız", t)
                OtaUi(message = "denetim başarısız: ${t.message ?: t.javaClass.simpleName}", isError = true)
            }
        }
    }

    /**
     * Son denetimde bulunan güncellemeleri uygular: önce rootfs payload'ları
     * (doğrulanmış, atomik), sonra APK (kullanıcı onayı sistem ekranında).
     */
    fun applyOta() {
        val report = _ota.value.report ?: return
        if (_ota.value.busy) return
        liveLogs.info("ota", "Doğrulanmış güncellemeler uygulanıyor")
        _ota.value = OtaUi(busy = true, message = "güncelleme uygulanıyor…")
        viewModelScope.launch {
            _ota.value = try {
                var payloadCount = 0
                for (p in report.payloadUpdates) {
                    otaManager.applyPayload(p)
                    payloadCount++
                }
                val app = report.appUpdate
                val resultMessage = if (app != null) {
                    val apk = otaManager.downloadApk(app)
                    apkInstaller.install(apk)
                    "rootfs güncellendi ($payloadCount). Uygulama güncellemesi için sistem onay ekranı açıldı."
                } else {
                    "rootfs güncellendi ($payloadCount)."
                }
                liveLogs.info("ota", resultMessage)
                OtaUi(message = resultMessage)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (t: com.xfolder.secure.vault.ota.OtaException) {
                liveLogs.error("ota", "Güncelleme uygulanamadı: ${t.message ?: "bilinmeyen hata"}", t)
                OtaUi(message = "uygulama başarısız: ${t.message ?: "bilinmeyen hata"}", isError = true)
            } catch (t: Throwable) {
                liveLogs.error("ota", "Güncelleme uygulanamadı", t)
                OtaUi(message = "uygulama başarısız: ${t.message ?: t.javaClass.simpleName}", isError = true)
            }
        }
    }

    private fun describeReport(r: com.xfolder.secure.vault.ota.OtaCheckReport): String {
        val parts = mutableListOf<String>()
        r.appUpdate?.let { parts += "uygulama v${it.versionName} hazır" }
        if (r.payloadUpdates.isNotEmpty()) parts += "rootfs güncellemesi: ${r.payloadUpdates.size}"
        return if (parts.isEmpty()) {
            "Güncelsiniz (indeks #${r.seq})"
        } else {
            parts.joinToString(" · ") + " — uygulamak için \"Uygula\""
        }
    }

    // ── DAĞITIM MERKEZİ (OTA'dan bağımsız; PRoot rootfs) ────────────

    val sandboxInstall: StateFlow<com.xfolder.secure.vault.virt.SandboxManager.InstallState> =
        sandboxManager.state

    data class DistroUi(val busy: Boolean = false, val message: String? = null)

    private val _distro = MutableStateFlow(DistroUi())
    val distro: StateFlow<DistroUi> = _distro.asStateFlow()

    /** Kalıcı son dağıtım girişleri (UI ilk-değerleri). */
    fun loadDistro(): Triple<String, String, String> =
        Triple(terminalPrefs.distroLabel(), terminalPrefs.distroUrl(), terminalPrefs.distroSha())

    fun saveDistro(label: String, url: String, sha: String) =
        terminalPrefs.saveDistro(label.trim(), url.trim(), sha.trim())

    /** Dağıtım kısayolu (etiket + URL + opsiyonel pin + not). */
    data class DistroPreset(
        val label: String,
        val url: String,
        val sha256: String? = null,
        val note: String = "",
        /** False when the preset has no safe in-app integrity verification. */
        val networkDownloadEnabled: Boolean = true,
    )

    /**
     * Resmî rootfs kısayolları. Debian OCI ve Kali NetHunter rootfs'leri
     * SHA-256 ile sabitlenir; Kali `current` dosyası pin değiştirirse fail-closed
     * reddedilir. Arch ARM ise detached PGP imzası doğrulanana kadar ağdan
     * kuruluma kapalıdır. Yalnızca desteklenen ABI'ler listelenir.
     */
    fun distroPresets(): List<DistroPreset> {
        val abi = android.os.Build.SUPPORTED_ABIS.firstOrNull()
        val ubuntuArch: String
        val debianRef: String
        val debianSha256: String
        val archArm: String?
        val kaliArch: String?
        val kaliSha256: String?
        when (abi) {
            "arm64-v8a" -> {
                ubuntuArch = "arm64"
                debianRef = "cf1f4a45447842b45e9952e0f018ae734a7341c7"
                debianSha256 = "fb5abc37f968ff58d11879cf84b3d0a77af64524961d36ea1973275352ca57a1"
                archArm = "aarch64"
                kaliArch = "arm64"
                // kali.download/nethunter-images/current/rootfs/SHA256SUMS (2026-07-10).
                kaliSha256 = "d6403a5da175df325611d23af4b92330856059c45454eced7f4cdf3ca6df2e4e"
            }
            "armeabi-v7a" -> {
                ubuntuArch = "armhf"
                debianRef = "62096a8808bd3567c579799c3844c593559ec0ff"
                debianSha256 = "7b2a6440cdd94d908064bd7e7d9adc8c46eb29bb8e18433a0ab85e5a4fe4dcd4"
                archArm = "armv7"
                kaliArch = "armhf"
                kaliSha256 = "19e3fbf28228257a2d9ec8e0bd05f0c931168941c006a313722084859dd11d1b"
            }
            "x86_64" -> {
                ubuntuArch = "amd64"
                debianRef = "a3751996111ce2c1c904050c84440184535e23b1"
                debianSha256 = "cb5a9a3759a429515bffd67fa30dcd8e7fc1b456019f59e11b850401862b4567"
                archArm = null
                kaliArch = null
                kaliSha256 = null
            }
            else -> return emptyList()
        }
        return buildList {
            add(
                DistroPreset(
                    label = "Ubuntu 24.04",
                    url = "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/" +
                        "ubuntu-base-24.04.3-base-$ubuntuArch.tar.gz",
                    note = "resmî ubuntu-base; uygulamada SHA-256 pini yok (indirme doğrulanmaz)",
                ),
            )
            add(
                DistroPreset(
                    label = "Debian stable",
                    url = "https://raw.githubusercontent.com/debuerreotype/docker-debian-artifacts/" +
                        "$debianRef/stable/oci/blobs/rootfs.tar.gz",
                    sha256 = debianSha256,
                    note = "Debian stable OCI rootfs · sabit commit + SHA-256 pini",
                ),
            )
            archArm?.let { arch ->
                add(
                    DistroPreset(
                        label = "Arch ARM",
                        url = "https://os.archlinuxarm.org/os/ArchLinuxARM-$arch-latest.tar.gz",
                        note = "resmî Arch Linux ARM; detached PGP imzası uygulamada doğrulanmadığı " +
                            "için güvenli indirme şu an kapalıdır",
                        networkDownloadEnabled = false,
                    ),
                )
            }
            kaliArch?.let { arch ->
                add(
                    DistroPreset(
                        label = "Kali minimal",
                        url = "https://kali.download/nethunter-images/current/rootfs/" +
                            "kali-nethunter-rootfs-minimal-$arch.tar.xz",
                        sha256 = kaliSha256,
                        note = "resmî kali.download (.tar.xz); 2026-07-10 SHA256SUMS pini " +
                            "kullanılır (current dosyası değişirse indirme fail-closed reddedilir)",
                    ),
                )
            }
        }
    }

    fun installDistro(label: String, url: String, sha256Hex: String) {
        if (_distro.value.busy) return
        if (label.isBlank() || url.isBlank()) {
            _distro.value = DistroUi(message = "ad ve URL gerekli")
            return
        }
        liveLogs.info("distro", "Dağıtım kurulumu başlatıldı: ${label.trim()}")
        _distro.value = DistroUi(busy = true, message = "kurulum başlıyor…")
        viewModelScope.launch {
            val r = sandboxManager.installCustomDistro(
                label = label.trim(),
                url = url.trim(),
                sha256Hex = sha256Hex.trim().takeIf { it.isNotEmpty() },
                localTar = null,
            )
            _distro.value = DistroUi(
                busy = false,
                message = if (r.isSuccess) "dağıtım kuruldu: ${label.trim()} — Terminal'i açın"
                else "kurulum başarısız: ${installFailureMessage(r.exceptionOrNull())}",
            )
        }
    }

    /** Picker/kopyalama hataları için kullanıcı-görünür mesaj. */
    fun distroError(msg: String) {
        liveLogs.error("distro", msg)
        _distro.value = DistroUi(busy = false, message = msg)
    }

    /** Andronix tarzı: cihazdan seçilen rootfs tar.gz'i kurar. */
    fun installDistroFromLocal(label: String, tar: java.io.File) {
        if (_distro.value.busy) return
        liveLogs.info("distro", "Yerel rootfs kurulumu başlatıldı: ${label.trim().ifBlank { "yerel-dagitim" }}")
        _distro.value = DistroUi(busy = true, message = "yerel tar kuruluyor…")
        viewModelScope.launch {
            val r = sandboxManager.installCustomDistro(
                label = label.trim().ifBlank { "yerel-dagitim" },
                url = null,
                sha256Hex = null,
                localTar = tar,
            )
            _distro.value = DistroUi(
                busy = false,
                message = if (r.isSuccess) "dağıtım kuruldu: $label — Terminal'i açın"
                else "kurulum başarısız: ${installFailureMessage(r.exceptionOrNull())}",
            )
        }
    }

    /** Motoru (gerekirse) başlatır ve durumu tazeler. */
    fun refresh() {
        viewModelScope.launch {
            runCatching { virtEngine.ensureStarted() }
                .onFailure { liveLogs.warning("virtualization", "Motor başlatılamadı", it) }
            _uiState.value = _uiState.value.copy(
                payloadAvailable = runCatching { payloads.payload() != null }.getOrDefault(false),
                battery = runCatching { battery.report() }.getOrNull(),
            )
        }
    }

    /** Yetenekleri yeniden ölçer ve motoru yeniden seçer. */
    fun rerescanVirt() {
        viewModelScope.launch {
            liveLogs.info("virtualization", "Cihaz yetenekleri yeniden taranıyor")
            runCatching { virtEngine.refresh() }
                .onFailure { liveLogs.error("virtualization", "Yetenek taraması başarısız", it) }
            _uiState.value = _uiState.value.copy(
                payloadAvailable = runCatching { payloads.payload() != null }.getOrDefault(false),
                battery = runCatching { battery.report() }.getOrNull(),
            )
        }
    }

    /** Çökme kaydını dosyadan siler. */
    fun clearCrash() {
        runCatching { boot.clearCrash() }
    }

    /** Cihaz yetenek ölçümü (UI "ayrıntı" isteği). */
    fun capability() = runCatching { probe.capability() }.getOrNull()

    /** "Kısıtlamasız batarya" izin diyaloğu (null → ayar ekranı açılmalı). */
    fun unrestrictedBatteryIntent(): android.content.Intent? =
        runCatching { battery.unrestrictedIntent() }.getOrNull()

    // ── KURTARMA ZARFI (Crypt14) UI bağlantısı ──────────────────────

    /** Tek kasa girdisinin kurtarma satırı. */
    data class RecoveryEntryUi(val name: String, val hasEnvelope: Boolean)

    data class RecoveryState(
        val entries: List<RecoveryEntryUi> = emptyList(),
        val busy: Boolean = false,
        val message: String? = null,
        val isError: Boolean = false,
    )

    private val _recovery = MutableStateFlow(RecoveryState())
    val recovery: StateFlow<RecoveryState> = _recovery.asStateFlow()

    /** Kasa girdilerini + zarf durumlarını yükler (IO). */
    fun refreshRecovery() {
        viewModelScope.launch {
            val entries = runCatching {
                vaultRepo.list(BrowserLocation.Vault)
            }.getOrDefault(emptyList())
            _recovery.value = _recovery.value.copy(
                entries = entries.map {
                    RecoveryEntryUi(it.name, vaultRepo.hasRecoveryEnvelope(it))
                },
            )
        }
    }

    private fun setBusy(b: Boolean) {
        _recovery.value = _recovery.value.copy(busy = b)
    }

    private fun msg(text: String, isError: Boolean = false) {
        _recovery.value = _recovery.value.copy(message = text, isError = isError)
    }

    /** Kurtarma zarfı oluşturur (parola → DEK ikinci sarma; parola YAZILMAZ). */
    fun enableRecovery(name: String, passphrase: CharArray, confirm: CharArray) {
        val err = RecoveryPolicy.validate(passphrase, confirm)
        if (err != null) {
            msg(err, isError = true)
            return
        }
        viewModelScope.launch {
            setBusy(true)
            try {
                val entry = findEntry(name) ?: return@launch msg("Girdi bulunamadı: $name", true)
                vaultRepo.enableRecoveryPassphrase(entry, passphrase)
                msg("Kurtarma zarfı oluşturuldu: $name")
                refreshRecovery()
            } catch (t: Throwable) {
                msg("Kurtarma zarfı kurulamadı: ${t.message ?: t.javaClass.simpleName}", true)
            } finally {
                PassphraseKdf.zero(passphrase)
                PassphraseKdf.zero(confirm)
                setBusy(false)
            }
        }
    }

    /** Zarfı parolayla açıp DEK'i Keystore sürümüyle sabit-zamanlı karşılaştırır. */
    fun verifyRecovery(name: String, passphrase: CharArray) {
        viewModelScope.launch {
            setBusy(true)
            try {
                val entry = findEntry(name) ?: return@launch msg("Girdi bulunamadı: $name", true)
                val ok = vaultRepo.verifyRecoveryPassphrase(entry, passphrase)
                if (ok) msg("Parola DOĞRULANDI — kurtarma yolu çalışıyor ($name)")
                else msg("Parola yanlış veya zarf bozuk ($name)", isError = true)
            } catch (t: Throwable) {
                msg("Doğrulama hatası: ${t.message ?: t.javaClass.simpleName}", true)
            } finally {
                PassphraseKdf.zero(passphrase)
                setBusy(false)
            }
        }
    }

    /** Keystore kaybında: parola → DEK → GÜNCEL Keystore ile yeniden sarma. */
    fun restoreRecovery(name: String, passphrase: CharArray) {
        viewModelScope.launch {
            setBusy(true)
            try {
                val entry = findEntry(name) ?: return@launch msg("Girdi bulunamadı: $name", true)
                vaultRepo.restoreWithRecoveryPassphrase(entry, passphrase)
                msg("Geri yükleme TAMAM — anahtar yeni Keystore'a sarıldı ($name)")
                refreshRecovery()
            } catch (t: Throwable) {
                msg("Geri yükleme başarısız: ${t.message ?: t.javaClass.simpleName}", true)
            } finally {
                PassphraseKdf.zero(passphrase)
                setBusy(false)
            }
        }
    }

    /** Kurtarma zarfını kaldırır (parola-yolu kapanır; kasa verisi etkilenmez). */
    fun disableRecovery(name: String) {
        viewModelScope.launch {
            setBusy(true)
            try {
                val entry = findEntry(name) ?: return@launch msg("Girdi bulunamadı: $name", true)
                val removed = vaultRepo.disableRecoveryPassphrase(entry)
                if (removed) msg("Kurtarma zarfı kaldırıldı ($name)")
                else msg("Zarf bulunamadı ($name)", true)
                refreshRecovery()
            } finally {
                setBusy(false)
            }
        }
    }

    private suspend fun findEntry(name: String): com.xfolder.secure.vault.file.VaultEntry? =
        withContext(Dispatchers.IO) {
            runCatching {
                vaultRepo.list(BrowserLocation.Vault).firstOrNull { it.name == name }
            }.getOrNull()
        }
}
