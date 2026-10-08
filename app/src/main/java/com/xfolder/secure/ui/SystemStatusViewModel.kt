package com.xfolder.secure.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.xfolder.secure.boot.BootDiagnostics
import com.xfolder.secure.boot.BootState
import com.xfolder.secure.vault.virt.HybridVirtualizationEngine
import com.xfolder.secure.vault.terminal.TerminalPrefs
import com.xfolder.secure.vault.file.BrowserLocation
import com.xfolder.secure.vault.file.VaultFileRepository
import com.xfolder.secure.vault.crypto.PassphraseKdf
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
) : ViewModel() {

    data class UiState(
        val boot: BootState = BootState(),
        val virt: HybridVirtualizationEngine.State = HybridVirtualizationEngine.State(),
        val payloadAvailable: Boolean = false,
        val battery: com.xfolder.secure.power.BatteryReport? = null,
    )

    private val _uiState = MutableStateFlow(UiState())
    val uiState: StateFlow<UiState> = _uiState.asStateFlow()

    // ── Geliştirici kabuğu (ağ) opt-in'i ────────────────────────────

    private val _devNetShell = MutableStateFlow(false)
    val devNetShell: StateFlow<Boolean> = _devNetShell.asStateFlow()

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
        _ota.value = OtaUi(busy = true)
        viewModelScope.launch {
            _ota.value = try {
                val r = otaManager.checkUpdates()
                OtaUi(
                    message = describeReport(r),
                    report = if (r.hasUpdates) r else null,
                )
            } catch (t: com.xfolder.secure.vault.ota.OtaException) {
                OtaUi(message = "denetim başarısız: ${t.message ?: "bilinmeyen hata"}", isError = true)
            } catch (t: Throwable) {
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
        _ota.value = OtaUi(busy = true, message = "güncelleme uygulanıyor…")
        viewModelScope.launch {
            _ota.value = try {
                var payloadCount = 0
                for (p in report.payloadUpdates) {
                    otaManager.applyPayload(p)
                    payloadCount++
                }
                val app = report.appUpdate
                if (app != null) {
                    val apk = otaManager.downloadApk(app)
                    apkInstaller.install(apk)
                    OtaUi(message = "rootfs güncellendi ($payloadCount). Uygulama güncellemesi için " +
                        "sistem onay ekranı açıldı.")
                } else {
                    OtaUi(message = "rootfs güncellendi ($payloadCount).")
                }
            } catch (t: com.xfolder.secure.vault.ota.OtaException) {
                OtaUi(message = "uygulama başarısız: ${t.message ?: "bilinmeyen hata"}", isError = true)
            } catch (t: Throwable) {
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
    )

    /** Resmî rootfs kısayolları (arm64/armhf ABI-duyarlı; pin önerilir). */
    fun distroPresets(): List<DistroPreset> {
        val armhf = android.os.Build.SUPPORTED_ABIS.firstOrNull() == "armeabi-v7a"
        val ub = if (armhf) "armhf" else "arm64"
        val kali = if (armhf) "armhf" else "arm64"
        val archArm = if (armhf) "armv7" else "aarch64"
        return listOf(
            DistroPreset(
                label = "Ubuntu 24.04",
                url = "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/" +
                    "ubuntu-base-24.04.3-base-$ub.tar.gz",
                note = "resmî ubuntu-base; SHA256SUMS aynı dizinde",
            ),
            DistroPreset(
                label = "Debian stable",
                url = "https://github.com/debuerreotype/docker-debian-artifacts/raw/" +
                    "dist-arm64v8/stable/oci/blobs/rootfs.tar.gz",
                note = "resmî Debian docker-kökü (debuerreotype, sha256 docker.debian.net)",
            ),
            DistroPreset(
                label = "Arch ARM",
                url = "https://os.archlinuxarm.org/os/ArchLinuxARM-$archArm-latest.tar.gz",
                note = "resmî Arch Linux ARM 'latest' (pin değişken)",
            ),
            DistroPreset(
                label = "Kali minimal",
                url = "https://kali.download/nethunter-images/current/rootfs/" +
                    "kali-nethunter-rootfs-minimal-$kali.tar.xz",
                note = "resmî kali.download (.tar.xz destekli); SHA256SUMS aynı dizinde",
            ),
        )
    }

    fun installDistro(label: String, url: String, sha256Hex: String) {
        if (_distro.value.busy) return
        if (label.isBlank() || url.isBlank()) {
            _distro.value = DistroUi(message = "ad ve URL gerekli")
            return
        }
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
                else "kurulum başarısız: ${r.exceptionOrNull()?.message}",
            )
        }
    }

    /** Picker/kopyalama hataları için kullanıcı-görünür mesaj. */
    fun distroError(msg: String) {
        _distro.value = DistroUi(busy = false, message = msg)
    }

    /** Andronix tarzı: cihazdan seçilen rootfs tar.gz'i kurar. */
    fun installDistroFromLocal(label: String, tar: java.io.File) {
        if (_distro.value.busy) return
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
                else "kurulum başarısız: ${r.exceptionOrNull()?.message}",
            )
        }
    }

    /** Motoru (gerekirse) başlatır ve durumu tazeler. */
    fun refresh() {
        viewModelScope.launch {
            runCatching { virtEngine.ensureStarted() }
            _uiState.value = _uiState.value.copy(
                payloadAvailable = runCatching { payloads.payload() != null }.getOrDefault(false),
                battery = runCatching { battery.report() }.getOrNull(),
            )
        }
    }

    /** Yetenekleri yeniden ölçer ve motoru yeniden seçer. */
    fun rerescanVirt() {
        viewModelScope.launch {
            runCatching { virtEngine.refresh() }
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
