package com.xfolder.secure.vault.file

import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.xfolder.secure.vault.desktop.DesktopApp
import com.xfolder.secure.vault.desktop.SandboxConfig
import com.xfolder.secure.vault.parser.IsolatedParserClient
import dagger.hilt.android.lifecycle.HiltViewModel
import java.util.concurrent.atomic.AtomicLong
import javax.inject.Inject
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/**
 * X-Vault Dosya Yöneticisi — gezgin ViewModel'i.
 *
 * İki kök: şifreli [BrowserLocation.Vault] + [BrowserLocation.Sandbox]
 * konuk-gezgini. Açılış-davranışı türe göre:
 *  - Dizin → iniş; `.xvf1` → RAM'de çöz → izole izleyici.
 *  - `.desktop` → [Event.LaunchDesktop] (X11'de açılır — pencere
 *    yöneticisi `DesktopViewModel`'e yönlendirir).
 *  - Betik → izleyicide kaynak + [Event.RunInTerminal] satırı
 *    (pencere yöneticisi uçbirime yazar).
 */
@HiltViewModel
class FileManagerViewModel @Inject constructor(
    private val repository: VaultFileRepository,
    private val config: SandboxConfig,
    private val parserClient: IsolatedParserClient,
) : ViewModel() {

    data class UiState(
        val location: BrowserLocation = BrowserLocation.Vault,
        val entries: List<VaultEntry> = emptyList(),
        val loading: Boolean = true,
        val viewer: RamDocument? = null,
        val viewerEntry: VaultEntry? = null,
        val viewerRunCommand: String? = null,
        val sandboxInstalled: Boolean = true,
        val confirmDelete: VaultEntry? = null,
        val preview: PreviewState? = null,
    )

    sealed interface Event {
        data class Imported(val name: String) : Event
        data class Exported(val name: String, val movedFromVault: Boolean) : Event
        data class Error(val message: String) : Event
        data class LaunchDesktop(val app: DesktopApp) : Event
        data class RunInTerminal(val command: String) : Event
    }

    private val _uiState = MutableStateFlow(UiState())
    val uiState: StateFlow<UiState> = _uiState.asStateFlow()

    private val _events = MutableSharedFlow<Event>(extraBufferCapacity = 8)
    val events: SharedFlow<Event> = _events.asSharedFlow()
    private val previewRequestIds = AtomicLong()

    init {
        refresh()
    }

    /** Kök değiştirir (kasa/sandbox). */
    fun openRoot(vault: Boolean) {
        val loc: BrowserLocation = if (vault) {
            BrowserLocation.Vault
        } else {
            BrowserLocation.Sandbox("/")
        }
        _uiState.update { it.copy(location = loc, viewer = null, viewerEntry = null, viewerRunCommand = null, preview = null) }
        refresh()
    }

    /** Satıra tıklama: dizin → iniş, dosya → türüne göre açılış. */
    fun openEntry(entry: VaultEntry) {
        if (entry.isDir) {
            val loc = entry.location as? BrowserLocation.Sandbox ?: return
            val next = repository.childLocation(loc, entry.name) ?: run {
                emit(Event.Error("dizin açılamadı: ${entry.name}"))
                return
            }
            _uiState.update { it.copy(location = next, viewer = null, viewerEntry = null, viewerRunCommand = null) }
            refresh()
            return
        }
        viewModelScope.launch {
            when (entry.kind) {
                VaultKind.ENCRYPTED -> openEncrypted(entry)
                VaultKind.DESKTOP_APP -> openDesktopFile(entry)
                else -> openPlainFile(entry)
            }
        }
    }

    /** Üst-dizine çıkış (kökte etkisiz). */
    fun up() {
        val parent = repository.parentOf(_uiState.value.location) ?: return
        _uiState.update { it.copy(location = parent, viewer = null, viewerEntry = null, viewerRunCommand = null) }
        refresh()
    }

    /**
     * Ekmek-kırıntısı gezinmesi: YALNIZCA ata-yollara (mevcut konumun
     * öneki). Ata-dizin geçerli-dizinin üstü olduğundan FS denetimi
     * gerekmez; yabancı yol yoksayılır.
     */
    fun navigateUpTo(guestPath: String) {
        val cur = _uiState.value.location as? BrowserLocation.Sandbox ?: return
        val target = normalizeGuestPath("/", guestPath)
        if (cur.guestPath != target && !cur.guestPath.startsWith("$target/")) return
        _uiState.update {
            it.copy(
                location = BrowserLocation.Sandbox(target),
                viewer = null,
                viewerEntry = null,
                viewerRunCommand = null,
            )
        }
        refresh()
    }

    fun refresh() {
        viewModelScope.launch {
            _uiState.update {
                it.copy(loading = true, sandboxInstalled = config.isInstalled())
            }
            val entries = try {
                repository.list(_uiState.value.location)
            } catch (e: Exception) {
                emit(Event.Error("listelenemedi: ${e.message}"))
                emptyList()
            }
            _uiState.update { it.copy(entries = entries, loading = false) }
        }
    }

    /** İçe-aktarma (arayüz belge-seçiciyle baytı verir). */
    fun importBytes(displayName: String, bytes: ByteArray, sourceUri: Uri) {
        viewModelScope.launch {
            try {
                val entry = repository.importToVault(displayName, bytes, sourceUri)
                _events.emit(Event.Imported(entry.name))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                emit(Event.Error("güvenli depolamaya taşıma tamamlanamadı: ${e.message}"))
            } finally {
                if (_uiState.value.location is BrowserLocation.Vault) refresh()
                bytes.fill(0) // Hassas kaynak: heap izini azalt.
            }
        }
    }

    /** SAF hedefini kullanarak dosyayı dışa aktarır. */
    fun exportFile(entry: VaultEntry, destination: Uri) {
        viewModelScope.launch {
            val movedFromVault = entry.location is BrowserLocation.Vault
            try {
                val name = repository.exportFile(entry, destination)
                _events.emit(Event.Exported(name, movedFromVault))
                if (movedFromVault && _uiState.value.location is BrowserLocation.Vault) refresh()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (movedFromVault && _uiState.value.location is BrowserLocation.Vault) refresh()
                emit(Event.Error("dışa aktarma/taşıma tamamlanamadı: ${e.message ?: e.javaClass.simpleName}"))
            }
        }
    }

    fun askDelete(entry: VaultEntry) {
        _uiState.update { it.copy(confirmDelete = entry) }
    }

    fun dismissDelete() {
        _uiState.update { it.copy(confirmDelete = null) }
    }

    fun confirmDelete() {
        val entry = _uiState.value.confirmDelete ?: return
        _uiState.update { it.copy(confirmDelete = null) }
        viewModelScope.launch {
            if (repository.delete(entry)) {
                refresh()
            } else {
                emit(Event.Error("silinemedi: ${entry.name}"))
            }
        }
    }

    /** Tek önizleme diyaloğu durumu (L3.2). */
    data class PreviewState(
        val entryName: String,
        val loading: Boolean,
        val meta: IsolatedParserClient.PreviewMeta? = null,
        val error: String? = null,
        val requestId: Long = 0,
    )

    /**
     * İZOLE-ÖNİZLEME: açık bayt (kasa → çözülmüş RAM; sandbox → düz dosya)
     * anonim borudan isolatedProcess servisine akıtılır; sonuç (mime/boyut/
     * metin-örneği) diyaloğda gösterilir. Ayrıştırma kötücül girdiye karşı
     * 0-izinli süreçte yapılır (ADR §L3).
     */
    fun askPreview(entry: VaultEntry) {
        if (entry.isDir) return
        val requestId = previewRequestIds.incrementAndGet()
        val displayName = if (entry.location is BrowserLocation.Vault) {
            vaultDisplayName(entry.name)
        } else {
            entry.name
        }
        _uiState.update {
            it.copy(preview = PreviewState(displayName, loading = true, requestId = requestId))
        }
        viewModelScope.launch {
            var previewBytes: ByteArray? = null
            val state = try {
                val bytes = when (val loc = entry.location) {
                    is BrowserLocation.Vault -> repository.openVaultFile(entry).bytes
                    is BrowserLocation.Sandbox ->
                        repository.readSandboxFile(loc.guestPath, entry.name)?.bytes
                            ?: error("okunamadı: $displayName")
                }
                previewBytes = bytes
                parserClient.preview(displayName, bytes).fold(
                    onSuccess = {
                        PreviewState(displayName, loading = false, meta = it, requestId = requestId)
                    },
                    onFailure = {
                        PreviewState(
                            displayName,
                            loading = false,
                            error = it.message ?: it.javaClass.simpleName,
                            requestId = requestId,
                        )
                    },
                )
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (t: Throwable) {
                PreviewState(
                    displayName,
                    loading = false,
                    error = t.message ?: t.javaClass.simpleName,
                    requestId = requestId,
                )
            } finally {
                previewBytes?.fill(0)
            }
            _uiState.update { current ->
                if (current.preview?.requestId == requestId) current.copy(preview = state)
                else current
            }
        }
    }

    fun dismissPreview() {
        _uiState.update { it.copy(preview = null) }
    }

    fun closeViewer() {
        _uiState.update { it.copy(viewer = null, viewerEntry = null, viewerRunCommand = null) }
    }

    /** İzleyicideki betiği uçbirimde çalıştır (olay → pencere yöneticisi). */
    fun runViewedScript() {
        val cmd = _uiState.value.viewerRunCommand ?: return
        emit(Event.RunInTerminal(cmd))
    }

    // ─────────────────────────────────────────────

    private suspend fun openEncrypted(entry: VaultEntry) {
        if (entry.location !is BrowserLocation.Vault) {
            emit(Event.Error("kasa-dışı şifreli dosya açılamaz"))
            return
        }
        try {
            val doc = repository.openVaultFile(entry)
            // Kasa betikleri konuk-yolunda değildir: izleyici salt-okunur
            // (çalıştırma komutu üretilmez).
            _uiState.update {
                it.copy(viewer = doc, viewerEntry = entry, viewerRunCommand = null)
            }
        } catch (e: Exception) {
            emit(Event.Error("çözülemedi: ${e.message}"))
        }
    }

    private suspend fun openDesktopFile(entry: VaultEntry) {
        val loc = entry.location as? BrowserLocation.Sandbox
        if (loc == null) {
            emit(Event.Error("kasa-içi .desktop başlatılamaz"))
            return
        }
        val app = repository.readDesktopApp(loc.guestPath, entry.name)
        if (app == null) {
            emit(Event.Error("bozuk .desktop: ${entry.name}"))
            return
        }
        if (app.terminalApp) {
            emit(Event.Error("“${app.name}” uçbirim uygulamasıdır"))
            return
        }
        _events.emit(Event.LaunchDesktop(app))
    }

    private suspend fun openPlainFile(entry: VaultEntry) {
        val loc = entry.location as? BrowserLocation.Sandbox
        if (loc == null) {
            emit(Event.Error("tanınmayan kasa girdisi"))
            return
        }
        val doc = repository.readSandboxFile(loc.guestPath, entry.name)
        if (doc == null) {
            emit(Event.Error("açılamadı: ${entry.name}"))
            return
        }
        val runCmd = if (doc.kind == VaultKind.SCRIPT) {
            buildRunCommand(loc.guestPath, entry.name)
        } else {
            null
        }
        _uiState.update {
            it.copy(viewer = doc, viewerEntry = entry, viewerRunCommand = runCmd)
        }
    }

    private fun emit(event: Event) {
        viewModelScope.launch { _events.emit(event) }
    }
}
