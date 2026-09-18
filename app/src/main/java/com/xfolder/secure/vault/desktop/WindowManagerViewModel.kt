package com.xfolder.secure.vault.desktop

import androidx.lifecycle.ViewModel
import dagger.hilt.android.lifecycle.HiltViewModel
import javax.inject.Inject
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * X-Vault — pencere yöneticisi (Terminal ↔ Masaüstü tek-tık geçiş).
 *
 * Kasıtlı olarak incedir: yalnızca etkin ekranı tutar.
 * Uygulama-içi "pencereler" gelecekte buraya eklenir
 * (örn. çalışan GUI uygulamalarının küçük-önizleme listesi).
 */
@HiltViewModel
class WindowManagerViewModel @Inject constructor() : ViewModel() {

    enum class VaultScreen {
        TERMINAL,
        DESKTOP,
        FILES,
        WEB,
    }

    private val _screen = MutableStateFlow(VaultScreen.TERMINAL)
    val screen: StateFlow<VaultScreen> = _screen.asStateFlow()

    fun open(screen: VaultScreen) {
        _screen.value = screen
    }

    fun openTerminal() = open(VaultScreen.TERMINAL)

    fun openDesktop() = open(VaultScreen.DESKTOP)

    /** İzole hafif web alanı (izlemesiz, dosya/çerez erişimi kapalı). */
    fun openWeb() = open(VaultScreen.WEB)
}
