package com.xfolder.secure.vault.terminal

import android.content.Context
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Uçbirim kullanıcı-tercihleri (kalıcı; yalnız ana-süreç okur/yazar).
 *
 * Kabuk env'i her oturum-açılışında buradan üretilir → değişiklik
 * YALNIZ YENİ oturumlara düşer; çalışan oturuma geriye-dönük uygulanmaz
 * (bilinçli politika: çalışan oturumun izinleri değiştirilemez).
 */
@Singleton
class TerminalPrefs @Inject constructor(
    @ApplicationContext context: Context,
) {
    private val prefs =
        context.getSharedPreferences("xv_terminal", Context.MODE_PRIVATE)

    private val _devNetShell =
        MutableStateFlow(prefs.getBoolean(KEY_DEV_NET_SHELL, false))

    /** Ağlı geliştirici kabuğu (XV_SECCOMP_NET=1). Varsayılan KAPALI. */
    val devNetShell: StateFlow<Boolean> = _devNetShell.asStateFlow()

    private val _prootTraceNextSession =
        MutableStateFlow(prefs.getBoolean(KEY_PROOT_TRACE_NEXT_SESSION, false))

    /**
     * Bir sonraki terminal oturumunda PRoot ayrıntılı syscall izi (verbose=5).
     * Tek kullanımlıktır; filtreleri değiştirmez ve oturum başlarken tüketilir.
     */
    val prootTraceNextSession: StateFlow<Boolean> = _prootTraceNextSession.asStateFlow()

    fun setDevNetShell(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_DEV_NET_SHELL, enabled).apply()
        _devNetShell.value = enabled
    }

    @Synchronized
    fun setProotTraceNextSession(armed: Boolean) {
        prefs.edit().putBoolean(KEY_PROOT_TRACE_NEXT_SESSION, armed).apply()
        _prootTraceNextSession.value = armed
    }

    /** Atomically consumes the one-shot PRoot trace request. */
    @Synchronized
    fun consumeProotTraceNextSession(): Boolean {
        if (!_prootTraceNextSession.value) return false
        prefs.edit().putBoolean(KEY_PROOT_TRACE_NEXT_SESSION, false).apply()
        _prootTraceNextSession.value = false
        return true
    }

    // ── URL kalıcılığı (Dağıtım Merkezi) — StateFlow'suz; yalnız açılışta
    // okunur, eylem-anında yazılır. OTA kaynağı derleme-zamanı sabittir
    // (BuildConfig.OTA_INDEX_URL); kullanıcı OTA URL'si giremez. ─────────
    fun distroLabel(): String = prefs.getString("distro_label", "") ?: ""
    fun distroUrl(): String = prefs.getString("distro_url", "") ?: ""
    fun distroSha(): String = prefs.getString("distro_sha", "") ?: ""
    fun saveDistro(label: String, url: String, sha: String) {
        prefs.edit()
            .putString("distro_label", label)
            .putString("distro_url", url)
            .putString("distro_sha", sha)
            .apply()
    }

    private companion object {
        const val KEY_DEV_NET_SHELL = "dev_net_shell"
        const val KEY_PROOT_TRACE_NEXT_SESSION = "proot_trace_next_session"
    }
}
