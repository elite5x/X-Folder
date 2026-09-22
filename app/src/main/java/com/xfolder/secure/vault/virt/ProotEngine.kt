package com.xfolder.secure.vault.virt

import android.util.Log
import com.xfolder.secure.vault.desktop.SandboxConfig
import javax.inject.Inject
import javax.inject.Singleton

/**
 * PRoot + PTY fallback motoru (klasik yol).
 *
 * AVF/pKVM yoksa (eski Android, virt APEX'siz cihaz, payload yok) devreye
 * giren motordur. Gerçek süreç yönetimi mevcut PTY katmanındadır
 * (`PtySession` + `pty_bridge.cpp`); bu sınıf yalnızca **kullanılabilirlik
 * ve yaşam döngüsü** sorumluluğunu taşır (tek sorumluluk ilkesi).
 *
 * `start()` bir kök dosya sistemi (rootfs) arar:
 *   - `filesDir/sandbox/<distro>` kurulu değilse sonuç
 *     [EngineStartResult.Unavailable] olur ve UI'da kurulum yönergesi
 *     gösterilir (çökme YOK).
 */
@Singleton
class ProotEngine @Inject constructor(
    private val config: SandboxConfig,
) : SandboxEngine {

    override val kind: EngineKind = EngineKind.PROOT_FALLBACK

    /** Kök dosya sistemi hazır mı? (asla fırlatmaz) */
    fun isAvailable(): Boolean = runCatching { config.isInstalled() }.getOrDefault(false)

    /** Kök dosya sistemi yolu (UI'da gösterilir). */
    fun rootfsPath(): String = runCatching { config.rootfsDir.absolutePath }.getOrDefault("?")

    override suspend fun start(): EngineStartResult =
        if (isAvailable()) {
            EngineStartResult.Started
        } else {
            EngineStartResult.Unavailable(
                "PRoot kök dosya sistemi kurulu değil: ${rootfsPath()} " +
                    "(Alpine/Debian rootfs'ini bu dizine açın)",
            )
        }

    override suspend fun stop() {
        // Yaşam döngüsü PTY oturumlarına aittir; burada yapılacak iş yok.
        Log.d(TAG, "PRoot engine stop — oturumlar PTY katmanında kapatılır")
    }

    private companion object {
        const val TAG = "XVault:Virt"
    }
}
