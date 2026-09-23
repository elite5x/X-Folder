package com.xfolder.secure.vault.desktop.di

import android.content.Context
import com.xfolder.secure.vault.desktop.GuiProcessRunner
import com.xfolder.secure.vault.desktop.ProcessBuilderRunner
import com.xfolder.secure.vault.desktop.ProotVncBackend
import com.xfolder.secure.vault.desktop.SandboxConfig
import com.xfolder.secure.vault.desktop.VncDisplayService
import com.xfolder.secure.vault.desktop.VncServerBackend
import com.xfolder.secure.vault.desktop.XServerBackend
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import java.io.File
import javax.inject.Singleton

/**
 * X-Vault Masaüstü — Hilt bağlantıları (VNC tabanlı).
 *
 * Eski X11 soket köprüsü (`x11_bridge` / `X11DisplayService`) kaldırıldı;
 * yerine proot içinde `Xvfb :1 + x11vnc` → `localhost:5900` VNC akışı
 * kullanılır. [VncDisplayService] tek doğruluk kaynağıdır. Geriye dönük
 * uyum için [X11DisplayService] hâlâ sağlanır ama VNC adaptörü üzerinden
 * çalışır (UNIX soketi yok, TCP portu var).
 */
@Module
@InstallIn(SingletonComponent::class)
object DesktopModule {

    @Provides
    @Singleton
    fun provideSandboxConfig(
        @ApplicationContext context: Context,
    ): SandboxConfig {
        // PRoot ikilisi APK içinden gelir (jniLibs/<abi>/libproot.so →
        // nativeLibraryDir). Neden: targetSdk 30+ filesDir'den execve
        // çağıramaz (SELinux W^X); nativeLibraryDir yürütülebilir tek
        // kullanıcı-alanı dizinidir. Rootfs ilk açılışta SandboxManager
        // tarafından indirilir (Alpine 3.22, sha256-pinned).
        val proot = File(File(context.applicationInfo.nativeLibraryDir).absolutePath, "libproot.so")
        // PRoot geçici dizini: Permission denied için cache/proot-tmp (host tarafı)
        val prootTmp = File(File(context.cacheDir.absolutePath), "proot-tmp").apply {
            try { mkdirs() } catch (_: Exception) {}
        }
        // Aktif dağıtım: kullanıcı Dağıtım Merkezi'nden seçtiyse o, yoksa alpine
        val activeDistro = try {
            context.getSharedPreferences("xv_terminal", Context.MODE_PRIVATE)
                .getString("active_sandbox", null)
                ?.trim()?.takeIf { it.isNotEmpty() && it.length <= 64 }
        } catch (_: Exception) { null }
        val distroName = activeDistro ?: "alpine"
        return SandboxConfig.default(File(context.filesDir.absolutePath), distroName, prootTmp).copy(
            useDirectProot = true,
            directProotBinary = proot,
            prootTmpDir = prootTmp,
        )
    }

    @Provides
    @Singleton
    fun provideVncServerBackend(
        @ApplicationContext context: Context,
        config: SandboxConfig,
    ): VncServerBackend = ProotVncBackend(context.applicationContext, config)

    @Provides
    @Singleton
    fun provideVncDisplayService(
        @ApplicationContext context: Context,
        config: SandboxConfig,
        backend: VncServerBackend,
    ): VncDisplayService = VncDisplayService(context.applicationContext, config, backend)

    /**
     * @deprecated X11 soket köprüsü kaldırıldı — VNC kullanın.
     * Geriye dönük uyum için VNC adaptörü döndürülür.
     */
    @Deprecated("VNC tabanlı VncDisplayService kullanın")
    @Provides
    @Singleton
    fun provideXServerBackend(
        @ApplicationContext context: Context,
        config: SandboxConfig,
        vncBackend: VncServerBackend,
    ): XServerBackend = VncBackedX11Adapter(vncBackend)

    @Provides
    @Singleton
    fun provideGuiProcessRunner(): GuiProcessRunner = ProcessBuilderRunner()

    /**
     * Eski [XServerBackend] arayüzünü VNC arka-ucuna bağlayan adaptör.
     * `hostSocket` parametresi yoksayılır — VNC portu kullanılır.
     */
    private class VncBackedX11Adapter(
        private val vnc: VncServerBackend,
    ) : XServerBackend {
        override val name: String get() = "vnc-adapter:${vnc.name}"
        override suspend fun start(hostSocket: java.io.File): Result<Unit> = vnc.start()
        override fun stop() = vnc.stop()
    }
}
