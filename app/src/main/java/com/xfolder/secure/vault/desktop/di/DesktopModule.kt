package com.xfolder.secure.vault.desktop.di

import android.content.Context
import com.xfolder.secure.vault.desktop.EmbeddedX11Backend
import com.xfolder.secure.vault.desktop.ExternalX11AppBackend
import com.xfolder.secure.vault.desktop.GuiProcessRunner
import com.xfolder.secure.vault.desktop.ProcessBuilderRunner
import com.xfolder.secure.vault.desktop.SandboxConfig
import com.xfolder.secure.vault.desktop.XServerBackend
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import java.io.File
import javax.inject.Singleton

/**
 * X-Vault Masaüstü — Hilt bağlantıları.
 *
 * Arka-uç seçimi [SandboxConfig.x11ProviderPackage]'e göre yapılır:
 * paket verilmişse harici X11 uygulaması, yoksa gömülü sunucu dikişi
 * ([EmbeddedX11Backend] — derlenmemiş sunucuda fail-closed).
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
        // Aktif dağıtım: kullanıcı Dağıtım Merkezi'nden seçtiyse o, yoksa alpine
        val activeDistro = try {
            context.getSharedPreferences("xv_terminal", Context.MODE_PRIVATE)
                .getString("active_sandbox", null)
                ?.trim()?.takeIf { it.isNotEmpty() && it.length <= 64 }
        } catch (_: Exception) { null }
        val distroName = activeDistro ?: "alpine"
        return SandboxConfig.default(File(context.filesDir.absolutePath), distroName).copy(
            useDirectProot = true,
            directProotBinary = proot,
        )
    }

    @Provides
    @Singleton
    fun provideXServerBackend(
        @ApplicationContext context: Context,
        config: SandboxConfig,
    ): XServerBackend {
        val pkg = config.x11ProviderPackage
        return if (pkg != null) {
            ExternalX11AppBackend(context.applicationContext, pkg)
        } else {
            EmbeddedX11Backend()
        }
    }

    @Provides
    @Singleton
    fun provideGuiProcessRunner(): GuiProcessRunner = ProcessBuilderRunner()
}
