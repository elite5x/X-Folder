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
    ): SandboxConfig = SandboxConfig.default(context.filesDir)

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
