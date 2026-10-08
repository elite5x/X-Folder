package com.xfolder.secure.vault.desktop.di

import android.content.Context
import com.xfolder.secure.vault.desktop.SandboxConfig
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import java.io.File
import javax.inject.Singleton

/**
 * X-Vault Masaüstü — Hilt bağlantıları (rootless PRoot + VNC).
 *
 * PRoot ikilisi ve yükleyicisi APK'dan gelir (jniLibs → nativeLibraryDir):
 * targetSdk 29+ altında filesDir'den yürütme yasaktır. Geçici dizin
 * (PROOT_TMP_DIR) uygulamanın kendi dizinidir; Android'de /tmp yoktur.
 */
@Module
@InstallIn(SingletonComponent::class)
object DesktopModule {

    @Provides
    @Singleton
    fun provideSandboxConfig(
        @ApplicationContext context: Context,
    ): SandboxConfig = SandboxConfig.default(
        filesDir = context.filesDir,
        distroName = "alpine",
        nativeLibDir = File(context.applicationInfo.nativeLibraryDir),
    )
}
