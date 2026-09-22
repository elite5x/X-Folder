package com.xfolder.secure.vault.virt.di

import com.xfolder.secure.vault.virt.AndroidVirtProbe
import com.xfolder.secure.vault.virt.PayloadProvider
import com.xfolder.secure.vault.virt.PayloadProviderImpl
import com.xfolder.secure.vault.virt.VirtProbe
import dagger.Binds
import dagger.Module
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

/**
 * Sanallaştırma katmanı bağlantıları.
 *
 * Somut uygulamalar ([AndroidVirtProbe], [PayloadProviderImpl]) tek
 * noktadan enjekte edilir; testler arayüzleri taklit ederek (fake)
 * politika/davranışı Android'siz doğrular (bağımlılık tersine çevirme).
 */
@Module
@InstallIn(SingletonComponent::class)
abstract class VirtualizationModule {

    @Binds
    @Singleton
    abstract fun bindVirtProbe(impl: AndroidVirtProbe): VirtProbe

    @Binds
    @Singleton
    abstract fun bindPayloadProvider(impl: PayloadProviderImpl): PayloadProvider
}
