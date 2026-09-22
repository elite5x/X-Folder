package com.xfolder.secure.vault.virt

import android.content.Context
import android.util.Log
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * AVF / pKVM motoru — donanım korumalı pVM (Microdroid tabanlı guest).
 *
 * `start()` akışı (her adım gerekçeli sonuç üretir):
 *  1. Yetenek ölçümü → AVF yoksa [EngineStartResult.Unavailable].
 *  2. Payload (Microdroid imajı + payload APK) → yoksa
 *     [EngineStartResult.Unavailable] (**uydurma başarı YOK**).
 *  3. VM servisi → [AvfReflection] ile get-or-create.
 *  4. `run()` → başarılıysa [EngineStartResult.Started].
 *
 * Sızıntı koruması: başarısız başlatmada oluşturulmuş VM nesnesi
 * [stop] ile bırakılır (kaynak sızıntısı yok). Eşzamanlı `start()`
 * çağrıları [Mutex] ile serileştirilir.
 */
@Singleton
class AvfEngine @Inject constructor(
    @ApplicationContext private val context: Context,
    private val probe: VirtProbe,
    private val payloads: PayloadProvider,
) : SandboxEngine {

    private val lock = Mutex()

    @Volatile
    private var runningVm: Any? = null

    override val kind: EngineKind
        get() = if (probe.capability().protectedVmSupported) {
            EngineKind.AVF_PROTECTED_VM
        } else {
            EngineKind.AVF_NON_PROTECTED_VM
        }

    /**
     * Payload hazır mı? Politika kararı için hafif yoklama (VM oluşturmaz).
     * Asla fırlatmaz.
     */
    fun payloadReady(): Boolean =
        runCatching { payloads.payload() != null }.getOrDefault(false)

    override suspend fun start(): EngineStartResult = lock.withLock {
        withContext(Dispatchers.IO) {
            val capability = probe.capability()

            if (!capability.avfUsable) {
                return@withContext EngineStartResult.Unavailable(
                    "AVF kullanılamıyor: ${capability.note}",
                )
            }

            val payload = payloads.payload()
                ?: return@withContext EngineStartResult.Unavailable(
                    "Microdroid payload sağlanmadı " +
                        "(files/microdroid/payload.apk ya da assets/microdroid/payload.apk)",
                )

            val manager = AvfReflection.manager(context)
                ?: return@withContext EngineStartResult.Unavailable(
                    "AVF VM servisine erişilemedi (virt APEX kurulu olmayabilir)",
                )

            val protectedVm = capability.protectedVmSupported
            val vm = AvfReflection.getOrCreateVm(
                manager = manager,
                name = VM_NAME,
                protectedVm = protectedVm,
                memoryBytes = DEFAULT_MEMORY_BYTES,
                vcpuCount = DEFAULT_VCPU_COUNT,
                payload = payload,
            ) ?: return@withContext EngineStartResult.Failed(
                "VM yapılandırması oluşturulamadı (API uyumsuzluğu ya da payload biçimi)",
            )

            if (!AvfReflection.run(vm)) {
                // Kaynak sızıntısını önle: yarım kalan VM'i bırak.
                AvfReflection.stop(vm)
                return@withContext EngineStartResult.Failed("VM çalıştırılamadı (run() başarısız)")
            }

            runningVm = vm
            Log.i(
                TAG,
                "pVM çalışıyor: korumalı=$protectedVm payload=${payload.sizeBytes}B " +
                    "durum=${AvfReflection.state(vm) ?: "?"}",
            )
            EngineStartResult.Started
        }
    }

    override suspend fun stop() {
        lock.withLock {
            withContext(Dispatchers.IO) {
                runningVm?.let {
                    AvfReflection.stop(it)
                    runningVm = null
                }
            }
        }
    }

    private companion object {
        const val TAG = "XVault:Virt"
        const val VM_NAME = "xvault-microdroid"

        /** Hafif Alpine/Microdroid guest için ölçülü kaynak (256 MiB / 2 vCPU). */
        const val DEFAULT_MEMORY_BYTES = 256L * 1024L * 1024L
        const val DEFAULT_VCPU_COUNT = 2
    }
}
