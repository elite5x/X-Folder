package com.xfolder.secure.vault.virt

import android.content.Context
import android.os.Build
import android.util.Log
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.File
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Cihaz sanallaştırma yeteneklerini ölçen arayüz.
 *
 * Test edilebilirlik için arayüz: birim testleri sahte (fake) uygulama
 * enjekte eder, gerçek ölçüm cihazda [AndroidVirtProbe] ile yapılır.
 */
interface VirtProbe {
    /** Ölçüm sonucu (önbellekli; asla fırlatmaz). */
    fun capability(): VirtCapability

    /** Önbelleği geçersiz kılar (ör. "yeniden tara" düğmesi). */
    fun invalidate()
}

/**
 * AVF / pKVM yetenek ölçümü.
 *
 * NEDEN YANSIMA (reflection)?
 * `android.system.virtualmachine.*` API yüzeyi sürümler arasında değişir
 * (API 34'te VM API, 35'te yetenek/özellik eklemeleri). Doğrudan sembol
 * kullanmak, eski cihazlarda `NoClassDefFoundError`, gelecekte derleme
 * kırılması üretir. Yansıma + `runCatching` ile ölçüm HER cihazda
 * güvenlidir ve asla çökmez.
 *
 * Ölçüm adımları:
 *  1. API seviyesi + `android.software.virtualization_framework` özelliği.
 *  2. `android.system.virtualmachine.VirtualMachineManager` sınıfı var mı? (API 34+)
 *  3. VM servisine erişilebiliyor mu (`getInstance(Context)`)?
 *  4. Yetenek bayrakları (`getCapabilities()` → `isCapabilitySupported(int)`).
 *
 * Hiçbir adım başarısız olursa sonuç "destek yok" olur (fail-safe).
 */
@Singleton
class AndroidVirtProbe @Inject constructor(
    @ApplicationContext private val context: Context,
) : VirtProbe {

    @Volatile
    private var cached: VirtCapability? = null

    override fun capability(): VirtCapability {
        cached?.let { return it }
        return synchronized(this) {
            cached ?: probeNow().also { cached = it }
        }
    }

    override fun invalidate() {
        synchronized(this) { cached = null }
    }

    private fun probeNow(): VirtCapability {
        val api = Build.VERSION.SDK_INT
        val featureDeclared = runCatching {
            context.packageManager.hasSystemFeature(FEATURE_AVF)
        }.getOrDefault(false)

        val managerClass = runCatching { Class.forName(VM_MANAGER_CLASS) }.getOrNull()
        val apiPresent = managerClass != null

        var reachable = false
        var protectedVm = false
        var nonProtectedVm = false
        var customImage = false

        if (managerClass != null) {
            runCatching {
                val manager = managerClass
                    .getMethod("getInstance", Context::class.java)
                    .invoke(null, context)
                if (manager != null) {
                    reachable = true
                    val caps = managerClass.getMethod("getCapabilities").invoke(manager)
                    if (caps != null) {
                        protectedVm = supports(caps, "CAPABILITY_PROTECTED_VM")
                        nonProtectedVm = supports(caps, "CAPABILITY_NON_PROTECTED_VM")
                        customImage = supports(caps, "CAPABILITY_CUSTOM_IMAGE")
                    }
                }
            }.onFailure { t ->
                // Beklenen: cihazda virt APEX yok / API yetersiz. Logla, düşme.
                Log.i(TAG, "AVF servis ölçümü başarısız: ${t.javaClass.simpleName}: ${t.message}")
            }
        }

        val apexPresent = runCatching { File(APEX_VIRT).isDirectory }.getOrDefault(false)
        val note = buildString {
            append("API $api")
            append("; AVF özelliği=")
            append(if (featureDeclared) "var" else "yok")
            append("; virt APEX=")
            append(if (apexPresent) "var" else "yok")
            if (!apiPresent) append("; VM API yok (<${EngineSelectionPolicy.MIN_VM_API})")
            else append(if (reachable) "; servis erişilebilir" else "; servise erişilemedi")
        }

        return VirtCapability(
            apiLevel = api,
            avfFeatureDeclared = featureDeclared,
            avfApiPresent = apiPresent,
            avfServiceReachable = reachable,
            protectedVmSupported = protectedVm,
            nonProtectedVmSupported = nonProtectedVm,
            customImageSupported = customImage,
            note = note,
        )
    }

    /** `isCapabilitySupported(<sabit>)` çağrısını yansıma ile yapar. */
    private fun supports(caps: Any, constName: String): Boolean = runCatching {
        val cls = caps.javaClass
        val constant = cls.getField(constName).getInt(caps)
        cls.getMethod("isCapabilitySupported", Int::class.javaPrimitiveType)
            .invoke(caps, constant) as Boolean
    }.getOrDefault(false)

    private companion object {
        const val TAG = "XVault:Virt"

        /** AVF sistem özelliği (API 34+ sabiti ile aynı dizge). */
        const val FEATURE_AVF = "android.software.virtualization_framework"

        const val VM_MANAGER_CLASS = "android.system.virtualmachine.VirtualMachineManager"

        /** AVF çekirdek paketi (Microdroid + virt servisleri). */
        const val APEX_VIRT = "/apex/com.android.virt"
    }
}
