package com.xfolder.secure.vault.virt

import android.content.Context
import android.util.Log

/**
 * AVF (`android.system.virtualmachine`) köprüsü — YANSIMA tabanlı.
 *
 * NEDEN YANSIMA: API yüzeyi sürümler arasında değişir; doğrudan sembol
 * kullanımı eski cihazlarda çalışma kırılması üretir. Bu nesne tüm çağrıları
 * `runCatching` içinde yapar ve ASLA istisna sızdırmaz.
 *
 * Sorumluluk: yalnızca AVF API'siyle konuşmak (SRP). Politika/seçim
 * [EngineSelectionPolicy] ve [HybridVirtualizationEngine] içindedir.
 *
 * DÜRÜSTLÜK NOTU: pVM'in gerçekten ayağa kalkması AVF'nin **Microdroid
 * payload** yapıtını gerektirir (guest OS imajı + payload APK). Payload
 * yoksa/API uyumsuzsa [getOrCreateVm] `null` döner; motor PRoot fallback'ine
 * düşer. Bu bir hata değil, ölçülmüş bir yetenek sınırıdır.
 */
internal object AvfReflection {

    private const val TAG = "XVault:Virt"
    private const val VM_MANAGER = "android.system.virtualmachine.VirtualMachineManager"
    private const val VM_CONFIG = "android.system.virtualmachine.VirtualMachineConfig"
    private const val VM_CONFIG_BUILDER = "$VM_CONFIG\$Builder"

    /** AVF içindeki varsayılan Microdroid payload ikili adı. */
    private const val PAYLOAD_BINARY = "libmicrodroid_payload.so"

    /** VM servisine erişir (yoksa null). */
    fun manager(context: Context): Any? = runCatching {
        val cls = Class.forName(VM_MANAGER)
        cls.getMethod("getInstance", Context::class.java).invoke(null, context)
    }.onFailure {
        Log.i(TAG, "AVF manager alınamadı: ${it.javaClass.simpleName}")
    }.getOrNull()

    /**
     * Var olan VM'i alır; yoksa yapılandırmadan oluşturur.
     *
     * @return VM nesnesi ya da null (API uyumsuzluğu / yapılandırma hatası).
     */
    fun getOrCreateVm(
        manager: Any,
        name: String,
        protectedVm: Boolean,
        memoryBytes: Long,
        vcpuCount: Int,
        payload: PayloadInfo,
    ): Any? {
        existingVm(manager, name)?.let { return it }

        val config = buildConfig(name, protectedVm, memoryBytes, vcpuCount, payload)
            ?: return null

        val configCls = runCatching { Class.forName(VM_CONFIG) }.getOrNull() ?: return null

        invoke(manager, "getOrCreate", configCls, config)?.let { return it }
        return invoke(manager, "create", configCls, config)
    }

    /** VM'i çalıştırır. */
    fun run(vm: Any): Boolean = runCatching {
        vm.javaClass.getMethod("run").invoke(vm)
        true
    }.onFailure {
        Log.e(TAG, "AVF run başarısız: ${it.javaClass.simpleName}: ${it.message}")
    }.getOrDefault(false)

    /** VM'i durdurur (idempotent, asla fırlatmaz). */
    fun stop(vm: Any) {
        runCatching { vm.javaClass.getMethod("stop").invoke(vm) }
            .onFailure { Log.i(TAG, "AVF stop: ${it.javaClass.simpleName}") }
    }

    /** VM durumunu okur (bilinmiyorsa null). */
    fun state(vm: Any): String? = runCatching {
        vm.javaClass.getMethod("getState").invoke(vm)?.toString()
    }.getOrNull()

    // ────────────────────────────────────────────────────────────────
    //  İç yardımcılar
    // ────────────────────────────────────────────────────────────────

    private fun existingVm(manager: Any, name: String): Any? = runCatching {
        manager.javaClass.getMethod("get", String::class.java).invoke(manager, name)
    }.onFailure {
        // Beklenen: VM henüz oluşturulmadı.
        Log.d(TAG, "AVF get($name): ${it.javaClass.simpleName}")
    }.getOrNull()

    private fun buildConfig(
        name: String,
        protectedVm: Boolean,
        memoryBytes: Long,
        vcpuCount: Int,
        payload: PayloadInfo,
    ): Any? = runCatching {
        val builder = newBuilder() ?: return@runCatching null

        // Opsiyonel ayarlar: varsa çağrılır, yoksa sessizce atlanır (API farkı).
        callIfPresent(builder, "setProtectedVm", Boolean::class.javaPrimitiveType, protectedVm)
        callIfPresent(builder, "setMemoryBytes", Long::class.javaPrimitiveType, memoryBytes)
        callIfPresent(builder, "setVcpuCount", Int::class.javaPrimitiveType, vcpuCount)
        callIfPresent(builder, "setDebugLevel", Int::class.javaPrimitiveType, DEBUG_LEVEL_NONE)
        callIfPresent(builder, "setPayloadBinaryName", String::class.java, PAYLOAD_BINARY)
        callIfPresent(builder, "setPayloadConfigPath", String::class.java, payload.source)

        builder.javaClass.getMethod("build").invoke(builder)
    }.onFailure {
        Log.i(TAG, "AVF config kurulamadı: ${it.javaClass.simpleName}: ${it.message}")
    }.getOrNull()

    /**
     * `VirtualMachineConfig.Builder` örneği üretir.
     * Sürüme göre `Builder(String)`, `Builder(Context, String)` ya da
     * parametresiz olabilir → olası imzalar sırayla denenir.
     */
    private fun newBuilder(): Any? {
        val cls = runCatching { Class.forName(VM_CONFIG_BUILDER) }.getOrNull() ?: return null
        val ctorSignatures: List<Array<Class<*>>> = listOf(
            arrayOf(String::class.java),
            arrayOf(),
        )
        for (sig in ctorSignatures) {
            val args: Array<Any?> = when (sig.size) {
                1 -> arrayOf(VM_NAME)
                else -> emptyArray()
            }
            runCatching {
                cls.getConstructor(*sig).newInstance(*args)
            }.getOrNull()?.let { return it }
        }
        return null
    }

    private fun invoke(target: Any, method: String, paramType: Class<*>, arg: Any): Any? =
        runCatching {
            target.javaClass.getMethod(method, paramType).invoke(target, arg)
        }.onFailure {
            Log.i(TAG, "AVF $method başarısız: ${it.javaClass.simpleName}: ${it.message}")
        }.getOrNull()

    /** Metot varsa çağırır; yoksa yok sayar (API farkı toleransı). */
    private fun callIfPresent(target: Any, method: String, paramType: Class<*>, value: Any) {
        runCatching {
            target.javaClass.getMethod(method, paramType).invoke(target, value)
        }.onFailure {
            Log.d(TAG, "AVF opsiyonel ayar atlandı: $method")
        }
    }

    private const val VM_NAME = "xvault-microdroid"
    private const val DEBUG_LEVEL_NONE = 0
}
