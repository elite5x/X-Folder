package com.xfolder.secure.vault.virt

/**
 * X-Vault — sanallaştırma yetenek modeli (SAF KOTLIN, test edilebilir).
 *
 * `AndroidVirtProbe` bu modeli cihazdan doldurur; politika
 * ([EngineSelectionPolicy]) ve UI yalnızca bu modele bakar → Android
 * bağımlılığı olmadan tam birim testi mümkündür.
 */
data class VirtCapability(
    /** Cihazın API seviyesi ([android.os.Build.VERSION.SDK_INT]). */
    val apiLevel: Int,
    /**
     * `android.software.virtualization_framework` sistem özelliği
     * bildirilmiş mi? (AVF çekirdek desteği göstergesi)
     */
    val avfFeatureDeclared: Boolean,
    /**
     * AVF genel Java API'si (`android.system.virtualmachine.*`) bu sürümde
     * mevcut mu? Public API **API 34+**'tır (Android 13'te AVF çekirdeği ve
     * Microdroid vardır ama uygulamaya açık Java VM API'si yoktur).
     */
    val avfApiPresent: Boolean,
    /** AVF VM servisine erişilebildi (VirtualMachineManager.getInstance). */
    val avfServiceReachable: Boolean,
    /** pKVM — donanım korumalı pVM (protected VM) destekleniyor mu? */
    val protectedVmSupported: Boolean,
    /** Korumasız (normal) VM destekleniyor mu? */
    val nonProtectedVmSupported: Boolean,
    /** Özel çekirdek imajı (custom image) desteği var mı? (API 35+) */
    val customImageSupported: Boolean,
    /** İnsan-okur durum açıklaması (UI + log). */
    val note: String = "",
) {

    /** AVF tabanlı herhangi bir VM çalıştırılabilir mi? */
    val avfUsable: Boolean
        get() = avfFeatureDeclared && avfApiPresent && avfServiceReachable &&
            (protectedVmSupported || nonProtectedVmSupported)

    /** Donanım korumalı (pKVM) pVM yolu kullanılabilir mi? */
    val protectedPathUsable: Boolean
        get() = avfUsable && protectedVmSupported

    /** Eski/AVF'siz cihaz mı? (PRoot fallback beklenir) */
    val legacyPathRequired: Boolean
        get() = !protectedPathUsable && !avfUsable

    companion object {
        /** Bilinmeyen/ölçülemeyen cihaz (fail-safe: en kısıtlı varsayım). */
        fun unknown(apiLevel: Int, note: String = "ölçüm yapılamadı") = VirtCapability(
            apiLevel = apiLevel,
            avfFeatureDeclared = false,
            avfApiPresent = false,
            avfServiceReachable = false,
            protectedVmSupported = false,
            nonProtectedVmSupported = false,
            customImageSupported = false,
            note = note,
        )
    }
}

/**
 * Çalıştırılacak motor türü.
 *
 * Seçim [EngineSelectionPolicy] tarafından yapılır; hiçbir yol
 * uygulanabilir değilse [NONE] döner (fail-closed: uçbirim açılmaz).
 */
enum class EngineKind(val displayName: String, val hardwareIsolated: Boolean) {
    /** AVF + pKVM donanım korumalı pVM (Microdroid / hafif Alpine). */
    AVF_PROTECTED_VM("AVF pVM (pKVM korumalı)", true),

    /** AVF korumasız VM (pKVM yok, ama AVF çalışır). */
    AVF_NON_PROTECTED_VM("AVF VM (korumasız)", false),

    /** NDK anti-tamper korumalı PRoot + PTY (klasik fallback). */
    PROOT_FALLBACK("PRoot + PTY (fallback)", false),

    /** Kullanılabilir motor yok. */
    NONE("yok", false),
}

/**
 * Motor seçim kararı: tür + gerekçe (UI'da aynen gösterilir).
 *
 * Gerekçe METNİ ürün gereğidir: kullanıcı neden PRoot'a düşüldüğünü
 * anlayabilmelidir (örn. "AVF API yok (API 33 < 34)").
 */
data class EngineDecision(
    val kind: EngineKind,
    val reason: String,
)
