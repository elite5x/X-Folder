package com.xfolder.secure.vault.virt

/**
 * X-Vault — esnek sanallaştırma motoru SEÇİM POLİTİKASI.
 *
 * SAF FONKSİYON: Android, Hilt ve I/O bağımlılığı yoktur → `EngineSelectionPolicyTest`
 * ile tüm dallar doğrulanır.
 *
 * Karar ağacı (öncelik sırası):
 *  1. AVF kullanılabilir + Microdroid payload HAZIR + korumalı VM destekli
 *     → **[EngineKind.AVF_PROTECTED_VM]**  (donanım korumalı pVM / pKVM)
 *  2. AVF kullanılabilir + payload hazır, korumalı yok
 *     → **[EngineKind.AVF_NON_PROTECTED_VM]**
 *  3. PRoot kök dosya sistemi kurulu
 *     → **[EngineKind.PROOT_FALLBACK]** (NDK anti-tamper korumalı, klasik yol)
 *  4. Hiçbiri
 *     → **[EngineKind.NONE]** (fail-closed: uçbirim açılmaz, UI nedenini gösterir)
 *
 * NOT: AVF "kullanılabilir" olması yeterli DEĞİLDİR; Microdroid payload
 * (guest OS ikilisi) sağlanmadıkça pVM ayağa kaldırılamaz — bu yüzden
 * `payloadAvailable` ayrı bir parametredir ve yokluğunda dürüstçe PRoot'a
 * düşülür (sessiz başarısızlık YOK).
 */
object EngineSelectionPolicy {

    /**
     * @param capability cihaz yetenekleri (bkz. [VirtCapability]).
     * @param payloadAvailable Microdroid/guest payload (imaj + APK) hazır mı?
     * @param prootAvailable PRoot kök dosya sistemi kurulu mu?
     * @param requireHardwareIsolation true ise korumasız AVF yolu KABUL EDİLMEZ
     * (güvenlik politikası: "yalnızca pKVM").
     */
    fun select(
        capability: VirtCapability,
        payloadAvailable: Boolean,
        prootAvailable: Boolean,
        requireHardwareIsolation: Boolean = false,
    ): EngineDecision {
        // ── 1/2) AVF yolları ────────────────────────────────────────────
        if (capability.avfUsable && payloadAvailable) {
            if (capability.protectedVmSupported) {
                return EngineDecision(
                    kind = EngineKind.AVF_PROTECTED_VM,
                    reason = "pKVM korumalı pVM hazır (API ${capability.apiLevel})",
                )
            }
            if (!requireHardwareIsolation && capability.nonProtectedVmSupported) {
                return EngineDecision(
                    kind = EngineKind.AVF_NON_PROTECTED_VM,
                    reason = "AVF var, pKVM yok → korumasız VM (politika izin veriyor)",
                )
            }
            if (requireHardwareIsolation) {
                // Katı politika: korumasız VM kabul edilmez → PRoot'a düş.
                if (prootAvailable) {
                    return EngineDecision(
                        kind = EngineKind.PROOT_FALLBACK,
                        reason = "pKVM yok ve katı izolasyon politikası etkin → PRoot",
                    )
                }
                return EngineDecision(
                    kind = EngineKind.NONE,
                    reason = "pKVM yok; katı politika korumasız AVF'yi reddetti",
                )
            }
        }

        // ── 3) PRoot fallback ───────────────────────────────────────────
        if (prootAvailable) {
            return EngineDecision(
                kind = EngineKind.PROOT_FALLBACK,
                reason = fallbackReason(capability, payloadAvailable),
            )
        }

        // ── 4) Hiçbiri ──────────────────────────────────────────────────
        return EngineDecision(
            kind = EngineKind.NONE,
            reason = "ne AVF/pKVM ne PRoot kullanılabilir (${fallbackReason(capability, payloadAvailable)})",
        )
    }

    /** PRoot'a düşme gerekçesini üretir (kullanıcıya gösterilir). */
    fun fallbackReason(capability: VirtCapability, payloadAvailable: Boolean): String = when {
        !capability.avfFeatureDeclared && capability.apiLevel < MIN_AVF_API ->
            "AVF yok (API ${capability.apiLevel} < $MIN_AVF_API)"

        !capability.avfFeatureDeclared ->
            "cihaz firmware'i AVF bildirmiyor (android.software.virtualization_framework yok)"

        !capability.avfApiPresent ->
            "AVF çekirdeği var ama uygulama VM API'si yok (API ${capability.apiLevel} < $MIN_VM_API)"

        !capability.avfServiceReachable ->
            "AVF VM servisine erişilemedi (microdroid/virt APEX kurulu değil olabilir)"

        !capability.protectedVmSupported && !capability.nonProtectedVmSupported ->
            "AVF çalışıyor ama VM yeteneği bildirilmiyor"

        !payloadAvailable ->
            "Microdroid payload sağlanmadı (guest imajı + payload APK)"

        else -> capability.note.ifBlank { "PRoot fallback etkin" }
    }

    /** AVF çekirdek desteğinin anlamlı olduğu en düşük API (Android 13). */
    const val MIN_AVF_API: Int = 33

    /** Uygulamaya açık AVF VM API'sinin bulunduğu en düşük API (Android 14). */
    const val MIN_VM_API: Int = 34
}
