package com.xfolder.secure.vault.tamper

/**
 * X-Vault Modül 4 — bulgu-bitleri.
 *
 * Native aynası: `app/src/main/cpp/include/xvault/anti_tamper.h`
 * (`kTf*` sabitleri). Bit-sıralaması SABİTTİR — iki taraf birlikte değişir.
 *
 * Şiddet:
 *  - fatal=true  → süreç müdahalesi (native SİL+ÇIK; strict derlemede).
 *  - fatal=false → degraded: yalnız UYARI; kasa açık kalır (2026-09-22),
 *    süreç YAŞAR (kullanıcıya açıklama + çıkış yolu gösterilir).
 */
enum class TamperFinding(
    /** Native maske-biti (0..15). */
    val bit: Int,
    /** true: ölümcül-müdahale; false: kilit-kapama. */
    val fatal: Boolean,
    /** Kullanıcıya gösterilebilir açıklama (Türkçe). */
    val description: String,
) {
    DEBUGGER_TRACERPID(0, true, "Hata-ayıklayıcı eklentisi saptandı (TracerPid)"),
    // 2026-09-22: fatal=false — API 36+ OEM kısıtlı ortamda TRACEME EPERM
    // yanlış-pozitifi kasayı kilitliyordu (TracerPid=0 → gerçek izleyici yok);
    // gerçeği TRACERPID (fatal) yakalar.
    DEBUGGER_TRACEME(1, false, "ptrace kısıtlı ortam (izleyici saptanmadı)"),
    FRIDA_PORT(2, true, "Frida sunucu-portu açık (:27042)"),
    FRIDA_PROC(3, true, "Frida/Gadget süreci ya da iş-parçacığı saptandı"),
    FRIDA_MAPS(4, true, "Bellek-eşlemde Frida/Gadget izi"),
    FRIDA_FILES(5, true, "Dosya-sisteminde Frida kalıntısı"),
    XPOSED_MAPS(6, true, "Bellek-eşlemde Xposed/LSPosed/Riru izi"),
    XPOSED_FILES(7, true, "Dosya-sisteminde Xposed kalıntısı"),
    ROOT_SU(8, false, "Root belirtisi (su ikilisi ya da test-keys derleme)"),
    ROOT_MAGISK(9, false, "Magisk belirtisi"),
    ROOT_KSU(10, false, "KernelSU belirtisi"),
    SIGNER_MISMATCH(11, true, "APK imzalayan-sertifikası pine uymuyor"),
    DEBUGGABLE_BUILD(12, false, "Cihaz debuggable derlemede çalışıyor"),
    APK_UNREADABLE(13, false, "APK bütünlük-denetlenemedi (okuma/ayrıştırma arızası)"),
    SIGNER_UNPINNED(14, false, "İmzalayan-pini derlemeye gömülmemiş"),
    SIGNER_NO_CRYPTO(15, false, "İmza-doğrulama kripto-arka-ucu yok (BoringSSL kapalı)");

    /** Bu bulgunun maske-değeri (`1 shl bit`). */
    val mask: Int get() = 1 shl bit

    companion object {
        /** Tüm ölümcül-bitlerin birleşimi (native `kTfFatalMask` aynası). */
        val FATAL_MASK: Int = entries.filter { it.fatal }.fold(0) { acc, f -> acc or f.mask }

        /** Tüm degraded-bitlerin birleşimi (native `kTfDegradedMask` aynası). */
        val DEGRADED_MASK: Int =
            entries.filter { !it.fatal }.fold(0) { acc, f -> acc or f.mask }

        /** Maskeyi bulgu-kümesine çözer (bilinmeyen-bitler yoksayılır). */
        fun decode(mask: Int): Set<TamperFinding> =
            entries.filter { (mask and it.mask) != 0 }.toSet()

        /** Maskeden şiddet-seviyesi türetir (native `TamperLevelFor` aynası). */
        fun levelFor(mask: Int): SecurityLevel = when {
            (mask and FATAL_MASK) != 0 -> SecurityLevel.FATAL
            (mask and DEGRADED_MASK) != 0 -> SecurityLevel.DEGRADED
            else -> SecurityLevel.CLEAN
        }
    }
}
