package com.xfolder.secure.vault.virt

/**
 * X-Vault — sanal sandbox motoru sözleşmesi.
 *
 * İki uygulama vardır (bkz. `AvfEngine`, `ProotEngine`); seçim
 * [EngineSelectionPolicy] + [HybridVirtualizationEngine] ile yapılır.
 *
 * SÖZLEŞME:
 *  - `start()` **asla istisna fırlatmaz** (sonuç tipi döner).
 *  - `stop()` idempotenttir; kaynakları (VM, süreç, soket) serbest bırakır.
 *  - Uygulamalar durum tutmaz; durum tek noktada
 *    ([HybridVirtualizationEngine.state]) yaşar (tek sorumluluk).
 */
interface SandboxEngine {

    /** Bu motorun türü. */
    val kind: EngineKind

    /**
     * Motoru ayağa kaldırır.
     * @return [EngineStartResult] — başarı ya da gerekçeli başarısızlık.
     */
    suspend fun start(): EngineStartResult

    /** Motoru durdurur ve kaynakları bırakır (idempotent). */
    suspend fun stop()
}

/** Motor başlatma sonucu. */
sealed interface EngineStartResult {

    /** Motor hazır. */
    object Started : EngineStartResult

    /** Motor bu cihazda kullanılamıyor (yetenek/payload eksik) — hata değil. */
    data class Unavailable(val reason: String) : EngineStartResult

    /** Motor kullanılabilirdi ama başlatma düştü (VM hatası, imaj bozuk…). */
    data class Failed(val reason: String, val cause: Throwable? = null) : EngineStartResult
}
