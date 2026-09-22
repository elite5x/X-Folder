package com.xfolder.secure.boot

/**
 * X-Vault — süreç-kapsamı kararı (SAF KOTLIN, test edilebilir).
 *
 * SORUN: Uygulama çok-süreçlidir (ana süreç + `:xfolder_core` +
 * `:xfolder_crypto`). `Application.onCreate` HER süreçte çalışır; süzgeç
 * olmadan ağır native anti-tamper taraması ve sanallaştırma ölçümü süreç
 * başına BİRER KEZ çalışır → Samsung Device Care'in saydığı pil
 * tüketimi/çökme yüzeyi üçe katlanır.
 *
 * ÇÖZÜM: Yalnızca ANA süreç ağır başlatmayı yapar; ikincil süreçler yalnızca
 * çökme-yakalayıcıyı kurar ve ihtiyaç duyduklarında tembel-bootstrap ile
 * (TamperGate) başlar.
 */
enum class BootScope {

    /** Ana süreç (paket adı) — tüm ağır başlatma burada. */
    MAIN,

    /** Ön plan servisi süreçleri (`:xfolder_core`). */
    CORE_SERVICE,

    /** Kripto servis süreci (`:xfolder_crypto`). */
    CRYPTO,

    /** Bilinmeyen/yardımcı süreç — en-kısıtlı varsayım. */
    OTHER;

    companion object {

        /**
         * @param processName `Application.getProcessName()` / cmdline (null
         *   ise MAIN varsayılır — ana süreçte ad genelde paket adıyla aynıdır).
         * @param defaultPackage uygulamanın paket adı.
         */
        fun of(processName: String?, defaultPackage: String): BootScope {
            val name = processName?.trim().orEmpty()
            if (name.isEmpty() || name == defaultPackage) return MAIN
            return when {
                name.endsWith(":$CORE_SUFFIX") -> CORE_SERVICE
                name.endsWith(":$CRYPTO_SUFFIX") -> CRYPTO
                else -> OTHER
            }
        }

        /** Manifest `android:process` sonekleri (tek doğruluk kaynağı). */
        const val CORE_SUFFIX = "xfolder_core"
        const val CRYPTO_SUFFIX = "xfolder_crypto"
    }

    /** Ağır başlatma (native tarama, sanallaştırma ölçümü) yalnızca ana süreç. */
    val runsHeavyInit: Boolean get() = this == MAIN

    /** Çekirdek servisi yalnızca ana süreç başlatır (yeniden-başlatma döngüsü yok). */
    val startsCoreService: Boolean get() = this == MAIN
}
