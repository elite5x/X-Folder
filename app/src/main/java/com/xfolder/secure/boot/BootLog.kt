package com.xfolder.secure.boot

/**
 * X-Vault — önyükleme günlüğü (SAF KOTLIN çekirdeği).
 *
 * Android bağımlılığı YOKTUR; bu yüzden birim testleriyle doğrulanır
 * (bkz. `BootLogTest`). Android tarafındaki sarmalayıcı
 * [BootDiagnostics]'tir.
 *
 * Amaç: her başlatma adımı (anti-tamper, servis, sanallaştırma motoru,
 * sandbox) tek tek kaydedilir. Bir adım düşse bile uygulama AÇILMAYA
 * DEVAM EDER; hata kullanıcıya "Sistem Durumu" ekranında gösterilir.
 *
 * Tasarım notları:
 *  - Sabit boyutlu halka (ring) tampon: [maxSteps] aşılırsa en eski adım
 *    düşer → sınırsız büyüme (bellek sızıntısı) YOKTUR.
 *  - Tüm erişimler `@Synchronized`: çok iş parçacıklı önyüklemede
 *    (bekçi iş parçacığı + ana iş parçacığı) güvenli.
 */
class BootLog(private val maxSteps: Int = DEFAULT_MAX_STEPS) {

    private val steps = ArrayDeque<BootStep>()

    /** Adım kaydeder ve güncel anlık görüntüyü döner (asla fırlatmaz). */
    @Synchronized
    fun record(step: BootStep): List<BootStep> {
        steps.addLast(step)
        while (steps.size > maxSteps) steps.removeFirst()
        return steps.toList()
    }

    /** Kolaylık kurucusu: süreyi dışarıdan verir (saf test edilebilirlik). */
    @Synchronized
    fun record(
        name: String,
        ok: Boolean,
        detail: String = "",
        atMs: Long = 0L,
    ): List<BootStep> = record(BootStep(name = name, ok = ok, detail = detail, atMs = atMs))

    /** Anlık görüntü (kopya — dışarıdan değiştirilemez). */
    @Synchronized
    fun snapshot(): List<BootStep> = steps.toList()

    /** En az bir adım düştü mü? (UI'da uyarı rozeti) */
    @Synchronized
    fun hasFailure(): Boolean = steps.any { !it.ok }

    /** Düşen adımlar (UI tablosu). */
    @Synchronized
    fun failures(): List<BootStep> = steps.filter { !it.ok }

    @Synchronized
    fun clear() = steps.clear()

    companion object {
        const val DEFAULT_MAX_STEPS: Int = 48
    }
}

/**
 * Tek bir önyükleme adımı.
 *
 * @param name adım adı (örn. `anti-tamper`, `core-service`, `virt-engine`).
 * @param ok adım başarılı mı? (false → hata yakalandı, uygulama devam etti)
 * @param detail kısa ayrıntı/istisna mesajı (kullanıcıya gösterilir).
 * @param atMs gözlem zamanı (boottan başlayan ms; 0 → bilinmiyor).
 */
data class BootStep(
    val name: String,
    val ok: Boolean,
    val detail: String = "",
    val atMs: Long = 0L,
)
