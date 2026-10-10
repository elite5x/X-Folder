package com.xfolder.secure.vault.ota

import android.util.Log

/**
 * X-Vault OTA — JNI bildirimleri (`libxvault.so`, ota bileşeni).
 *
 * Native karşılığı: `app/src/main/cpp/src/jni_ota.cpp` (self-bootstrap:
 * `nativeOtaInit` JNI isim-kuralıyla çözümlenir, geri kalanı RegisterNatives).
 * Metot adları/imzaları JNI sözleşmesidir — değiştirilemez.
 */
internal object NativeOta {

    private const val TAG = "XVault:OTA-Native"

    @Volatile
    private var loaded = false

    @Volatile
    private var initialized = false
    private val initLock = Any()

    /** Kitaplığı idempotent yükler; arızada [OtaException] fırlatır. */
    @Synchronized
    fun ensureLoaded() {
        if (loaded) return
        try {
            // Modül 1 ile AYNI .so (libxvault); ikinci yükleme no-op'tur.
            System.loadLibrary("xvault")
            loaded = true
            Log.i(TAG, "libxvault (ota) loaded")
        } catch (e: UnsatisfiedLinkError) {
            throw OtaException(
                OtaStatus.NOT_SUPPORTED,
                "libxvault.so yüklenemedi: ${e.message}",
                e,
            )
        }
    }

    /**
     * OTA çekirdeğini başlatır (idempotent, thread-safe).
     * Diğer tüm çağrılardan ÖNCE çağrılmalıdır (kayıt self-bootstrap'tır).
     */
    @Throws(OtaException::class)
    fun ensureInitialized() {
        if (initialized) return
        synchronized(initLock) {
            if (initialized) return
            ensureLoaded()
            val st = nativeOtaInit()
            if (st != OtaStatus.OK) {
                throw OtaException(st, "nativeOtaInit: ${OtaStatus.messageFor(st)}")
            }
            initialized = true
            Log.i(TAG, "OTA hazır (${nativeOtaVersion()})")
        }
    }

    /**
     * OTA çekirdeğini başlatır: JNI kaydı (self-bootstrap) + kripto arka ucu.
     * JNI isim-kuralıyla çözümlenir (`jni_ota.cpp`).
     * @return [OtaStatus] kodu ([OtaStatus.OK] = başarılı).
     */
    @Throws(OtaException::class)
    external fun nativeOtaInit(): Int

    /**
     * Zarfı parse edip Ed25519 imzasını doğrular; politika UYGULAMAZ
     * (sürüm kararı çağıranındır — örn. yükü indirmeden erken eleme).
     * @return doğrulanmış zarf bilgisi. Hata: null + [OtaException].
     */
    @Throws(OtaException::class)
    external fun nativeVerifyManifest(manifest: ByteArray): OtaManifestInfo?

    /**
     * Tam doğrulama + Doğrulanmış-RAM aşamalandırma:
     * parse → anahtar → imza → politika (anti-rollback) → tek-geçiş
     * özet+kopya → seal → FD.
     *
     * @param payloadFd ÖDÜNÇ FD (yalnızca okunur, kapatılmaz).
     * @param expectedTarget hedef kısıtı (null = kontrolsüz).
     * @return seal'li memfd FD (≥ 0). Hata: negatif `-status` + [OtaException].
     * Dönen FD'nin sahipliği çağıranındır (adopt edin).
     */
    @Throws(OtaException::class)
    external fun nativeVerifyAndStage(
        manifest: ByteArray,
        payloadFd: Int,
        currentVersion: Int,
        appVersion: Int,
        nowEpochSec: Long,
        expectedTarget: String?,
    ): Int

    /**
     * FD içeriğinin SHA-256'sını hesaplar; uzunluk [expectedLen] ile
     * eşleşmezse reddeder (uygulama-sonrası yeniden-doğrulama için).
     */
    @Throws(OtaException::class)
    external fun nativeHashFd(fd: Int, expectedLen: Long): ByteArray?

    /**
     * İmzalı sürüm indeksini doğrular (index.json + index.sig; üretim anchor'ı).
     * Başarı: normal dönüş. Hata: [OtaException] (SIG_INVALID, KEY_UNKNOWN, MALFORMED…).
     * Çağıran, AYNI [index] dizisini ayrıştırmalıdır (doğrulamadan sonra kopya yok).
     */
    @Throws(OtaException::class)
    external fun nativeVerifyIndex(index: ByteArray, sig: ByteArray)

    /** Sürüm/derleme bilgisi (teşhis amaçlı). */
    external fun nativeOtaVersion(): String
}
