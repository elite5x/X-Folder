package com.xfolder.secure.vault.crypto

import android.util.Log
import java.nio.ByteBuffer

/**
 * X-Vault Modül 1 — JNI bildirimleri (`libxvault.so`).
 *
 * Native karşılığı: `app/src/main/cpp/src/jni_vault.cpp` (RegisterNatives).
 * Metot adları/imzaları JNI sözleşmesidir — değiştirilemez.
 * ProGuard keep kuralı: `app/proguard-rules.pro`.
 */
internal object NativeVault {

    private const val TAG = "XVault:Native"

    @Volatile
    private var loaded = false

    /** Kitaplığı idempotent yükler; arızada [VaultException] fırlatır. */
    @Synchronized
    fun ensureLoaded() {
        if (loaded) return
        try {
            System.loadLibrary("xvault")
            loaded = true
            // NOT: nativeVersion() burada çağrılamaz — JNI kaydı nativeInit
            // self-bootstrap ile yapılır (jni_vault.cpp). Sürüm logu
            // VaultCrypto.ensureInitialized içindedir.
            Log.i(TAG, "libxvault loaded")
        } catch (e: UnsatisfiedLinkError) {
            throw VaultException(
                VaultStatus.NOT_SUPPORTED,
                "libxvault.so yüklenemedi: ${e.message}",
                e,
            )
        }
    }

    /**
     * Çekirdeği başlatır: JNI kaydı (self-bootstrap) + kripto arka ucu +
     * KeyStore JNI ref'leri. Diğer tüm native çağrılardan ÖNCE çağrılmalıdır.
     * @param disableCoreDumps true ise `prctl(PR_SET_DUMPABLE, 0)` uygulanır
     * (release önerilir; debug'da debugger'ı engellememek için false geçin).
     * @return [VaultStatus] kodu ([VaultStatus.OK] = başarılı).
     */
    @Throws(VaultException::class)
    external fun nativeInit(disableCoreDumps: Boolean): Int

    /**
     * Plaintext'i şifreleyip XVF1 blob döndürür.
     * @param plainDirect SADECE direct ByteBuffer (position=0, limit=boyut).
     * @return şifreli blob. Hata: null + [VaultException].
     */
    @Throws(VaultException::class)
    external fun nativeEncryptToBlob(plainDirect: ByteBuffer, keyAlias: String): ByteArray?

    /**
     * XVF1 blob'u çözüp RAM-disk (memfd) FD'si döndürür.
     * @return FD (≥ 0). Hata: negatif `-status` + [VaultException].
     * Dönen FD'nin sahipliği çağıranındır ([SecureRamFile.adopt] kullanın).
     */
    @Throws(VaultException::class)
    external fun nativeDecryptToMemfd(blob: ByteArray, keyAlias: String, sealReadOnly: Boolean): Int

    /** Sahiplenilmemiş bir FD'yi kapatır (yedek temizlik yolu). */
    @Throws(VaultException::class)
    external fun nativeCloseFd(fd: Int): Int

    /** Açık bir memfd'yi sonradan değişmezleştirir (seal). */
    @Throws(VaultException::class)
    external fun nativeSealFd(fd: Int): Int

    /** Sürüm/derleme bilgisi (teşhis amaçlı). */
    external fun nativeVersion(): String

    /** Tek çağrıdaki en büyük plaintext baytı (RAM guard). */
    external fun nativeMaxPlainBytes(): Long
}
