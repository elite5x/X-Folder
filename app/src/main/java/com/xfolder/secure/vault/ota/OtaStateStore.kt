package com.xfolder.secure.vault.ota

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton

/**
 * X-Vault OTA — hedef başına kurulu-sürüm kayıt deposu (anti-rollback çapası).
 *
 * Tehdit modeli notu (dürüst mühendislik):
 *  - Kayıtlar AES-256-GCM ile şifrelidir (EncryptedSharedPreferences):
 *    çevrimdışı yedekleme/tahrifat ve dosya-seviyesi saldırganlara karşı
 *    bütünlüklüdür. Kök (root) saldırgana karşı yazılım-katmanı hiçbir
 *    sayaç tam güvenli değildir; üretim sertleştirme yolu donanımsal
 *    rollback korumasıdır (RPMB / Verified Boot rollback index) —
 *    bkz. docs/MODULE_OTA_UPDATES.md.
 *  - Yazma sırası kritiktir: dosya ÖNCE atomik yayınlanır, sürüm SONRA
 *    commit'lenir. Arada crash olursa eski sürüm kaydı + yeni dosya kalır;
 *    sonraki güncelleme aynı paketi idempotent yeniden-uygular (kendiliğinden
 *    iyileşir). Tersi sıra (önce sürüm) rollback deliği açardı.
 */
@Singleton
class OtaStateStore @Inject constructor(
    @ApplicationContext private val appContext: Context,
) {

    companion object {
        private const val PREFS_NAME = "xvault_ota_state"
        private const val INDEX_SEQ_KEY = "index_seq"
    }

    private val prefs: SharedPreferences by lazy {
        try {
            val masterKey = MasterKey.Builder(appContext)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            EncryptedSharedPreferences.create(
                appContext,
                PREFS_NAME,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
            )
        } catch (e: Exception) {
            throw OtaException(OtaStatus.STATE, "güvenli depo açılamadı: ${e.message}", e)
        }
    }

    /** Hedefin kayıtlı sürümü (yoksa 0 = hiç kurulmamış). */
    @Throws(OtaException::class)
    fun getVersion(target: String): Int {
        try {
            return prefs.getInt(versionKey(target), 0)
        } catch (e: OtaException) {
            throw e
        } catch (e: Exception) {
            throw OtaException(OtaStatus.STATE, "sürüm okunamadı: ${e.message}", e)
        }
    }

    /** Son kurulan paketin SHA-256'sı (hex, teşhis amaçlı; yoksa null). */
    fun getAppliedShaHex(target: String): String? {
        return try {
            prefs.getString(shaKey(target), null)
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Başarılı kurulumu kaydeder. `commit()` senkrondur: dönüşte kayıt
     * diskte dayanıklıdır (crash-güvenliği için apply() DEĞİL commit()).
     */
    @Throws(OtaException::class)
    fun setApplied(target: String, version: Int, shaHex: String) {
        try {
            val ok = prefs.edit()
                .putInt(versionKey(target), version)
                .putString(shaKey(target), shaHex)
                .putLong(appliedAtKey(target), System.currentTimeMillis())
                .commit()
            if (!ok) {
                throw OtaException(OtaStatus.STATE, "sürüm kaydı commit edilemedi")
            }
        } catch (e: OtaException) {
            throw e
        } catch (e: Exception) {
            throw OtaException(OtaStatus.STATE, "sürüm kaydedilemedi: ${e.message}", e)
        }
    }

    /**
     * Doğrulanmış en yüksek indeks sürümü (dondurma/geri sarma çapası; 0 = yok).
     * Yalnızca İLERİ yönde değişir: eski indeks bu değeri düşüremez.
     */
    @Throws(OtaException::class)
    fun getIndexSeq(): Long {
        try {
            return prefs.getLong(INDEX_SEQ_KEY, 0L)
        } catch (e: OtaException) {
            throw e
        } catch (e: Exception) {
            throw OtaException(OtaStatus.STATE, "indeks sürümü okunamadı: ${e.message}", e)
        }
    }

    /** İndeks sürümünü ileri yönde kaydeder (geri yazım REDDEDİLİR). */
    @Throws(OtaException::class)
    fun setIndexSeq(seq: Long) {
        val current = getIndexSeq()
        if (seq < current) {
            throw OtaException(OtaStatus.ROLLBACK, "indeks sürümü geri yazılamaz: $seq < $current")
        }
        try {
            val ok = prefs.edit().putLong(INDEX_SEQ_KEY, seq).commit()
            if (!ok) throw OtaException(OtaStatus.STATE, "indeks sürümü commit edilemedi")
        } catch (e: OtaException) {
            throw e
        } catch (e: Exception) {
            throw OtaException(OtaStatus.STATE, "indeks sürümü kaydedilemedi: ${e.message}", e)
        }
    }

    /** Hedef kaydını siler (sıfırlama/test). */
    @Throws(OtaException::class)
    fun clear(target: String) {
        try {
            prefs.edit()
                .remove(versionKey(target))
                .remove(shaKey(target))
                .remove(appliedAtKey(target))
                .commit()
        } catch (e: Exception) {
            throw OtaException(OtaStatus.STATE, "kayıt silinemedi: ${e.message}", e)
        }
    }

    private fun versionKey(target: String) = "ver:$target"
    private fun shaKey(target: String) = "sha:$target"
    private fun appliedAtKey(target: String) = "applied_at:$target"
}
