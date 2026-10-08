package com.xfolder.secure.vault.ota

import android.content.Context
import android.os.ParcelFileDescriptor
import android.util.Log
import com.xfolder.secure.BuildConfig
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * X-Vault OTA — güvenli güncelleme orkestratörü.
 *
 * Boru hattı (her adım fail-closed):
 *  1. Zarfı indir (≤ 64 KiB) → [NativeOta.nativeVerifyManifest] ile
 *     İMZA DOĞRULA (ağ verisine körü körüne güvenilmez).
 *  2. Kayıtlı sürümle karşılaştır: eşit → [Result.AlreadyCurrent];
 *     küçük → [OtaStatus.ROLLBACK] ile REDDET (yük indirilmez bile).
 *  3. Yükü indir (zarftaki boyutla BİREBİR eşleşmeli).
 *  4. [NativeOta.nativeVerifyAndStage]: imza → politika → tek-geçiş
 *     özet+kopya → seal'li RAM FD'si.
 *  5. [OtaApplier]: atomik yayın + yeniden-özet.
 *  6. [OtaStateStore]: sürüm commit (dosyadan SONRA — sıralama kritik).
 *
 * İmza, taşıma güvenliğinden (TLS) BAĞIMSIZDIR: https zorunludur
 * (derinlemesine savunma) ancak güvenlik çapası Ed25519'dur.
 */
@Singleton
class OtaManager @Inject constructor(
    @ApplicationContext private val appContext: Context,
    private val stateStore: OtaStateStore,
    private val applier: OtaApplier,
) {

    companion object {
        private const val TAG = "XVault:OTA"
        const val MAX_MANIFEST_BYTES: Long = 64L * 1024L
        const val MAX_PAYLOAD_BYTES: Long = 256L * 1024L * 1024L
        private const val USER_AGENT = "XVault-OTA/1.0"
    }

    enum class Stage {
        DOWNLOAD_MANIFEST,
        CHECK_VERSION,
        DOWNLOAD_PAYLOAD,
        VERIFY_STAGE,
        APPLY,
        DONE,
    }

    interface Listener {
        fun onStage(stage: Stage)
        fun onProgress(stage: Stage, bytesDone: Long, bytesTotal: Long)
    }

    data class UpdateSpec(
        /** OTM1 zarf URL'si (https:// veya test için file://). */
        val manifestUrl: String,
        /** Ham yük URL'si (https:// veya test için file://). */
        val payloadUrl: String,
        /** Hedef kısıtı (null = zarftaki hedefe güven + FS doğrulaması). */
        val expectedTarget: String? = null,
        val connectTimeoutMs: Int = 15_000,
        val readTimeoutMs: Int = 60_000,
    )

    sealed interface Result {
        data class Applied(val info: OtaManifestInfo, val activeFile: File) : Result
        data class AlreadyCurrent(val currentVersion: Int, val info: OtaManifestInfo) : Result
    }

    // ─────────────────────────────────────────────
    //  Üst düzey API
    // ─────────────────────────────────────────────

    /** Yalnız-zarf denetimi sonucu (yük indirilmez). */
    sealed interface CheckResult {
        data class UpToDate(val currentVersion: Int, val info: OtaManifestInfo) : CheckResult
        data class Available(val info: OtaManifestInfo) : CheckResult
    }

    /**
     * "Güncellemeleri Denetle": OTM1 zarfını indirip imzayı doğrular ve
     * sürüm kararını RAPORLAR — yük İNDİRİLMEZ/uygulanmaz (kullanıcı onarı
     * update() ile verir).
     */
    @Throws(OtaException::class)
    suspend fun check(
        spec: UpdateSpec,
        appVersionCode: Int = BuildConfig.VERSION_CODE,
    ): CheckResult = withContext(Dispatchers.IO) {
        require(appVersionCode >= 0) { "negatif sürüm" }
        // check() de native OTA girişlerini kullanır; update() gibi başlatılmalı
        // (aksi halde ilk çağrıda UnsatisfiedLinkError — rapor #1).
        NativeOta.ensureInitialized()
        validateSpec(spec)
        val manifest = downloadBytes(
            spec.manifestUrl, MAX_MANIFEST_BYTES, spec, null, Stage.DOWNLOAD_MANIFEST,
        )
        val info = NativeOta.nativeVerifyManifest(manifest)
            ?: throw OtaException(OtaStatus.GENERIC, "zarf doğrulama null döndü")
        applier.resolveTarget(info.target)
        if (spec.expectedTarget != null && spec.expectedTarget != info.target) {
            throw OtaException(
                OtaStatus.BAD_ARG,
                "hedef uyuşmazlığı: beklenen=${spec.expectedTarget}, zarf=${info.target}",
            )
        }
        val current = stateStore.getVersion(info.target)
        if (info.packageVersion <= current) {
            CheckResult.UpToDate(current, info)
        } else {
            CheckResult.Available(info)
        }
    }

    /**
     * Tek çağrıda güvenli güncelleme: indir → doğrula → uygula → kaydet.
     * @param appVersionCode çalışan uygulama sürümü (min-app kontrolü).
     * @param nowEpochSec freshness referansı (varsayılan: cihaz saati).
     *
     * NOT: [Listener] geri-çağrıları IO iş parçacığında yapılır (hızlı dönün).
     * Aynı hedefe eşzamanlı iki `update` çağrısı yapmayın: evreleme dizini
     * paylaşılır; çakışma fail-closed `IO` hatası üretir (sessiz bozulma yok).
     */
    @Throws(OtaException::class)
    suspend fun update(
        spec: UpdateSpec,
        appVersionCode: Int = BuildConfig.VERSION_CODE,
        nowEpochSec: Long = System.currentTimeMillis() / 1000,
        listener: Listener? = null,
    ): Result = withContext(Dispatchers.IO) {
        NativeOta.ensureInitialized()
        validateSpec(spec)
        if (appVersionCode < 0 || nowEpochSec < 0) {
            throw OtaException(OtaStatus.BAD_ARG, "negatif sürüm/zaman")
        }

        val stagingRoot = File(appContext.filesDir, "ota/staging").apply { mkdirs() }
        // Her koşulda evre-dışı artık bırakma (finally'de kök temizliği).
        try {
            // 1) Zarf indir + imza doğrula (yükten ÖNCE).
            listener?.onStage(Stage.DOWNLOAD_MANIFEST)
            val manifest = downloadBytes(
                spec.manifestUrl, MAX_MANIFEST_BYTES, spec, listener,
                Stage.DOWNLOAD_MANIFEST,
            )
            val info = NativeOta.nativeVerifyManifest(manifest)
                ?: throw OtaException(OtaStatus.GENERIC, "zarf doğrulama null döndü")
            Log.i(TAG, "zarf doğrulandı: $info")

            // Hedef adı FS-güvenli mi? (native ASCII kontrolü + yol geçişi yok.)
            applier.resolveTarget(info.target)
            if (spec.expectedTarget != null && spec.expectedTarget != info.target) {
                throw OtaException(
                    OtaStatus.BAD_ARG,
                    "hedef uyuşmazlığı: beklenen=${spec.expectedTarget}, zarf=${info.target}",
                )
            }

            // 2) Sürüm kararı (yükü indirmeden).
            listener?.onStage(Stage.CHECK_VERSION)
            val current = stateStore.getVersion(info.target)
            if (info.packageVersion < current) {
                throw OtaException(
                    OtaStatus.ROLLBACK,
                    "rollback: paket=${info.packageVersion} < kayıtlı=$current",
                )
            }
            if (info.packageVersion == current) {
                listener?.onStage(Stage.DONE)
                return@withContext Result.AlreadyCurrent(current, info)
            }

            // 3) Yük indir (zarftaki boyutla birebir).
            if (info.payloadSize < 0 || info.payloadSize > MAX_PAYLOAD_BYTES) {
                throw OtaException(OtaStatus.TOO_LARGE, "yük boyutu: ${info.payloadSize}")
            }
            val targetDir = File(stagingRoot, sanitizeDirName(info.target)).apply { mkdirs() }
            val payloadFile = File(targetDir, "payload.bin")
            listener?.onStage(Stage.DOWNLOAD_PAYLOAD)
            downloadToFile(
                spec.payloadUrl, payloadFile, info.payloadSize, spec, listener,
            )

            // 4) Doğrula + seal'li RAM'e aşamala.
            listener?.onStage(Stage.VERIFY_STAGE)
            val stagedFd = ParcelFileDescriptor.open(
                payloadFile, ParcelFileDescriptor.MODE_READ_ONLY,
            ).use { pfd ->
                NativeOta.nativeVerifyAndStage(
                    manifest,
                    pfd.fd, // ÖDÜNÇ (native kapatmaz).
                    current,
                    appVersionCode,
                    nowEpochSec,
                    spec.expectedTarget,
                )
            }
            if (stagedFd < 0) {
                throw OtaException(
                    -stagedFd,
                    "aşamalama başarısız: ${OtaStatus.messageFor(-stagedFd)}",
                )
            }
            val staged = try {
                ParcelFileDescriptor.adoptFd(stagedFd)
            } catch (e: Exception) {
                runCatching { NativeOtaFallbackClose(stagedFd) }
                throw OtaException(OtaStatus.IO, "FD sahiplenilemedi: ${e.message}", e)
            }

            // 5) Atomik uygula.
            listener?.onStage(Stage.APPLY)
            val activeFile = staged.use { pfd ->
                applier.applyFromFd(
                    pfd.fileDescriptor,
                    info.target,
                    info.payloadSha256,
                    info.payloadSize,
                )
            }

            // 6) Sürüm commit (dosyadan SONRA — sıralama kritik, bkz. depo notu).
            stateStore.setApplied(info.target, info.packageVersion, info.sha256Hex())

            listener?.onStage(Stage.DONE)
            Log.i(TAG, "güncelleme uygulandı: ${info.target} v${info.packageVersion}")
            Result.Applied(info, activeFile)
        } finally {
            runCatching { stagingRoot.deleteRecursively() }
        }
    }

    /** Hedefin kayıtlı sürümü (0 = hiç kurulmamış). */
    @Throws(OtaException::class)
    fun currentVersion(target: String): Int = stateStore.getVersion(target)

    // ─────────────────────────────────────────────
    //  İndirme (tavanlı, şema-kısıtlı)
    // ─────────────────────────────────────────────

    @Throws(OtaException::class)
    private fun validateSpec(spec: UpdateSpec) {
        validateScheme(spec.manifestUrl, "manifest")
        validateScheme(spec.payloadUrl, "payload")
        if (spec.connectTimeoutMs <= 0 || spec.readTimeoutMs <= 0) {
            throw OtaException(OtaStatus.BAD_ARG, "geçersiz zaman aşımı")
        }
    }

    @Throws(OtaException::class)
    private fun validateScheme(url: String, what: String) {
        val scheme = try {
            URL(url).protocol.lowercase()
        } catch (e: Exception) {
            throw OtaException(OtaStatus.BAD_ARG, "hatalı $what URL'si: $url", e)
        }
        // https = üretim; file = çevrimdışı/test kurulumları.
        if (scheme != "https" && scheme != "file") {
            throw OtaException(OtaStatus.BAD_ARG, "$what için yasak şema: $scheme")
        }
    }

    @Throws(OtaException::class)
    private fun downloadBytes(
        url: String,
        cap: Long,
        spec: UpdateSpec,
        listener: Listener?,
        stage: Stage,
    ): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        downloadToStream(url, spec) { input, total ->
            val buf = ByteArray(16 * 1024)
            var done = 0L
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                done += n
                if (done > cap) {
                    throw OtaException(OtaStatus.TOO_LARGE, "indirme tavanı aşıldı ($url)")
                }
                out.write(buf, 0, n)
                listener?.onProgress(stage, done, total)
            }
        }
        return out.toByteArray()
    }

    @Throws(OtaException::class)
    private fun downloadToFile(
        url: String,
        dest: File,
        exactSize: Long,
        spec: UpdateSpec,
        listener: Listener?,
    ) {
        if (exactSize > MAX_PAYLOAD_BYTES) {
            throw OtaException(OtaStatus.TOO_LARGE, "yük çok büyük: $exactSize")
        }
        try {
            FileOutputStream(dest).use { output ->
                downloadToStream(url, spec) { input, total ->
                    val buf = ByteArray(64 * 1024)
                    var done = 0L
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        done += n
                        if (done > exactSize) {
                            throw OtaException(
                                OtaStatus.NETWORK,
                                "yük zarftakinden büyük ($done > $exactSize)",
                            )
                        }
                        output.write(buf, 0, n)
                        listener?.onProgress(Stage.DOWNLOAD_PAYLOAD, done, exactSize)
                    }
                    if (done != exactSize) {
                        throw OtaException(
                            OtaStatus.NETWORK,
                            "kesik yük ($done != $exactSize)",
                        )
                    }
                    if (total >= 0 && total != exactSize) {
                        Log.w(TAG, "Content-Length ($total) zarfla ($exactSize) uyuşmuyor")
                    }
                }
                output.fd.sync()
            }
        } catch (e: OtaException) {
            runCatching { dest.delete() }
            throw e
        } catch (e: Exception) {
            runCatching { dest.delete() }
            throw OtaException(OtaStatus.NETWORK, "yük indirilemedi: ${e.message}", e)
        }
        if (dest.length() != exactSize) {
            runCatching { dest.delete() }
            throw OtaException(OtaStatus.IO, "dosya boyutu tutarsız")
        }
    }

    /**
     * Bağlantı açar ve gövde akışını verir. total = Content-Length (-1 bilinmiyor).
     * file:// ve https:// desteklenir.
     */
    @Throws(OtaException::class)
    private fun downloadToStream(
        url: String,
        spec: UpdateSpec,
        consume: (input: java.io.InputStream, total: Long) -> Unit,
    ) {
        try {
            val conn = URL(url).openConnection()
            conn.connectTimeout = spec.connectTimeoutMs
            conn.readTimeout = spec.readTimeoutMs
            conn.setRequestProperty("User-Agent", USER_AGENT)
            conn.connect()
            if (conn is HttpURLConnection) {
                val code = conn.responseCode
                if (code != HttpURLConnection.HTTP_OK) {
                    throw OtaException(OtaStatus.NETWORK, "HTTP $code ($url)")
                }
            }
            val total = try {
                conn.contentLengthLong
            } catch (_: Exception) {
                -1L
            }
            try {
                (conn.getInputStream() ?: throw OtaException(OtaStatus.NETWORK, "boş gövde")).use {
                    consume(it, total)
                }
            } finally {
                (conn as? HttpURLConnection)?.disconnect()
            }
        } catch (e: OtaException) {
            throw e
        } catch (e: Exception) {
            throw OtaException(OtaStatus.NETWORK, "indirilemedi ($url): ${e.message}", e)
        }
    }

    /** Evreleme alt-dizini için ek FS sertleştirme (hedef zaten doğrulanır). */
    private fun sanitizeDirName(target: String): String =
        target.replace(Regex("[^A-Za-z0-9._-]"), "_")

    /** Adopt başarısızlığında ham FD'yi native kapatır (aynı .so). */
    private fun NativeOtaFallbackClose(fd: Int) {
        // NativeOta'da close yok; Modül 1 close'u aynı FD tablosunda çalışır
        // (aynı modül → internal erişilebilir).
        com.xfolder.secure.vault.crypto.NativeVault.nativeCloseFd(fd)
    }
}
