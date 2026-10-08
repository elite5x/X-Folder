package com.xfolder.secure.vault.ota

import android.content.Context
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import com.xfolder.secure.BuildConfig
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * X-Vault OTA — "Güncellemeleri Denetle" orkestratörü (rapor §10.2).
 *
 * Kullanıcı yalnızca denetimi başlatır. Kaynak SABİTTİR
 * ([BuildConfig.OTA_INDEX_URL], GitHub Releases); kullanıcı URL giremez.
 *
 * Denetim ([checkUpdates]), her adımda fail-closed:
 *  1. index.json + index.sig indirilir (tavanlı; yalnız https).
 *  2. [NativeOta.nativeVerifyIndex]: Ed25519 (üretim anchor'ı). JSON, bu
 *     doğrulamadan ÖNCE hiçbir şekilde yorumlanmaz.
 *  3. [OtaIndexParser] ile sıkı ayrıştırma.
 *  4. [OtaPolicy.checkIndexFreshness]: dondurma/geri sarma/tazelik. Sürüm
 *     çapası yalnız İLERİ commit edilir.
 *  5. Karar: uygulama (daha yeni APK) ve payload (mimari + daha yeni + min-app).
 *
 * Uygulama ayrı çağrılır: [applyPayload] (her yük zarfıyla İKİNCİ kez imza
 * doğrulanır ve zarf, İMZALI indeks girdisiyle çapraz kontrol edilir) ve
 * [downloadApk] (SHA-256 + boyut; kurulum [ApkInstaller] ile kullanıcı onayıyla).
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
        const val MAX_PAYLOAD_BYTES: Long = OtaIndexParser.MAX_PAYLOAD_BYTES
        private const val CONNECT_TIMEOUT_MS = 15_000
        private const val READ_TIMEOUT_MS = 60_000
        private const val USER_AGENT = "XVault-OTA/1.0"
        private const val INDEX_FILE = "/index.json"
    }

    enum class Stage {
        DOWNLOAD_INDEX,
        DOWNLOAD_MANIFEST,
        DOWNLOAD_PAYLOAD,
        VERIFY_STAGE,
        APPLY,
        DOWNLOAD_APK,
        DONE,
    }

    interface Listener {
        fun onStage(stage: Stage)
        fun onProgress(stage: Stage, bytesDone: Long, bytesTotal: Long)
    }

    sealed interface Result {
        data class Applied(val info: OtaManifestInfo, val activeFile: File) : Result
        data class AlreadyCurrent(val currentVersion: Int, val info: OtaManifestInfo) : Result
    }

    // ─────────────────────────────────────────────
    //  Denetim
    // ─────────────────────────────────────────────

    /**
     * "Güncellemeleri Denetle": imzalı indeksi indirir, doğrular ve kararı
     * RAPORLAR. Hiçbir yük/APK indirilmez veya uygulanmaz.
     */
    @Throws(OtaException::class)
    suspend fun checkUpdates(
        appVersionCode: Int = BuildConfig.VERSION_CODE,
        abi: String? = primaryAbi(),
        nowEpochSec: Long = System.currentTimeMillis() / 1000,
        indexUrl: String = BuildConfig.OTA_INDEX_URL,
    ): OtaCheckReport = withContext(Dispatchers.IO) {
        require(appVersionCode >= 0) { "negatif sürüm" }
        NativeOta.ensureInitialized()
        requireScheme(indexUrl, "indeks")
        val sigUrl = siblingSigUrl(indexUrl)
        requireScheme(sigUrl, "indeks imzası")

        val indexBytes = downloadBytes(
            indexUrl, OtaIndexParser.MAX_INDEX_BYTES.toLong(), Stage.DOWNLOAD_INDEX, null,
        )
        val sigBytes = downloadBytes(
            sigUrl, OtaIndexParser.MAX_SIG_BYTES.toLong(), Stage.DOWNLOAD_INDEX, null,
        )

        // Önce imza; ayrıştırma yalnız doğrulanmış baytlar üzerinde.
        NativeOta.nativeVerifyIndex(indexBytes, sigBytes)
        val index = OtaIndexParser.parse(indexBytes)

        val storedSeq = stateStore.getIndexSeq()
        OtaPolicy.checkIndexFreshness(index, storedSeq, nowEpochSec)
        if (index.seq > storedSeq) stateStore.setIndexSeq(index.seq)

        val report = OtaCheckReport(
            seq = index.seq,
            issuedAt = index.issuedAt,
            currentAppVersionCode = appVersionCode,
            indexAppVersionCode = index.app.versionCode,
            appUpdate = OtaPolicy.appUpdate(index, appVersionCode),
            payloadUpdates = OtaPolicy.payloadUpdates(index, abi, appVersionCode) { target ->
                stateStore.getVersion(target)
            },
        )
        Log.i(TAG, "denetim: seq=${report.seq} app=${report.appUpdate?.versionCode} " +
            "payload=${report.payloadUpdates.size}")
        report
    }

    // ─────────────────────────────────────────────
    //  Uygulama: payload (rootfs)
    // ─────────────────────────────────────────────

    /**
     * Denetimde bulunan bir payload'ı indirir, zarfıyla doğrular, atomik uygular
     * ve sürümünü kaydeder.
     */
    @Throws(OtaException::class)
    suspend fun applyPayload(
        update: OtaPayloadUpdate,
        appVersionCode: Int = BuildConfig.VERSION_CODE,
        nowEpochSec: Long = System.currentTimeMillis() / 1000,
        listener: Listener? = null,
    ): Result = withContext(Dispatchers.IO) {
        NativeOta.ensureInitialized()
        requireScheme(update.envelopeUrl, "zarf")
        requireScheme(update.payloadUrl, "yük")
        if (update.payloadSize < 0 || update.payloadSize > MAX_PAYLOAD_BYTES) {
            throw OtaException(OtaStatus.TOO_LARGE, "yük boyutu: ${update.payloadSize}")
        }
        if (appVersionCode < 0 || nowEpochSec < 0) {
            throw OtaException(OtaStatus.BAD_ARG, "negatif sürüm/zaman")
        }

        val stagingRoot = File(appContext.filesDir, "ota/staging").apply { mkdirs() }
        try {
            // 1) Zarf: imza (native) + İMZALI indeks girdisiyle çapraz kontrol.
            listener?.onStage(Stage.DOWNLOAD_MANIFEST)
            val manifest = downloadBytes(
                update.envelopeUrl, MAX_MANIFEST_BYTES, Stage.DOWNLOAD_MANIFEST, listener,
            )
            val info = NativeOta.nativeVerifyManifest(manifest)
                ?: throw OtaException(OtaStatus.GENERIC, "zarf doğrulama null döndü")
            if (info.target != update.target ||
                info.packageVersion != update.packageVersion ||
                info.minAppVersion != update.minAppVersion ||
                info.payloadSize != update.payloadSize ||
                info.sha256Hex() != update.payloadSha256Hex
            ) {
                throw OtaException(
                    OtaStatus.MALFORMED,
                    "zarf ile indeks girdisi uyuşmuyor (${update.target})",
                )
            }
            applier.resolveTarget(info.target)

            // 2) Sürüm kararı (yükü indirmeden).
            listener?.onStage(Stage.DOWNLOAD_PAYLOAD)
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
            val targetDir = File(stagingRoot, sanitizeDirName(info.target)).apply { mkdirs() }
            val payloadFile = File(targetDir, "payload.bin")
            downloadToFile(
                update.payloadUrl, payloadFile, info.payloadSize,
                Stage.DOWNLOAD_PAYLOAD, listener,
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
                    info.target,
                )
            }
            if (stagedFd < 0) {
                throw OtaException(-stagedFd, "aşamalama başarısız: ${OtaStatus.messageFor(-stagedFd)}")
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

            // 6) Sürüm commit (dosyadan SONRA — sıralama kritik).
            stateStore.setApplied(info.target, info.packageVersion, info.sha256Hex())

            listener?.onStage(Stage.DONE)
            Log.i(TAG, "payload uygulandı: ${info.target} v${info.packageVersion}")
            Result.Applied(info, activeFile)
        } finally {
            runCatching { stagingRoot.deleteRecursively() }
        }
    }

    // ─────────────────────────────────────────────
    //  Uygulama: APK
    // ─────────────────────────────────────────────

    /**
     * Yeni APK'yı indirir; boyutu ve SHA-256'sı indeksle birebir eşleşmezse
     * siler. Dönen dosya [ApkInstaller.install] ile kullanıcı onayına sunulur.
     */
    @Throws(OtaException::class)
    suspend fun downloadApk(
        app: OtaAppUpdate,
        listener: Listener? = null,
    ): File = withContext(Dispatchers.IO) {
        NativeOta.ensureInitialized()
        requireScheme(app.apkUrl, "apk")
        if (app.apkSize < 1 || app.apkSize > OtaIndexParser.MAX_APK_BYTES) {
            throw OtaException(OtaStatus.TOO_LARGE, "apk boyutu: ${app.apkSize}")
        }
        val dir = File(appContext.cacheDir, "ota/apk").apply { mkdirs() }
        dir.listFiles()?.forEach { runCatching { it.deleteRecursively() } }
        val part = File(dir, "XFolder-${app.versionName}.apk.part")
        val dest = File(dir, "XFolder-${app.versionName}.apk")

        listener?.onStage(Stage.DOWNLOAD_APK)
        downloadToFile(app.apkUrl, part, app.apkSize, Stage.DOWNLOAD_APK, listener)
        val actual = sha256Hex(part)
        if (actual != app.apkSha256Hex) {
            runCatching { part.delete() }
            throw OtaException(OtaStatus.HASH_MISMATCH, "apk sha256 uyuşmuyor")
        }
        if (!part.renameTo(dest)) {
            runCatching { part.delete() }
            throw OtaException(OtaStatus.IO, "apk yeniden adlandırılamadı")
        }
        listener?.onStage(Stage.DONE)
        dest
    }

    /** Hedefin kayıtlı sürümü (0 = hiç kurulmamış). */
    @Throws(OtaException::class)
    fun currentVersion(target: String): Int = stateStore.getVersion(target)

    // ─────────────────────────────────────────────
    //  Yardımcılar (URL, indirme, özet)
    // ─────────────────────────────────────────────

    private fun primaryAbi(): String? = Build.SUPPORTED_ABIS.firstOrNull()

    /** index.json → index.sig (aynı sürüm dizini). */
    @Throws(OtaException::class)
    private fun siblingSigUrl(indexUrl: String): String {
        if (!indexUrl.endsWith(INDEX_FILE)) {
            throw OtaException(OtaStatus.BAD_ARG, "indeks URL'si $INDEX_FILE ile bitmeli")
        }
        return indexUrl.removeSuffix("index.json") + "index.sig"
    }

    /** https zorunlu; file:// yalnızca debug derlemede (çevrimdışı test). */
    @Throws(OtaException::class)
    private fun requireScheme(url: String, what: String) {
        val scheme = try {
            URL(url).protocol.lowercase()
        } catch (e: Exception) {
            throw OtaException(OtaStatus.BAD_ARG, "hatalı $what URL'si", e)
        }
        val allowed = scheme == "https" || (BuildConfig.DEBUG && scheme == "file")
        if (!allowed) {
            throw OtaException(OtaStatus.BAD_ARG, "$what için yasak şema: $scheme")
        }
    }

    @Throws(OtaException::class)
    private fun downloadBytes(
        url: String,
        cap: Long,
        stage: Stage,
        listener: Listener?,
    ): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        downloadToStream(url) { input, _ ->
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
                listener?.onProgress(stage, done, -1L)
            }
        }
        return out.toByteArray()
    }

    @Throws(OtaException::class)
    private fun downloadToFile(
        url: String,
        dest: File,
        exactSize: Long,
        stage: Stage,
        listener: Listener?,
    ) {
        if (exactSize < 0) throw OtaException(OtaStatus.BAD_ARG, "negatif boyut")
        try {
            FileOutputStream(dest).use { output ->
                downloadToStream(url) { input, total ->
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
                        listener?.onProgress(stage, done, exactSize)
                    }
                    if (done != exactSize) {
                        throw OtaException(OtaStatus.NETWORK, "kesik yük ($done != $exactSize)")
                    }
                    if (total >= 0 && total != exactSize) {
                        Log.w(TAG, "Content-Length ($total) beklenenle ($exactSize) uyuşmuyor")
                    }
                }
                output.fd.sync()
            }
        } catch (e: OtaException) {
            runCatching { dest.delete() }
            throw e
        } catch (e: Exception) {
            runCatching { dest.delete() }
            throw OtaException(OtaStatus.NETWORK, "indirilemedi: ${e.message}", e)
        }
        if (dest.length() != exactSize) {
            runCatching { dest.delete() }
            throw OtaException(OtaStatus.IO, "dosya boyutu tutarsız")
        }
    }

    /** Bağlantı açar ve gövde akışını verir. total = Content-Length (-1 bilinmiyor). */
    @Throws(OtaException::class)
    private fun downloadToStream(
        url: String,
        consume: (input: java.io.InputStream, total: Long) -> Unit,
    ) {
        try {
            val conn = URL(url).openConnection()
            conn.connectTimeout = CONNECT_TIMEOUT_MS
            conn.readTimeout = READ_TIMEOUT_MS
            conn.setRequestProperty("User-Agent", USER_AGENT)
            conn.connect()
            if (conn is HttpURLConnection) {
                val code = conn.responseCode
                if (code != HttpURLConnection.HTTP_OK) {
                    conn.disconnect()
                    throw OtaException(OtaStatus.NETWORK, "HTTP $code")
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
            throw OtaException(OtaStatus.NETWORK, "indirilemedi: ${e.message}", e)
        }
    }

    private fun sha256Hex(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    /** Evreleme alt-dizini için ek FS sertleştirme (hedef zaten doğrulanır). */
    private fun sanitizeDirName(target: String): String =
        target.replace(Regex("[^A-Za-z0-9._-]"), "_")

    /** Adopt başarısızlığında ham FD'yi native kapatır (aynı .so). */
    private fun NativeOtaFallbackClose(fd: Int) {
        com.xfolder.secure.vault.crypto.NativeVault.nativeCloseFd(fd)
    }
}
