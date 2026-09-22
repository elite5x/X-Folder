package com.xfolder.secure.vault.ota

import android.content.Context
import android.os.ParcelFileDescriptor
import android.util.Log
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.File
import java.io.FileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import javax.inject.Inject
import javax.inject.Singleton

/**
 * X-Vault OTA — atomik uygulayıcı.
 *
 * Doğulanmış-RAM FD'sinden hedefe giden yol:
 *  1. FD dup'lanır (ödünç FD'ye dokunulmaz).
 *  2. Aynı dizinde `.tmp` dosyasına akışla yazılır (boyut tavanlı).
 *  3. `fsync` (dayanıklılık) → yazılan dosya YENİDEN özetlenir
 *     (nativeHashFd — torn-write / yarış koruması, derinlemesine savunma).
 *  4. `rename` ile atomik yayınlanır (aynı dosya-sistemi, POSIX atomik).
 *  5. Dizin `fsync`lenir (rename dayanıklılığı, best-effort).
 *
 * Crash anlambilimi: yayın ÖNCESİ crash → eski dosya aynen durur;
 * yayın SONRASI crash → yeni dosya durur (sürüm kaydı OtaManager'da
 * SONRA commit'lenir; bkz. OtaStateStore sıralama notu). Yarım dosya
 * ASLA hedef adda görünmez.
 */
@Singleton
class OtaApplier @Inject constructor(
    @ApplicationContext private val appContext: Context,
) {

    companion object {
        private const val TAG = "XVault:OTA-Apply"
        private const val COPY_CHUNK = 64 * 1024

        /** Hedef adları: yol-geçişi (../) imkânsız kılan katı alfabe. */
        private val TARGET_RE = Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
    }

    /** Aktif hedefler dizini: `files/ota/active/<target>`. */
    fun activeDir(): File =
        File(File(appContext.filesDir.absolutePath), "ota/active").apply { mkdirs() }

    /**
     * Hedef adını doğrular ve aktif dosya yolunu döndürür.
     * @throws OtaException ad geçersizse ([OtaStatus.BAD_ARG]).
     */
    @Throws(OtaException::class)
    fun resolveTarget(target: String): File {
        if (!TARGET_RE.matches(target)) {
            throw OtaException(OtaStatus.BAD_ARG, "geçersiz hedef adı: $target")
        }
        return File(activeDir(), target)
    }

    /**
     * Doğrulanmış FD içeriğini hedefe atomik uygular.
     * @param stagedFd ÖDÜNÇ dosya tanıtıcısı (kapatılmaz, offset'i değişebilir).
     * @return yayınlanan aktif dosya.
     */
    @Throws(OtaException::class)
    fun applyFromFd(
        stagedFd: FileDescriptor,
        target: String,
        expectedSha256: ByteArray,
        expectedLen: Long,
    ): File {
        NativeOta.ensureInitialized()
        val dest = resolveTarget(target)
        require(expectedLen >= 0) { "negatif uzunluk" }
        val tmp = File(File(dest.parentFile!!.absolutePath), ".${dest.name}.tmp")

        // Ödünç FD'yi dup'la (sahiplik karışıklığı yok).
        // NOT: API 37'de `ParcelFileDescriptor(FileDescriptor)` yapıcısı
        // kaldırıldı → statik fabrika `ParcelFileDescriptor.dup(FileDescriptor)`.
        val dup = try {
            ParcelFileDescriptor.dup(stagedFd)
        } catch (e: Exception) {
            throw OtaException(OtaStatus.APPLY, "FD dup'lanamadı: ${e.message}", e)
        }
        try {
            // 1–2) Tavanlı kopya → tmp.
            try {
                ParcelFileDescriptor.AutoCloseInputStream(dup).use { input ->
                    FileOutputStream(tmp).use { output ->
                        copyCapped(input, output, expectedLen)
                    }
                }
            } catch (e: OtaException) {
                tmp.delete()
                throw e
            } catch (e: Exception) {
                tmp.delete()
                throw OtaException(OtaStatus.APPLY, "yazım başarısız: ${e.message}", e)
            }
            // NOT: AutoCloseInputStream dup'u kapattı; aşağıdaki
            // runCatching(dup.close()) zararsız ikinci kapatmadır.

            // 3) fsync + yeniden-özet (derinlemesine savunma).
            try {
                FileInputStream(tmp).use { it.fd.sync() }
            } catch (e: Exception) {
                tmp.delete()
                throw OtaException(OtaStatus.APPLY, "fsync başarısız: ${e.message}", e)
            }
            if (tmp.length() != expectedLen) {
                tmp.delete()
                throw OtaException(
                    OtaStatus.APPLY,
                    "yazılan boyut uyuşmazlığı: ${tmp.length()}/$expectedLen",
                )
            }
            val actualSha = try {
                ParcelFileDescriptor.open(tmp, ParcelFileDescriptor.MODE_READ_ONLY).use { pfd ->
                    NativeOta.nativeHashFd(pfd.fd, expectedLen)
                        ?: throw OtaException(OtaStatus.APPLY, "yeniden-özet null döndü")
                }
            } catch (e: OtaException) {
                tmp.delete()
                throw e
            }
            if (!actualSha.contentEquals(expectedSha256)) {
                tmp.delete()
                throw OtaException(OtaStatus.HASH_MISMATCH, "yazılan dosya özeti uyuşmazlığı")
            }

            // 4) Atomik yayın.
            if (!tmp.renameTo(dest)) {
                tmp.delete()
                throw OtaException(OtaStatus.APPLY, "atomik yayın (rename) başarısız")
            }

            // 5) Dizin fsync (best-effort).
            runCatching {
                ParcelFileDescriptor.open(
                    File(dest.parentFile!!.absolutePath),
                    ParcelFileDescriptor.MODE_READ_ONLY,
                ).use { it.fileDescriptor.sync() }
            }.onFailure {
                Log.w(TAG, "dizin fsync atlandı: ${it.message}")
            }

            Log.i(TAG, "uygulandı: $target (${expectedLen}B)")
            return dest
        } finally {
            runCatching { dup.close() }
            // Artık dosya kalmasın (başarıda rename ile taşınmıştır).
            if (tmp.exists()) runCatching { tmp.delete() }
        }
    }

    /** Tavanlı akış kopyası; tavan aşımı [OtaException] (APPLY). */
    @Throws(OtaException::class)
    private fun copyCapped(
        input: java.io.InputStream,
        output: java.io.OutputStream,
        cap: Long,
    ) {
        val buf = ByteArray(COPY_CHUNK)
        var total = 0L
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            total += n
            if (total > cap) {
                throw OtaException(OtaStatus.APPLY, "beklenenden fazla veri ($total > $cap)")
            }
            output.write(buf, 0, n)
        }
        if (total != cap) {
            throw OtaException(OtaStatus.APPLY, "eksik veri ($total != $cap)")
        }
        output.flush()
    }
}
