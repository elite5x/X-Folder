package com.xfolder.secure.vault.virt

import android.content.Context
import android.util.Log
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.File
import java.security.MessageDigest
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Microdroid/guest payload tanımı.
 *
 * @param name VM adı (`VirtualMachineConfig.Builder(name)`).
 * @param source payload'ın bulunduğu yer (`files/…` ya da `assets/…`).
 * @param sizeBytes boyut (0 → bilinmiyor).
 * @param sha256 içerik özeti (0/boş → doğrulanamadı; doğrulama ZORUNLU
 * değilse bırakılabilir).
 */
data class PayloadInfo(
    val name: String,
    val source: String,
    val sizeBytes: Long,
    val sha256: String?,
)

/** Guest payload sağlayıcısı (test edilebilirlik için arayüz). */
interface PayloadProvider {
    /** Hazır payload (yoksa null — uydurma YOK). */
    fun payload(): PayloadInfo?
}

/**
 * Sıralı payload arama:
 *  1. `filesDir/microdroid/payload.apk` — sahada yan-yükleme (rebuild gerekmez)
 *  2. `assets/microdroid/payload.apk`   — APK'ya gömülü dağıtım
 *
 * NEDEN: Microdroid payload'ı (guest OS + native ikili) büyük bir
 * yapıttır; üretimde imajla birlikte gelir, geliştirmede sahaya
 * kopyalanabilir. İkisi de yoksa motor PRoot fallback'ine düşer
 * (dürüst başarısızlık; sessiz sahte-başarı YOK).
 */
@Singleton
class PayloadProviderImpl @Inject constructor(
    @ApplicationContext private val context: Context,
) : PayloadProvider {

    override fun payload(): PayloadInfo? {
        filePayload()?.let { return it }
        return assetPayload()
    }

    private fun filePayload(): PayloadInfo? = runCatching {
        val f = File(File(File(context.filesDir.absolutePath), PAYLOAD_DIR), PAYLOAD_FILE)
        if (!f.isFile || f.length() <= 0L) return@runCatching null
        PayloadInfo(
            name = VM_NAME,
            source = f.absolutePath,
            sizeBytes = f.length(),
            sha256 = sha256Of(f),
        )
    }.getOrNull()

    private fun assetPayload(): PayloadInfo? = runCatching {
        val size = context.assets.openFd("$PAYLOAD_DIR/$PAYLOAD_FILE").use { it.length }
        if (size <= 0L) return@runCatching null
        PayloadInfo(
            name = VM_NAME,
            source = "assets:$PAYLOAD_DIR/$PAYLOAD_FILE",
            sizeBytes = size,
            sha256 = null,
        )
    }.onFailure { t ->
        // Beklenen durum (payload yok): sessizce null döneriz.
        Log.i(TAG, "gömülü payload yok: ${t.javaClass.simpleName}")
    }.getOrNull()

    private fun sha256Of(f: File): String? = runCatching {
        val md = MessageDigest.getInstance("SHA-256")
        f.inputStream().use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        md.digest().joinToString("") { "%02x".format(it) }
    }.getOrNull()

    private companion object {
        const val TAG = "XVault:Virt"
        const val PAYLOAD_DIR = "microdroid"
        const val PAYLOAD_FILE = "payload.apk"
        const val VM_NAME = "xvault-microdroid"
    }
}
