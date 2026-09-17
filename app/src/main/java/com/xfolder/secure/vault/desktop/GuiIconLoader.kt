package com.xfolder.secure.vault.desktop

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import java.io.File

/**
 * X-Vault Masaüstü — konuk simgelerini sınırlı bitmap'e çevirir.
 *
 * Konuk dosyaları GÜVENİLMEZ girdidir: kod-çözmeden ÖNCE boyut tavanı,
 * sınırları okuma (`inJustDecodeBounds`) ve örnekleme (`inSampleSize`)
 * uygulanır. Her tür arıza → null (yer-tutucu simge), asla çökme yok.
 *
 * v1: yalnızca `png`/`jpg` kod-çözülür. `svg`/`xpm` → null (yer-tutucu).
 */
object GuiIconLoader {

    /** Ham resim boyut üst-sınırı (sınırları okuma öncesi hızlı red). */
    private const val MAX_DIMENSION_PX = 4_096

    /**
     * @return ≤ [GuiIconResolver.MAX_ICON_PX] bitmap ya da null.
     * IO iş parçacığında çağırın (dosya okur).
     */
    fun loadIconBitmap(file: File?, maxPx: Int = GuiIconResolver.MAX_ICON_PX): Bitmap? {
        if (file == null) return null
        return try {
            if (!file.isFile) return null
            val len = try {
                file.length()
            } catch (_: Exception) {
                return null
            }
            if (len <= 0 || len > GuiIconResolver.MAX_ICON_BYTES) return null
            when (file.extension.lowercase()) {
                "png", "jpg", "jpeg" -> Unit
                else -> return null // svg/xpm v1'de desteklenmez.
            }
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeFile(file.absolutePath, bounds)
            val w = bounds.outWidth
            val h = bounds.outHeight
            if (w <= 0 || h <= 0 || w > MAX_DIMENSION_PX || h > MAX_DIMENSION_PX) {
                return null
            }
            var sample = 1
            while (w / sample > maxPx || h / sample > maxPx) sample *= 2
            val opts = BitmapFactory.Options().apply { inSampleSize = sample }
            BitmapFactory.decodeFile(file.absolutePath, opts)
        } catch (_: OutOfMemoryError) {
            null
        } catch (_: Exception) {
            null
        }
    }
}
