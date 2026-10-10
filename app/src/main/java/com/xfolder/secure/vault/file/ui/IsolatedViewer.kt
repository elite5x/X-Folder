package com.xfolder.secure.vault.file.ui

import android.graphics.BitmapFactory
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.xfolder.secure.vault.file.RamDocument
import com.xfolder.secure.vault.file.VaultFileRepository
import com.xfolder.secure.vault.file.VaultKind

/**
 * X-Folder — izole izleyici katmanı.
 *
 * [RamDocument] baytları RAM'den gelir (çözme memfd'dedir, açık-veri
 * diske yazılmamıştır). Türüne göre metin-kaynak / görüntü / bilgi
 * görünümü sunar; betiklerde “Çalıştır” uçbirime satır yazar.
 *
 * Güvenlik notları:
 *  - Metin SEÇİLEMEZ (`SelectionContainer` YOK): pano-kopyalama ile
 *    kasa-sırrı sızması öntanımlı kapalıdır.
 *  - Görüntü kod-çözme sınırlı-boyutludur (bomba-resim koruması).
 *  - Uzun metinler görüntüde kesilir (bellek/derleme maliyeti).
 */
@Composable
fun IsolatedViewerPane(
    doc: RamDocument,
    runCommand: String?,
    onClose: () -> Unit,
    onRun: () -> Unit,
    onPreviewArchive: (() -> Unit)? = null,
) {
    androidx.activity.compose.BackHandler(onBack = onClose)
    Surface(
        color = MaterialTheme.colorScheme.background,
        modifier = Modifier.fillMaxSize(),
    ) {
        Column(Modifier.fillMaxSize()) {
            // Başlık şeridi.
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 8.dp),
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        text = doc.name,
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = viewerSubtitle(doc),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (runCommand != null) {
                    Button(onClick = onRun) { Text("Çalıştır") }
                }
                TextButton(onClick = onClose) { Text("Kapat") }
            }
            when (doc.kind) {
                VaultKind.TEXT, VaultKind.SCRIPT -> TextViewerBody(doc)
                VaultKind.IMAGE -> ImageViewerBody(doc)
                VaultKind.ARCHIVE -> ArchiveViewerBody(onPreviewArchive)
                else -> InfoViewerBody(doc)
            }
        }
    }
}

private fun viewerSubtitle(doc: RamDocument): String {
    val size = VaultFileRepository.formatSize(doc.fullSize)
    val cut = if (doc.truncated) " · önizleme kesik" else ""
    return "$size$cut"
}

private const val MAX_TEXT_CHARS = 256_000

@Composable
private fun TextViewerBody(doc: RamDocument) {
    val text = remember(doc) {
        val s = doc.bytes.toString(Charsets.UTF_8)
        // NUL içeren “metin” ikilidir → bilgi-görünümüne düşer.
        if ('\u0000' in s) null else s
    }
    if (text == null) {
        InfoViewerBody(doc)
        return
    }
    val shown = remember(text) {
        if (text.length > MAX_TEXT_CHARS) {
            text.take(MAX_TEXT_CHARS) + "\n…[görüntü kesildi]"
        } else {
            text
        }
    }
    Box(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
    ) {
        Text(
            text = shown,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
        )
    }
}

private const val MAX_IMAGE_PX = 2_048

@Composable
private fun ImageViewerBody(doc: RamDocument) {
    val bitmap = remember(doc) {
        try {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeByteArray(doc.bytes, 0, doc.bytes.size, bounds)
            val w = bounds.outWidth
            val h = bounds.outHeight
            if (w <= 0 || h <= 0 || w > 16_000 || h > 16_000) return@remember null
            var sample = 1
            while (w / sample > MAX_IMAGE_PX || h / sample > MAX_IMAGE_PX) sample *= 2
            val opts = BitmapFactory.Options().apply { inSampleSize = sample }
            BitmapFactory.decodeByteArray(doc.bytes, 0, doc.bytes.size, opts)
        } catch (_: OutOfMemoryError) {
            null
        } catch (_: Exception) {
            null
        }
    }
    if (bitmap == null) {
        InfoViewerBody(doc)
        return
    }
    Box(
        Modifier
            .fillMaxSize()
            .padding(16.dp),
        contentAlignment = Alignment.Center,
    ) {
        Image(
            bitmap = bitmap.asImageBitmap(),
            contentDescription = doc.name,
        )
    }
}

@Composable
private fun ArchiveViewerBody(onPreview: (() -> Unit)?) {
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.padding(24.dp),
        ) {
            Text("ZIP / APK arşivi", style = MaterialTheme.typography.titleLarge)
            Text(
                "Arşiv ana süreçte açılmaz ve çalıştırılmaz. İçerik adlarını " +
                    "0-izinli ayrıştırıcıda salt-okunur inceleyebilirsiniz.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (onPreview != null) {
                Button(onClick = onPreview) { Text("İzole arşiv önizlemesi") }
            }
        }
    }
}

@Composable
private fun InfoViewerBody(doc: RamDocument) {
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.padding(24.dp),
        ) {
            Text("Önizleme yok", style = MaterialTheme.typography.titleLarge)
            Text(
                "${doc.name}\n${VaultFileRepository.formatSize(doc.fullSize)} · RAM'de açık",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
