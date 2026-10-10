package com.xfolder.secure.vault.file.ui

import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.xfolder.secure.vault.file.BrowserLocation
import com.xfolder.secure.vault.file.FileManagerViewModel
import com.xfolder.secure.vault.file.VaultEntry
import com.xfolder.secure.vault.file.VaultFileRepository
import com.xfolder.secure.vault.file.VaultKind
import com.xfolder.secure.vault.file.vaultDisplayName
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * X-Folder — dosya gezgini ekranı.
 *
 * İki kök ([TabRow]): şifreli **Kasa** + sandbox **Sandbox** gezgini.
 * Satıra tıklama türe göre açılır (dizin-iniş / RAM-izleyici / X11
 * başlatma — kararlar `FileManagerViewModel`'dedir).
 *
 * Taşıma: belge-seçici → tavanlı bayt-okuma → AES-256-GCM ile doğrulanmış
 * `.xvf1` kopyası → sağlayıcı destekliyorsa kaynak silinir; desteklemezse
 * işlem geri alınır ve kaynak korunur.
 *
 * NOT: `LaunchDesktop`/`RunInTerminal` olayları burada YOKSAYILIR —
 * onları [VaultWindowManager] tüketip ilgili sekmeye yönlendirir
 * (`SharedFlow` tüm toplayıcılara yayın yapar).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FileManagerScreen(vm: FileManagerViewModel = hiltViewModel()) {
    val ui by vm.uiState.collectAsStateWithLifecycle()
    val snackbar = remember { SnackbarHostState() }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    LaunchedEffect(vm) {
        vm.events.collect { e ->
            when (e) {
                is FileManagerViewModel.Event.Imported ->
                    snackbar.showSnackbar("AES-256-GCM ile şifrelenip taşındı; kaynak silindi: ${e.name}")
                is FileManagerViewModel.Event.Exported ->
                    snackbar.showSnackbar(
                        if (e.movedFromVault) {
                            "Dışa aktarıldı; kasadaki şifreli kopya silindi: ${e.name}"
                        } else {
                            "Dışa aktarıldı: ${e.name}"
                        },
                    )
                is FileManagerViewModel.Event.Error ->
                    snackbar.showSnackbar("Hata: ${e.message}")
                else -> Unit // Yönlendirme olayları: pencere yöneticisinde.
            }
        }
    }

    val picker = rememberLauncherForActivityResult(
        OpenDocumentForMove(),
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch(Dispatchers.IO) {
            try {
                val name = queryDisplayName(context.contentResolver, uri) ?: "dosya"
                val bytes = readUriCapped(
                    context.contentResolver, uri,
                    VaultFileRepository.MAX_IMPORT_BYTES,
                )
                if (bytes == null) {
                    snackbar.showSnackbar("dosya okunamadı ya da çok büyük (>64 MB); kaynak değişmedi")
                    return@launch
                }
                vm.importBytes(name, bytes, uri)
            } catch (e: Exception) {
                snackbar.showSnackbar("güvenli depolamaya taşıma başarısız; kaynak değişmedi: ${e.message}")
            }
        }
    }

    var pendingExport by remember { mutableStateOf<VaultEntry?>(null) }
    val exportPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri ->
        val entry = pendingExport
        pendingExport = null
        if (uri != null && entry != null) vm.exportFile(entry, uri)
    }

    Scaffold(
        topBar = { TopAppBar(title = { Text("X-Folder Dosyaları") }) },
        snackbarHost = { SnackbarHost(snackbar) },
        floatingActionButton = {
            ExtendedFloatingActionButton(
                onClick = { picker.launch(arrayOf("*/*")) },
            ) {
                Text("Kasaya Taşı")
            }
        },
    ) { padding ->
        Column(Modifier.padding(padding).fillMaxSize()) {
            val inVault = ui.location is BrowserLocation.Vault
            TabRow(selectedTabIndex = if (inVault) 0 else 1) {
                Tab(
                    selected = inVault,
                    onClick = { vm.openRoot(true) },
                    text = { Text("Kasa") },
                )
                Tab(
                    selected = !inVault,
                    onClick = { vm.openRoot(false) },
                    text = { Text("Sandbox") },
                )
            }
            val sandboxLoc = ui.location as? BrowserLocation.Sandbox
            if (sandboxLoc != null) {
                Breadcrumb(path = sandboxLoc.guestPath, onNavigate = { vm.navigateUpTo(it) })
            }
            if (ui.loading) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
            }
            when {
                sandboxLoc != null && !ui.sandboxInstalled -> SandboxHintPane()
                ui.entries.isEmpty() && !ui.loading -> EmptyPane(inVault = inVault)
                else -> LazyColumn(Modifier.fillMaxSize()) {
                    items(ui.entries, key = { (it.isDir).toString() + "/" + it.name }) { entry ->
                        FileRow(
                            entry = entry,
                            onOpen = { vm.openEntry(entry) },
                            onPreview = { vm.askPreview(entry) },
                            onExport = {
                                pendingExport = entry
                                val fileName = if (entry.location is BrowserLocation.Vault) {
                                    vaultDisplayName(entry.name)
                                } else {
                                    entry.name
                                }
                                exportPicker.launch(fileName)
                            },
                            onDelete = { vm.askDelete(entry) },
                        )
                    }
                }
            }
        }
    }

    // İzole izleyici katmanı.
    val doc = ui.viewer
    if (doc != null) {
        IsolatedViewerPane(
            doc = doc,
            runCommand = ui.viewerRunCommand,
            onClose = { vm.closeViewer() },
            onRun = { vm.runViewedScript() },
            onPreviewArchive = { ui.viewerEntry?.let(vm::askPreview) },
        )
    }

    // Silme onayı.
    val pending = ui.confirmDelete
    if (pending != null) {
        AlertDialog(
            onDismissRequest = { vm.dismissDelete() },
            title = { Text("Silinsin mi?") },
            text = { Text(pending.name) },
            confirmButton = {
                Button(onClick = { vm.confirmDelete() }) { Text("Sil") }
            },
            dismissButton = {
                TextButton(onClick = { vm.dismissDelete() }) { Text("Vazgeç") }
            },
        )
    }

    // İzole-önizleme diyaloğu (L3.2).
    ui.preview?.let { st ->
        PreviewPane(st, onClose = { vm.dismissPreview() })
    }
}

/** L3.2 — izole-ayrıştırıcı sonucu diyaloğu. */
@Composable
private fun PreviewPane(
    state: FileManagerViewModel.PreviewState,
    onClose: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onClose,
        title = { Text("İzole Önizleme") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    state.entryName,
                    style = MaterialTheme.typography.bodyMedium,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                if (state.loading) {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                    Text(
                        "0-izinli süreçte ayrıştırılıyor…",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                state.meta?.let { m ->
                    Text("tür: ${m.mime}", style = MaterialTheme.typography.bodySmall)
                    if (m.kind == "ZIP") {
                        Text(
                            "Salt-okunur liste; arşiv çıkarılmaz veya çalıştırılmaz.",
                            style = MaterialTheme.typography.labelSmall,
                        )
                    }
                    if (m.width != null && m.height != null) {
                        Text(
                            "boyut: ${m.width} × ${m.height}",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    m.textSample?.let { sample ->
                        Text(
                            sample,
                            style = MaterialTheme.typography.labelSmall
                                .copy(fontFamily = FontFamily.Monospace),
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(max = 240.dp)
                                .verticalScroll(rememberScrollState()),
                        )
                    }
                }
                state.error?.let { err ->
                    Text(
                        "hata: $err",
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onClose) { Text("Kapat") }
        },
    )
}

/** Konuk-yolu ekmek-kırıntısı (kök + tıklanabilir ata-parçalar). */
@Composable
private fun Breadcrumb(path: String, onNavigate: (String) -> Unit) {
    val parts = path.split('/').filter { it.isNotEmpty() }
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
    ) {
        TextButton(onClick = { onNavigate("/") }) { Text("/") }
        var acc = ""
        for (part in parts) {
            acc += "/$part"
            val target = acc
            Text("/", color = MaterialTheme.colorScheme.onSurfaceVariant)
            TextButton(onClick = { onNavigate(target) }) {
                Text(part, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
    }
}

@Composable
private fun FileRow(
    entry: VaultEntry,
    onOpen: () -> Unit,
    onPreview: () -> Unit,
    onExport: (() -> Unit)?,
    onDelete: () -> Unit,
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp),
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onOpen() }
            .padding(horizontal = 12.dp, vertical = 10.dp),
    ) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .size(40.dp)
                .clip(RoundedCornerShape(10.dp)),
        ) {
            Text(
                text = kindGlyph(entry.kind),
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Column(Modifier.weight(1f)) {
            Text(
                text = entry.name,
                style = MaterialTheme.typography.bodyLarge,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = rowMeta(entry),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        if (!entry.isDir) {
            TextButton(onClick = onPreview) { Text("Önizle", maxLines = 1) }
            onExport?.let { action ->
                TextButton(onClick = action) { Text("Dışa Aktar", maxLines = 1) }
            }
            TextButton(onClick = onDelete) { Text("Sil", maxLines = 1) }
        }
    }
}

private fun kindGlyph(kind: VaultKind): String =
    when (kind) {
        VaultKind.DIRECTORY -> "D"
        VaultKind.ENCRYPTED -> "X"
        VaultKind.DESKTOP_APP -> "▦"
        VaultKind.SCRIPT -> ">_"
        VaultKind.TEXT -> "≡"
        VaultKind.IMAGE -> "◉"
        VaultKind.ARCHIVE -> "▤"
        VaultKind.OTHER -> "·"
    }

private fun rowMeta(entry: VaultEntry): String {
    val base = if (entry.isDir) {
        "dizin"
    } else {
        VaultFileRepository.formatSize(entry.size)
    }
    return if (entry.extra != null) "$base · ${entry.extra}" else base
}

@Composable
private fun SandboxHintPane() {
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Text(
            "Sandbox kurulu değil — konuk dosyaları için önce " +
                "PRoot dağıtımını kurun.",
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(24.dp),
        )
    }
}

@Composable
private fun EmptyPane(inVault: Boolean) {
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Text(
            if (inVault) {
                "Kasa boş — “Kasaya Taşı” ile dosyayı AES-256-GCM şifreleyin."
            } else {
                "Bu dizin boş."
            },
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(24.dp),
        )
    }
}

// ─────────────────────────────────────────────
//  Belge-seçici yardımcıları
// ─────────────────────────────────────────────

/** Okuma + mümkünse yazma/silme izni isteyen belge-seçici. */
private class OpenDocumentForMove : ActivityResultContract<Array<String>, Uri?>() {
    override fun createIntent(context: Context, input: Array<String>): Intent =
        Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = input.singleOrNull() ?: "*/*"
            if (input.size > 1) putExtra(Intent.EXTRA_MIME_TYPES, input)
            addFlags(
                Intent.FLAG_GRANT_READ_URI_PERMISSION or
                    Intent.FLAG_GRANT_WRITE_URI_PERMISSION or
                    Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION,
            )
        }

    override fun parseResult(resultCode: Int, intent: Intent?): Uri? =
        if (resultCode == android.app.Activity.RESULT_OK) {
            intent?.data
        } else {
            null
        }
}

private fun queryDisplayName(resolver: ContentResolver, uri: Uri): String? {
    return try {
        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }
    } catch (_: Exception) {
        null
    }
}

/** URI baytını tavanlı okur (aşımda null — fail-closed). */
private fun readUriCapped(resolver: ContentResolver, uri: Uri, cap: Long): ByteArray? {
    return try {
        resolver.openInputStream(uri)?.use { stream ->
            val out = java.io.ByteArrayOutputStream(64 * 1024)
            val buf = ByteArray(64 * 1024)
            var total = 0L
            while (true) {
                val r = stream.read(buf)
                if (r < 0) break
                total += r
                if (total > cap) return null
                out.write(buf, 0, r)
            }
            out.toByteArray()
        }
    } catch (_: Exception) {
        null
    }
}
