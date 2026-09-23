package com.xfolder.secure.vault.desktop.ui

import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.xfolder.secure.vault.desktop.DesktopApp
import com.xfolder.secure.vault.desktop.DesktopViewModel
import com.xfolder.secure.vault.desktop.DisplayStatus
import com.xfolder.secure.vault.desktop.GuiIconLoader
import com.xfolder.secure.vault.desktop.StubVncRenderer
import com.xfolder.secure.vault.desktop.VncStatus
import com.xfolder.secure.vault.desktop.VncSurfaceView
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * X-Vault — masaüstü ekranı: uygulama ızgarası + canlı VNC görünümü.
 *
 * VNC mimarisi: proot içinde `Xvfb :1 + x11vnc/TigerVNC → localhost:5900`,
 * Android tarafı [VncSurfaceView] ile render eder (x11_bridge kaldırıldı).
 *
 * Durumlar ([DesktopViewModel.UiState]):
 *  - Sandbox yok → kurulum yönergesi ([SandboxMissingPane]).
 *  - Izgara → tıklanabilir simgeler ([AppGrid]); başlatma başarılıysa
 *    canlı görünüme otomatik geçilir.
 *  - Canlı görünüm → [VncSurfaceView] tam-ekran ([LiveDesktopPane]).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DesktopScreen(vm: DesktopViewModel = hiltViewModel()) {
    val ui by vm.uiState.collectAsStateWithLifecycle()
    val snackbar = remember { SnackbarHostState() }
    LaunchedEffect(vm) {
        vm.events.collect { e ->
            val msg = when (e) {
                is DesktopViewModel.Event.AppStarted ->
                    "${e.appName} başlatıldı (pid ${e.pid})"
                is DesktopViewModel.Event.LaunchFailed ->
                    "Başlatılamadı: ${e.message}"
                is DesktopViewModel.Event.NeedsTerminal ->
                    "“${e.app.name}” bir uçbirim uygulaması — Terminal ekranından çalıştırın"
            }
            snackbar.showSnackbar(msg)
        }
    }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("X-Vault Masaüstü") },
                actions = {
                    TextButton(onClick = { vm.refresh() }) { Text("Yenile") }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
        floatingActionButton = {
            if (ui.installed && !ui.liveView) {
                FloatingActionButton(
                    onClick = {
                        vm.ensureDisplay()
                        vm.setLiveView(true)
                    },
                ) {
                    Text("Ekran")
                }
            }
        },
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxSize()) {
            when {
                ui.loading -> Box(
                    Modifier.fillMaxSize(),
                    contentAlignment = Alignment.Center,
                ) {
                    CircularProgressIndicator()
                }
                !ui.installed -> SandboxMissingPane(onRetry = { vm.refresh() })
                ui.liveView -> LiveDesktopPane(
                    display = ui.display,
                    vncStatus = ui.vncStatus,
                    backendName = ui.backendName,
                    onClose = { vm.setLiveView(false) },
                    onEnsure = { vm.ensureDisplay() },
                )
                ui.apps.isEmpty() -> EmptyDesktopPane(
                    onOpenDisplay = {
                        vm.ensureDisplay()
                        vm.setLiveView(true)
                    },
                )
                else -> AppGrid(apps = ui.apps, onLaunch = { vm.launch(it) })
            }
        }
    }
}

/** Uyarlamalı sütunlu uygulama ızgarası. */
@Composable
private fun AppGrid(apps: List<DesktopApp>, onLaunch: (DesktopApp) -> Unit) {
    LazyVerticalGrid(
        columns = GridCells.Adaptive(minSize = 96.dp),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        items(apps, key = { it.id }) { app ->
            AppTile(app = app, onLaunch = onLaunch)
        }
    }
}

/**
 * Tıklanabilir uygulama simgesi. Bitmap IO'da yüklenir; simge yoksa
 * adın ilk harfi yer-tutucu olarak gösterilir (ek bağımlılık yok).
 */
@Composable
private fun AppTile(app: DesktopApp, onLaunch: (DesktopApp) -> Unit) {
    var bitmap by remember(app.id) { mutableStateOf<Bitmap?>(null) }
    LaunchedEffect(app.id) {
        bitmap = withContext(Dispatchers.IO) {
            GuiIconLoader.loadIconBitmap(app.iconFile)
        }
    }
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(6.dp),
        modifier = Modifier
            .clickable { onLaunch(app) }
            .padding(4.dp),
    ) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .size(64.dp)
                .clip(RoundedCornerShape(16.dp))
                .background(MaterialTheme.colorScheme.surfaceVariant),
        ) {
            val bmp = bitmap
            if (bmp != null) {
                Image(
                    bitmap = bmp.asImageBitmap(),
                    contentDescription = app.name,
                    contentScale = ContentScale.Fit,
                    modifier = Modifier.size(52.dp),
                )
            } else {
                Text(
                    text = app.name.firstOrNull()?.uppercase() ?: "?",
                    style = MaterialTheme.typography.headlineMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Text(
            text = app.name,
            style = MaterialTheme.typography.labelSmall,
            textAlign = TextAlign.Center,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/**
 * Canlı VNC bölmesi: [VncSurfaceView] + durum şeridi.
 * Durum metni çiziciye durum-tutucuyla akar (yüzey yeniden
 * kurulmadan güncellenir). VNC akışı `127.0.0.1:5900` üzerinden
 * `SurfaceView` üzerinde render edilir (x11_bridge yok).
 */
@Composable
private fun LiveDesktopPane(
    display: DisplayStatus,
    vncStatus: VncStatus,
    backendName: String,
    onClose: () -> Unit,
    onEnsure: () -> Unit,
) {
    val label = remember { mutableStateOf("") }
    val renderer = remember { StubVncRenderer { label.value } }
    // VNC portu — durumdan çek
    val vncPort = when (vncStatus) {
        is VncStatus.Ready -> vncStatus.endpoint.port
        else -> 5900
    }
    val vncDisplay = when (vncStatus) {
        is VncStatus.Ready -> vncStatus.endpoint.display
        else -> ":1"
    }
    Column(Modifier.fillMaxSize()) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
        ) {
            Text(
                text = vncDisplayLabel(vncStatus, backendName) + "  ·  " + displayLabel(display, backendName),
                style = MaterialTheme.typography.labelMedium,
                modifier = Modifier.weight(1f),
            )
            if (vncStatus is VncStatus.Failed || vncStatus is VncStatus.Stopped) {
                TextButton(onClick = onEnsure) { Text("Bağlan") }
            }
            TextButton(onClick = onClose) { Text("Izgara") }
        }
        AndroidView(
            factory = { ctx ->
                VncSurfaceView(ctx).apply {
                    host = "127.0.0.1"
                    port = vncPort
                    setRenderer(renderer)
                }
            },
            update = {
                val s = vncDisplayLabel(vncStatus, backendName)
                if (label.value != s) label.value = s
                renderer.redraw()
            },
            modifier = Modifier.fillMaxSize(),
        )
    }
}

private fun vncDisplayLabel(status: VncStatus, backend: String): String =
    when (status) {
        is VncStatus.Stopped -> "VNC durduruldu ($backend)"
        is VncStatus.Starting -> "VNC başlatılıyor… ($backend)"
        is VncStatus.Ready ->
            "VNC ${status.endpoint.host}:${status.endpoint.port} DISPLAY=${status.endpoint.display} ($backend)"
        is VncStatus.Failed ->
            "VNC hata: ${status.error.message}${status.detail?.let { " — $it" } ?: ""} ($backend)"
    }

private fun displayLabel(display: DisplayStatus, backend: String): String =
    when (display) {
        is DisplayStatus.Stopped -> "Durduruldu ($backend)"
        is DisplayStatus.Starting -> "X11 başlatılıyor… ($backend)"
        is DisplayStatus.Ready ->
            "DISPLAY=${display.endpoint.display} · ${display.endpoint.hostSocket.name} ($backend)"
        is DisplayStatus.Failed ->
            "Hata: ${display.error.message}${display.detail?.let { " — $it" } ?: ""}"
    }

/** Sandbox kurulu değilse kurulum yönergesi. */
@Composable
private fun SandboxMissingPane(onRetry: () -> Unit) {
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier.padding(24.dp),
        ) {
            Text("Sandbox kurulu değil", style = MaterialTheme.typography.titleLarge)
            Text(
                "PRoot dağıtımı (örn. debian) uygulamanın sandbox dizinine " +
                    "kurulduktan sonra grafiksel uygulamalar burada listelenir.",
                style = MaterialTheme.typography.bodyMedium,
                textAlign = TextAlign.Center,
            )
            Button(onClick = onRetry) { Text("Yeniden dene") }
        }
    }
}

/** Kurulu ama grafiksel uygulama yoksa. */
@Composable
private fun EmptyDesktopPane(onOpenDisplay: () -> Unit) {
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier.padding(24.dp),
        ) {
            Text("Grafiksel uygulama yok", style = MaterialTheme.typography.titleLarge)
            Text(
                "Sandbox içine `apt install` ile bir GUI uygulaması kurun; " +
                    ".desktop dosyası görülünce simgesi buraya düşer.",
                style = MaterialTheme.typography.bodyMedium,
                textAlign = TextAlign.Center,
            )
            Button(onClick = onOpenDisplay) { Text("Canlı ekranı aç") }
        }
    }
}

@Preview(showBackground = true)
@Composable
private fun AppTilePreview() {
    MaterialTheme {
        AppTile(
            app = DesktopApp(
                id = "ornek.desktop",
                name = "Örnek Uygulama",
                comment = null,
                execArgv = listOf("ornek"),
                iconFile = null,
                categories = emptyList(),
                terminalApp = false,
                sourceName = "ornek.desktop",
            ),
            onLaunch = {},
        )
    }
}
