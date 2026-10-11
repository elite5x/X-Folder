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
import com.xfolder.secure.vault.desktop.GuiIconLoader
import com.xfolder.secure.vault.vnc.Framebuffer
import com.xfolder.secure.vault.vnc.VncGuest
import com.xfolder.secure.vault.vnc.VncState
import com.xfolder.secure.vault.vnc.VncView
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * X-Vault — masaüstü ekranı: uygulama ızgarası + canlı VNC görünümü.
 *
 * Durumlar ([DesktopViewModel.UiState]):
 *  - Sandbox yok → kurulum yönergesi ([SandboxMissingPane]).
 *  - Izgara → tıklanabilir simgeler ([AppGrid]); başlatma başarılıysa
 *    canlı görünüme otomatik geçilir.
 *  - Canlı görünüm → [VncView] tam-ekran ([LiveDesktopPane]).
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
                is DesktopViewModel.Event.DesktopInstallFailed ->
                    "Masaüstü kurulumu başarısız: ${e.message}"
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
                    state = ui.vnc,
                    frameTick = ui.frameTick,
                    frameProvider = { vm.currentFrame() },
                    onClose = { vm.setLiveView(false) },
                    onConnect = { vm.ensureDisplay() },
                    onPointer = { m, x, y -> vm.pointer(m, x, y) },
                    onKey = { d, k -> vm.key(d, k) },
                )
                else -> Column(Modifier.fillMaxSize()) {
                    // Kurulum düğmesi UYGULAMA LİSTESİNDEN BAĞIMSIZ görünür.
                    // Xvnc kurulu değilken liste boştur; `apps.isEmpty()` dalı
                    // `else`'den önce geldiği için kurulum düğmesi hiç
                    // gösterilmezdi ve kullanıcı çıkmaz sokakta kalıyordu
                    // ("masaüstü paketleri kurulu değil (Xvnc yok)" fakat
                    // kuracak bir yol yok).
                    if (!ui.desktopReady) {
                        DesktopSetupBanner(onInstall = { vm.installDesktop() })
                    }
                    if (ui.apps.isEmpty()) {
                        EmptyDesktopPane(
                            desktopReady = ui.desktopReady,
                            onOpenDisplay = {
                                vm.ensureDisplay()
                                vm.setLiveView(true)
                            },
                        )
                    } else {
                        Box(Modifier.weight(1f)) {
                            AppGrid(apps = ui.apps, onLaunch = { vm.launch(it) })
                        }
                    }
                }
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
 * Canlı masaüstü bölmesi (rootless VNC): [VncView] + durum şeridi.
 * Çerçeve, [frameTick] değiştikçe yeniden çizilir; girdi [onPointer]/[onKey]
 * ile RFB'ye iletilir.
 */
@Composable
private fun LiveDesktopPane(
    state: VncState,
    frameTick: Long,
    frameProvider: () -> Framebuffer?,
    onClose: () -> Unit,
    onConnect: () -> Unit,
    onPointer: (Int, Int, Int) -> Unit,
    onKey: (Boolean, Int) -> Unit,
) {
    Column(Modifier.fillMaxSize()) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
        ) {
            Text(
                text = vncLabel(state),
                style = MaterialTheme.typography.labelMedium,
                modifier = Modifier.weight(1f),
            )
            if (state is VncState.Failed || state == VncState.Idle) {
                TextButton(onClick = onConnect) { Text("Bağlan") }
            }
            TextButton(onClick = onClose) { Text("Izgara") }
        }
        AndroidView(
            factory = { ctx ->
                VncView(ctx).also { view ->
                    view.onPointer = onPointer
                    view.onKey = onKey
                }
            },
            update = { view ->
                // frameTick okunarak yeniden çizim tetiklenir.
                if (frameTick >= 0L) frameProvider()?.let { view.showFrame(it) }
            },
            modifier = Modifier.fillMaxSize(),
        )
    }
}

private fun vncLabel(state: VncState): String = when (state) {
    is VncState.Idle -> "Masaüstü kapalı (rootless VNC)"
    is VncState.Preparing -> "Hazırlanıyor: ${state.phase}"
    is VncState.Starting -> "Xvnc başlatılıyor… (DISPLAY=${VncGuest.DISPLAY})"
    is VncState.Connected -> "Bağlı · ${state.width}×${state.height} · DISPLAY=${VncGuest.DISPLAY}"
    is VncState.Failed -> "Hata: ${state.message}"
}

/** Masaüstü paketleri kurulu değilse açık kurulum şeridi (ağ gerekir). */
@Composable
private fun DesktopSetupBanner(onInstall: () -> Unit) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 12.dp, vertical = 8.dp),
    ) {
        Text(
            text = "Masaüstü bileşenleri (tigervnc) kurulu değil; kurulum internet gerektirir.",
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.weight(1f),
        )
        Button(onClick = onInstall) { Text("Masaüstünü kur") }
    }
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
private fun EmptyDesktopPane(
    desktopReady: Boolean,
    onOpenDisplay: () -> Unit,
) {
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier.padding(24.dp),
        ) {
            Text("Grafiksel uygulama yok", style = MaterialTheme.typography.titleLarge)
            Text(
                // Konuk Alpine'dir: paket yöneticisi apk'dır (apt değil).
                if (desktopReady) {
                    "Sandbox içine `apk add` ile bir GUI uygulaması kurun; " +
                        ".desktop dosyası görününce simgesi buraya düşer."
                } else {
                    "Önce masaüstü bileşenlerini (tigervnc) kurun; kurulum " +
                        "internet gerektirir."
                },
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
