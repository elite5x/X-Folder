package com.xfolder.secure.ui

import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.xfolder.secure.boot.BootDiagnostics
import com.xfolder.secure.ui.theme.XFolderTheme
import com.xfolder.secure.ui.theme.XPalette
import com.xfolder.secure.vault.desktop.GuiDesktopActivity
import dagger.hilt.android.AndroidEntryPoint
import javax.inject.Inject

/**
 * X-Vault — ana aktivite (kasa kabuğu + sistem teşhisi).
 *
 * İki sekme:
 *  • **Sistem Durumu** — sanallaştırma motoru (pKVM pVM ↔ PRoot), batarya
 *    kısıtı, önyükleme adımları ve ADB'siz canlı X-Folder kayıtları. Açılış
 *    sorunlarının TEK ekrandan teşhisi; çökme varsa **Güvenli Mod** bandı görünür.
 *  • **Kasa** — gerçek Terminal/Masaüstü/Dosyalar/Web kabuğuna geçiş.
 *
 * FAIL-SAFE: Compose kurulumu herhangi bir sebeple düşerse (tema/Hilt/
 * kütüphane) aktivite ÇÖKMEZ; düz-View güvenli moda düşer ve hatayı diske
 * yazar (bkz. [safeFallback]).
 */
@AndroidEntryPoint
class MainActivity : ComponentActivity() {

    @Inject
    lateinit var boot: BootDiagnostics

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Varsayılan koruma etkin; tanı ekranından oturumluk izin verilebilir.
        ScreenCapturePolicy.apply(window)
        runCatching {
            setContent { XFolderTheme { MainShell(this@MainActivity) } }
        }
            .onFailure { safeFallback(it) }
    }

    /**
     * Güvenli mod: Compose YOK, tema YOK, bağımlılık minimum — her koşulda
     * çizilebilir. Hata BootDiagnostics'e yazılır (sonraki açılışta Sistem
     * Durumu ekranında görünür).
     */
    private fun safeFallback(t: Throwable) {
        runCatching { boot.recordCrash(t) }
        val view = TextView(this).apply {
            setBackgroundColor(Color.parseColor("#08080A"))
            setTextColor(Color.parseColor("#E6EAF2"))
            textSize = 14f
            setPadding(48, 64, 48, 48)
            text = "X-Vault GÜVENLİ MOD\n\n" +
                "Arayüz kurulamadı; uygulama çökmedi.\n" +
                "${t.javaClass.simpleName}: ${t.message ?: "-"}\n\n" +
                "Ayrıntı Sistem Durumu kaydına yazıldı."
        }
        runCatching { setContentView(view) }
    }
}

@Composable
private fun MainShell(activity: MainActivity) {
    var tab by remember { mutableStateOf(Tab.STATUS) }
    var screenshotsAllowed by remember {
        mutableStateOf(ScreenCapturePolicy.screenshotsAllowed)
    }
    val openVault = rememberOpenVault()
    val onScreenshotPermissionChange: (Boolean) -> Unit = { allowed ->
        ScreenCapturePolicy.setScreenshotsAllowed(allowed)
        ScreenCapturePolicy.apply(activity.window)
        screenshotsAllowed = allowed
    }

    Column(Modifier.fillMaxSize()) {
        if (screenshotsAllowed) {
            Text(
                "EKRAN YAKALAMA AÇIK — kasa içeriği ekran görüntüsüne ve kayda açıktır.",
                modifier = Modifier
                    .fillMaxWidth()
                    .background(XPalette.Warning.copy(alpha = 0.18f))
                    .padding(8.dp),
                color = XPalette.Warning,
                style = MaterialTheme.typography.labelSmall,
            )
        }
        Scaffold(
            modifier = Modifier.weight(1f),
            bottomBar = {
                NavigationBar {
                    NavigationBarItem(
                        selected = tab == Tab.STATUS,
                        onClick = { tab = Tab.STATUS },
                        icon = { Text("◎") },
                        label = { Text("Sistem Durumu") },
                    )
                    NavigationBarItem(
                        selected = tab == Tab.VAULT,
                        onClick = { tab = Tab.VAULT },
                        icon = { Text(">_") },
                        label = { Text("Kasa") },
                    )
                }
            },
        ) { padding ->
            Box(Modifier.padding(padding)) {
                when (tab) {
                    Tab.STATUS -> SystemStatusScreen(
                        onOpenTerminal = openVault,
                        screenshotsAllowed = screenshotsAllowed,
                        onScreenshotsAllowedChange = onScreenshotPermissionChange,
                    )
                    Tab.VAULT -> VaultTab(onOpen = openVault)
                }
            }
        }
    }
}

/**
 * Kasa kabuğunu açar (tek-tık).
 *
 * `GuiDesktopActivity` `exported=false` olduğundan yalnızca uygulama içinden
 * başlatılabilir; `LocalContext` üzerinden açılır.
 */
@Composable
private fun rememberOpenVault(): () -> Unit {
    val context = LocalContext.current
    return remember(context) {
        { context.startActivity(Intent(context, GuiDesktopActivity::class.java)) }
    }
}

@Composable
private fun VaultTab(onOpen: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            "X-Vault Kabuğu",
            style = MaterialTheme.typography.titleLarge,
            color = XPalette.Text,
        )
        Text(
            "Terminal · Masaüstü · Dosyalar · İzole Web",
            style = MaterialTheme.typography.bodyMedium,
            color = XPalette.TextDim,
        )
        Button(onClick = onOpen) { Text("Kasa kabuğunu aç") }
    }
}

private enum class Tab { STATUS, VAULT }
