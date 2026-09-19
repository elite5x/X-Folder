package com.xfolder.secure.ui

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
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
import dagger.hilt.android.AndroidEntryPoint
import com.xfolder.secure.ui.theme.XFolderTheme
import com.xfolder.secure.ui.theme.XPalette
import com.xfolder.secure.vault.desktop.GuiDesktopActivity

/**
 * X-Vault — ana aktivite (kasa kabuğu + sistem teşhisi).
 *
 * İki sekme:
 *  • **Sistem Durumu** — sanallaştırma motoru (pKVM pVM ↔ PRoot), önyükleme
 *    adımları, son çökme kaydı. Açılış sorunlarının TEK ekrandan teşhisi.
 *  • **Kasa** — gerçek Terminal/Masaüstü/Dosyalar/Web kabuğuna geçiş.
 *
 * Kabuk içeriği ayrı aktivitede ([GuiDesktopActivity]) tutulur: PTY/GUI
 * oturumları aktivite yaşam döngüsünden bağımsız yaşamalıdır.
 */
@AndroidEntryPoint
class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            XFolderTheme { MainShell() }
        }
    }
}

@Composable
private fun MainShell() {
    var tab by remember { mutableStateOf(Tab.STATUS) }
    val openVault = rememberOpenVault()

    Scaffold(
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
                Tab.STATUS -> SystemStatusScreen(onOpenTerminal = openVault)
                Tab.VAULT -> VaultTab(onOpen = openVault)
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
