package com.xfolder.secure.vault.desktop.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.xfolder.secure.vault.desktop.DesktopViewModel
import com.xfolder.secure.vault.desktop.WindowManagerViewModel
import com.xfolder.secure.vault.desktop.WindowManagerViewModel.VaultScreen
import com.xfolder.secure.vault.file.FileManagerViewModel
import com.xfolder.secure.vault.file.ui.FileManagerScreen
import com.xfolder.secure.vault.terminal.TerminalViewModel
import com.xfolder.secure.vault.terminal.ui.TerminalScreen
import com.xfolder.secure.vault.web.IsolatedWebPane

/**
 * X-Vault — pencere yöneticisi kabuğu.
 *
 * Alt-gezinti çubuğundan Terminal ↔ Masaüstü ↔ Dosyalar arasında
 * tek-tık geçiş sağlar ([WindowManagerViewModel]). Uçbirim içeriği
 * [terminalContent] yuvasıyla dışarıdan verilebilir (öntanımlı:
 * gerçek [TerminalScreen]).
 *
 * Dosya-yöneticisi yönlendirme olayları burada tüketilir:
 *  - [FileManagerViewModel.Event.LaunchDesktop] → `DesktopViewModel`
 *    ile X11'de başlat + Masaüstü sekmesine geç.
 *  - [FileManagerViewModel.Event.RunInTerminal] → uçbirime satır yaz +
 *    Terminal sekmesine geç.
 */
@Composable
fun VaultWindowManager(
    windowVm: WindowManagerViewModel = hiltViewModel(),
    desktopVm: DesktopViewModel = hiltViewModel(),
    terminalVm: TerminalViewModel = hiltViewModel(),
    fileVm: FileManagerViewModel = hiltViewModel(),
    terminalContent: @Composable () -> Unit = {
        // Uçbirimden izole alana (masaüstü/sandbox) tek-tık geçiş.
        TerminalScreen(
            vm = terminalVm,
            onOpenIsolatedArea = { windowVm.openDesktop() },
        )
    },
) {
    val screen by windowVm.screen.collectAsStateWithLifecycle()

    LaunchedEffect(fileVm, desktopVm, terminalVm, windowVm) {
        fileVm.events.collect { e ->
            when (e) {
                is FileManagerViewModel.Event.LaunchDesktop -> {
                    desktopVm.launch(e.app)
                    windowVm.openDesktop()
                }
                is FileManagerViewModel.Event.RunInTerminal -> {
                    terminalVm.sendLine(e.command)
                    windowVm.openTerminal()
                }
                else -> Unit // Imported/Error: Dosyalar ekranında gösterilir.
            }
        }
    }

    Scaffold(
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = screen == VaultScreen.TERMINAL,
                    onClick = { windowVm.openTerminal() },
                    icon = { Text(">_", fontFamily = FontFamily.Monospace) },
                    label = { Text("Terminal") },
                )
                NavigationBarItem(
                    selected = screen == VaultScreen.DESKTOP,
                    onClick = { windowVm.openDesktop() },
                    icon = { Text("▦") },
                    label = { Text("Masaüstü") },
                )
                NavigationBarItem(
                    selected = screen == VaultScreen.FILES,
                    onClick = { windowVm.open(VaultScreen.FILES) },
                    icon = { Text("▤") },
                    label = { Text("Dosyalar") },
                )
                NavigationBarItem(
                    selected = screen == VaultScreen.WEB,
                    onClick = { windowVm.openWeb() },
                    icon = { Text("◍") },
                    label = { Text("Web") },
                )
            }
        },
    ) { padding ->
        AnimatedContent(
            targetState = screen,
            label = "vault-screen",
            modifier = Modifier.padding(padding),
        ) { s ->
            when (s) {
                VaultScreen.TERMINAL -> terminalContent()
                VaultScreen.DESKTOP -> DesktopScreen(vm = desktopVm)
                VaultScreen.FILES -> FileManagerScreen(vm = fileVm)
                VaultScreen.WEB -> IsolatedWebPane()
            }
        }
    }
}
