package com.xfolder.secure.vault.desktop

import android.content.Context
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import com.xfolder.secure.ui.theme.XFolderTheme
import com.xfolder.secure.vault.desktop.ui.VaultWindowManager
import dagger.hilt.android.AndroidEntryPoint

/**
 * X-Vault Masaüstü — giriş aktivitesi (Terminal + Masaüstü kabuğu).
 *
 * Bildirimde `exported=false` kayıtlıdır (yalnızca uygulama-içi
 * başlatma). Uçbirim öykünücüsü hazır olunca [VaultWindowManager]'ın
 * `terminalContent` yuvası burada doldurulur.
 */
@AndroidEntryPoint
class GuiDesktopActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            // Tasarım sistemi kökte bir kez uygulanır (tek noktadan tema).
            XFolderTheme {
                VaultWindowManager()
            }
        }
    }

    companion object {
        fun intent(context: Context): Intent =
            Intent(context, GuiDesktopActivity::class.java)
    }
}
