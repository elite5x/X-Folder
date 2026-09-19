package com.xfolder.secure.ui

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import com.xfolder.secure.vault.desktop.GuiDesktopActivity

/**
 * Menü (launcher) girişi — ince yönlendirici aktivite.
 *
 * NEDEN AYRI BİR AKTİVİTE?
 * Kasa arayüzü ([GuiDesktopActivity]) `exported=false` kalmalıdır (dış
 * uygulamalar doğrudan başlatamaz). Ancak uygulamanın menüde görünmesi ve
 * açılabilmesi için `MAIN`/`LAUNCHER` niyet süzgecine sahip **exported** bir
 * bileşen gerekir. Bu sınıf yalnızca o kapıyı açar: oluşur oluşmaz kasa
 * arayüzünü başlatır ve kendini kapatır (`noHistory`).
 *
 * GÖLGE MOD: `system` varyantında `manifestPlaceholders["xVaultLauncherEnabled"]`
 * = "false" ile bu aktivite DEVRE DIŞI edilir → menü simgesi görünmez,
 * yalnızca sistem/servis tarafından başlatılır (bkz. src/system/AndroidManifest.xml).
 *
 * NOT: `activity-alias` denendi ancak `aapt2 dump badging` çıktısında
 * `launchable-activity` olarak görünmedi (bazı araçlar alias'ları
 * listelemez); menü görünürlüğü için gerçek aktivite kesin çözümdür.
 *
 * TABAN SINIF: [ComponentActivity] — ek tema/köprü bağımlılığı yok,
 * en düşük başlatma maliyeti (yönlendirici aktivitede ağır şablon yok).
 */
class LauncherActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        startActivity(Intent(this, GuiDesktopActivity::class.java))
        finish()
    }
}
