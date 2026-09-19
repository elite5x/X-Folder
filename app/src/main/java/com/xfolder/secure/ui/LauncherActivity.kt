package com.xfolder.secure.ui

import android.content.Intent
import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import com.xfolder.secure.vault.desktop.GuiDesktopActivity

/**
 * Menu (launcher) girisi — ince yonlendirici aktivite.
 *
 * NEDEN AYRI BIR AKTIVITE?
 * Kasa arayuzu ([GuiDesktopActivity]) `exported=false` kalmalidir (dis
 * uygulamalar dogrudan baslatamaz). Ancak Android'de uygulamanin menu de
 * gorunmesi ve acilabilmesi icin `MAIN`/`LAUNCHER` niyet suzgecine sahip
 * **exported** bir bilesen gerekir. Bu sinif yalnizca o kapiyi acar:
 * olustugu anda kasa arayuzunu baslatir ve kendini kapatir (`noHistory`).
 *
 * GOLGE MOD: `system` varyantinda `manifestPlaceholders["xVaultLauncherEnabled"]`
 * = "false" ile bu aktivite DEVRE DISI edilir → menu simgesi gorunmez,
 * yalnizca sistem/servis tarafindan baslatilir (bkz. src/system/AndroidManifest.xml).
 *
 * NOT: `activity-alias` denendi ancak `aapt2 dump badging` ciktisinda
 * `launchable-activity` olarak gorunmedi (bazi araclar alias'lari
 * listelemez); menu gorunurlugu icin gercek aktivite kesin cozumdur.
 */
class LauncherActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        startActivity(Intent(this, GuiDesktopActivity::class.java))
        finish()
    }
}
