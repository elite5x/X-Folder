package com.xfolder.secure.ui

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import com.xfolder.secure.boot.BootDiagnostics
import com.xfolder.secure.vault.desktop.GuiDesktopActivity
import dagger.hilt.android.AndroidEntryPoint
import javax.inject.Inject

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
 * FAIL-SAFE: Kasa arayüzü herhangi bir sebeple (Hilt/NDK/kütüphane)
 * başlatılamazsa çökme YERİNE [MainActivity] güvenli-moduna düşer; hata
 * `files/diag/last_crash.txt`'e yazılır ve Sistem Durumu ekranında görünür.
 *
 * GÖLGE MOD: `system` varyantında `xVaultLauncherEnabled=false` ile bu
 * aktivite devre dışıdır → menü simgesi yok (bkz. src/system/AndroidManifest.xml).
 */
@AndroidEntryPoint
class LauncherActivity : ComponentActivity() {

    @Inject
    lateinit var boot: BootDiagnostics

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        runCatching {
            startActivity(Intent(this, GuiDesktopActivity::class.java))
            finish()
        }.onFailure { t ->
            // Kasa kabuğu açılamadı → GÜVENLİ MOD (Sistem Durumu) göster.
            boot.record(
                "launcher-redirect",
                ok = false,
                detail = "${t.javaClass.simpleName}: ${t.message ?: ""}".take(160),
            )
            runCatching { boot.recordCrash(t) }
            runCatching {
                startActivity(
                    Intent(this, MainActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP),
                )
                finish()
            }
        }
    }
}
