package com.xfolder.secure.ui

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import com.xfolder.secure.boot.BootDiagnostics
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
        // AÇILIŞ KOK NEDENI (anlik cokme): Launcher doğrudan Kasa kabuğuna
        // (GuiDesktopActivity) gidiyordu; orada çöken her şey süreç
        // ölürüyordu → kullanıcı hiçbir arayüz görmeden kapalıyordu.
        // Artık Launcher ÖNCE Sistem Durumu'nu (MainActivity) açar:
        // Compose düşerse orada da düz-View güvenli mod var → uygulama
        // HER KOŞULDA bir ekran çizer; Kasa tek-düğme ile açılır.
        val opened = runCatching {
            startActivity(
                Intent(this, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP),
            )
            true
        }.onFailure { t ->
            boot.record(
                "launcher-redirect",
                ok = false,
                detail = "${t.javaClass.simpleName}: ${t.message ?: ""}".take(160),
            )
            runCatching { boot.recordCrash(t) }
        }.getOrDefault(false)

        if (opened) finish()
    }
}
