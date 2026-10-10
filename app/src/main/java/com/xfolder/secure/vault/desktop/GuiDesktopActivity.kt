package com.xfolder.secure.vault.desktop

import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.xfolder.secure.boot.BootDiagnostics
import com.xfolder.secure.ui.ScreenCapturePolicy
import com.xfolder.secure.ui.MainActivity
import com.xfolder.secure.ui.theme.XFolderTheme
import com.xfolder.secure.vault.desktop.ui.VaultWindowManager
import dagger.hilt.android.AndroidEntryPoint
import javax.inject.Inject

/**
 * X-Vault Masaüstü — giriş aktivitesi (Terminal + Masaüstü kabuğu).
 *
 * Bildirimde `exported=false` kayıtlıdır (yalnızca uygulama-içi başlatma).
 * Uçbirim öykünücüsü hazır olunca [VaultWindowManager]'ın `terminalContent`
 * yuvası burada doldurulur.
 *
 * FAIL-SAFE: Bu aktivite Launcher'dan (`.VaultLauncher` yolu) AÇILIR —
 * buradaki her yakalanmayan istisna SÜRECİ öldürür ve kullanıcı "uygulama
 * açılıyor-sonra kapanıyor" görür. Bu yüzden Compose kurulumu runCatching
 * ile sarılır; düşerse aktivite ÇÖKMEZ: düz-View güvenli moda düşer, hata
 * canlı tanı günlüğüne ve `files/diag/last_crash.txt`'e yazılır; kullanıcı
 * Sistem Durumu'na (MainActivity) tek-düğme ile gider.
 */
@AndroidEntryPoint
class GuiDesktopActivity : ComponentActivity() {

    @Inject
    lateinit var boot: BootDiagnostics

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ScreenCapturePolicy.apply(window)
        runCatching {
            setContent {
                // Tasarım sistemi kökte bir kez uygulanır (tek noktadan tema).
                XFolderTheme {
                    if (ScreenCapturePolicy.screenshotsAllowed) {
                        Column(Modifier.fillMaxSize()) {
                            Text(
                                "EKRAN YAKALAMA AÇIK — kasa içeriği ekran görüntüsüne ve kayda açıktır.",
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .background(
                                        androidx.compose.ui.graphics.Color(0xFFFFC857)
                                            .copy(alpha = 0.18f),
                                    )
                                    .padding(8.dp),
                                color = androidx.compose.ui.graphics.Color(0xFFFFC857),
                                style = MaterialTheme.typography.labelSmall,
                            )
                            Box(Modifier.weight(1f)) { VaultWindowManager() }
                        }
                    } else {
                        VaultWindowManager()
                    }
                }
            }
        }.onFailure { t -> safeFallback(t) }
    }

    /**
     * Güvenli mod: Compose YOK, Hilt kullanan ViewModel YOK — her koşulda
     * çizilebilir düz-View yerleşimi. Süreç hayatta kalır, kanıt diske yazılır.
     */
    private fun safeFallback(t: Throwable) {
        runCatching { boot.recordCrash(t) }

        val ctx = this
        val root = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#08080A"))
            setPadding(48, 72, 48, 48)
            gravity = Gravity.CENTER_VERTICAL
        }
        val title = TextView(ctx).apply {
            text = "X-Vault — GÜVENLİ MOD"
            setTextColor(Color.parseColor("#FF5C7A"))
            textSize = 18f
        }
        val detail = TextView(ctx).apply {
            text = "Kasa kabuğu (Terminal/Masaüstü) başlatılamadı; uygulama " +
                "ÇÖKMEDİ.\n\n${t.javaClass.simpleName}: ${t.message ?: "-"}\n\n" +
                "Ayrıntı: Sistem Durumu → X-Folder Gerçek Android Logcat'i / Seçilmiş Olay Tanılaması."
            setTextColor(Color.parseColor("#E6EAF2"))
            textSize = 14f
            setPadding(0, 32, 0, 48)
        }
        val openStatus = Button(ctx).apply {
            text = "Sistem Durumunu aç"
            setOnClickListener {
                runCatching {
                    startActivity(
                        Intent(ctx, MainActivity::class.java)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP),
                    )
                    finish()
                }
            }
        }
        val retry = Button(ctx).apply {
            text = "Yeniden dene"
            setOnClickListener {
                runCatching {
                    setContent {
                        XFolderTheme { VaultWindowManager() }
                    }
                }.onFailure { twice -> safeFallback(twice) }
            }
        }
        root.addView(title)
        root.addView(detail)
        root.addView(openStatus)
        root.addView(retry)
        runCatching { setContentView(root) }
    }

    companion object {
        fun intent(context: Context): Intent =
            Intent(context, GuiDesktopActivity::class.java)
    }
}
