package com.xfolder.secure.ui

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.File

/**
 * X-Vault — GÜVENLİ KURTARMA EKRANI.
 *
 * ÇOK ÖNEMLİ KISITLAR (bilinçli tasarım):
 *  • Hilt YOK, Compose YOK, AppCompat YOK, tema YOK — yalnızca platform
 *    `android.app.Activity` + düz View. Diyalog, uygulamanın ANA SÜRECİ
 *    çöktüğünde bile (DI/Compose/native arızası) kendi başına çizilebilir.
 *  • `Application.onCreate` hafif olduğundan, sistem bu aktiviteyi yeni bir
 *    süreçte başlatırsa da güvenle çalışır.
 *
 * Ne yapar:
 *  1. `files/diag/last_crash.txt` (Java) ve `last_native_crash.txt`
 *     (SIGABRT/SIGBUS/…) kayıtlarını okur ve gösterir.
 *  2. "Paylaş" ile kaydı metin olarak iletir (teşhis için geliştiriciye).
 *  3. "Sistem Durumunu aç" ile normal kabuğa (MainActivity) gider.
 *
 * Giriş noktaları:
 *  • BootDiagnostics UncaughtExceptionHandler → çökme anında otomatik.
 *  • Kullanıcı doğrudan açamaz (exported=false; yalnızca uygulama içi).
 */
class SafeModeActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val crashJava = readDiag("last_crash.txt")
        val crashNative = readDiag("last_native_crash.txt")
        val combined = buildString {
            append(crashJava?.takeIf { it.isNotBlank() } ?: "(Java çökme kaydı yok)\n")
            append("\n")
            if (crashNative.isNullOrBlank()) {
                append("(native sinyal kaydı yok)\n")
            } else {
                append("# native sinyal kaydı\n")
                append(crashNative)
            }
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#08080A"))
            setPadding(40, 64, 40, 40)
        }

        root.addView(TextView(this).apply {
            text = "X-Vault GÜVENLİ KURTARMA"
            setTextColor(Color.parseColor("#FF5C7A"))
            textSize = 20f
            setTypeface(typeface, Typeface.BOLD)
        })

        root.addView(TextView(this).apply {
            text = "Uygulama son çalıştırmada çöktü ve otomatik olarak burada " +
                "toparlandı. Aşağıdaki kayıt teşhis için gerekiyor — " +
                "'Paylaş' ile iletebilirsiniz."
            setTextColor(Color.parseColor("#E6EAF2"))
            textSize = 14f
            setPadding(0, 24, 0, 16)
        })

        val logView = TextView(this).apply {
            text = combined
            setTextColor(Color.parseColor("#9AA3B2"))
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setPadding(0, 8, 0, 8)
        }
        val scroller = ScrollView(this).apply {
            addView(
                logView,
                ViewGroup.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ),
            )
        }
        root.addView(
            scroller,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f,
            ).apply { topMargin = 16 },
        )

        fun button(label: String, action: () -> Unit): Button =
            Button(this).apply {
                text = label
                setOnClickListener { runCatching { action() } }
            }

        root.addView(
            button("Paylaş") {
                val send = Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_SUBJECT, "X-Vault çökme kaydı")
                    putExtra(Intent.EXTRA_TEXT, combined)
                }
                startActivity(Intent.createChooser(send, "Çökme kaydını paylaş"))
            },
        )
        root.addView(
            button("Sistem Durumunu aç") {
                startActivity(
                    Intent(this, MainActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP),
                )
                finish()
            },
        )
        root.addView(
            button("Kayıtları temizle") {
                File(File(filesDir.absolutePath), "diag").listFiles()?.forEach { it.delete() }
                logView.text = "(kayıtlar temizlendi)"
            },
        )

        setContentView(root)
    }

    private fun readDiag(name: String): String? = runCatching {
        val f = File(File(File(filesDir.absolutePath), "diag"), name)
        if (f.isFile) f.readText().take(64 * 1024) else null
    }.getOrNull()
}
