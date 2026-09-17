package com.xfolder.secure.vault.desktop.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp

/**
 * X-Vault — uçbirim yuvası.
 *
 * Gerçek uçbirim öykünücüsü (terminal emülatörü) modülü henüz ayrı bir
 * iştir; [VaultWindowManager.terminalContent] ona takılır. Bu yer-tutucu,
 * pencere yöneticisinin derlenip gezilebilir olmasını sağlar.
 */
@Composable
fun TerminalPlaceholder() {
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier.padding(24.dp),
        ) {
            Text(
                ">_",
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.displayLarge,
                color = MaterialTheme.colorScheme.primary,
            )
            Text("Terminal", style = MaterialTheme.typography.titleLarge)
            Text(
                "Uçbirim modülü entegrasyon noktası: pencere yöneticisine " +
                    "`terminalContent` yuvasıyla takılır. “Masaüstü” sekmesinden " +
                    "grafiksel uygulamalara geçebilirsiniz.",
                style = MaterialTheme.typography.bodyMedium,
                textAlign = TextAlign.Center,
            )
        }
    }
}
