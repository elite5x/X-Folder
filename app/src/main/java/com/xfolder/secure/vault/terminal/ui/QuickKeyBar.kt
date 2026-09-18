package com.xfolder.secure.vault.terminal.ui

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

/**
 * X-Vault Terminal — hızlı-tuş çubuğu (geliştirici tuşları).
 *
 * Ctrl/Alt yapışkan-anahtardır (bas → kurulu, tekrar-bas → bırak);
 * kurulu iken yazılan metin [applyKeyModifiers] ile dönüştürülür.
 * Oklar/özel tuşlar doğrudan kaçış-baytları üretir ([onKey]).
 */
@Composable
fun QuickKeyBar(
    ctrlActive: Boolean,
    altActive: Boolean,
    onToggleCtrl: () -> Unit,
    onToggleAlt: () -> Unit,
    onKey: (ByteArray) -> Unit,
    onText: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    Row(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        modifier = modifier
            .horizontalScroll(rememberScrollState())
            .padding(horizontal = 8.dp, vertical = 6.dp),
    ) {
        ToggleKey("Ctrl", ctrlActive, onToggleCtrl)
        ToggleKey("Alt", altActive, onToggleAlt)
        Key("Esc") { onKey(byteArrayOf(0x1B)) }
        Key("Tab") { onKey(byteArrayOf(0x09)) }
        Key("Del") { onKey(byteArrayOf(0x7F)) }
        Key("|") { onText("|") }
        Key("~") { onText("~") }
        Key("←") { onKey("\u001B[D".toByteArray(Charsets.UTF_8)) }
        Key("↑") { onKey("\u001B[A".toByteArray(Charsets.UTF_8)) }
        Key("↓") { onKey("\u001B[B".toByteArray(Charsets.UTF_8)) }
        Key("→") { onKey("\u001B[C".toByteArray(Charsets.UTF_8)) }
    }
}

@Composable
private fun Key(label: String, onPress: () -> Unit) {
    Button(
        onClick = onPress,
        contentPadding = ButtonDefaults.TextButtonContentPadding,
    ) {
        Text(label)
    }
}

@Composable
private fun ToggleKey(label: String, active: Boolean, onToggle: () -> Unit) {
    Button(
        onClick = onToggle,
        colors = if (active) {
            ButtonDefaults.buttonColors(
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
            )
        } else {
            ButtonDefaults.buttonColors(
                containerColor = MaterialTheme.colorScheme.surfaceVariant,
                contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        },
        contentPadding = ButtonDefaults.TextButtonContentPadding,
    ) {
        Text(label)
    }
}

/**
 * Ctrl/Alt dönüşümü (saf mantık — `TerminalInputTest` ile doğrulanır).
 *
 *  - Ctrl + harf/sembol (`@A–_`): denetim-karakteri (örn. `c` → ETX).
 *  - Alt: başa ESC öneki (örn. `f` → `ESC f`).
 *  - İkisi birden: ESC + denetim-karakteri.
 */
internal fun applyKeyModifiers(text: String, ctrl: Boolean, alt: Boolean): String {
    if (!ctrl && !alt) return text
    val sb = StringBuilder(text.length + 2)
    if (alt) sb.append('\u001B')
    for (ch in text) {
        if (!ctrl) {
            sb.append(ch)
        } else {
            val upper = ch.uppercaseChar()
            val code = when {
                upper in 'A'..'Z' -> upper - 'A' + 1
                ch in '@'..'_' -> ch.code - '@'.code
                ch == ' ' -> 0
                ch == '?' -> 0x7F
                else -> null
            }
            if (code != null) sb.append(code.toChar()) else sb.append(ch)
        }
    }
    return sb.toString()
}
