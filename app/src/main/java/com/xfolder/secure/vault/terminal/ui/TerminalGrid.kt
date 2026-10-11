package com.xfolder.secure.vault.terminal.ui

import android.graphics.Paint
import android.graphics.Typeface
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.sp
import com.xfolder.secure.vault.terminal.VtFrame
import com.xfolder.secure.vault.terminal.VtTheme

/**
 * X-Vault Terminal — VT kare-çizici (Canvas).
 *
 * [VtFrame] aralıklarını hücre-ızgarasına çizer: aralık başına ard-alan
 * dikdörtgeni + tek `drawText` çağrısı (hücre-başına çağrı YOK —
 * 80×24 karede bile hızlıdır). İmleç yarı-saydam bloktur.
 *
 * Hücre ölçüsü monospace `Paint` üzerinden hesaplanır; ölçüme sığan
 * sütun/satır sayısı değiştiğinde [onResize] tetiklenir (oturum
 * `TIOCSWINSZ` + `SIGWINCH` üretir). Dokunma [onTap]'e gider
 * (odak + klavye için).
 *
 * v1 sınırları: CJK geniş-karakterler tek-hücre sayılır (hizalanmayabilir),
 * kaydırma-geri hareketi yok (her zaman en-alt görünür).
 */
@Composable
fun TerminalGrid(
    frame: VtFrame?,
    onResize: (cols: Int, rows: Int) -> Unit,
    onTap: () -> Unit,
    modifier: Modifier = Modifier,
    fontSizeSp: Float = 13f,
) {
    val density = LocalDensity.current
    val fontPx = with(density) { fontSizeSp.sp.toPx() }
    val paint = remember {
        Paint().apply {
            typeface = Typeface.MONOSPACE
            isAntiAlias = true
        }
    }
    var grid by remember { mutableStateOf(IntSize(-1, -1)) }

    Canvas(
        modifier = modifier
            .fillMaxSize()
            .pointerInput(onTap) { detectTapGestures { onTap() } },
    ) {
        paint.textSize = fontPx
        val cellW = paint.measureText("M", 0, 1).coerceAtLeast(1f)
        val fm = paint.fontMetrics
        val cellH = (fm.descent - fm.ascent + fm.leading).coerceAtLeast(1f)
        val cols = (size.width / cellW).toInt().coerceAtLeast(VtMinCols)
        val rows = (size.height / cellH).toInt().coerceAtLeast(VtMinRows)
        if (grid != IntSize(cols, rows)) {
            grid = IntSize(cols, rows)
            onResize(cols, rows)
        }

        drawRect(Color(VtTheme.DEFAULT_BG))
        val f = frame ?: return@Canvas
        // Çerçeve görünür alandan uzunsa (boyut değişimi ile emit arasındaki
        // geçici uyumsuzluk) SON satırlar çizilir — aksi halde istem ve son
        // çıktı ekran dışında kalır.
        val skip = (f.rows.size - rows).coerceAtLeast(0)
        val cursorRow = f.cursorY - skip
        for (y in 0 until rows) {
            val src = y + skip
            if (src >= f.rows.size) break
            val top = y * cellH
            val baseline = top - fm.ascent
            var x = 0f
            for (span in f.rows[src]) {
                val spanW = cellW * span.text.length
                if (x >= size.width) break
                drawRect(
                    color = Color(span.bgArgb),
                    topLeft = Offset(x, top),
                    size = Size(spanW, cellH),
                )
                paint.color = span.fgArgb.toInt()
                paint.isFakeBoldText = span.bold
                paint.isUnderlineText = span.underline
                drawContext.canvas.nativeCanvas.drawText(
                    span.text, 0, span.text.length, x, baseline, paint,
                )
                x += spanW
            }
        }
        // İmleç: yarı-saydam blok (altındaki glif kısmen okunur).
        if (f.cursorVisible && f.cursorX in 0 until cols && cursorRow in 0 until rows) {
            drawRect(
                color = Color(VtTheme.CURSOR).copy(alpha = 0.55f),
                topLeft = Offset(f.cursorX * cellW, cursorRow * cellH),
                size = Size(cellW, cellH),
            )
        }
    }
}

private const val VtMinCols = 2
private const val VtMinRows = 2
