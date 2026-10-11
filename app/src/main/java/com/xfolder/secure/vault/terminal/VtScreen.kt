package com.xfolder.secure.vault.terminal

// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault Terminal — VT100/XTerm ekran tamponu + kaçış-ayrıştırıcı.
//
//  SAF KOTLIN (android.* yok): saf-JVM testleriyle doğrulanır (VtScreenTest).
//
//  Desteklenen alt-küme (hedef: bash/vim/htop/top düzgün çalışır):
//   - Denetim: BEL BS TAB LF VT FF CR SO SI.
//   - CSI: CUU CUD CUF CUB CNL CPL CHA CUP/HVP VPA ED EL IL DL ICH DCH
//     ECH SU SD SGR (16/256/truecolor) SCP/RCP TBC DSR DA REP SM/RM
//     (IRM) + DECSET/RST (1,6,7,25,66,1047/1048/1049,2004) + DECSTBM.
//   - ESC: 7/8, M/E/D, H (sekme-durağı), c (RIS), Z (DECID),
//     (0/(B (çizgi-çizim), =/> (yoksay), #8 (DECALN).
//   - OSC 0/2 (başlık) + DSR/DA yanıtları (callbacks.onRespond).
//   - UTF-8 akış-kod-çözme (bölünmüş çok-baytlılar tamponlanır).
//
//  Kasıtlı YOKLAR (v1): C1 8-bit denetimler, SMP (>U+FFFF → �),
//   pencere-işlemleri (CSI t), imleç-biçimi (DECSCUSR), fare-izleme,
//   yeniden-akıtmalı resize (overlap-kopya), kaydırma-çubuğu.
// ═══════════════════════════════════════════════════════════════════════════

/** Önalan/ardalan rengi (çözülmemiş). */
sealed interface VtColor {
    data object Default : VtColor
    data class Indexed(val index: Int) : VtColor
    data class Rgb(val r: Int, val g: Int, val b: Int) : VtColor
}

/** Hücre özniteliği. */
data class VtAttr(
    val fg: VtColor = VtColor.Default,
    val bg: VtColor = VtColor.Default,
    val bold: Boolean = false,
    val underline: Boolean = false,
    val inverse: Boolean = false,
)

/** Çözülmüş renkli metin aralığı (kare ızgarada bir satır parçası). */
data class VtSpan(
    val text: String,
    /** 0xAARRGGBB (Long; Int'e kayıpsız `.toInt()` ile iner). */
    val fgArgb: Long,
    val bgArgb: Long,
    val bold: Boolean,
    val underline: Boolean,
)

/** Değişmez ekran karesi (arayüz bunu çizer). */
data class VtFrame(
    val seq: Long,
    val rows: List<List<VtSpan>>,
    val cursorX: Int,
    val cursorY: Int,
    val cursorVisible: Boolean,
    val cols: Int,
    val rowsCount: Int,
    /** Normal tamponda biriken kaydırma-geri satır sayısı. */
    val scrollbackLines: Int,
)

/** Ayrıştırıcı dışa-iletimleri (başlık/zil/yanıt). */
interface VtCallbacks {
    fun onTitle(title: String)
    fun onBell()
    fun onRespond(bytes: ByteArray)
}

/**
 * xterm paleti + öntanımlı renkler.
 * 0..15: xterm varsayılanları; 16..231: 6×6×6 küp; 232..255: gri.
 */
object VtTheme {
    const val DEFAULT_FG: Long = 0xFFE5E5E5L
    const val DEFAULT_BG: Long = 0xFF1A1D24L
    const val CURSOR: Long = 0xFFE5E5E5L

    private val BASE_16 = longArrayOf(
        0xFF000000L, 0xFFCD0000L, 0xFF00CD00L, 0xFFCDCD00L,
        0xFF0000EEL, 0xFFCD00CDL, 0xFF00CDCDL, 0xFFE5E5E5L,
        0xFF7F7F7FL, 0xFFFF0000L, 0xFF00FF00L, 0xFFFFFF00L,
        0xFF5C5CFFL, 0xFFFF00FFL, 0xFF00FFFFL, 0xFFFFFFFFL,
    )
    private val CUBE = intArrayOf(0x00, 0x5F, 0x87, 0xAF, 0xD7, 0xFF)

    fun indexedToArgb(index: Int): Long {
        val i = index.coerceIn(0, 255)
        return when {
            i < 16 -> BASE_16[i]
            i < 232 -> {
                val n = i - 16
                val r = CUBE[n / 36]
                val g = CUBE[(n % 36) / 6]
                val b = CUBE[n % 6]
                0xFF000000L or (r.toLong() shl 16) or (g.toLong() shl 8) or b.toLong()
            }
            else -> {
                val g = 8 + 10 * (i - 232)
                0xFF000000L or (g.toLong() shl 16) or (g.toLong() shl 8) or g.toLong()
            }
        }
    }

    fun resolve(color: VtColor, default: Long, boldBright: Boolean): Long =
        when (color) {
            is VtColor.Default -> default
            is VtColor.Rgb -> 0xFF000000L or
                (color.r.coerceIn(0, 255).toLong() shl 16) or
                (color.g.coerceIn(0, 255).toLong() shl 8) or
                color.b.coerceIn(0, 255).toLong()
            is VtColor.Indexed -> {
                var idx = color.index.coerceIn(0, 255)
                // Kalın + standart renk → parlak karşılık (xterm boldColors).
                if (boldBright && idx < 8) idx += 8
                indexedToArgb(idx)
            }
        }
}

/**
 * VT ekran durumu + ayrıştırıcı. Tek-iş-parçacıklı kullanım (oturumun
 * okuyucu-döngüsü); [snapshot] değişmez kare üretir.
 */
class VtScreen(
    cols: Int,
    rows: Int,
    private val scrollbackMax: Int = 2_000,
    private val callbacks: VtCallbacks? = null,
) {

    companion object {
        const val MIN_DIM = 2
        const val MAX_DIM = 512
        private const val MAX_PARAMS = 16
        private const val MAX_OSC = 1_024
        private const val REPLACEMENT = '�'
    }

    private data class Cell(var ch: Char = ' ', var attr: VtAttr = VtAttr())

    var cols: Int = cols.coerceIn(MIN_DIM, MAX_DIM)
        private set
    var rows: Int = rows.coerceIn(MIN_DIM, MAX_DIM)
        private set

    private fun newGrid(w: Int, h: Int): Array<Array<Cell>> =
        Array(h) { Array(w) { Cell() } }

    private var grid: Array<Array<Cell>> = newGrid(this.cols, this.rows)
    private var altGrid: Array<Array<Cell>>? = null
    private val scrollback = ArrayDeque<Array<Cell>>()

    private var cx = 0
    private var cy = 0
    private var cursorVisible = true
    private var savedX = 0
    private var savedY = 0
    private var savedAttr = VtAttr()
    private var altSavedX = 0
    private var altSavedY = 0
    private var attr = VtAttr()

    private var wrapPending = false
    private var insertMode = false
    private var autoWrap = true
    private var originMode = false

    /** Parantezli yapıştırma kipi (uygulama istedi — yapıştırma sarılır). */
    var bracketedPaste: Boolean = false
        private set

    // Kaydırma bölgesi (DECSTBM; 0-tabanlı, kapsayıcı).
    private var scrollTop = 0
    private var scrollBottom = this.rows - 1

    // Karakter-seti: 'B' = ASCII, '0' = çizgi-çizim.
    private var g0 = 'B'
    private var g1 = 'B'
    private var useG1 = false

    private var tabStops = BooleanArray(this.cols) { it % 8 == 0 }

    // ── UTF-8 akış-kod-çözücü durumu ──
    private var utf8Needed = 0
    private var utf8Value = 0
    private var utf8Min = 0

    // ── Ayrıştırıcı durumu ──
    private enum class State {
        GROUND, ESC, ESC_INT, CSI, OSC, OSC_ESC, SOS, SOS_ESC, SCS,
    }
    private var state = State.GROUND
    private val params = IntArray(MAX_PARAMS)
    private var paramCount = 0
    private var paramCurrent = -1
    private var privateMarker = '\u0000'
    private val intermediates = StringBuilder()
    private val oscBuf = StringBuilder()
    private var scsTargetG1 = false
    private var lastPrinted = ' '

    val isAltScreen: Boolean get() = altGrid != null
    val cursorX: Int get() = cx
    val cursorY: Int get() = cy
    val isCursorVisible: Boolean get() = cursorVisible
    val scrollbackLines: Int get() = scrollback.size

    private fun active(): Array<Array<Cell>> = altGrid ?: grid

    // ═══════════════════════════════════════════
    //  Girdi
    // ═══════════════════════════════════════════

    /** Ham PTY baytlarını işler (bölünmüş UTF-8 güvenlidir). */
    fun feed(buf: ByteArray, offset: Int = 0, length: Int = buf.size - offset) {
        var i = offset
        val end = (offset + length).coerceAtMost(buf.size)
        while (i < end) {
            val b = buf[i].toInt() and 0xFF
            i++
            if (utf8Needed > 0) {
                if (b in 0x80..0xBF) {
                    utf8Value = (utf8Value shl 6) or (b and 0x3F)
                    if (--utf8Needed == 0) {
                        val v = utf8Value
                        utf8Value = 0
                        if (v < utf8Min || v in 0xD800..0xDFFF || v > 0x10FFFF) {
                            processChar(REPLACEMENT)
                        } else if (v > 0xFFFF) {
                            processChar(REPLACEMENT) // SMP: v1'de ikame.
                        } else {
                            processChar(v.toChar())
                        }
                    }
                } else {
                    // Bozuk devam baytı: ikame üret, bu baytı baştan işle.
                    utf8Needed = 0
                    utf8Value = 0
                    processChar(REPLACEMENT)
                    i-- // Yeniden değerlendir.
                }
                continue
            }
            when {
                b < 0x80 -> processChar(b.toChar())
                b in 0xC2..0xDF -> {
                    utf8Needed = 1
                    utf8Value = b and 0x1F
                    utf8Min = 0x80
                }
                b in 0xE0..0xEF -> {
                    utf8Needed = 2
                    utf8Value = b and 0x0F
                    utf8Min = 0x800
                }
                b in 0xF0..0xF4 -> {
                    utf8Needed = 3
                    utf8Value = b and 0x07
                    utf8Min = 0x10000
                }
                else -> processChar(REPLACEMENT)
            }
        }
    }

    // ═══════════════════════════════════════════
    //  Durum makinesi
    // ═══════════════════════════════════════════

    private fun processChar(c: Char) {
        when (state) {
            State.GROUND -> processGround(c)
            State.ESC -> processEsc(c)
            State.ESC_INT -> processEscInt(c)
            State.SCS -> {
                val set = if (c == '0') '0' else 'B'
                if (scsTargetG1) g1 = set else g0 = set
                state = State.GROUND
            }
            State.CSI -> processCsi(c)
            State.OSC -> processOsc(c)
            State.OSC_ESC -> {
                if (c == '\\') {
                    dispatchOsc()
                    state = State.GROUND
                } else {
                    state = State.OSC // ST değil — OSC'ye dön.
                    if (oscBuf.length < MAX_OSC) oscBuf.append(c)
                }
            }
            State.SOS -> {
                if (c == '\u001B') state = State.SOS_ESC
                // Diğer her şey yoksayılır (ST'ye kadar).
            }
            State.SOS_ESC -> {
                state = if (c == '\\') State.GROUND else State.SOS
            }
        }
    }

    private fun processGround(c: Char) {
        when (c.code) {
            0x00 -> Unit // NUL dolgusu.
            0x07 -> callbacks?.onBell()
            0x08 -> {
                wrapPending = false
                if (cx > 0) cx--
            }
            0x09 -> {
                wrapPending = false
                var n = cx + 1
                while (n < cols - 1 && !tabStops[n]) n++
                cx = n.coerceAtMost(cols - 1)
            }
            0x0A, 0x0B, 0x0C -> {
                wrapPending = false
                lineFeed()
            }
            0x0D -> {
                wrapPending = false
                cx = 0
            }
            0x0E -> useG1 = true
            0x0F -> useG1 = false
            0x1B -> enterEsc()
            0x7F -> Unit // DEL yoksay.
            else -> {
                if (c.code < 0x20) return // Diğer C0: yoksay.
                putChar(mapCharset(c))
                lastPrinted = mapCharset(c)
            }
        }
    }

    private fun enterEsc() {
        state = State.ESC
        intermediates.clear()
    }

    private fun processEsc(c: Char) {
        when (c) {
            '[' -> {
                paramCount = 0
                paramCurrent = -1
                privateMarker = '\u0000'
                intermediates.clear()
                state = State.CSI
            }
            ']' -> {
                oscBuf.clear()
                state = State.OSC
            }
            'P', 'X', '^', '_' -> state = State.SOS
            '(', ')' -> {
                scsTargetG1 = c == ')'
                state = State.SCS
            }
            '7' -> {
                saveCursor()
                state = State.GROUND
            }
            '8' -> {
                restoreCursor()
                state = State.GROUND
            }
            'M' -> {
                reverseIndex()
                state = State.GROUND
            }
            'E' -> {
                cx = 0
                wrapPending = false
                lineFeed()
                state = State.GROUND
            }
            'D' -> {
                wrapPending = false
                lineFeed()
                state = State.GROUND
            }
            'H' -> {
                if (cx in 0 until cols) tabStops[cx] = true
                state = State.GROUND
            }
            'c' -> {
                fullReset()
                state = State.GROUND
            }
            'Z' -> {
                respondDa()
                state = State.GROUND
            }
            '=', '>' -> state = State.GROUND // Tuş-takımı kipi: yoksay.
            '\u001B' -> enterEsc() // Yeniden giriş.
            else -> {
                if (c in ' ' ..'/') {
                    intermediates.append(c)
                    state = State.ESC_INT
                } else {
                    state = State.GROUND // Bilinmeyen: yoksay.
                }
            }
        }
    }

    private fun processEscInt(c: Char) {
        if (c in ' '..'/') {
            if (intermediates.length < 4) intermediates.append(c)
            return
        }
        // Tek özel durum: DECALN (ESC # 8).
        if (intermediates.toString() == "#" && c == '8') {
            val g = active()
            for (row in g) for (cell in row) {
                cell.ch = 'E'
                cell.attr = attr
            }
        }
        state = State.GROUND
    }

    private fun processCsi(c: Char) {
        when {
            c == '\u001B' -> enterEsc()
            c == '\u0018' || c == '\u001A' -> state = State.GROUND // CAN/SUB iptal.
            c in '0'..'9' -> {
                val d = c - '0'
                paramCurrent = if (paramCurrent < 0) d else (paramCurrent * 10 + d).coerceAtMost(99_999)
            }
            c == ';' || c == ':' -> pushParam()
            c == '?' || c == '>' || c == '=' || c == '<' -> {
                if (paramCount == 0 && paramCurrent < 0 && privateMarker == '\u0000') {
                    privateMarker = c
                }
            }
            c in ' '..'/' -> {
                if (intermediates.length < 8) intermediates.append(c)
            }
            c in '@'..'~' -> {
                pushParam()
                dispatchCsi(c)
                state = State.GROUND
            }
            else -> state = State.GROUND
        }
    }

    private fun pushParam() {
        if (paramCount < MAX_PARAMS) {
            params[paramCount++] = paramCurrent
            paramCurrent = -1
        }
    }

    /** Ham parametre (`-1` = boş); komut-özgü öntanımler çağıranda. */
    private fun p(i: Int, def: Int): Int =
        if (i < paramCount && params[i] >= 0) params[i] else def

    private fun processOsc(c: Char) {
        when (c) {
            '\u0007' -> {
                dispatchOsc()
                state = State.GROUND
            }
            '\u001B' -> state = State.OSC_ESC
            else -> if (oscBuf.length < MAX_OSC) oscBuf.append(c)
        }
    }

    private fun dispatchOsc() {
        // Yalnızca 0/2 (başlık) tüketilir; gerisi yoksayılır.
        val s = oscBuf.toString()
        val sep = s.indexOf(';')
        if (sep > 0) {
            val cmd = s.substring(0, sep)
            if (cmd == "0" || cmd == "2") {
                callbacks?.onTitle(s.substring(sep + 1).take(256))
            }
        }
        oscBuf.clear()
    }

    // ═══════════════════════════════════════════
    //  CSI gönderimi
    // ═══════════════════════════════════════════

    private fun dispatchCsi(final: Char) {
        val priv = privateMarker
        when (final) {
            'A' -> { // CUU
                val top = if (originMode) scrollTop else 0
                cy = (cy - p(0, 1).coerceAtLeast(1)).coerceAtLeast(top)
                wrapPending = false
            }
            'B', 'e' -> { // CUD
                val bottom = if (originMode) scrollBottom else rows - 1
                cy = (cy + p(0, 1).coerceAtLeast(1)).coerceAtMost(bottom)
                wrapPending = false
            }
            'C', 'a' -> { // CUF
                cx = (cx + p(0, 1).coerceAtLeast(1)).coerceAtMost(cols - 1)
                wrapPending = false
            }
            'D' -> { // CUB
                cx = (cx - p(0, 1).coerceAtLeast(1)).coerceAtLeast(0)
                wrapPending = false
            }
            'E' -> { // CNL
                cx = 0
                cy = (cy + p(0, 1).coerceAtLeast(1)).coerceAtMost(rows - 1)
                wrapPending = false
            }
            'F' -> { // CPL
                cx = 0
                cy = (cy - p(0, 1).coerceAtLeast(1)).coerceAtLeast(0)
                wrapPending = false
            }
            'G' -> { // CHA
                cx = (p(0, 1) - 1).coerceIn(0, cols - 1)
                wrapPending = false
            }
            'd' -> { // VPA
                var r = (p(0, 1) - 1).coerceIn(0, rows - 1)
                if (originMode) r = (r + scrollTop).coerceAtMost(scrollBottom)
                cy = r
                wrapPending = false
            }
            'H', 'f' -> { // CUP
                var r = (p(0, 1) - 1).coerceIn(0, rows - 1)
                val c = (p(1, 1) - 1).coerceIn(0, cols - 1)
                if (originMode) r = (r + scrollTop).coerceAtMost(scrollBottom)
                cy = r
                cx = c
                wrapPending = false
            }
            'J' -> eraseDisplay(p(0, 0))
            'K' -> eraseLine(p(0, 0))
            'L' -> { // IL
                val n = p(0, 1).coerceIn(1, rows)
                val g = active()
                if (cy in scrollTop..scrollBottom) {
                    for (r in scrollBottom downTo cy + n) g[r] = g[r - n].copyOf()
                    for (r in cy until (cy + n).coerceAtMost(scrollBottom + 1)) {
                        g[r] = blankLine()
                    }
                }
                wrapPending = false
            }
            'M' -> { // DL
                val n = p(0, 1).coerceIn(1, rows)
                val g = active()
                if (cy in scrollTop..scrollBottom) {
                    for (r in cy..scrollBottom - n) g[r] = g[r + n].copyOf()
                    for (r in (scrollBottom - n + 1).coerceAtLeast(cy)..scrollBottom) {
                        g[r] = blankLine()
                    }
                }
                wrapPending = false
            }
            '@' -> { // ICH
                val n = p(0, 1).coerceIn(1, cols)
                val row = active()[cy]
                for (i in cols - 1 downTo cx + n) row[i] = row[i - n].copy()
                for (i in cx until (cx + n).coerceAtMost(cols)) row[i] = Cell(' ', attr)
                wrapPending = false
            }
            'P' -> { // DCH
                val n = p(0, 1).coerceIn(1, cols)
                val row = active()[cy]
                for (i in cx until cols - n) row[i] = row[i + n].copy()
                for (i in (cols - n).coerceAtLeast(cx) until cols) row[i] = Cell(' ', attr)
                wrapPending = false
            }
            'X' -> { // ECH
                val n = p(0, 1).coerceIn(1, cols)
                val row = active()[cy]
                for (i in cx until (cx + n).coerceAtMost(cols)) row[i] = Cell(' ', attr)
                wrapPending = false
            }
            'S' -> repeat(p(0, 1).coerceIn(1, rows)) { scrollRegionUp() }
            'T' -> {
                // SD — ama `CSI > T` başlık-sıfırlamadır (yoksay).
                if (priv != '>') repeat(p(0, 1).coerceIn(1, rows)) { scrollRegionDown() }
            }
            'm' -> applySgr()
            's' -> saveCursor()
            'u' -> restoreCursor()
            'b' -> { // REP
                val n = p(0, 1).coerceIn(1, 1_024)
                repeat(n) { putChar(lastPrinted) }
            }
            'g' -> { // TBC
                when (p(0, 0)) {
                    0 -> if (cx in tabStops.indices) tabStops[cx] = false
                    3 -> tabStops.fill(false)
                }
            }
            'n' -> { // DSR
                if (priv == '\u0000') {
                    when (p(0, 0)) {
                        5 -> callbacks?.onRespond("\u001B[0n".toByteArray(Charsets.UTF_8))
                        6 -> callbacks?.onRespond(
                            "\u001B[${cy + 1};${cx + 1}R".toByteArray(Charsets.UTF_8),
                        )
                    }
                }
            }
            'c' -> { // DA
                if (priv == '\u0000' && p(0, 0) == 0) respondDa()
                else if (priv == '>') callbacks?.onRespond(
                    "\u001B[>1;10;0c".toByteArray(Charsets.UTF_8),
                )
            }
            'r' -> { // DECSTBM
                val top = p(0, 1)
                val bottom = if (paramCount > 1) p(1, rows) else rows
                if (top in 1..rows && bottom in 1..rows && top < bottom) {
                    scrollTop = top - 1
                    scrollBottom = bottom - 1
                    cx = 0
                    cy = scrollTop
                    wrapPending = false
                }
            }
            'h', 'l' -> {
                val set = final == 'h'
                for (i in 0 until paramCount) {
                    val mode = if (params[i] >= 0) params[i] else continue
                    applyMode(mode, priv, set)
                }
            }
            // 'p' (yumuşak-sıfırlama vb.), 'q' (imleç-biçimi), 't' (pencere),
            // fare ve diğerleri: kasıtlı yoksay.
            else -> Unit
        }
    }

    private fun applyMode(mode: Int, priv: Char, set: Boolean) {
        if (priv == '?') {
            when (mode) {
                6 -> originMode = set
                7 -> autoWrap = set
                25 -> cursorVisible = set
                2004 -> bracketedPaste = set
                1047 -> if (set) enterAlt(saveCursor = false, clear = false) else exitAlt()
                1048 -> if (set) saveCursor() else restoreCursor()
                1049 -> if (set) enterAlt(saveCursor = true, clear = true) else exitAlt()
                // 1/66 (uygulama-imleci/tuş-takımı): izlenmez, yoksayılır.
            }
        } else if (priv == '\u0000') {
            when (mode) {
                4 -> insertMode = set
                // 20 (LNM): PTY ONLCR'a güvenilir, yoksayılır.
            }
        }
    }

    private fun applySgr() {
        if (paramCount == 0) {
            attr = VtAttr()
            return
        }
        var fg = attr.fg
        var bg = attr.bg
        var bold = attr.bold
        var ul = attr.underline
        var inv = attr.inverse
        var i = 0
        fun next(): Int {
            val v = if (i < paramCount && params[i] >= 0) params[i] else 0
            i++
            return v
        }
        while (i < paramCount) {
            when (val s = next()) {
                0 -> {
                    fg = VtColor.Default
                    bg = VtColor.Default
                    bold = false
                    ul = false
                    inv = false
                }
                1 -> bold = true
                4 -> ul = true
                7 -> inv = true
                22 -> bold = false
                24 -> ul = false
                27 -> inv = false
                in 30..37 -> fg = VtColor.Indexed(s - 30)
                38 -> {
                    val ext = extColor(::next)
                    if (ext != null) fg = ext
                }
                39 -> fg = VtColor.Default
                in 40..47 -> bg = VtColor.Indexed(s - 40)
                48 -> {
                    val ext = extColor(::next)
                    if (ext != null) bg = ext
                }
                49 -> bg = VtColor.Default
                in 90..97 -> fg = VtColor.Indexed(s - 90 + 8)
                in 100..107 -> bg = VtColor.Indexed(s - 100 + 8)
                // 2/3/5/8/9 (soluk/eğik/yanıp-sönen/gizli/üstü-çizili): yoksay.
                else -> Unit
            }
        }
        attr = VtAttr(fg, bg, bold, ul, inv)
    }

    /** `38/48 ; 5;n` veya `38/48 ; 2;r;g;b` genişletilmiş rengi okur. */
    private fun extColor(next: () -> Int): VtColor? {
        return when (next()) {
            5 -> VtColor.Indexed(next().coerceIn(0, 255))
            2 -> VtColor.Rgb(next().coerceIn(0, 255), next().coerceIn(0, 255), next().coerceIn(0, 255))
            else -> null
        }
    }

    // ═══════════════════════════════════════════
    //  Düzenleme ilkelleri
    // ═══════════════════════════════════════════

    private fun blankLine(): Array<Cell> = Array(cols) { Cell(' ', attr) }

    private fun eraseDisplay(mode: Int) {
        val g = active()
        when (mode) {
            1 -> {
                for (x in 0..cx) g[cy][x] = Cell(' ', attr)
                for (y in 0 until cy) g[y] = blankLine()
            }
            2, 3 -> {
                for (y in g.indices) g[y] = blankLine()
                if (mode == 3 && altGrid == null) scrollback.clear()
            }
            else -> { // 0
                for (x in cx until cols) g[cy][x] = Cell(' ', attr)
                for (y in cy + 1 until rows) g[y] = blankLine()
            }
        }
        wrapPending = false
    }

    private fun eraseLine(mode: Int) {
        val row = active()[cy]
        when (mode) {
            1 -> for (x in 0..cx) row[x] = Cell(' ', attr)
            2 -> for (x in 0 until cols) row[x] = Cell(' ', attr)
            else -> for (x in cx until cols) row[x] = Cell(' ', attr)
        }
        wrapPending = false
    }

    private fun lineFeed() {
        if (cy == scrollBottom) {
            scrollRegionUp()
        } else if (cy < rows - 1) {
            cy++
        }
    }

    private fun reverseIndex() {
        wrapPending = false
        if (cy == scrollTop) {
            scrollRegionDown()
        } else if (cy > 0) {
            cy--
        }
    }

    private fun scrollRegionUp() {
        val g = active()
        if (altGrid == null && scrollTop == 0 && scrollBottom == rows - 1) {
            scrollback.addLast(g[0])
            while (scrollback.size > scrollbackMax) scrollback.removeFirst()
        }
        for (r in scrollTop until scrollBottom) g[r] = g[r + 1]
        g[scrollBottom] = blankLine()
    }

    private fun scrollRegionDown() {
        val g = active()
        for (r in scrollBottom downTo scrollTop + 1) g[r] = g[r - 1]
        g[scrollTop] = blankLine()
    }

    private fun putChar(c: Char) {
        if (wrapPending) {
            wrapPending = false
            cx = 0
            lineFeed()
        }
        if (insertMode && cx < cols - 1) {
            val row = active()[cy]
            for (i in cols - 1 downTo cx + 1) row[i] = row[i - 1].copy()
        }
        active()[cy][cx] = Cell(c, attr)
        if (cx == cols - 1) {
            if (autoWrap) wrapPending = true
            // autoWrap kapalıysa imleç son sütunda kalır (üzerine yazar).
        } else {
            cx++
        }
    }

    private fun saveCursor() {
        if (altGrid != null) {
            altSavedX = cx
            altSavedY = cy
        } else {
            savedX = cx
            savedY = cy
            savedAttr = attr
        }
    }

    private fun restoreCursor() {
        if (altGrid != null) {
            cx = altSavedX.coerceIn(0, cols - 1)
            cy = altSavedY.coerceIn(0, rows - 1)
        } else {
            cx = savedX.coerceIn(0, cols - 1)
            cy = savedY.coerceIn(0, rows - 1)
            attr = savedAttr
        }
        wrapPending = false
    }

    private fun enterAlt(saveCursor: Boolean, clear: Boolean) {
        if (altGrid != null) return
        if (saveCursor) {
            savedX = cx
            savedY = cy
            savedAttr = attr
        }
        altGrid = newGrid(cols, rows)
        cx = 0
        cy = 0
        wrapPending = false
        if (clear) {
            // Yeni ızgara zaten boştur (belge amaçlı dal).
        }
    }

    private fun exitAlt() {
        if (altGrid == null) return
        altGrid = null
        cx = savedX.coerceIn(0, cols - 1)
        cy = savedY.coerceIn(0, rows - 1)
        attr = savedAttr
        wrapPending = false
    }

    private fun fullReset() {
        grid = newGrid(cols, rows)
        altGrid = null
        scrollback.clear()
        cx = 0
        cy = 0
        cursorVisible = true
        attr = VtAttr()
        wrapPending = false
        insertMode = false
        autoWrap = true
        originMode = false
        bracketedPaste = false
        scrollTop = 0
        scrollBottom = rows - 1
        g0 = 'B'
        g1 = 'B'
        useG1 = false
        tabStops = BooleanArray(cols) { it % 8 == 0 }
        state = State.GROUND
        utf8Needed = 0
        utf8Value = 0
    }

    private fun respondDa() {
        callbacks?.onRespond("\u001B[?62c".toByteArray(Charsets.UTF_8))
    }

    // ═══════════════════════════════════════════
    //  Karakter-seti eşlemesi (çizgi-çizim)
    // ═══════════════════════════════════════════

    private fun mapCharset(c: Char): Char {
        val set = if (useG1) g1 else g0
        if (set != '0') return c
        return when (c) {
            'j' -> '┘'
            'k' -> '┐'
            'l' -> '┌'
            'm' -> '└'
            'n' -> '┼'
            'o', 'p', 'q', 'r', 's' -> '─'
            't' -> '├'
            'u' -> '┤'
            'v' -> '┴'
            'w' -> '┬'
            'x' -> '│'
            '`' -> '◆'
            'a' -> '▒'
            'f' -> '°'
            'g' -> '±'
            'y' -> '≤'
            'z' -> '≥'
            '{' -> 'π'
            '|' -> '≠'
            '}' -> '£'
            '~' -> '·'
            else -> c
        }
    }

    // ═══════════════════════════════════════════
    //  Yeniden-boyutlandırma + anlık-görüntü
    // ═══════════════════════════════════════════

    /**
     * Boyut değiştirir (v1: yeniden-akıtma YOK — çakışan alan kopyalanır,
     * imleç kısılır, alt-tampon sıfırlanır).
     */
    fun resize(newCols: Int, newRows: Int) {
        val w = newCols.coerceIn(MIN_DIM, MAX_DIM)
        val h = newRows.coerceIn(MIN_DIM, MAX_DIM)
        if (w == cols && h == rows) return
        val old = grid
        grid = newGrid(w, h)
        val cw = minOf(w, cols)
        val ch = minOf(h, rows)
        // İmleç satırı görünür kalsın: küçülmede (IME açılışı, döndürme)
        // içerik yalnızca gerektiği kadar yukarı kaydırılır. Kaydırma
        // olmazsa istem ekran dışına itilir ("klavye açılınca root@localhost
        // gözükmüyor"); tam alt-koruma ise üstteki çıktıyı gereksiz atar.
        val shift = (cy - (h - 1)).coerceAtLeast(0)
        for (y in 0 until ch) {
            val src = shift + y
            if (src >= rows) break
            for (x in 0 until cw) grid[y][x] = old[src][x].copy()
        }
        cols = w
        rows = h
        altGrid = null
        cx = cx.coerceIn(0, w - 1)
        cy = (cy - shift).coerceIn(0, h - 1)
        scrollTop = 0
        scrollBottom = h - 1
        tabStops = BooleanArray(w) { it % 8 == 0 }
        wrapPending = false
    }

    /** Değişmez kare üretir (arayüz iş-parçacığı güvenle çizer). */
    fun snapshot(seq: Long): VtFrame {
        val g = active()
        val out = ArrayList<List<VtSpan>>(rows)
        for (y in 0 until rows) {
            out.add(snapshotRow(g[y]))
        }
        return VtFrame(
            seq = seq,
            rows = out,
            cursorX = cx.coerceIn(0, cols - 1),
            cursorY = cy.coerceIn(0, rows - 1),
            cursorVisible = cursorVisible,
            cols = cols,
            rowsCount = rows,
            scrollbackLines = if (altGrid == null) scrollback.size else 0,
        )
    }

    private fun snapshotRow(row: Array<Cell>): List<VtSpan> {
        // Sondaki öntanımlı-boşlukları kırp (arka-planı arayüz doldurur).
        var end = row.size
        while (end > 0) {
            val cell = row[end - 1]
            if (cell.ch != ' ' || cell.attr != VtAttr()) break
            end--
        }
        if (end == 0) return emptyList()
        val spans = ArrayList<VtSpan>(4)
        var i = 0
        while (i < end) {
            val a = row[i].attr
            val sb = StringBuilder()
            var j = i
            while (j < end && row[j].attr == a) {
                sb.append(row[j].ch)
                j++
            }
            var fg = VtTheme.resolve(a.fg, VtTheme.DEFAULT_FG, a.bold)
            var bg = VtTheme.resolve(a.bg, VtTheme.DEFAULT_BG, false)
            if (a.inverse) {
                val t = fg
                fg = bg
                bg = t
            }
            spans.add(VtSpan(sb.toString(), fg, bg, a.bold, a.underline))
            i = j
        }
        return spans
    }
}
