package com.xfolder.secure.vault.terminal

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * X-Vault Terminal — VT100/XTerm ayrıştırıcı testleri (saf JVM).
 *
 * Renk/imleç/silme/kaydırma/alt-ekran/çizgi-çizim/OSC/UTF-8
 * davranışları kilitlenir.
 */
class VtScreenTest {

    private class Rec : VtCallbacks {
        var title: String? = null
        var bells = 0
        val responses = mutableListOf<String>()
        override fun onTitle(title: String) {
            this.title = title
        }

        override fun onBell() {
            bells++
        }

        override fun onRespond(bytes: ByteArray) {
            responses.add(bytes.toString(Charsets.UTF_8))
        }
    }

    private fun screen(cols: Int = 20, rows: Int = 6, rec: Rec = Rec()): VtScreen =
        VtScreen(cols, rows, callbacks = rec)

    private fun VtScreen.feedStr(s: String) =
        feed(s.toByteArray(Charsets.UTF_8))

    private fun lines(s: VtScreen): List<String> =
        s.snapshot(0).rows.map { spans -> spans.joinToString("") { it.text } }

    // ── Temel yazı + UTF-8 ──

    @Test
    fun `yazi ve satir ilerleme`() {
        val s = screen()
        s.feedStr("merhaba\r\ndünya")
        val l = lines(s)
        assertEquals("merhaba", l[0])
        assertEquals("dünya", l[1])
    }

    @Test
    fun `bolunmus UTF-8 baytlari birlesir`() {
        val s = screen()
        val bytes = "ağb".toByteArray(Charsets.UTF_8)
        // "ğ" iki baytlıdır: ilk baytı ayrı besle.
        s.feed(bytes, 0, 2)
        s.feed(bytes, 2, bytes.size - 2)
        assertEquals("ağb", lines(s)[0])
    }

    @Test
    fun `bozuk UTF-8 ikame uretir`() {
        val s = screen()
        s.feed(byteArrayOf(0x61, 0xE2.toByte(), 0x28.toByte(), 0x62))
        assertEquals("a�(b", lines(s)[0])
    }

    @Test
    fun `geri-al ve sekme`() {
        val s = screen()
        s.feedStr("ab\bX")
        assertEquals("aX", lines(s)[0])
        val t = screen()
        t.feedStr("\tX")
        assertEquals(8, t.snapshot(0).run { rows[0].joinToString("") { it.text }.indexOf('X') })
    }

    @Test
    fun `satir-sonu sarma`() {
        val s = screen(cols = 5, rows = 3)
        s.feedStr("abcdef")
        val l = lines(s)
        assertEquals("abcde", l[0])
        assertEquals("f", l[1])
        val f = s.snapshot(0)
        assertEquals(1, f.cursorX)
        assertEquals(1, f.cursorY)
    }

    // ── SGR renkleri ──

    @Test
    fun `SGR onalan ve sifirlama`() {
        val s = screen()
        s.feedStr("\u001B[31mR\u001B[0mN")
        val spans = s.snapshot(0).rows[0]
        assertEquals(2, spans.size)
        assertEquals("R", spans[0].text)
        assertEquals(VtTheme.indexedToArgb(1), spans[0].fgArgb)
        assertEquals("N", spans[1].text)
        assertEquals(VtTheme.DEFAULT_FG, spans[1].fgArgb)
    }

    @Test
    fun `256 ve truecolor`() {
        val s = screen()
        s.feedStr("\u001B[38;5;200mA")
        assertEquals(VtTheme.indexedToArgb(200), s.snapshot(0).rows[0][0].fgArgb)
        val t = screen()
        t.feedStr("\u001B[38;2;1;2;3mB")
        assertEquals(0xFF010203L, t.snapshot(0).rows[0][0].fgArgb)
    }

    @Test
    fun `kalin standart-rengi parlaklatir`() {
        val s = screen()
        s.feedStr("\u001B[1;31mR")
        assertEquals(VtTheme.indexedToArgb(9), s.snapshot(0).rows[0][0].fgArgb)
    }

    @Test
    fun `ters-video renkleri takaslar`() {
        val s = screen()
        s.feedStr("\u001B[31;7mR")
        val span = s.snapshot(0).rows[0][0]
        assertEquals(VtTheme.DEFAULT_BG, span.fgArgb)
        assertEquals(VtTheme.indexedToArgb(1), span.bgArgb)
    }

    // ── İmleç + silme ──

    @Test
    fun `CUP konumlandirir`() {
        val s = screen()
        s.feedStr("abc\u001B[1;1HX")
        assertEquals("Xbc", lines(s)[0])
        s.feedStr("\u001B[2;5HQ")
        assertEquals('Q', lines(s)[1][4])
    }

    @Test
    fun `ED tum ekrani temizler`() {
        val s = screen()
        s.feedStr("hello\r\nworld\u001B[2J")
        assertTrue(lines(s).all { it.isEmpty() })
    }

    @Test
    fun `EL satir-sonunu siler`() {
        val s = screen()
        s.feedStr("abcdef\r\u001B[3G\u001B[K")
        assertEquals("ab", lines(s)[0])
    }

    @Test
    fun `ECH ICH DCH`() {
        val s = screen()
        s.feedStr("abcdef\r\u001B[3G\u001B[2X")
        assertEquals("ab  ef", lines(s)[0])
        val t = screen()
        t.feedStr("ab\r\u001B[2G\u001B[1@")
        assertEquals("a b", lines(t)[0])
        val u = screen()
        u.feedStr("abcd\r\u001B[2G\u001B[1P")
        assertEquals("acd", lines(u)[0])
    }

    @Test
    fun `imlec kaydet-yukle`() {
        val s = screen()
        s.feedStr("A\u001B7\u001B[3;3H")
        val mid = s.snapshot(0)
        assertEquals(2, mid.cursorX)
        assertEquals(2, mid.cursorY)
        s.feedStr("\u001B8")
        val end = s.snapshot(0)
        assertEquals(1, end.cursorX)
        assertEquals(0, end.cursorY)
    }

    // ── Kaydırma ──

    @Test
    fun `alt-satir kaydirir ve geri-sarar`() {
        val s = screen(cols = 10, rows = 3)
        s.feedStr("1\r\n2\r\n3\r\n4\r\n5")
        val l = lines(s)
        assertEquals("3", l[0])
        assertEquals("4", l[1])
        assertEquals("5", l[2])
        assertEquals(2, s.snapshot(0).scrollbackLines)
    }

    @Test
    fun `DECSTBM bolge-disi satirlari korur`() {
        val s = screen(cols = 10, rows = 5)
        for (i in 0..4) s.feedStr("\u001B[${i + 1};1H$i")
        s.feedStr("\u001B[2;4r") // 2..4. satırlar (1-tabanlı).
        s.feedStr("\u001B[4;1H\n") // Bölge-altında satır-ilerleme.
        val l = lines(s)
        assertEquals("0", l[0])
        assertEquals("2", l[1])
        assertEquals("3", l[2])
        assertEquals("", l[3])
        assertEquals("4", l[4])
    }

    @Test
    fun `ters-dizin bolgeyi asagi kaydirir`() {
        val s = screen()
        s.feedStr("A\r\u001BM")
        val l = lines(s)
        assertEquals("", l[0])
        assertEquals("A", l[1])
    }

    // ── Alt-ekran ──

    @Test
    fun `1049 alt-ekrani acar ve geri yukler`() {
        val s = screen()
        s.feedStr("ANA")
        s.feedStr("\u001B[?1049h")
        assertTrue(s.isAltScreen)
        s.feedStr("ALT")
        assertEquals("ALT", lines(s)[0])
        s.feedStr("\u001B[?1049l")
        assertFalse(s.isAltScreen)
        assertEquals("ANA", lines(s)[0])
    }

    // ── Karakter-seti / OSC / sorgular ──

    @Test
    fun `cizgi-cizim eslemesi`() {
        val s = screen()
        s.feedStr("\u001B(0lqk\u001B(B")
        assertEquals("┌─┐", lines(s)[0])
    }

    @Test
    fun `OSC baslik ve zil`() {
        val rec = Rec()
        val s = screen(rec = rec)
        s.feedStr("\u001B]0;BAŞLIK\u0007")
        assertEquals("BAŞLIK", rec.title)
        s.feedStr("\u0007")
        assertEquals(1, rec.bells)
    }

    @Test
    fun `DSR ve DA yanitlari`() {
        val rec = Rec()
        val s = screen(rec = rec)
        s.feedStr("\u001B[6n")
        assertEquals(listOf("\u001B[1;1R"), rec.responses)
        s.feedStr("\u001B[c")
        assertEquals("\u001B[?62c", rec.responses.last())
    }

    @Test
    fun `DECALN ve kipler`() {
        val s = screen(cols = 3, rows = 3)
        s.feedStr("\u001B#8")
        assertEquals(listOf("EEE", "EEE", "EEE"), lines(s))
        val t = screen()
        t.feedStr("\u001B[?2004h")
        assertTrue(t.bracketedPaste)
        t.feedStr("\u001B[?2004l")
        assertFalse(t.bracketedPaste)
        t.feedStr("\u001B[?25l")
        assertFalse(t.snapshot(0).cursorVisible)
        t.feedStr("\u001B[?25h")
        assertTrue(t.snapshot(0).cursorVisible)
    }

    @Test
    fun `ekleme kipi kaydirarak yazar`() {
        val s = screen()
        s.feedStr("ab\u001B[4h\rX")
        assertEquals("Xab", lines(s)[0])
    }

    @Test
    fun `resize cakismayi korur`() {
        val s = screen(cols = 10, rows = 5)
        s.feedStr("XY")
        s.resize(4, 2)
        assertEquals("XY", lines(s)[0])
        assertEquals(4, s.snapshot(0).cols)
    }

    @Test
    fun `resize imlec satirini gorunur tutar`() {
        // IME açılışı senaryosu: 5 satır → 2 satır. İstem en alttaydı
        // (imleç satır 4); küçülmede kaybolmamalı, imleç de görünür
        // bölgede kalmalı. Aksi halde "root@localhost gözükmüyor".
        val s = screen(cols = 20, rows = 5)
        s.feedStr("L1\r\nL2\r\nL3\r\nL4\r\nroot@localhost")
        assertEquals(4, s.snapshot(0).cursorY)
        s.resize(20, 2)
        val after = s.snapshot(0)
        assertEquals(2, after.rowsCount)
        assertEquals(1, after.cursorY)
        assertEquals("root@localhost", lines(s)[1])
    }

    @Test
    fun `resize ustteki ciktiyi korur imlec yeterince yukardaysa`() {
        // İmleç satır 1'deyken 5 → 3 satıra küçültme hiç kaydırmamalı:
        // üstteki çıktı gereksizce atılmamalı.
        val s = screen(cols = 20, rows = 5)
        s.feedStr("L1\r\nL2")
        assertEquals(1, s.snapshot(0).cursorY)
        s.resize(20, 3)
        assertEquals("L1", lines(s)[0])
        assertEquals("L2", lines(s)[1])
    }
}
