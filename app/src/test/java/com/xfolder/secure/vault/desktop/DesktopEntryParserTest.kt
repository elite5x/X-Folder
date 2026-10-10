package com.xfolder.secure.vault.desktop

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * X-Vault Masaüstü — `.desktop` ayrıştırıcı testleri (saf JVM).
 *
 * Güvenlik-kritik davranışlar kilitlenir: kabuksuz argv bölme,
 * alan-kodu genişletme/reddetme, tavanlar, grup/yerellik kuralları.
 */
class DesktopEntryParserTest {

    private val locales = listOf("tr", "en")
    private val ctx = DesktopEntryParser.FieldCodeContext(
        name = "Ad",
        icon = "simge",
        sourceName = "x.desktop",
    )

    @Test
    fun `temel giris ayristirilir ve tr adi tercih edilir`() {
        val text = """
            [Desktop Entry]
            Type=Application
            Name=Firefox
            Name[tr]=Ateş Tilkisi
            Comment=Web tarayıcı
            Exec=firefox %u
            Icon=firefox
            Categories=Network;WebBrowser;
            Terminal=false
        """.trimIndent()
        val e = DesktopEntryParser.parse(text, "firefox.desktop", locales)!!
        assertEquals("Ateş Tilkisi", e.name)
        assertEquals(listOf("firefox"), e.execArgv) // %u düşürülür.
        assertEquals("firefox", e.icon)
        assertEquals("Web tarayıcı", e.comment)
        assertEquals(listOf("Network", "WebBrowser"), e.categories)
        assertFalse(e.terminalApp)
        assertEquals("firefox.desktop", e.sourceName)
    }

    @Test
    fun `yerellik yedegi calisir`() {
        val text = """
            [Desktop Entry]
            Name=Uyg
            Name[de]=Anwendung
            Exec=uyg
        """.trimIndent()
        val e = DesktopEntryParser.parse(text, "u.desktop", locales)!!
        assertEquals("Uyg", e.name) // tr/en yok → çıplak Name.
    }

    @Test
    fun `gizli ve uygunsuz girisler atlanir`() {
        assertNull(parse("NoDisplay=true"))
        assertNull(parse("Hidden=true"))
        assertNull(parse("Type=Link"))
        assertNull(parse("Type=Directory"))
        // Exec'siz giriş (iskelet yardımcısı Exec ekler — doğrudan kur).
        assertNull(
            DesktopEntryParser.parse(
                "[Desktop Entry]\nType=Application\nName=X\n",
                "m.desktop",
                locales,
            ),
        )
        assertNull(DesktopEntryParser.parse("", "b.desktop", locales))
        assertNull(DesktopEntryParser.parse("[Desktop Action X]\nName=Y\n", "a.desktop", locales))
    }

    @Test
    fun `yalnizca Desktop Entry grubu okunur`() {
        val text = """
            Comment=yok
            [Desktop Entry]
            Name=Uyg
            Exec=uyg
            [Desktop Action Yeni]
            Name=Kötü
            Exec=kotu
        """.trimIndent()
        val e = DesktopEntryParser.parse(text, "u.desktop", locales)!!
        assertEquals("Uyg", e.name)
        assertEquals(listOf("uyg"), e.execArgv)
    }

    @Test
    fun `yinelenen anahtarda son deger kazanir`() {
        val e = parse("Name=İkinci")!!
        assertEquals("İkinci", e.name)
    }

    @Test
    fun `tirnakli ve kacisli Exec argv dizilir`() {
        assertEquals(
            listOf("myapp", "a b", "c d"),
            DesktopEntryParser.tokenizeExec("myapp \"a b\" c\\ d", ctx),
        )
        assertEquals(
            listOf("sh", "-c", "echo \"hi\""),
            DesktopEntryParser.tokenizeExec("sh -c \"echo \\\"hi\\\"\"", ctx),
        )
        // Tırnak-içi `\$` → `$`; tırnak-dışı `\x` → `x` (ters-bölü yutulur).
        assertEquals(
            listOf("p", "\$HOME", "ab"),
            DesktopEntryParser.tokenizeExec("p \"\$HOME\" a\\b", ctxNoIcon()),
        )
    }

    @Test
    fun `alan kodlari genisletilir veya dusurulur`() {
        // %c ad, %i simge-çifti, %% yüzde.
        assertEquals(
            listOf("uyg", "Ad", "--icon", "simge", "%"),
            DesktopEntryParser.tokenizeExec("uyg %c %i %%", ctx),
        )
        // Simge yoksa %i düşer.
        assertEquals(
            listOf("uyg"),
            DesktopEntryParser.tokenizeExec("uyg %i", ctxNoIcon()),
        )
        // Dosya/konum/kullanımdışı kodlar düşer.
        for (code in listOf("%f", "%F", "%u", "%U", "%k", "%d", "%D", "%n", "%N", "%v", "%m")) {
            assertEquals(
                listOf("uyg"),
                DesktopEntryParser.tokenizeExec("uyg $code", ctx),
            )
        }
    }

    @Test
    fun `bilinmeyen kod ve kapanmamis tirnak reddedilir`() {
        assertNull(DesktopEntryParser.tokenizeExec("uyg %x", ctx))
        assertNull(DesktopEntryParser.tokenizeExec("uyg \"acik", ctx))
        assertNull(DesktopEntryParser.tokenizeExec("", ctx))
        assertNull(DesktopEntryParser.tokenizeExec("   ", ctx))
    }

    @Test
    fun `dize kacislari cozulur`() {
        val e = parse("Name=Foo\\sBar\nComment=A\\nB")!!
        assertEquals("Foo Bar", e.name)
        assertEquals("A\nB", e.comment)
    }

    @Test
    fun `tavanlar uygulanir`() {
        // Aşırı büyük dosya.
        assertNull(
            DesktopEntryParser.parse("x".repeat(DesktopEntryParser.MAX_FILE_CHARS + 1), "b.desktop", locales),
        )
        // Aşırı uzun değer.
        assertNull(parse("Exec=" + "a".repeat(DesktopEntryParser.MAX_VALUE_CHARS + 1)))
        // Aşırı çok satır.
        val many = "[Desktop Entry]\nName=x\nExec=x\n" + "# y\n".repeat(DesktopEntryParser.MAX_LINES)
        assertNull(DesktopEntryParser.parse(many, "m.desktop", locales))
        // Aşırı çok argüman.
        val argv = (1..(DesktopEntryParser.MAX_ARGV + 5)).joinToString(" ") { "a" }
        assertNull(DesktopEntryParser.tokenizeExec(argv, ctx))
    }

    @Test
    fun `TryExec ve Terminal alanlari tasinir`() {
        val e = parse("TryExec=/usr/bin/uyg\nTerminal=true")!!
        assertEquals("/usr/bin/uyg", e.tryExec)
        assertTrue(e.terminalApp)
    }

    // ─────────────────────────────────────────────

    /** `[Desktop Entry] + Name + Exec` iskeletine ek satırlarla ayrıştırır. */
    private fun parse(extra: String): DesktopEntryParser.ParsedEntry? {
        val text = "[Desktop Entry]\nType=Application\nName=Uyg\nExec=uyg\n$extra\n"
        return DesktopEntryParser.parse(text, "u.desktop", locales)
    }

    private fun ctxNoIcon() = DesktopEntryParser.FieldCodeContext(
        name = "Ad",
        icon = null,
        sourceName = "x.desktop",
    )
}
