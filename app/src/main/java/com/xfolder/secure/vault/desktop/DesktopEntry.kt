package com.xfolder.secure.vault.desktop

import java.util.Locale

/**
 * X-Vault Masaüstü — freedesktop.org ".desktop" ayrıştırıcısı.
 *
 * SAF KOTLIN (android.* yok): saf-JVM testleriyle doğrulanır
 * ([DesktopEntryParserTest]). PRoot misafir dosya sistemi GÜVENİLMEZ
 * girdidir: `apt install` ile inen her .desktop dosyası bu ayrıştırıcıdan
 * geçer, o yüzden tüm kurallar fail-closed'dur:
 *
 *  - Boyut/satır/değer tavanları (bellek şişirme yok).
 *  - `Exec` satırı ASLA kabuk (shell) ile yorumlanmaz; freedesktop
 *    alıntılama kurallarıyla argv dizisine bölünür ([tokenizeExec]).
 *  - Bilinmeyen alan-kodu (`%x`) → giriş reddedilir (sessiz geçiş yok).
 *  - Dosya-aktarım kodları (`%f %F %u %U`) v1'de DESTEKLENMEZ ve
 *    düşürülür (konuk, host dosya yolunu göremez).
 *
 * Kaynak: freedesktop.org "Desktop Entry Specification" § Exec anahtarı.
 */
object DesktopEntryParser {

    const val MAX_FILE_CHARS: Int = 256 * 1024
    const val MAX_LINES: Int = 4_000
    const val MAX_VALUE_CHARS: Int = 8 * 1024
    const val MAX_ARGV: Int = 128
    const val MAX_ARG_CHARS: Int = 4 * 1024

    private const val GROUP = "[Desktop Entry]"

    /**
     * Ayrıştırılmış, başlatılmaya hazır giriş. [execArgv] doğrudan
     * `ProcessBuilder`'a verilebilir (kabuk YOK).
     */
    data class ParsedEntry(
        val name: String,
        val execArgv: List<String>,
        val icon: String?,
        val tryExec: String?,
        val terminalApp: Boolean,
        val categories: List<String>,
        val comment: String?,
        val sourceName: String,
    )

    /** Alan-kodu (`%i %c %k`) genişletme bağlamı. */
    data class FieldCodeContext(
        val name: String,
        val icon: String?,
        val sourceName: String,
    )

    /**
     * @param text dosya içeriği (UTF-8).
     * @param sourceName teşhis amaçlı dosya adı (örn. `firefox.desktop`).
     * @param locales tercih sırasına göre yereller (`Name[tr]` önceliği).
     * @return başlatılabilir giriş, ya da atlanması/reddedilmesi
     *   gerekiyorsa null (`NoDisplay`, `Hidden`, bozuk `Exec`, …).
     */
    fun parse(
        text: String,
        sourceName: String,
        locales: List<String> = systemLocales(),
    ): ParsedEntry? {
        if (text.length > MAX_FILE_CHARS) return null
        // Yalnızca [Desktop Entry] grubu okunur; satır tavanı uygulanır.
        val values = HashMap<String, String>(32)
        var inGroup = false
        var lines = 0
        for (rawLine in text.lineSequence()) {
            if (++lines > MAX_LINES) return null
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith('#')) continue
            if (line.startsWith('[')) {
                inGroup = line == GROUP
                continue
            }
            if (!inGroup) continue
            val eq = line.indexOf('=')
            if (eq <= 0) continue // Anahtarsız satır: yoksay (katı değil).
            val key = line.substring(0, eq).trim()
            if (key.isEmpty() || key.length > 128) continue
            var value = line.substring(eq + 1)
            if (value.length > MAX_VALUE_CHARS) return null
            // Yerelleştirilmiş anahtarlar da ham hâliyle saklanır.
            // Yinelenen anahtar: son değer kazanır (GLib uyumu).
            values[key] = value
        }
        if (!values.containsKey("Type") && !values.containsKey("Name")) {
            return null // Grup yok/boş.
        }

        val type = values["Type"]?.trim() ?: "Application"
        if (type != "Application") return null // Link/Directory atlanır.
        if (isTrue(values["Hidden"]) || isTrue(values["NoDisplay"])) return null

        val name = localized(values, "Name", locales)?.ifBlank { null } ?: return null
        val execRaw = values["Exec"]?.ifBlank { null } ?: return null
        val icon = values["Icon"]?.ifBlank { null }?.let(::unescape)
        val comment = localized(values, "Comment", locales)?.ifBlank { null }

        val argv = tokenizeExec(execRaw, FieldCodeContext(name, icon, sourceName))
            ?: return null
        if (argv.isEmpty() || argv[0].isBlank()) return null

        val categories = values["Categories"]
            ?.split(';')
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            ?: emptyList()
        return ParsedEntry(
            name = name,
            execArgv = argv,
            icon = icon,
            tryExec = values["TryExec"]?.trim()?.ifBlank { null },
            terminalApp = isTrue(values["Terminal"]),
            categories = categories,
            comment = comment,
            sourceName = sourceName,
        )
    }

    /**
     * `Exec` değerini argv dizisine böler ve alan-kodlarını genişletir.
     *
     * Alıntılama (şartname § Exec):
     *  - Çift-tırnak dışı boşluklar ayırıcıdır; ters-bölü (`\`) sonraki
     *    karakteri harfiyen korur.
     *  - Tırnak içinde yalnızca `\"`, `` \` ``, `\$`, `\\` kaçıştır; diğer
     *    `\x` dizileri harfiyen (`\` + `x`) korunur.
     *  - Kapanmamış tırnak → null (red).
     *
     * Alan-kodları (yalnızca tek-başına argüman olarak tanınır):
     *  - `%%` → `%`; `%i` → `--icon <simge>`; `%c` → ad.
     *  - `%f %F %u %U` (dosya/URL aktarımı) → DÜŞÜRÜLÜR (v1'de yok).
     *  - `%k` (dosya konumu) → DÜŞÜRÜLÜR (host yolu konukta anlamsız).
     *  - Kullanımdışı `%d %D %n %N %v %m` → DÜŞÜRÜLÜR.
     *  - Bilinmeyen `%X` → null (fail-closed).
     */
    fun tokenizeExec(exec: String, ctx: FieldCodeContext): List<String>? {
        if (exec.length > MAX_VALUE_CHARS) return null
        // 1) Alıntılamaya saygılı bölme (kabuk YOK).
        val words = ArrayList<String>(16)
        val cur = StringBuilder(128)
        var inQuotes = false
        var hasWord = false
        var i = 0
        while (i < exec.length) {
            val c = exec[i]
            when {
                c == '"' -> {
                    inQuotes = !inQuotes
                    hasWord = true
                    i++
                }
                c == '\\' -> {
                    if (i + 1 >= exec.length) {
                        // Sondaki tek `\`: harfiyen koru.
                        cur.append('\\')
                        hasWord = true
                        i++
                    } else {
                        val n = exec[i + 1]
                        val escaped = inQuotes && n != '"' && n != '`' && n != '$' && n != '\\'
                        if (escaped) cur.append('\\') // Tırnak-içi bilinmeyen kaçış: harfiyen.
                        cur.append(n)
                        hasWord = true
                        i += 2
                    }
                }
                !inQuotes && (c == ' ' || c == '\t') -> {
                    if (hasWord) {
                        words.add(cur.toString())
                        cur.clear()
                        hasWord = false
                        if (words.size > MAX_ARGV) return null
                    }
                    i++
                }
                else -> {
                    cur.append(c)
                    hasWord = true
                    i++
                }
            }
        }
        if (inQuotes) return null // Kapanmamış tırnak.
        if (hasWord) words.add(cur.toString())
        if (words.isEmpty() || words.size > MAX_ARGV) return null

        // 2) Alan-kodu genişletme.
        val out = ArrayList<String>(words.size + 1)
        for (w in words) {
            if (w.length > MAX_ARG_CHARS) return null
            if (w.length == 2 && w[0] == '%') {
                when (w[1]) {
                    '%' -> out.add("%")
                    'c' -> out.add(ctx.name)
                    'i' -> if (ctx.icon != null) {
                        out.add("--icon")
                        out.add(ctx.icon)
                    }
                    // Dosya aktarımı v1'de kapalı; konum/kullanımdışı düşürülür.
                    'f', 'F', 'u', 'U', 'k', 'd', 'D', 'n', 'N', 'v', 'm' -> Unit
                    else -> return null // Bilinmeyen kod: REDDET.
                }
            } else {
                out.add(w)
            }
            if (out.size > MAX_ARGV + 1) return null
        }
        return out
    }

    // ─────────────────────────────────────────────
    //  Yardımcılar (şartname § yerelleştirme/kaçışlar)
    // ─────────────────────────────────────────────

    /** `Name[tr]` → `Name[en]` → `Name` önceliğiyle yerelleştirilmiş değer. */
    internal fun localized(
        values: Map<String, String>,
        key: String,
        locales: List<String>,
    ): String? {
        for (locale in locales) {
            values["$key[$locale]"]?.let { return unescape(it) }
            val lang = locale.substringBefore('_').substringBefore('-')
            if (lang != locale) values["$key[$lang]"]?.let { return unescape(it) }
        }
        return values[key]?.let(::unescape)
    }

    /** Dize-değeri kaçışları: `\s \n \t \r \\` (şartname). */
    internal fun unescape(value: String): String {
        if ('\\' !in value) return value
        val out = StringBuilder(value.length)
        var i = 0
        while (i < value.length) {
            val c = value[i]
            if (c == '\\' && i + 1 < value.length) {
                when (value[i + 1]) {
                    's' -> out.append(' ')
                    'n' -> out.append('\n')
                    't' -> out.append('\t')
                    'r' -> out.append('\r')
                    '\\' -> out.append('\\')
                    else -> {
                        out.append('\\')
                        out.append(value[i + 1])
                    }
                }
                i += 2
            } else {
                out.append(c)
                i++
            }
        }
        return out.toString()
    }

    private fun isTrue(value: String?): Boolean =
        value != null && value.trim().equals("true", ignoreCase = true)

    private fun systemLocales(): List<String> {
        val tag = try {
            Locale.getDefault().toLanguageTag()
        } catch (_: Exception) {
            "en"
        }
        return if (tag.startsWith("en", ignoreCase = true)) {
            listOf(tag, "en")
        } else {
            listOf(tag, tag.substringBefore('-'), "en")
        }
    }

    private fun String.lineSequence(): Sequence<String> =
        split('\n').asSequence().map { it.trimEnd('\r') }
}
