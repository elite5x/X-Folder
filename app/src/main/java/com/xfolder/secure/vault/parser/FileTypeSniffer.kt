package com.xfolder.secure.vault.parser

import java.io.ByteArrayInputStream
import java.util.zip.ZipInputStream

/**
 * X-Vault L3.1 — Dosya-TÜRÜ SNITIF (saf mantık, Android'siz test edilebilir).
 *
 * Yalnızca İLK baytlardan magic/tür/boyut; ZIP için ayrıca 1 MiB açılmış-veri
 * sınırı içinde dosya adı örneği okur. Arşiv diske çıkarılmaz veya çalıştırılmaz;
 * amaç izole süreçte düşük-riskli önizleme metaverisi üretmektir (ADR §L3 — bkz.
 * docs/MODULE_ISOLATION_STRATEGY.md).
 *
 * Girdi = "snapshot": çağıranın verdiği SINIRLI ilk-parça
 * (bkz. [ParserPolicy.MAX_SNAPSHOT_BYTES]). Snapshot header'ları
 * içeriyorsa boyutlar okunur; aksi hâlde dims=null (fail-open DEĞİL —
 * tür yine doğru, boyut "bilinmiyor"dur).
 */
object FileTypeSniffer {

    private const val MAX_ARCHIVE_ENTRIES = 64
    private const val MAX_ARCHIVE_EXPANDED_BYTES = 1 * 1024 * 1024
    private const val MAX_ARCHIVE_SAMPLE_CHARS = 1_800

    enum class Kind { PNG, JPEG, GIF, BMP, WEBP, PDF, ZIP, TEXT, UNKNOWN }

    /** Sniff sonucu (dims/text yalnızca okunabildiyse doludur). */
    data class SniffResult(
        val kind: Kind,
        val mime: String,
        val width: Int? = null,
        val height: Int? = null,
        val textSample: String? = null,
    )

    private val PNG_SIG = byteArrayOf(
        0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
    )

    /** [bytes]_snapshot'ından tür/boyut çıkarır (asla fırlatmaz). */
    fun sniff(bytes: ByteArray): SniffResult = try {
        when {
            startsWith(bytes, PNG_SIG) -> png(bytes)
            startsWith(bytes, byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte())) -> {
                val d = jpegDims(bytes)
                SniffResult(Kind.JPEG, "image/jpeg", d?.get(0), d?.get(1))
            }
            startsWith(bytes, "GIF8".toByteArray(Charsets.US_ASCII)) -> gif(bytes)
            startsWith(bytes, "BM".toByteArray(Charsets.US_ASCII)) -> bmp(bytes)
            bytes.size >= 12 && startsWith(bytes, "RIFF".toByteArray(Charsets.US_ASCII)) &&
                startsWithAt(bytes, 8, "WEBP".toByteArray(Charsets.US_ASCII)) -> webp(bytes)
            startsWith(bytes, "%PDF".toByteArray(Charsets.US_ASCII)) ->
                SniffResult(Kind.PDF, "application/pdf")
            startsWith(bytes, byteArrayOf(0x50, 0x4B, 0x03, 0x04)) -> zip(bytes)
            isProbablyText(bytes) -> text(bytes)
            else -> SniffResult(Kind.UNKNOWN, "application/octet-stream")
        }
    } catch (_: Exception) {
        SniffResult(Kind.UNKNOWN, "application/octet-stream")
    }

    // ── Tür kurucular ────────────────────────────────────────────────

    /** ZIP/APK için yalnızca yerel başlıklardan ad listesi üretir; çıkarmaz/çalıştırmaz. */
    private fun zip(bytes: ByteArray): SniffResult =
        SniffResult(
            kind = Kind.ZIP,
            mime = "application/zip",
            textSample = zipEntrySample(bytes),
        )

    /** Sıkıştırılmış girdileri toplam 1 MiB ile sınırlı biçimde tüketir. */
    private fun zipEntrySample(bytes: ByteArray): String {
        val names = StringBuilder()
        var count = 0
        var expanded = 0
        var limited = false
        try {
            ZipInputStream(ByteArrayInputStream(bytes)).use { zip ->
                val buffer = ByteArray(8 * 1024)
                while (count < MAX_ARCHIVE_ENTRIES && names.length < MAX_ARCHIVE_SAMPLE_CHARS) {
                    val entry = zip.nextEntry ?: break
                    count++
                    val safeName = entry.name.map { ch ->
                        if (ch.code < 0x20 || ch.code == 0x7F) ' ' else ch
                    }.joinToString("").take(160)
                    val line = buildString {
                        append(safeName)
                        if (entry.isDirectory && !safeName.endsWith('/')) append('/')
                        if (entry.size >= 0) append("  (${entry.size} B)")
                        append('\n')
                    }
                    if (names.length + line.length > MAX_ARCHIVE_SAMPLE_CHARS) {
                        limited = true
                        break
                    }
                    names.append(line)

                    while (true) {
                        val remaining = MAX_ARCHIVE_EXPANDED_BYTES - expanded
                        if (remaining <= 0) {
                            limited = true
                            break
                        }
                        val n = zip.read(buffer, 0, minOf(buffer.size, remaining))
                        if (n < 0) break
                        if (n == 0) continue
                        expanded += n
                    }
                    if (expanded >= MAX_ARCHIVE_EXPANDED_BYTES) {
                        limited = true
                        break
                    }
                }
                if (count >= MAX_ARCHIVE_ENTRIES || names.length >= MAX_ARCHIVE_SAMPLE_CHARS) {
                    limited = true
                }
            }
        } catch (_: Exception) {
            // Bozuk/kısmi ZIP'te bulunan başlıklar gösterilir; ayrıştırıcı çökmez.
            limited = true
        }

        return buildString {
            if (count == 0) {
                append("ZIP arşivi; örneklenen bölümde okunabilir dosya adı yok.")
            } else {
                append("Arşiv adları (çıkarılmadan):\n")
                append(names)
            }
            if (limited) append("\n… güvenli örnekleme sınırına ulaşıldı.")
        }.take(MAX_ARCHIVE_SAMPLE_CHARS)
    }

    private fun png(b: ByteArray): SniffResult {
        // IHDR: 8 sig + 4 len + "IHDR" → genişlik 16..20 BE, yükseklik 20..24 BE.
        if (b.size >= 24 && startsWithAt(b, 12, "IHDR".toByteArray(Charsets.US_ASCII))) {
            val w = be32(b, 16)
            val h = be32(b, 20)
            if (w in 1..1_000_000 && h in 1..1_000_000) {
                return SniffResult(Kind.PNG, "image/png", w, h)
            }
        }
        return SniffResult(Kind.PNG, "image/png")
    }

    private fun gif(b: ByteArray): SniffResult {
        if (b.size >= 10) {
            val w = le16(b, 6)
            val h = le16(b, 8)
            if (w in 1..1_000_000 && h in 1..1_000_000) {
                return SniffResult(Kind.GIF, "image/gif", w, h)
            }
        }
        return SniffResult(Kind.GIF, "image/gif")
    }

    private fun bmp(b: ByteArray): SniffResult {
        if (b.size >= 26) {
            val w = le32s(b, 18)
            val hRaw = le32s(b, 22)
            if (w in 1..1_000_000 && kotlin.math.abs(hRaw) in 1..1_000_000) {
                return SniffResult(Kind.BMP, "image/bmp", w, kotlin.math.abs(hRaw))
            }
        }
        return SniffResult(Kind.BMP, "image/bmp")
    }

    private fun webp(b: ByteArray): SniffResult {
        // VP8X küpü: 12 (RIFF hdr) + 4 fourcc + 4 size + 4 flags →
        // canvas-1: 24..27 (w, 24-bit LE), 27..30 (h, 24-bit LE).
        if (b.size >= 30 && startsWithAt(b, 12, "VP8X".toByteArray(Charsets.US_ASCII))) {
            val w = u24le(b, 24) + 1
            val h = u24le(b, 27) + 1
            if (w in 1..1_000_000 && h in 1..1_000_000) {
                return SniffResult(Kind.WEBP, "image/webp", w, h)
            }
        }
        return SniffResult(Kind.WEBP, "image/webp")
    }

    /** JPEG SOF taraması → arrayOfNulls<Int>(2) = [w, h] ya da null. */
    private fun jpegDims(b: ByteArray): Array<Int?>? {
        var i = 2
        while (i + 4 <= b.size) {
            if (b[i] != 0xFF.toByte()) return null
            var marker = b[i + 1].toInt() and 0xFF
            if (marker == 0xFF) {
                i += 1 // dolgu baytları
                continue
            }
            if (marker == 0x01 || marker in 0xD0..0xD7) {
                i += 2 // uzunluksız marker'lar
                continue
            }
            if (marker == 0xD9 || marker == 0xDA) return null // EOI/SOS → SOF yok
            val len = ((b[i + 2].toInt() and 0xFF) shl 8) or (b[i + 3].toInt() and 0xFF)
            if (len < 2) return null
            val isSof = marker in 0xC0..0xC3 || marker in 0xC5..0xC7 ||
                marker in 0xC9..0xCB || marker in 0xCD..0xCF
            if (isSof) {
                if (i + 9 > b.size) return null
                val h = ((b[i + 5].toInt() and 0xFF) shl 8) or (b[i + 6].toInt() and 0xFF)
                val w = ((b[i + 7].toInt() and 0xFF) shl 8) or (b[i + 8].toInt() and 0xFF)
                return if (w in 1..1_000_000 && h in 1..1_000_000) {
                    arrayOf(w, h)
                } else {
                    null
                }
            }
            i += 2 + len
        }
        return null
    }

    private fun text(b: ByteArray): SniffResult {
        val limit = minOf(b.size, 4096)
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
            .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
        val sample = decoder.decode(java.nio.ByteBuffer.wrap(b, 0, limit)).toString()
        return SniffResult(
            Kind.TEXT,
            "text/plain; charset=utf-8",
            textSample = sample.take(2000),
        )
    }

    /** Katı UTF-8 + NUL içermeme → "metin" kararı (taklit edilebilir; risk düşük). */
    private fun isProbablyText(b: ByteArray): Boolean {
        if (b.isEmpty()) return false
        val limit = minOf(b.size, 4096)
        for (i in 0 until limit) {
            if (b[i] == 0.toByte()) return false
        }
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
            .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
        return try {
            decoder.decode(java.nio.ByteBuffer.wrap(b, 0, limit))
            true
        } catch (_: java.nio.charset.CharacterCodingException) {
            false
        }
    }

    // ── Bayt yardımcıları ────────────────────────────────────────────

    private fun startsWith(b: ByteArray, prefix: ByteArray): Boolean =
        startsWithAt(b, 0, prefix)

    private fun startsWithAt(b: ByteArray, off: Int, prefix: ByteArray): Boolean {
        if (off < 0 || off + prefix.size > b.size) return false
        for (i in prefix.indices) {
            if (b[off + i] != prefix[i]) return false
        }
        return true
    }

    private fun le16(b: ByteArray, o: Int): Int =
        (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8)

    private fun be32(b: ByteArray, o: Int): Int =
        ((b[o].toInt() and 0xFF) shl 24) or ((b[o + 1].toInt() and 0xFF) shl 16) or
            ((b[o + 2].toInt() and 0xFF) shl 8) or (b[o + 3].toInt() and 0xFF)

    private fun le32s(b: ByteArray, o: Int): Int =
        (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8) or
            ((b[o + 2].toInt() and 0xFF) shl 16) or ((b[o + 3].toInt() and 0xFF) shl 24)

    private fun u24le(b: ByteArray, o: Int): Int =
        (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8) or
            ((b[o + 2].toInt() and 0xFF) shl 16)
}
