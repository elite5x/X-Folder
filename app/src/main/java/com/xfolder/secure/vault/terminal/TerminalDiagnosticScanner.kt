package com.xfolder.secure.vault.terminal

import java.util.ArrayDeque
import java.util.Locale

/**
 * PTY çıktısından yalnızca bariz runtime/PRoot hatalarını ayıklar.
 * Kullanıcının yazdığı komutlar veya olağan kabuk çıktısı günlüğe alınmaz.
 */
internal class TerminalDiagnosticScanner(
    private val onDiagnostic: (String) -> Unit,
    private val captureProotSyscallTail: Boolean = false,
    private val maxDiagnostics: Int = MAX_DIAGNOSTICS,
    private val maxLineChars: Int = MAX_LINE_CHARS,
) {
    private data class SyscallTraceEntry(
        val vpid: String?,
        val entryRegisters: String = "",
        var translatedRegisters: String? = null,
    )

    private val currentLine = StringBuilder()
    private val recentSyscallEntries = ArrayDeque<SyscallTraceEntry>()
    private var escapeState = ESCAPE_NONE
    private var diagnosticCount = 0
    private var lastDiagnostic = ""
    private var lastDiagnosticAtMs = 0L

    fun feed(bytes: ByteArray, offset: Int, length: Int) {
        if (offset < 0 || length <= 0 || offset + length > bytes.size) return
        val text = String(bytes, offset, length, Charsets.UTF_8)
        text.forEach(::accept)
    }

    /** PTY EOF-এ kalan, satır-sonu gelmemiş tanı satırını da kontrol eder. */
    fun flush() {
        finishLine()
    }

    private fun accept(char: Char) {
        when (escapeState) {
            ESCAPE_START -> {
                escapeState = when (char) {
                    '[' -> ESCAPE_CSI
                    ']' -> ESCAPE_OSC
                    else -> ESCAPE_NONE
                }
                return
            }
            ESCAPE_CSI -> {
                if (char.code in CSI_FINAL_MIN..CSI_FINAL_MAX) escapeState = ESCAPE_NONE
                return
            }
            ESCAPE_OSC -> {
                if (char == '\u0007') escapeState = ESCAPE_NONE
                else if (char == '\u001B') escapeState = ESCAPE_OSC_ESC
                return
            }
            ESCAPE_OSC_ESC -> {
                escapeState = if (char == '\\') ESCAPE_NONE else ESCAPE_OSC
                return
            }
        }

        when (char) {
            '\u001B' -> escapeState = ESCAPE_START
            '\n', '\r' -> finishLine()
            '\b' -> if (currentLine.isNotEmpty()) currentLine.deleteCharAt(currentLine.lastIndex)
            else -> if (char.code >= PRINTABLE_MIN && char.code != DELETE_CHAR && currentLine.length < maxLineChars) {
                currentLine.append(char)
            }
        }
    }

    private fun finishLine() {
        val line = currentLine.toString().trim()
        currentLine.setLength(0)
        if (line.isEmpty()) return

        if (captureProotSyscallTail && captureProotSyscallRegisters(line)) return

        if (captureProotSyscallTail && isFailureBoundary(line)) {
            emitRecentSyscallTail()
        }
        if (diagnosticCount >= maxDiagnostics || !isRuntimeDiagnostic(line)) return
        emitDiagnostic(line)
    }

    /** Syscall detayları bellekte tutulur; yalnız hata/ölüm sınırında son pencere çıkarılır. */
    private fun emitRecentSyscallTail() {
        while (recentSyscallEntries.isNotEmpty() && diagnosticCount < maxDiagnostics) {
            val trace = recentSyscallEntries.removeFirst()
            if (trace.entryRegisters.isNotEmpty()) {
                emitDiagnostic(
                    "proot info: syscall trace before failure (entry): " +
                        trace.entryRegisters.removePrefix("proot info: "),
                )
            }
            trace.translatedRegisters?.let { translated ->
                emitDiagnostic(
                    "proot info: syscall trace before failure (after PRoot translation): " +
                        translated.removePrefix("proot info: "),
                )
            }
        }
        recentSyscallEntries.clear()
    }

    /** PRoot -v 3 entry ve -v 5 çeviri-sonrası syscall register satırlarını eşler. */
    private fun captureProotSyscallRegisters(line: String): Boolean {
        if (isProotSyscallEntry(line)) {
            if (recentSyscallEntries.size >= MAX_SYSCALL_TAIL_LINES) {
                recentSyscallEntries.removeFirst()
            }
            recentSyscallEntries.addLast(
                SyscallTraceEntry(
                    vpid = prootVpid(line),
                    entryRegisters = line.take(maxLineChars),
                ),
            )
            return true
        }
        if (!isProotSyscallTranslation(line)) return false

        val vpid = prootVpid(line)
        val pending = recentSyscallEntries.lastOrNull {
            it.translatedRegisters == null && (vpid == null || it.vpid == vpid)
        }
        if (pending != null) {
            pending.translatedRegisters = line.take(maxLineChars)
        } else {
            if (recentSyscallEntries.size >= MAX_SYSCALL_TAIL_LINES) {
                recentSyscallEntries.removeFirst()
            }
            recentSyscallEntries.addLast(
                SyscallTraceEntry(
                    vpid = vpid,
                    translatedRegisters = line.take(maxLineChars),
                ),
            )
        }
        return true
    }

    private fun prootVpid(line: String): String? =
        line.substringAfter("proot info: vpid ", "")
            .substringBefore(':')
            .takeIf { it.isNotEmpty() }


    private fun emitDiagnostic(line: String) {
        if (diagnosticCount >= maxDiagnostics) return
        val now = System.currentTimeMillis()
        if (line == lastDiagnostic && now - lastDiagnosticAtMs < DUPLICATE_WINDOW_MS) return
        lastDiagnostic = line
        lastDiagnosticAtMs = now
        diagnosticCount++
        runCatching { onDiagnostic(line.take(maxLineChars)) }
    }

    private fun isProotSyscallEntry(line: String): Boolean {
        val lower = line.lowercase(Locale.ROOT)
        return lower.startsWith("proot info: vpid ") && lower.contains(": sysenter start: ")
    }

    private fun isProotSyscallTranslation(line: String): Boolean {
        val lower = line.lowercase(Locale.ROOT)
        return lower.startsWith("proot info: vpid ") && lower.contains(": sysenter end: ")
    }

    private fun isFailureBoundary(line: String): Boolean {
        val lower = line.lowercase(Locale.ROOT)
        if (lower.contains("signal 11 received") ||
            lower.contains("segmentation fault") ||
            lower.contains("fatal signal") ||
            lower.contains("proot error:") ||
            lower.contains("xvault: güvenlik filtresi kurulamadı") ||
            (lower.startsWith("proot info: vpid ") && lower.contains(": terminated with signal "))
        ) {
            return true
        }
        val exitStatus = lower.substringAfter(": exited with status ", "")
            .substringBefore(' ')
            .toIntOrNull()
        return lower.startsWith("proot info: vpid ") && exitStatus != null && exitStatus != 0
    }

    private fun isRuntimeDiagnostic(line: String): Boolean {
        val lower = line.lowercase(Locale.ROOT)
        val safeProotTrace = lower.startsWith("proot info: verbose level = ") ||
            lower.contains("proot info: ptrace acceleration") ||
            (lower.startsWith("proot info: vpid ") &&
                (lower.contains(": exited with status ") || lower.contains(": terminated with signal ")))
        return safeProotTrace ||
            lower.contains("proot warning:") ||
            lower.contains("proot error:") ||
            lower.contains("signal 11 received") ||
            lower.contains("segmentation fault") ||
            lower.contains("fatal signal") ||
            lower.contains("cannot link executable") ||
            lower.contains("error while loading shared libraries") ||
            lower.contains("exec format error") ||
            lower.contains("xvault: güvenlik filtresi kurulamadı")
    }

    private companion object {
        const val MAX_DIAGNOSTICS = 24
        const val MAX_LINE_CHARS = 2_048
        const val DUPLICATE_WINDOW_MS = 5_000L
        const val MAX_SYSCALL_TAIL_LINES = 8
        const val ESCAPE_NONE = 0
        const val ESCAPE_START = 1
        const val ESCAPE_CSI = 2
        const val ESCAPE_OSC = 3
        const val ESCAPE_OSC_ESC = 4
        const val CSI_FINAL_MIN = 0x40
        const val CSI_FINAL_MAX = 0x7E
        const val PRINTABLE_MIN = 0x20
        const val DELETE_CHAR = 0x7F
    }
}
