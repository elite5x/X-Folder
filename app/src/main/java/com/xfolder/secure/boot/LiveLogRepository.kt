package com.xfolder.secure.boot

import android.app.Application
import android.content.Context
import android.os.Build
import android.util.Log
import com.xfolder.secure.BuildConfig
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.File
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.ArrayDeque
import java.util.Locale
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Kayıt önem seviyesi. */
enum class LiveLogLevel(val shortName: String, val androidPriority: Int) {
    INFO("I", Log.INFO),
    WARNING("W", Log.WARN),
    ERROR("E", Log.ERROR),
}

/** Uygulamanın kendi ürettiği tek bir tanılama kaydı. */
data class LiveLogEntry(
    val atEpochMs: Long,
    val level: LiveLogLevel,
    val source: String,
    val message: String,
)

data class LiveLogState(
    /** En eskiden en yeniye, sabit üst sınırla tutulan anlık görüntü. */
    val entries: List<LiveLogEntry> = emptyList(),
    /** Önceki çalıştırmanın dosyası arka planda okunuyor mu? */
    val loading: Boolean = true,
)

/**
 * X-Folder'a özel, cihaz içinde tutulan canlı olay günlüğü.
 *
 * - Çağıran iş parçacığı yalnızca küçük bir kilitli bellek-halkasını günceller.
 * - Dosya okuma/yazma/rotasyon tek bir arka plan iş parçacığında yapılır.
 * - Bellek, dosya ve kopya çıktısı sabit boyutlarla sınırlıdır.
 * - Android'in genel logcat'ini okumaz; uygulama yalnızca kendi seçilmiş olaylarını yazar.
 * - Kayıtlar yalnızca uygulamanın özel `files/diag` dizinindedir; ağ üzerinden gönderilmez.
 */
@Singleton
class LiveLogRepository @Inject constructor(
    @ApplicationContext context: Context,
) {
    private val appContext = context.applicationContext
    private val logFile = File(File(appContext.filesDir, DIAG_DIR), LOG_FILE_NAME)
    private val isMainProcess = detectMainProcess(appContext)
    private val lock = Any()
    private val records = ArrayDeque<LiveLogEntry>()
    private var clearGeneration = 0L

    private val writer: ExecutorService = Executors.newSingleThreadExecutor { task ->
        Thread(task, "XFolder-LiveLog").apply { isDaemon = true }
    }

    private val _state = MutableStateFlow(LiveLogState())
    val state: StateFlow<LiveLogState> = _state.asStateFlow()

    init {
        // Dosya I/O'su Hilt'in/Application'ın ana iş parçacığında yapılmaz.
        val generationAtStart = clearGeneration
        writer.execute { loadExisting(generationAtStart) }
    }

    fun info(source: String, message: String) = record(LiveLogLevel.INFO, source, message)

    fun warning(
        source: String,
        message: String,
        error: Throwable? = null,
    ) = record(LiveLogLevel.WARNING, source, withErrorDetails(message, error))

    fun error(
        source: String,
        message: String,
        error: Throwable? = null,
    ) = record(LiveLogLevel.ERROR, source, withErrorDetails(message, error))

    /** Çökme işleyicisinde kullanılır: sıradaki yazımın kısa süre içinde diske ulaşmasını bekler. */
    fun errorAndFlush(
        source: String,
        message: String,
        error: Throwable? = null,
    ) {
        record(LiveLogLevel.ERROR, source, withErrorDetails(message, error), flush = true)
    }

    /** Kullanıcı eylemi: bellek hemen temizlenir; dosya silme arka planda sıraya alınır. */
    fun clear() {
        if (!isMainProcess) return
        synchronized(lock) {
            clearGeneration++
            records.clear()
            _state.value = LiveLogState(emptyList(), loading = _state.value.loading)
            runCatching {
                writer.execute {
                    runCatching {
                        if (logFile.exists() && !logFile.delete()) {
                            logFile.writeBytes(byteArrayOf())
                        }
                    }.onFailure { Log.w(TAG, "canlı kayıt dosyası temizlenemedi", it) }
                }
            }.onFailure { Log.w(TAG, "canlı kayıt temizleme işi sıraya alınamadı", it) }
        }
    }

    /** Aynı kaydı başlangıçta tekrar içe aktarmamak için bellek halkasında arar. */
    fun contains(source: String, message: String): Boolean {
        if (!isMainProcess) return false
        val cleanSource = sanitizeSource(source)
        val cleanMessage = sanitizeMessage(message)
        return synchronized(lock) {
            records.any { it.source == cleanSource && it.message == cleanMessage }
        }
    }

    /** En son kayıtlar, yenisi üstte; yalnız UI için UTF-8 boyutu sınırlı metin. */
    fun displayText(): String = formatSnapshot(
        snapshot = snapshot(),
        newestFirst = true,
        maxEntries = MAX_DISPLAY_ENTRIES,
        maxBytes = MAX_DISPLAY_BYTES,
        includeHeader = false,
    )

    /** Kullanıcı açıkça Kopyala'ya bastığında panoya verilecek sınırlı tanılama paketi. */
    fun exportText(): String = formatSnapshot(
        snapshot = snapshot(),
        newestFirst = false,
        maxEntries = MAX_EXPORT_ENTRIES,
        maxBytes = MAX_EXPORT_BYTES,
        includeHeader = true,
    )

    private fun record(
        level: LiveLogLevel,
        source: String,
        message: String,
        flush: Boolean = false,
    ) {
        // XFolderApplication :core/:crypto süreçlerinde de başlar.
        // Dosyada tek yazıcı süreci tutarlılığı korur; tanılama arayüzü ve
        // Terminal ana uygulama sürecinde çalışır.
        if (!isMainProcess) return
        val cleanSource = sanitizeSource(source)
        val cleanMessage = sanitizeMessage(message)
        val entry = LiveLogEntry(
            atEpochMs = System.currentTimeMillis(),
            level = level,
            source = cleanSource,
            message = cleanMessage,
        )

        var pendingWrite: Future<*>? = null
        synchronized(lock) {
            addBounded(entry)
            _state.value = LiveLogState(records.toList(), loading = _state.value.loading)
            runCatching {
                pendingWrite = writer.submit {
                    appendToDisk(entry)
                    writeLogcat(entry)
                }
            }.onFailure { Log.w(TAG, "canlı kayıt diske sıraya alınamadı", it) }
        }

        if (flush) {
            try {
                pendingWrite?.get(CRASH_FLUSH_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
            } catch (_: Exception) {
                // Crash handler zaten asla ikinci bir hata üretmemelidir.
            }
        }
    }

    private fun loadExisting(generationAtStart: Long) {
        val loaded = runCatching {
            if (!logFile.isFile) {
                emptyList()
            } else {
                logFile.readLines(StandardCharsets.UTF_8)
                    .takeLast(MAX_ENTRIES * 2)
                    .mapNotNull(LiveLogCodec::decode)
            }
        }.getOrElse {
            Log.w(TAG, "önceki canlı kayıtlar okunamadı", it)
            emptyList()
        }

        synchronized(lock) {
            // Kullanıcı dosya yüklenirken temizlediyse eski kayıtları geri getirme.
            if (generationAtStart == clearGeneration) {
                val newThisRun = records.toList()
                records.clear()
                loaded.takeLast(MAX_ENTRIES).forEach(::addBounded)
                newThisRun.forEach(::addBounded)
            }
            _state.value = LiveLogState(records.toList(), loading = false)
        }
    }

    private fun snapshot(): List<LiveLogEntry> = synchronized(lock) { records.toList() }

    private fun addBounded(entry: LiveLogEntry) {
        records.addLast(entry)
        while (records.size > MAX_ENTRIES) records.removeFirst()
    }

    private fun writeLogcat(entry: LiveLogEntry) {
        runCatching {
            Log.println(
                entry.level.androidPriority,
                TAG,
                "${entry.source}: ${entry.message.replace('\n', ' ').take(LOGCAT_MESSAGE_CHARS)}",
            )
        }
    }

    private fun appendToDisk(entry: LiveLogEntry) {
        runCatching {
            val parent = logFile.parentFile
            if (parent != null && !parent.exists() && !parent.mkdirs() && !parent.isDirectory) {
                throw IllegalStateException("could not create log directory")
            }
            logFile.appendText(LiveLogCodec.encode(entry) + "\n", StandardCharsets.UTF_8)
            trimFileIfNeeded()
        }.onFailure { Log.w(TAG, "canlı kayıt yazılamadı", it) }
    }

    /** Rotasyon yalnızca arka plan yazıcı iş parçacığında çalışır. */
    private fun trimFileIfNeeded() {
        if (logFile.length() <= MAX_FILE_BYTES) return
        val bytes = logFile.readBytes()
        val limitStart = (bytes.size.toLong() - MAX_FILE_BYTES).coerceAtLeast(0L).toInt()
        var start = limitStart
        while (start < bytes.size && bytes[start] != NEW_LINE_BYTE) start++
        if (start < bytes.size) start++
        val tail = bytes.copyOfRange(start.coerceAtMost(bytes.size), bytes.size)
        val temp = File(logFile.parentFile, "$LOG_FILE_NAME.tmp")
        temp.writeBytes(tail)
        if (!temp.renameTo(logFile)) {
            // Aynı özel dizindeki son çare; kayıtlar hâlâ sınırlı kalır.
            logFile.writeBytes(tail)
            temp.delete()
        }
    }

    private fun formatSnapshot(
        snapshot: List<LiveLogEntry>,
        newestFirst: Boolean,
        maxEntries: Int,
        maxBytes: Int,
        includeHeader: Boolean,
    ): String {
        val header = if (includeHeader) buildString {
            appendLine("# X-Folder uygulama içi tanılama kayıtları")
            appendLine("# Sürüm ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE}) · Android API ${Build.VERSION.SDK_INT} · ABI ${Build.SUPPORTED_ABIS.firstOrNull() ?: "?"}")
            appendLine("# Yalnızca X-Folder'ın seçilmiş olaylarıdır; genel Android logcat'i içermez.")
        } else {
            ""
        }

        val chosen = snapshot.takeLast(maxEntries)
        val ordered = if (newestFirst) chosen.asReversed() else chosen
        val output = StringBuilder(header)
        var remaining = (maxBytes - utf8Length(header)).coerceAtLeast(0)
        var lineCount = 0
        for (entry in ordered) {
            if (remaining <= 0) break
            val line = LiveLogCodec.format(entry)
            val fullLine = if (lineCount == 0) line else "\n$line"
            val lineBytes = utf8Length(fullLine)
            if (lineBytes <= remaining) {
                output.append(fullLine)
                remaining -= lineBytes
                lineCount++
            } else {
                // Son satırı kod noktası sınırında kes; UTF-8 boyutu aşılmaz.
                output.append(utf8Prefix(fullLine, remaining))
                break
            }
        }
        return output.toString()
    }

    private fun utf8Length(value: String): Int = value.toByteArray(StandardCharsets.UTF_8).size

    private fun utf8Prefix(value: String, maxBytes: Int): String {
        var bytes = 0
        var index = 0
        while (index < value.length) {
            val codePoint = value.codePointAt(index)
            val codePointChars = Character.charCount(codePoint)
            val codePointBytes = when {
                codePoint <= 0x7F -> 1
                codePoint <= 0x7FF -> 2
                codePoint <= 0xFFFF -> 3
                else -> 4
            }
            if (bytes + codePointBytes > maxBytes) break
            bytes += codePointBytes
            index += codePointChars
        }
        return value.substring(0, index)
    }

    private fun withErrorDetails(message: String, error: Throwable?): String {
        if (error == null) return message
        return buildString {
            append(message.take(MAX_ERROR_PREFIX_CHARS))
            append("\n")
            append(error.javaClass.name)
            error.message?.takeIf { it.isNotBlank() }?.let {
                append(": ")
                append(it.take(MAX_ERROR_MESSAGE_CHARS))
            }
            error.stackTrace.take(MAX_STACK_FRAMES).forEach {
                append("\n  at ")
                append(it)
            }
        }
    }

    private fun sanitizeSource(value: String): String = LiveLogSanitizer.source(value)

    private fun sanitizeMessage(value: String): String = LiveLogSanitizer.message(value)

    companion object {
        private fun detectMainProcess(context: Context): Boolean {
            val name = runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    Application.getProcessName()
                } else {
                    File("/proc/self/cmdline").readText()
                        .trim('\u0000', ' ', '\n')
                        .ifEmpty { null }
                }
            }.getOrNull()
            return name.isNullOrBlank() || name == context.packageName
        }

        private const val TAG = "XFolder:LiveLog"
        private const val DIAG_DIR = "diag"
        private const val LOG_FILE_NAME = "live_xfolder.log"
        private const val MAX_ENTRIES = 200
        private const val MAX_FILE_BYTES = 256 * 1024L
        private const val MAX_STACK_FRAMES = 5
        private const val MAX_ERROR_PREFIX_CHARS = 3_000
        private const val MAX_ERROR_MESSAGE_CHARS = 1_000
        private const val LOGCAT_MESSAGE_CHARS = 500
        private const val MAX_DISPLAY_ENTRIES = 80
        private const val MAX_DISPLAY_BYTES = 24 * 1024
        private const val MAX_EXPORT_ENTRIES = 200
        private const val MAX_EXPORT_BYTES = 64 * 1024
        private const val CRASH_FLUSH_TIMEOUT_MS = 1_000L
        private val NEW_LINE_BYTE = '\n'.code.toByte()
    }
}

/** Test edilebilir, Android'den bağımsız kaynak/metin temizleyici. */
internal object LiveLogSanitizer {
    private const val MAX_SOURCE_CHARS = 32
    private const val MAX_MESSAGE_CHARS = 4_000
    private val SECRET_ASSIGNMENT = Regex(
        "(?i)\\b(password|passphrase|token|access[_ -]?token|refresh[_ -]?token|authorization|api[_ -]?key|secret|cookie)\\b(\\s*[:=]\\s*)[^\\s,;]+",
    )
    private val AUTHORIZATION_TOKEN = Regex(
        "(?i)\\b(authorization\\s*[:=]\\s*(?:bearer|basic)\\s+)[^\\s,;]+",
    )
    private val URL_CREDENTIALS = Regex("(?i)(https?://)[^/@\\s:]+:[^/@\\s]+@")

    fun source(value: String): String = value
        .take(MAX_SOURCE_CHARS * 2)
        .filter { it.isLetterOrDigit() || it in "._/-" }
        .take(MAX_SOURCE_CHARS)
        .ifBlank { "app" }

    fun message(value: String): String {
        val normalized = value
            .take(MAX_MESSAGE_CHARS * 2)
            .replace("\u0000", " ")
            .replace("\r\n", "\n")
            .replace('\r', '\n')
        val noUrlCredentials = URL_CREDENTIALS.replace(normalized) { match ->
            "${match.groupValues[1]}[REDACTED]@"
        }
        val noAuthorizationToken = AUTHORIZATION_TOKEN.replace(noUrlCredentials) { match ->
            "${match.groupValues[1]}[REDACTED]"
        }
        val redacted = SECRET_ASSIGNMENT.replace(noAuthorizationToken) { match ->
            "${match.groupValues[1]}${match.groupValues[2]}[REDACTED]"
        }
        return redacted.take(MAX_MESSAGE_CHARS)
    }
}

/** Saf, sürüm-bağımsız satır kodlayıcısı: disk kaydı UI'dan ayrıdır. */
internal object LiveLogCodec {
    private val timeFormat = DateTimeFormatter
        .ofPattern("yyyy-MM-dd HH:mm:ss.SSS", Locale.ROOT)
        .withZone(ZoneId.systemDefault())

    fun encode(entry: LiveLogEntry): String = listOf(
        entry.atEpochMs.toString(),
        entry.level.name,
        escape(entry.source),
        escape(entry.message),
    ).joinToString("\t")

    fun decode(line: String): LiveLogEntry? {
        val parts = line.split('\t', limit = 4)
        if (parts.size != 4) return null
        val time = parts[0].toLongOrNull() ?: return null
        val level = runCatching { LiveLogLevel.valueOf(parts[1]) }.getOrNull() ?: return null
        return LiveLogEntry(
            atEpochMs = time,
            level = level,
            source = unescape(parts[2]),
            message = unescape(parts[3]),
        )
    }

    fun format(entry: LiveLogEntry): String {
        val timestamp = runCatching { timeFormat.format(Instant.ofEpochMilli(entry.atEpochMs)) }
            .getOrDefault(entry.atEpochMs.toString())
        val body = entry.message.replace("\n", "\n    ")
        return "$timestamp ${entry.level.shortName} [${entry.source}] $body"
    }

    private fun escape(value: String): String = buildString(value.length) {
        value.forEach { char ->
            when (char) {
                '\\' -> append("\\\\")
                '\t' -> append("\\t")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                else -> append(char)
            }
        }
    }

    private fun unescape(value: String): String = buildString(value.length) {
        var escaped = false
        value.forEach { char ->
            if (escaped) {
                append(
                    when (char) {
                        't' -> '\t'
                        'n' -> '\n'
                        'r' -> '\r'
                        '\\' -> '\\'
                        else -> char
                    },
                )
                escaped = false
            } else if (char == '\\') {
                escaped = true
            } else {
                append(char)
            }
        }
        if (escaped) append('\\')
    }
}
