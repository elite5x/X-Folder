package com.xfolder.secure.boot

import android.app.ActivityManager
import android.content.Context
import android.os.Process as AndroidProcess
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.util.ArrayDeque
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.inject.Inject
import javax.inject.Singleton

private const val MAX_LOGCAT_LINES = 3_000
private const val MAX_PID_FALLBACKS = 8
private const val MAX_LINE_CHARS = 4_096
private const val MAX_OUTPUT_CHARS = 350_000
private const val LOGCAT_TIMESTAMP_CHARS = 18

/** A bounded, in-memory snapshot of Android logcat entries owned by X-Folder. */
data class AppProcessLogSnapshot(
    val text: String = "",
    val filterDescription: String = "",
    val runningPids: List<Int> = emptyList(),
    val lineCount: Int = 0,
    val truncated: Boolean = false,
    val loading: Boolean = false,
    val error: String? = null,
    val updatedAtEpochMs: Long? = null,
)

/**
 * Reads the real Android log buffer, but never asks for an unfiltered dump.
 * It first filters by this app's UID (all X-Folder processes), then falls back
 * to explicit PIDs belonging to this package on Android versions where the
 * logcat UID option is unavailable.
 *
 * Nothing is written to disk and no READ_LOGS permission is requested. If the
 * platform denies access, the caller receives an error rather than system logs.
 */
@Singleton
class AppProcessLogReader @Inject constructor(
    @ApplicationContext context: Context,
) {
    private val appContext = context.applicationContext

    fun readSnapshot(): AppProcessLogSnapshot {
        val uid = AndroidProcess.myUid()
        val pids = runningAppPids()
        val uidResult = runLogcat(
            AppLogcatCommand.forUid(uid),
            UID_COMMAND_TIMEOUT_MS,
        )

        if (uidResult.exitCode == 0 && uidResult.failure == null && !isCliError(uidResult.text)) {
            return snapshot(
                text = uidResult.text,
                filter = "X-Folder UID=$uid (uygulamanın tüm süreçleri)",
                pids = pids,
                truncated = uidResult.truncated,
            )
        }

        // Older logcat binaries may not implement --uid. Never fall back to a
        // broad `logcat -d`: query only currently running X-Folder PIDs.
        val pidResults = pids.take(MAX_PID_FALLBACKS).map { pid ->
            pid to runLogcat(
                AppLogcatCommand.forPid(pid),
                PID_COMMAND_TIMEOUT_MS,
            )
        }
        val successful = pidResults.filter { (_, result) ->
            result.exitCode == 0 && result.failure == null && !isCliError(result.text)
        }
        if (successful.isNotEmpty()) {
            val mergedLines = successful
                .flatMap { (_, result) -> result.text.lineSequence().filter { it.isNotBlank() }.toList() }
                .distinct()
                .sortedBy(::logcatSortKey)
            val merged = BoundedLogcatText.fromLines(mergedLines)
            return snapshot(
                text = merged.text,
                filter = "X-Folder PID filtresi (UID seçeneği kullanılamadı)",
                pids = successful.map { it.first },
                truncated = merged.truncated || successful.any { it.second.truncated },
            )
        }

        val reason = uidResult.failure
            ?: pidResults.firstNotNullOfOrNull { it.second.failure }
            ?: "Android, X-Folder'ın kendi logcat kayıtlarına erişimi reddetti veya logcat seçeneği desteklenmiyor."
        return AppProcessLogSnapshot(
            filterDescription = "yalnızca X-Folder UID/PID filtreleri denendi",
            runningPids = pids,
            error = reason,
            updatedAtEpochMs = System.currentTimeMillis(),
        )
    }

    private fun snapshot(
        text: String,
        filter: String,
        pids: List<Int>,
        truncated: Boolean,
    ): AppProcessLogSnapshot {
        val logLines = text.lineSequence()
            .filter { it.isNotBlank() }
            .filterNot { line ->
                val marker = line.trimStart()
                marker.startsWith("--------- beginning of ") || marker.startsWith("--------- switch to ")
            }
            .toList()
        val bounded = BoundedLogcatText.fromLines(logLines)
        return AppProcessLogSnapshot(
            text = bounded.text,
            filterDescription = filter,
            runningPids = pids,
            lineCount = bounded.text.lineSequence().count { it.isNotBlank() },
            truncated = truncated || bounded.truncated,
            updatedAtEpochMs = System.currentTimeMillis(),
        )
    }

    private fun runningAppPids(): List<Int> {
        val packageName = appContext.packageName
        val uid = AndroidProcess.myUid()
        val pids = sortedSetOf(AndroidProcess.myPid())
        val manager = appContext.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
            ?: return pids.toList()
        val processes = runCatching { manager.runningAppProcesses.orEmpty() }
            .getOrDefault(emptyList())
        processes.forEach { process ->
            val isOwnPackage = process.processName == packageName ||
                process.processName.startsWith("$packageName:")
            if (process.uid == uid && isOwnPackage && process.pid > 0) {
                pids += process.pid
            }
        }
        return pids.toList()
    }

    private fun runLogcat(arguments: List<String>, timeoutMs: Long): CommandResult {
        val executable = LOGCAT_PATHS.firstOrNull { File(it).isFile && File(it).canExecute() }
            ?: return CommandResult(failure = "Android /system/bin/logcat aracı bulunamadı.")
        val process = try {
            ProcessBuilder(*(listOf(executable) + arguments).toTypedArray())
                .redirectErrorStream(true)
                .start()
        } catch (e: Exception) {
            return CommandResult(failure = "X-Folder logcat başlatamadı: ${e.javaClass.simpleName}")
        }

        val output = AtomicReference(BoundedLogcatText())
        val reader = Thread({
            output.set(readBoundedOutput(process))
        }, "XFolder-AppLogcat").apply {
            isDaemon = true
            start()
        }

        val exited = try {
            process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            process.destroyForcibly()
            joinReader(reader)
            return CommandResult(failure = "X-Folder logcat okuması iptal edildi.")
        }
        if (!exited) {
            process.destroyForcibly()
            joinReader(reader)
            return CommandResult(failure = "Android logcat zaman aşımına uğradı.")
        }
        joinReader(reader)
        if (reader.isAlive) {
            process.destroyForcibly()
            return CommandResult(failure = "Android logcat çıktısı zamanında okunamadı.")
        }

        val captured = output.get()
        return CommandResult(
            exitCode = process.exitValue(),
            text = captured.text,
            truncated = captured.truncated,
            failure = if (captured.readFailure) "Android logcat çıktısı okunamadı." else null,
        )
    }

    private fun joinReader(reader: Thread) {
        try {
            reader.join(READER_JOIN_TIMEOUT_MS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    private fun readBoundedOutput(process: java.lang.Process): BoundedLogcatText = try {
        BufferedReader(InputStreamReader(process.inputStream, StandardCharsets.UTF_8)).use { reader ->
            val lines = ArrayDeque<String>()
            var retainedChars = 0
            var truncated = false
            while (true) {
                val raw = reader.readLine() ?: break
                val line = raw.take(MAX_LINE_CHARS)
                if (line.length < raw.length) truncated = true
                lines.addLast(line)
                retainedChars += line.length + 1
                while (lines.size > MAX_LOGCAT_LINES || retainedChars > MAX_OUTPUT_CHARS) {
                    retainedChars -= lines.removeFirst().length + 1
                    truncated = true
                }
            }
            BoundedLogcatText(lines.joinToString("\n"), truncated)
        }
    } catch (_: Exception) {
        BoundedLogcatText(readFailure = true)
    }

    private fun isCliError(text: String): Boolean {
        val prefix = text.trimStart().take(240).lowercase()
        return prefix.startsWith("logcat:") && listOf(
            "unknown",
            "unrecognized",
            "invalid",
            "not supported",
            "permission denied",
            "not allowed",
        ).any { marker -> prefix.contains(marker) }
    }

    private fun logcatSortKey(line: String): String = line.take(LOGCAT_TIMESTAMP_CHARS)

    private data class CommandResult(
        val exitCode: Int? = null,
        val text: String = "",
        val truncated: Boolean = false,
        val failure: String? = null,
    )

    private data class BoundedLogcatText(
        val text: String = "",
        val truncated: Boolean = false,
        val readFailure: Boolean = false,
    ) {
        companion object {
            fun fromLines(source: List<String>): BoundedLogcatText {
                val lines = ArrayDeque<String>()
                var retainedChars = 0
                var truncated = false
                source.forEach { raw ->
                    val line = raw.take(MAX_LINE_CHARS)
                    if (line.length < raw.length) truncated = true
                    lines.addLast(line)
                    retainedChars += line.length + 1
                    while (lines.size > MAX_LOGCAT_LINES || retainedChars > MAX_OUTPUT_CHARS) {
                        retainedChars -= lines.removeFirst().length + 1
                        truncated = true
                    }
                }
                return BoundedLogcatText(lines.joinToString("\n"), truncated)
            }
        }
    }

    companion object {
        private val LOGCAT_PATHS = listOf("/system/bin/logcat", "/system/xbin/logcat")
        private const val UID_COMMAND_TIMEOUT_MS = 4_000L
        private const val PID_COMMAND_TIMEOUT_MS = 1_500L
        private const val READER_JOIN_TIMEOUT_MS = 500L
    }
}

/** Argument builders are deliberately scoped: there is no unfiltered logcat invocation. */
internal object AppLogcatCommand {
    fun forUid(uid: Int): List<String> {
        require(uid >= 0)
        return listOf(
            "-b", "all",
            "-d",
            "-v", "threadtime",
            "--uid=$uid",
        )
    }

    fun forPid(pid: Int): List<String> {
        require(pid > 0)
        return listOf(
            "-b", "all",
            "-d",
            "-v", "threadtime",
            "--pid=$pid",
        )
    }
}
