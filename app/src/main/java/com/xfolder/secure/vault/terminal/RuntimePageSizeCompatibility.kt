package com.xfolder.secure.vault.terminal

import java.io.File
import java.io.RandomAccessFile

/** Result of checking PT_LOAD alignment in one ELF executable. */
internal data class ElfPageAlignment(
    val label: String,
    val loadSegments: Int,
    val maxAlignment: Long?,
    val incompatibleSegments: Int?,
    val error: String? = null,
) {
    val isAlignedForHostPage: Boolean?
        get() = when {
            error != null || loadSegments == 0 || incompatibleSegments == null -> null
            else -> incompatibleSegments == 0
        }

    fun describe(): String {
        val alignment = maxAlignment?.let { "0x${it.toString(16)}" } ?: "n/a"
        val status = when (isAlignedForHostPage) {
            true -> "uyumlu"
            false -> "uyumsuzluk-şüphesi"
            null -> "denetlenemedi${error?.let { "($it)" } ?: ""}"
        }
        val incompatible = incompatibleSegments?.toString() ?: "?"
        return "$label PT_LOAD=$loadSegments max-p_align=$alignment hizasız=$incompatible durum=$status"
    }
}

/** Runtime kernel page size and ELF load-segment alignment for terminal binaries. */
internal data class RuntimePageSizeReport(
    val pageSizeBytes: Int?,
    val binaries: List<ElfPageAlignment>,
) {
    val alignmentConfirmed: Boolean
        get() = pageSizeBytes != null && binaries.isNotEmpty() &&
            binaries.all { it.isAlignedForHostPage == true }

    val hasAlignmentMismatch: Boolean
        get() = binaries.any { it.isAlignedForHostPage == false }

    fun logLine(): String {
        val pageSize = pageSizeBytes?.let(::formatPageSize) ?: "okunamadı"
        val result = when {
            pageSizeBytes == null -> "sayfa-boyutu-bilinmiyor"
            hasAlignmentMismatch -> "ELF-hizalaması-uyumsuz-olabilir"
            alignmentConfirmed -> "ELF-hizalaması-uyumlu"
            else -> "ELF-denetimi-tamamlanamadı"
        }
        return "Çekirdek bellek sayfa boyutu=$pageSize (sysconf, Android sürümünden bağımsız); " +
            binaries.joinToString(separator = "; ") { it.describe() } +
            "; sonuç=$result"
    }

    private fun formatPageSize(bytes: Int): String = when (bytes) {
        4096 -> "4 KiB ($bytes bayt)"
        16384 -> "16 KiB ($bytes bayt)"
        else -> "$bytes bayt"
    }
}

/**
 * Reads the host page size from JNI's sysconf(_SC_PAGESIZE) result and checks
 * each runtime ELF's PT_LOAD p_align plus page-offset/virtual-address congruence.
 * It is diagnostic only: it neither changes the kernel page size nor selects a
 * different PRoot binary.
 */
internal object RuntimePageSizeCompatibility {
    private const val ELFCLASS32 = 1
    private const val ELFCLASS64 = 2
    private const val ELFDATA2LSB = 1
    private const val ELFDATA2MSB = 2
    private const val PT_LOAD = 1L
    private const val MAX_PROGRAM_HEADERS = 1024
    private const val MAX_PROGRAM_HEADER_SIZE = 1024

    fun inspect(
        pageSizeBytes: Int?,
        prootBinary: File?,
        loaderBinary: File?,
        additionalBinaries: List<Pair<String, File?>> = emptyList(),
    ): RuntimePageSizeReport {
        val pageSize = pageSizeBytes
            ?.takeIf { it > 0 }
            ?.toLong()
            ?.takeIf(::isPowerOfTwo)

        return RuntimePageSizeReport(
            pageSizeBytes = pageSize?.toInt(),
            binaries = listOf(
                inspectElf("libproot.so", prootBinary, pageSize),
                inspectElf("libproot-loader.so", loaderBinary, pageSize),
            ) + additionalBinaries.map { (label, file) -> inspectElf(label, file, pageSize) },
        )
    }

    private fun inspectElf(label: String, file: File?, pageSize: Long?): ElfPageAlignment {
        if (file == null || !file.isFile) {
            return ElfPageAlignment(label, 0, null, null, "missing")
        }

        return try {
            RandomAccessFile(file, "r").use { elf ->
                val length = elf.length()
                if (length < 16L) return ElfPageAlignment(label, 0, null, null, "short-file")

                val ident = ByteArray(16)
                elf.seek(0)
                elf.readFully(ident)
                if (ident[0] != 0x7f.toByte() ||
                    ident[1] != 'E'.code.toByte() ||
                    ident[2] != 'L'.code.toByte() ||
                    ident[3] != 'F'.code.toByte()
                ) {
                    return ElfPageAlignment(label, 0, null, null, "not-elf")
                }

                val elfClass = ident[4].toInt() and 0xff
                val elfData = ident[5].toInt() and 0xff
                val is64Bit = when (elfClass) {
                    ELFCLASS32 -> false
                    ELFCLASS64 -> true
                    else -> return ElfPageAlignment(label, 0, null, null, "unsupported-class")
                }
                val littleEndian = when (elfData) {
                    ELFDATA2LSB -> true
                    ELFDATA2MSB -> false
                    else -> return ElfPageAlignment(label, 0, null, null, "unsupported-endian")
                }

                val headerSize = if (is64Bit) 64 else 52
                if (length < headerSize) {
                    return ElfPageAlignment(label, 0, null, null, "short-header")
                }
                val header = ByteArray(headerSize)
                elf.seek(0)
                elf.readFully(header)

                val programOffset = if (is64Bit) {
                    readU64(header, 32, littleEndian)
                } else {
                    readU32(header, 28, littleEndian)
                }
                val entrySizeOffset = if (is64Bit) 54 else 42
                val entryCountOffset = if (is64Bit) 56 else 44
                val programEntrySize = readU16(header, entrySizeOffset, littleEndian).toInt()
                val programEntryCount = readU16(header, entryCountOffset, littleEndian).toInt()
                val minimumEntrySize = if (is64Bit) 56 else 32

                if (programOffset < 0L ||
                    programEntrySize < minimumEntrySize ||
                    programEntrySize > MAX_PROGRAM_HEADER_SIZE ||
                    programEntryCount <= 0 ||
                    programEntryCount > MAX_PROGRAM_HEADERS
                ) {
                    return ElfPageAlignment(label, 0, null, null, "invalid-program-table")
                }
                val tableBytes = programEntrySize.toLong() * programEntryCount.toLong()
                if (programOffset > length || tableBytes > length - programOffset) {
                    return ElfPageAlignment(label, 0, null, null, "truncated-program-table")
                }

                var loadSegments = 0
                var maxAlignment: Long? = null
                var incompatibleSegments = 0
                repeat(programEntryCount) { index ->
                    val entry = ByteArray(programEntrySize)
                    elf.seek(programOffset + index.toLong() * programEntrySize)
                    elf.readFully(entry)
                    if (readU32(entry, 0, littleEndian) == PT_LOAD) {
                        val offsetIndex = if (is64Bit) 8 else 4
                        val addressIndex = if (is64Bit) 16 else 8
                        val alignmentIndex = if (is64Bit) 48 else 28
                        val fileOffset = if (is64Bit) {
                            readU64(entry, offsetIndex, littleEndian)
                        } else {
                            readU32(entry, offsetIndex, littleEndian)
                        }
                        val virtualAddress = if (is64Bit) {
                            readU64(entry, addressIndex, littleEndian)
                        } else {
                            readU32(entry, addressIndex, littleEndian)
                        }
                        val alignment = if (is64Bit) {
                            readU64(entry, alignmentIndex, littleEndian)
                        } else {
                            readU32(entry, alignmentIndex, littleEndian)
                        }

                        if (fileOffset < 0L || virtualAddress < 0L || alignment < 0L) {
                            return ElfPageAlignment(label, 0, null, null, "invalid-load-segment")
                        }
                        loadSegments++
                        maxAlignment = maxOf(maxAlignment ?: 0L, alignment)
                        if (pageSize != null &&
                            (alignment < pageSize ||
                                !isPowerOfTwo(alignment) ||
                                fileOffset % pageSize != virtualAddress % pageSize ||
                                fileOffset % alignment != virtualAddress % alignment)
                        ) {
                            incompatibleSegments++
                        }
                    }
                }

                if (loadSegments == 0) {
                    ElfPageAlignment(label, 0, null, null, "no-load-segments")
                } else {
                    ElfPageAlignment(
                        label = label,
                        loadSegments = loadSegments,
                        maxAlignment = maxAlignment,
                        incompatibleSegments = pageSize?.let { incompatibleSegments },
                    )
                }
            }
        } catch (_: Exception) {
            ElfPageAlignment(label, 0, null, null, "read-failed")
        }
    }

    private fun readU16(bytes: ByteArray, offset: Int, littleEndian: Boolean): Long =
        if (littleEndian) {
            (bytes[offset].toLong() and 0xff) or
                ((bytes[offset + 1].toLong() and 0xff) shl 8)
        } else {
            ((bytes[offset].toLong() and 0xff) shl 8) or
                (bytes[offset + 1].toLong() and 0xff)
        }

    private fun readU32(bytes: ByteArray, offset: Int, littleEndian: Boolean): Long {
        var value = 0L
        if (littleEndian) {
            for (index in 3 downTo 0) {
                value = (value shl 8) or (bytes[offset + index].toLong() and 0xff)
            }
        } else {
            for (index in 0..3) {
                value = (value shl 8) or (bytes[offset + index].toLong() and 0xff)
            }
        }
        return value
    }

    private fun readU64(bytes: ByteArray, offset: Int, littleEndian: Boolean): Long {
        var value = 0L
        if (littleEndian) {
            for (index in 7 downTo 0) {
                value = (value shl 8) or (bytes[offset + index].toLong() and 0xff)
            }
        } else {
            for (index in 0..7) {
                value = (value shl 8) or (bytes[offset + index].toLong() and 0xff)
            }
        }
        return value
    }

    private fun isPowerOfTwo(value: Long): Boolean =
        value > 0L && (value and (value - 1L)) == 0L
}
