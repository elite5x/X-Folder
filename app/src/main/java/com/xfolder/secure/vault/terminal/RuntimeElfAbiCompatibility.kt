package com.xfolder.secure.vault.terminal

import com.xfolder.secure.vault.virt.GuestPath
import java.io.File
import java.io.RandomAccessFile

/** Minimal ELF header identity used for read-only runtime diagnostics. */
internal data class ElfAbiIdentity(
    val label: String,
    val elfClass: Int? = null,
    val dataEncoding: Int? = null,
    val machine: Int? = null,
    val error: String? = null,
) {
    val isKnown: Boolean
        get() = elfClass != null && dataEncoding != null && machine != null && error == null

    /** True/false when both headers are known; null if either could not be read. */
    fun sameAbiAs(other: ElfAbiIdentity): Boolean? {
        if (!isKnown || !other.isKnown) return null
        return elfClass == other.elfClass &&
            dataEncoding == other.dataEncoding &&
            machine == other.machine
    }

    fun describe(): String {
        if (!isKnown) return "$label=bilinmiyor(${error ?: "başlık-eksik"})"
        val className = if (elfClass == ELFCLASS64) "ELF64" else "ELF32"
        val encoding = if (dataEncoding == ELFDATA2LSB) "LE" else "BE"
        return "$label=$className/${machineName(machine!!)}($machine,$encoding)"
    }

    private fun machineName(value: Int): String = when (value) {
        EM_386 -> "EM_386"
        EM_ARM -> "EM_ARM"
        EM_X86_64 -> "EM_X86_64"
        EM_AARCH64 -> "EM_AARCH64"
        EM_RISCV -> "EM_RISCV"
        else -> "EM_UNKNOWN"
    }

    private companion object {
        const val ELFCLASS32 = 1
        const val ELFCLASS64 = 2
        const val ELFDATA2LSB = 1
        const val EM_386 = 3
        const val EM_ARM = 40
        const val EM_X86_64 = 62
        const val EM_AARCH64 = 183
        const val EM_RISCV = 243
    }
}

/**
 * Compares the selected guest shell with the actual app seccomp library, PRoot,
 * and PRoot loader. This is diagnostic only: no policy is relaxed and no
 * launch decision is made from the result.
 */
internal data class RuntimeElfAbiReport(
    val guest: ElfAbiIdentity,
    val seccompLibrary: ElfAbiIdentity,
    val proot: ElfAbiIdentity,
    val loader: ElfAbiIdentity,
) {
    val guestMatchesSeccompAbi: Boolean?
        get() = guest.sameAbiAs(seccompLibrary)

    val prootMatchesSeccompAbi: Boolean?
        get() = proot.sameAbiAs(seccompLibrary)

    val loaderMatchesSeccompAbi: Boolean?
        get() = loader.sameAbiAs(seccompLibrary)

    val hasMismatch: Boolean
        get() = listOf(
            guestMatchesSeccompAbi,
            prootMatchesSeccompAbi,
            loaderMatchesSeccompAbi,
        ).any { it == false }

    val complete: Boolean
        get() = guest.isKnown && seccompLibrary.isKnown && proot.isKnown && loader.isKnown

    fun logLine(): String = listOf(
        guest.describe(),
        seccompLibrary.describe(),
        proot.describe(),
        loader.describe(),
        "guest-seccomp=${matchLabel(guestMatchesSeccompAbi)}",
        "proot-seccomp=${matchLabel(prootMatchesSeccompAbi)}",
        "loader-seccomp=${matchLabel(loaderMatchesSeccompAbi)}",
    ).joinToString(separator = "; ", prefix = "ELF ABI: ")

    private fun matchLabel(match: Boolean?): String = when (match) {
        true -> "uyumlu"
        false -> "UYUMSUZ"
        null -> "bilinmiyor"
    }
}

/** Reads only fixed-size ELF identification/header bytes; never executes files. */
internal object RuntimeElfAbiCompatibility {
    private const val ELF_HEADER_PREFIX_BYTES = 20L
    private const val ELFCLASS32 = 1
    private const val ELFCLASS64 = 2
    private const val ELFDATA2LSB = 1
    private const val ELFDATA2MSB = 2

    fun inspect(
        rootfs: File,
        guestPath: String?,
        seccompLibrary: File?,
        prootBinary: File?,
        loaderBinary: File?,
    ): RuntimeElfAbiReport {
        val guestFile = guestPath?.let { GuestPath.resolve(rootfs, it) }
        return RuntimeElfAbiReport(
            guest = inspectFile("konuk:${guestPath ?: "kabuk-yok"}", guestFile),
            seccompLibrary = inspectFile("libxvault.so", seccompLibrary),
            proot = inspectFile("libproot.so", prootBinary),
            loader = inspectFile("libproot-loader.so", loaderBinary),
        )
    }

    private fun inspectFile(label: String, file: File?): ElfAbiIdentity {
        if (file == null || !file.isFile) return ElfAbiIdentity(label, error = "missing")

        return try {
            RandomAccessFile(file, "r").use { elf ->
                if (elf.length() < ELF_HEADER_PREFIX_BYTES) {
                    return ElfAbiIdentity(label, error = "short-header")
                }
                val header = ByteArray(ELF_HEADER_PREFIX_BYTES.toInt())
                elf.seek(0)
                elf.readFully(header)
                if (header[0] != 0x7f.toByte() ||
                    header[1] != 'E'.code.toByte() ||
                    header[2] != 'L'.code.toByte() ||
                    header[3] != 'F'.code.toByte()
                ) {
                    return ElfAbiIdentity(label, error = "not-elf")
                }

                val elfClass = header[4].toInt() and 0xff
                if (elfClass != ELFCLASS32 && elfClass != ELFCLASS64) {
                    return ElfAbiIdentity(label, error = "unsupported-class")
                }
                val dataEncoding = header[5].toInt() and 0xff
                if (dataEncoding != ELFDATA2LSB && dataEncoding != ELFDATA2MSB) {
                    return ElfAbiIdentity(label, error = "unsupported-endian")
                }
                val machine = if (dataEncoding == ELFDATA2LSB) {
                    ((header[19].toInt() and 0xff) shl 8) or (header[18].toInt() and 0xff)
                } else {
                    ((header[18].toInt() and 0xff) shl 8) or (header[19].toInt() and 0xff)
                }
                ElfAbiIdentity(
                    label = label,
                    elfClass = elfClass,
                    dataEncoding = dataEncoding,
                    machine = machine,
                )
            }
        } catch (_: Exception) {
            ElfAbiIdentity(label, error = "read-failed")
        }
    }
}
