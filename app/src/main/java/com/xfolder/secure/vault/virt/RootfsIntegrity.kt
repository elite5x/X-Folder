package com.xfolder.secure.vault.virt

import com.xfolder.secure.vault.desktop.SandboxConfig
import java.io.File
import java.nio.file.Files

/** Rootfs durumu (kullanıcıya gösterilen neden ile birlikte). */
enum class RootfsStatus {
    /** Kurulum tam ve yapısal olarak sağlam. */
    OK,
    /** Dizin yok. */
    MISSING,
    /** Dizin var ama kurulum tamamlanmamış (işaret dosyası yok). */
    MARKER_MISSING,
    /** İşaret dosyası bozuk ya da kritik yapı (sh, /etc, ld-*.so) eksik. */
    LAYOUT_BROKEN,
}

/** Bütünlük denetimi sonucu. */
data class RootfsCheck(val status: RootfsStatus, val detail: String) {
    val ok: Boolean get() = status == RootfsStatus.OK
}

/**
 * Konuk yollarını HOST üzerinde güvenle çözer.
 *
 * Neden gerekli: Alpine `bin/sh` gibi bağlar MUTLAK hedef taşır
 * (`/bin/busybox`). Android host'unda `File("…/bin/sh").exists()` bu
 * bağı host kökünden çözer ve YANLIŞ "yok" sonucu verir. Burada her
 * bileşen rootfs İÇİNDE çözülür; kaçış (`..` üstü, host'a bağ) ve döngü
 * (>16 bağ) reddedilir.
 */
object GuestPath {
    private const val MAX_LINKS = 16

    /** Konuk-mutlak yol → rootfs içindeki host dosyası; geçersiz/kaçış → null. */
    fun resolve(rootfs: File, guestAbsPath: String): File? {
        if (!guestAbsPath.startsWith("/") ||
            guestAbsPath.length > SandboxConfig.MAX_GUEST_PATH
        ) {
            return null
        }
        val root = rootfs.absoluteFile
        val pending = ArrayDeque(splitComponents(guestAbsPath))
        val resolved = ArrayList<String>()
        var links = 0
        while (pending.isNotEmpty()) {
            val c = pending.removeFirst()
            if (c == "..") {
                if (resolved.isNotEmpty()) resolved.removeAt(resolved.size - 1)
                continue
            }
            val candidate = if (resolved.isEmpty()) {
                File(root, c)
            } else {
                File(root, resolved.joinToString("/") + "/" + c)
            }
            val path = candidate.toPath()
            if (Files.isSymbolicLink(path)) {
                links += 1
                if (links > MAX_LINKS) return null
                val target = try {
                    Files.readSymbolicLink(path).toString()
                } catch (_: Exception) {
                    return null
                }
                if (target.isEmpty()) return null
                if (target.startsWith("/")) resolved.clear()
                val parts = splitComponents(target)
                for (i in parts.indices.reversed()) pending.addFirst(parts[i])
                continue
            }
            resolved.add(c)
        }
        return if (resolved.isEmpty()) root else File(root, resolved.joinToString("/"))
    }

    /** Yolu bileşenlere ayırır (boş ve `.` atlanır). */
    fun splitComponents(path: String): List<String> =
        path.split('/').filter { it.isNotEmpty() && it != "." }
}

/**
 * Rootfs yapısal bütünlük denetimi (her terminal açılışında çalışır; ucuzdur).
 *
 * Kontroller: (1) dizin, (2) işaret dosyası + biçimi (`xv-rootfs v1 …`),
 * (3) `/bin/sh` çözülebilir ve dosya, (4) `/etc` dizini, (5) dinamik
 * yükleyici (`ld-*.so`) `/lib`, `/usr/lib` veya `/lib64` altında.
 *
 * Paket yönetimi (apk upgrade) dosya İÇERİKLERİNİ değiştirebilir; bu
 * yüzden içerik özeti KULLANILMAZ — yalnız yapı denetlenir. İndirme
 * bütünlüğü kurulum anında sha256 pinleriyle sağlanır.
 */
object RootfsIntegrity {
    /** İşaret dosyası üst sınırı (bayt). */
    const val MARKER_MAX_BYTES: Long = 512L

    private val MARKER_RE = Regex(
        """xv-rootfs v1 distro=[A-Za-z0-9._-]{1,64} arch=[a-z0-9_]{1,16} sha256=([0-9a-f]{64}|none)""",
    )

    /** Yeni işaret satırı (kurulum sonunda yazılır). */
    fun markerLine(distro: String, arch: String, sha256Hex: String?): String {
        val d = distro.map { ch ->
            if ((ch in 'a'..'z') || (ch in 'A'..'Z') || (ch in '0'..'9') ||
                ch == '.' || ch == '_' || ch == '-'
            ) {
                ch
            } else {
                '_'
            }
        }.joinToString("").take(64).ifEmpty { "rootfs" }
        val a = arch.filter { (it in 'a'..'z') || (it in '0'..'9') || it == '_' }
            .take(16).ifEmpty { "unknown" }
        val h = sha256Hex?.lowercase()?.takeIf { it.length == 64 && it.all { c -> c in '0'..'9' || c in 'a'..'f' } }
            ?: "none"
        return "xv-rootfs v1 distro=$d arch=$a sha256=$h\n"
    }

    /** Rootfs'i denetler; sonuç, kullanıcıya gösterilebilecek ayrıntı içerir. */
    fun check(rootfs: File): RootfsCheck {
        if (!rootfs.isDirectory) {
            return RootfsCheck(RootfsStatus.MISSING, "rootfs dizini yok")
        }
        val marker = File(rootfs, SandboxConfig.INSTALL_MARKER)
        if (!marker.isFile) {
            return RootfsCheck(RootfsStatus.MARKER_MISSING, "kurulum tamamlanmamış (işaret dosyası yok)")
        }
        val len = marker.length()
        if (len <= 0L || len > MARKER_MAX_BYTES) {
            return RootfsCheck(RootfsStatus.LAYOUT_BROKEN, "işaret dosyası geçersiz boyutta")
        }
        val firstLine = try {
            marker.readText(Charsets.UTF_8).lineSequence().firstOrNull()?.trim().orEmpty()
        } catch (_: Exception) {
            ""
        }
        if (!MARKER_RE.matches(firstLine)) {
            return RootfsCheck(RootfsStatus.LAYOUT_BROKEN, "işaret dosyası biçimi tanınmıyor")
        }
        return checkLayout(rootfs)
    }

    /** Marker gerektirmeyen Linux rootfs yapısı denetimi (arşiv kökünü bulmak için). */
    internal fun checkLayout(rootfs: File): RootfsCheck {
        if (!rootfs.isDirectory) {
            return RootfsCheck(RootfsStatus.MISSING, "rootfs dizini yok")
        }
        val sh = GuestPath.resolve(rootfs, "/bin/sh")
        if (sh == null || !sh.isFile) {
            return RootfsCheck(
                RootfsStatus.LAYOUT_BROKEN,
                "/bin/sh yok veya bağı bozuk; ${shellLayoutDetail(rootfs)}",
            )
        }
        val etc = GuestPath.resolve(rootfs, "/etc")
        if (etc == null || !etc.isDirectory) {
            return RootfsCheck(RootfsStatus.LAYOUT_BROKEN, "/etc dizini yok")
        }
        if (!hasDynamicLoader(rootfs)) {
            return RootfsCheck(RootfsStatus.LAYOUT_BROKEN, "dinamik yükleyici (ld-*.so) bulunamadı")
        }
        return RootfsCheck(RootfsStatus.OK, "hazır")
    }

    /** Hatalı rootfs'te kabuk yolunun hangi bileşeninin eksik olduğunu loglar. */
    private fun shellLayoutDetail(rootfs: File): String {
        val topLevel = rootfs.list()
            ?.sorted()
            ?.take(16)
            ?.joinToString(",") { safeDiagnosticText(it, 64) }
            ?: "okunamadı"
        val nodes = listOf("bin", "bin/sh", "usr/bin", "usr/bin/sh", "usr/bin/dash", "bin/bash")
            .joinToString("; ") { path -> "$path=${describeNode(rootfs, path)}" }
        return "üst=[${topLevel}]; $nodes"
    }

    private fun describeNode(rootfs: File, relativePath: String): String {
        val path = File(rootfs, relativePath).toPath()
        return try {
            when {
                Files.isSymbolicLink(path) ->
                    "bağ→${safeDiagnosticText(Files.readSymbolicLink(path).toString(), 120)}"
                Files.isRegularFile(path, java.nio.file.LinkOption.NOFOLLOW_LINKS) -> "dosya"
                Files.isDirectory(path, java.nio.file.LinkOption.NOFOLLOW_LINKS) -> "dizin"
                Files.exists(path, java.nio.file.LinkOption.NOFOLLOW_LINKS) -> "diğer"
                else -> "yok"
            }
        } catch (_: Exception) {
            "okunamadı"
        }
    }

    private fun safeDiagnosticText(value: String, maxLength: Int): String =
        value.map { char ->
            val code = char.code
            if (code < 0x20 || code in 0x7f..0x9f) '?' else char
        }.joinToString("").take(maxLength)

    private fun hasDynamicLoader(rootfs: File): Boolean =
        listOf("/lib", "/usr/lib", "/lib64", "/usr/lib64").any { guestDir ->
            val d = GuestPath.resolve(rootfs, guestDir) ?: return@any false
            d.listFiles()?.any { it.name.startsWith("ld-") && it.name.contains(".so") } == true
        }
}
