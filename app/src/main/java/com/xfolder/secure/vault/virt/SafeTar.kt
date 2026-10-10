package com.xfolder.secure.vault.virt

import java.io.BufferedInputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermission
import java.util.zip.GZIPInputStream

/**
 * X-Vault İzole Alan — GÜVENLİ tar çıkarıcı (.tar.gz, .tar.xz ve düz .tar).
 *
 * Sertleştirmeler (savunma-derinliği; birincil kontrol = sha256 pini):
 *  - Yol kaşışı YOK: mutlak yol, `..` bileşeni, boş ad → girdi REDDEDİLİR.
 *  - Tüm hedef yollar kök altında kanonik olarak doğrulanır.
 *  - Boyut sınırları: girdi-başına [MAX_FILE_BYTES], toplam [MAX_TOTAL_BYTES],
 *    girdi sayısı [MAX_ENTRIES] → zip-bombası/taşma imkânsız.
 *  - Cihaz düğümü/FIFO üretilmez (yetkisiz işlem imkânsız; yok sayılır).
 *  - ustar + GNU longname ('L') + PAX ('x' → yalnızca `path`) desteği;
 *    başlık sağlama toplamı doğrulanır.
 *
 * SAF `java.nio` mantığı: android.* yok → JVM testleri çalıştırabilir
 * (bkz. `SafeTarTest`).
 */
object SafeTar {

    /** Bozuk/kötücül arşiv: asla sessizce yutulmaz. */
    class TarPolicyException(message: String, cause: Throwable? = null) : IOException(message, cause)

    const val MAX_ENTRIES: Int = 65_536
    private const val MAX_XZ_MEMORY_KIB: Int = 256 * 1024
    // Kali minimal (~0.5 GiB açıktan) ve Arch ARM (~1 GiB) sığar; oransal
    // bütanla zip-bombası gözcüsü sürer (girdi-sayısı + dosya-başına payı).
    const val MAX_TOTAL_BYTES: Long = 2L * 1024 * 1024 * 1024
    const val MAX_FILE_BYTES: Long = 256L * 1024 * 1024
    const val BLOCK: Int = 512

    /** Arşiv girdisi (başlıkta bildirilen hâliyle). */
    data class Entry(
        val type: Char,
        val name: String,
        val linkName: String?,
        val size: Long,
        val mode: Int,
    )

    /**
     * Arşiv-içi adı kök altındaki güvenli [Path]'e çevirir.
     * Güvensizse null döner — kötücül ad asla dosya-sistemine dokunmaz.
     */
    fun sanitizePath(root: Path, rawName: String): Path? {
        // NUL her platformda geçersizdir. Android/POSIX'te `\` dosya adı
        // karakteridir (systemd `\x2d` adları kullanır); yalnızca Windows'ta
        // yol ayıracı olduğundan orada reddet.
        if (rawName.isEmpty() || rawName.contains('\u0000')) return null
        if (root.fileSystem.separator == "\\" && rawName.contains('\\')) return null
        var name = rawName
        while (name.startsWith("./")) name = name.substring(2)
        if (name == ".") name = ""
        if (name.startsWith("/")) return null
        val parts = name.split('/').filter { it.isNotEmpty() }
        // Kök girdisi ("./", ".", "././" — Alpine minirootfs tar'ının İLK
        // girdisi "./" biçimindedir) = kökün kendisi → kök dizinini döndür.
        if (parts.isEmpty()) return root
        if (parts.any { it == ".." || it == "." }) return null
        val resolved = root.resolve(parts.joinToString("/")).normalize()
        val rootNorm = root.toAbsolutePath().normalize()
        val target = resolved.toAbsolutePath().normalize()
        if (!target.toString().startsWith(rootNorm.toString())) return null
        return resolved
    }

    /**
     * gzip/xz sıkıştırmalı ya da düz tar akışını [root] altına çıkarır.
     * Sıkıştırma uzantıdan değil, imzadan saptanır; böylece hatalı URL/HTML
     * yanıtı gzip olarak denenip yanıltıcı ZipException üretmez.
     *
     * @return atlanan girdi sayısı (cihaz düğümü/FIFO/bilinmeyen tip).
     */
    fun extract(archive: InputStream, root: Path): Int {
        Files.createDirectories(root)
        val buffered = BufferedInputStream(archive, 64 * 1024)
        // İlk tar bloğu kadar bak: XZ, gzip veya doğrulanabilir düz tar.
        buffered.mark(BLOCK)
        val prefix = ByteArray(BLOCK)
        var got = 0
        while (got < prefix.size) {
            val r = buffered.read(prefix, got, prefix.size - got)
            if (r < 0) break
            if (r > 0) got += r
        }
        buffered.reset()

        // Byte JVM'de signed'dır: 0xFD için toInt() -3 döndürür. Byte ile
        // karşılaştırmak XZ magic byte'ını tüm cihaz ABI'lerinde doğru tanır.
        val isXz = got >= 6 && prefix[0] == 0xFD.toByte() &&
            prefix[1] == '7'.code.toByte() && prefix[2] == 'z'.code.toByte() &&
            prefix[3] == 'X'.code.toByte() && prefix[4] == 'Z'.code.toByte() &&
            prefix[5] == 0x00.toByte()
        val isGzip = got >= 2 && prefix[0] == 0x1F.toByte() && prefix[1] == 0x8B.toByte()
        val isPlainTar = got == BLOCK && headerChecksumValid(prefix)
        val input: InputStream = when {
            isXz -> try {
                // KiB sınırı, kötücül XZ filtresinin gigabaytlarca RAM istemesini önler.
                org.tukaani.xz.XZInputStream(buffered, MAX_XZ_MEMORY_KIB)
            } catch (e: IOException) {
                throw TarPolicyException("XZ rootfs arşivi açılamadı: ${e.message}", e)
            }
            isGzip -> try {
                GZIPInputStream(buffered, 64 * 1024)
            } catch (e: IOException) {
                throw TarPolicyException("gzip rootfs arşivi açılamadı: ${e.message}", e)
            }
            isPlainTar -> buffered
            else -> throw TarPolicyException(unsupportedCompressionMessage(prefix, got))
        }
        var totalBytes = 0L
        var entries = 0
        var skipped = 0
        var pendingName: String? = null

        while (true) {
            val block = readBlockOrNull(input) ?: break
            val entry = parseHeader(block, pendingName)
                ?: throw TarPolicyException("bozuk tar başlığı")
            pendingName = null
            if (++entries > MAX_ENTRIES) {
                throw TarPolicyException("girdi sayısı sınırı aşıldı ($MAX_ENTRIES)")
            }

            when (entry.type) {
                '0', '\u0000', '7' -> { // normal dosya
                    totalBytes += copyFile(input, root, entry)
                    align(input, entry.size)
                }
                '5' -> { // dizin
                    skipFully(input, entry.size)
                    val dir = sanitizePath(root, entry.name)
                        ?: throw TarPolicyException("güvensiz dizin adı: ${entry.name}")
                    requireNoSymlinkAncestor(root, dir)
                    if (Files.isSymbolicLink(dir)) {
                        throw TarPolicyException("dizin yerine bağ var: ${entry.name}")
                    }
                    Files.createDirectories(dir)
                    setDirMode(dir)
                }
                '2' -> { // sembolik bağ (konuk-içi mutlak hedefler olağan)
                    skipFully(input, entry.size)
                    val link = sanitizePath(root, entry.name)
                        ?: throw TarPolicyException("güvensiz bağ adı: ${entry.name}")
                    val target = entry.linkName
                        ?: throw TarPolicyException("bağ hedefi yok: ${entry.name}")
                    // Bağ, mevcut bir sembolik bağın içine oluşturulamaz (zincir kaçışı).
                    // Mutlak hedefler konuk-içi yollar için olağandır (Alpine: bin/sh → /bin/busybox);
                    // güvenlik, YAZMANIN bağ üzerinden yapılmamasıyla sağlanır (copyFile).
                    requireNoSymlinkAncestor(root, link)
                    // Üst dizin yoksa oluştur (ata zinciri bağsız doğrulandı).
                    // Bağ oluşturma hatasını yutma: aksi hâlde arşiv "başarılı"
                    // görünür ama /bin/sh gibi kritik guest yolları eksik kalır.
                    if (link.toAbsolutePath().normalize() == root.toAbsolutePath().normalize()) {
                        throw TarPolicyException("rootfs kökü sembolik bağ olamaz: ${entry.name}")
                    }
                    try {
                        link.parent?.let { Files.createDirectories(it) }
                        Files.deleteIfExists(link)
                        Files.createSymbolicLink(link, Paths.get(target))
                    } catch (e: Exception) {
                        throw TarPolicyException(
                            "sembolik bağ oluşturulamadı: ${entry.name} -> $target",
                            e,
                        )
                    }
                }
                '1' -> { // sert bağ
                    skipFully(input, entry.size)
                    val link = sanitizePath(root, entry.name)
                    val target = entry.linkName?.let { sanitizePath(root, it) }
                    if (link != null && target != null) {
                        requireNoSymlinkAncestor(root, link)
                        runCatching { link.parent?.let { Files.createDirectories(it) } }
                        runCatching { Files.deleteIfExists(link) }
                        runCatching { Files.createLink(link, target) }
                    } else skipped++
                }
                'L' -> { // GNU longname: içerik bir sonraki girdinin adıdır
                    val bytes = ByteArray(entry.size.toInt().coerceAtMost(1 shl 20))
                    input.readFully(bytes)
                    align(input, entry.size)
                    pendingName = bytes.toString(Charsets.UTF_8).trimEnd('\u0000')
                }
                'x', 'g' -> { // PAX genişletilmiş başlık: yalnızca `path` kaydı
                    val bytes = ByteArray(entry.size.toInt().coerceAtMost(1 shl 20))
                    input.readFully(bytes)
                    align(input, entry.size)
                    pendingName = paxPath(bytes) ?: pendingName
                }
                else -> { // '3','4','6' cihaz/FIFO + bilinmeyen tipler: atla
                    skipFully(input, entry.size)
                    align(input, entry.size)
                    skipped++
                }
            }

            if (totalBytes > MAX_TOTAL_BYTES) {
                throw TarPolicyException("toplam boyut sınırı aşıldı ($MAX_TOTAL_BYTES)")
            }
        }
        return skipped
    }

    private fun unsupportedCompressionMessage(prefix: ByteArray, size: Int): String = when {
        size >= 3 && prefix[0] == 'B'.code.toByte() && prefix[1] == 'Z'.code.toByte() &&
            prefix[2] == 'h'.code.toByte() ->
            "bzip2 (.tar.bz2) desteklenmiyor; gzip, XZ (.tar.xz) veya düz .tar seçin"
        size >= 4 && prefix[0] == 0x28.toByte() && prefix[1] == 0xB5.toByte() &&
            prefix[2] == 0x2F.toByte() && prefix[3] == 0xFD.toByte() ->
            "Zstandard (.tar.zst) desteklenmiyor; gzip, XZ (.tar.xz) veya düz .tar seçin"
        else ->
            "rootfs arşiv biçimi tanınmadı; .tar.gz, .tar.xz veya düz .tar bekleniyordu. " +
                "URL HTML/hata sayfası döndürmüş ya da indirme bozulmuş olabilir"
    }

    /**
     * [path]'in kök ile arasındaki hiçbir ata dizin sembolik bağ değilse
     * geçer; aksi halde reddeder. Yazma ve dizin oluşturma böylece hiçbir
     * zaman bir bağ üzerinden host dosya sistemine taşmaz (rapor #5).
     */
    private fun requireNoSymlinkAncestor(root: Path, path: Path) {
        val rootNorm = root.toAbsolutePath().normalize()
        var p: Path? = path.toAbsolutePath().normalize().parent
        while (p != null && p != rootNorm && p.startsWith(rootNorm)) {
            if (Files.isSymbolicLink(p)) {
                throw TarPolicyException("sembolik bağ üzerinden erişim reddedildi: $p")
            }
            p = p.parent
        }
    }

    // ── Dahili: tar ikili biçimi ─────────────────────────────────────

    private fun copyFile(input: InputStream, root: Path, entry: Entry): Long {
        if (entry.size > MAX_FILE_BYTES) {
            throw TarPolicyException("dosya sınırı aşıldı: ${entry.name}")
        }
        val target = sanitizePath(root, entry.name)
            ?: throw TarPolicyException("güvensiz dosya adı: ${entry.name}")
        // Yazma YALNIZCA gerçek dizinler üzerinden: ata veya hedef bir sembolik
        // bağsa reddedilir; hedef bağ varsa üzerine değil, yerine yazılır.
        requireNoSymlinkAncestor(root, target)
        if (Files.isSymbolicLink(target)) Files.delete(target)
        val parent = target.parent
        if (parent != null) {
            if (Files.isRegularFile(parent, java.nio.file.LinkOption.NOFOLLOW_LINKS)) Files.delete(parent)
            Files.createDirectories(parent)
        }
        var remaining = entry.size
        val scratch = ByteArray(64 * 1024)
        Files.newByteChannel(
            target,
            StandardOpenOption.CREATE, StandardOpenOption.WRITE,
            StandardOpenOption.TRUNCATE_EXISTING,
            java.nio.file.LinkOption.NOFOLLOW_LINKS,
        ).use { ch ->
            while (remaining > 0) {
                val r = input.read(scratch, 0, minOf(scratch.size.toLong(), remaining).toInt())
                if (r < 0) throw EOFException("tar beklenmedik sona erdi")
                ch.write(java.nio.ByteBuffer.wrap(scratch, 0, r))
                remaining -= r
            }
        }
        setFileMode(target, entry.mode)
        return entry.size
    }

    private fun setFileMode(file: Path, mode: Int) {
        val exec = mode and 0b001001001 != 0  // 0o111 (owner/group/others exec)
        val perms = buildSet {
            add(PosixFilePermission.OWNER_READ)
            add(PosixFilePermission.OWNER_WRITE)
            if (exec) add(PosixFilePermission.OWNER_EXECUTE)
            add(PosixFilePermission.GROUP_READ)
            if (exec) add(PosixFilePermission.GROUP_EXECUTE)
            add(PosixFilePermission.OTHERS_READ)
            if (exec) add(PosixFilePermission.OTHERS_EXECUTE)
        }
        runCatching { Files.setPosixFilePermissions(file, perms) }
    }

    private fun setDirMode(dir: Path) {
        runCatching {
            Files.setPosixFilePermissions(
                dir,
                setOf(
                    PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.OWNER_EXECUTE, PosixFilePermission.GROUP_READ,
                    PosixFilePermission.GROUP_EXECUTE, PosixFilePermission.OTHERS_READ,
                    PosixFilePermission.OTHERS_EXECUTE,
                ),
            )
        }
    }

    private fun paxPath(bytes: ByteArray): String? {
        val text = bytes.toString(Charsets.UTF_8)
        for (record in text.split('\n')) {
            val idx = record.indexOf(" path=")
            if (idx >= 0) return record.substring(idx + 6).trimEnd('\r')
        }
        return null
    }

    private fun InputStream.readFully(buf: ByteArray, offIn: Int = 0, len: Int = buf.size - offIn) {
        var off = offIn
        val end = offIn + len
        while (off < end) {
            val r = read(buf, off, end - off)
            if (r < 0) throw EOFException("tar beklenmedik sona erdi")
            off += r
        }
    }

    private fun skipFully(input: InputStream, n: Long) {
        var remaining = n
        val scratch = ByteArray(64 * 1024)
        while (remaining > 0) {
            val r = input.read(scratch, 0, minOf(scratch.size.toLong(), remaining).toInt())
            if (r < 0) throw EOFException("tar beklenmedik sona erdi")
            remaining -= r
        }
    }

    /** 512-bayt blok sınırına pad güvenliği (kontenjanı atar). */
    private fun align(input: InputStream, size: Long) {
        val pad = ((BLOCK - (size % BLOCK)) % BLOCK).toInt()
        if (pad > 0) skipFully(input, pad.toLong())
    }

    private fun readBlockOrNull(input: InputStream): ByteArray? {
        val first = input.read()
        if (first < 0) return null
        val block = ByteArray(BLOCK)
        block[0] = first.toByte()
        try {
            input.readFully(block, 1, BLOCK - 1)
        } catch (_: EOFException) {
            return null
        }
        if (block.all { it == 0.toByte() }) {
            // Sıfır blok: arşiv sonu işareti olabilir — yine de okumaya
            // devam etme; concat arşivleri desteklemiyoruz (tek arşiv).
            return null
        }
        return block
    }

    private fun parseHeader(block: ByteArray, overrideName: String?): Entry? {
        if (!headerChecksumValid(block)) return null
        val typeRaw = block[156].toInt().toChar()
        val type = if (typeRaw == '\u0000') '0' else typeRaw
        val fullName = overrideName ?: run {
            val rawName = readString(block, 0, 100)
            val prefix = if (isUstar(block)) readString(block, 345, 155) else ""
            if (prefix.isNotEmpty()) "$prefix/$rawName" else rawName
        }
        if (fullName.isEmpty()) return null
        val size = readOctal(block, 124, 12) ?: 0L
        val mode = ((readOctal(block, 100, 8) ?: 0L).and(0b111111111111L)).toInt()  // 0o7777
        val linkName = if (type == '1' || type == '2') readString(block, 157, 100) else null
        return Entry(type = type, name = fullName, linkName = linkName, size = size, mode = mode)
    }

    private fun isUstar(block: ByteArray): Boolean =
        readString(block, 257, 6).startsWith("ustar")

    private fun readString(block: ByteArray, off: Int, len: Int): String {
        var end = off
        val limit = off + len
        while (end < limit && block[end] != 0.toByte()) end++
        return String(block, off, end - off, Charsets.UTF_8)
    }

    private fun readOctal(block: ByteArray, off: Int, len: Int): Long? {
        var value = 0L
        var any = false
        for (i in off until off + len) {
            val b = block[i].toInt() and 0xff
            if (b == 0 || b == ' '.code) {
                if (any) break else continue
            }
            if (b < '0'.code || b > '7'.code) return null
            value = (value shl 3) or (b - '0'.code).toLong()
            any = true
        }
        return if (any) value else null
    }

    private fun headerChecksumValid(block: ByteArray): Boolean {
        val stored = readOctal(block, 148, 8) ?: return false
        var sum = 0L
        for (i in 0 until BLOCK) {
            sum += if (i in 148 until 156) ' '.code.toLong()
            else (block[i].toInt() and 0xff).toLong()
        }
        return sum == stored
    }
}
