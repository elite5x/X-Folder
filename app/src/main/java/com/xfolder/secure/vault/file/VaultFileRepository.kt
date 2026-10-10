package com.xfolder.secure.vault.file

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import com.xfolder.secure.vault.crypto.VaultCrypto
import com.xfolder.secure.vault.crypto.VaultException
import com.xfolder.secure.vault.crypto.VaultFileFormat
import com.xfolder.secure.vault.desktop.DesktopApp
import com.xfolder.secure.vault.desktop.DesktopEntryParser
import com.xfolder.secure.vault.desktop.GuiIconResolver
import com.xfolder.secure.vault.desktop.SandboxConfig
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.security.MessageDigest
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Dosya türü (simge + açılış-davranışı seçimi). */
enum class VaultKind {
    DIRECTORY,
    ENCRYPTED,
    DESKTOP_APP,
    SCRIPT,
    TEXT,
    IMAGE,
    ARCHIVE,
    OTHER,
}

/** Ada göre tür sezimi (saf — test edilir). */
fun kindOf(name: String, isDir: Boolean): VaultKind {
    if (isDir) return VaultKind.DIRECTORY
    val lower = name.lowercase()
    return when {
        lower.endsWith(".xvf1") -> VaultKind.ENCRYPTED
        lower.endsWith(".desktop") -> VaultKind.DESKTOP_APP
        lower.endsWith(".sh") || lower.endsWith(".py") || lower.endsWith(".bash") -> VaultKind.SCRIPT
        lower.endsWith(".txt") || lower.endsWith(".md") || lower.endsWith(".log") ||
            lower.endsWith(".json") || lower.endsWith(".xml") || lower.endsWith(".conf") ||
            lower.endsWith(".cfg") || lower.endsWith(".ini") || lower.endsWith(".list") -> VaultKind.TEXT
        lower.endsWith(".png") || lower.endsWith(".jpg") || lower.endsWith(".jpeg") ||
            lower.endsWith(".webp") || lower.endsWith(".gif") || lower.endsWith(".bmp") -> VaultKind.IMAGE
        lower.endsWith(".zip") || lower.endsWith(".apk") -> VaultKind.ARCHIVE
        else -> VaultKind.OTHER
    }
}

/** Gezgin konumu: şifreli kasa ya da sandbox konuk-yolu. */
sealed interface BrowserLocation {
    data object Vault : BrowserLocation
    data class Sandbox(val guestPath: String) : BrowserLocation
}

/**
 * Konuk-yolu normalleştirme (saf — test edilir).
 * `.` yutulur, `..` kökte takılır (YUKARI KAÇIŞ YOK); mutlak-parça
 * tabanı sıfırlar (standart yol-birleştirme anlami).
 */
fun normalizeGuestPath(base: String, segment: String?): String {
    val parts = ArrayDeque<String>()
    fun push(p: String) {
        for (seg in p.split('/')) {
            when {
                seg.isEmpty() || seg == "." -> Unit
                seg == ".." -> if (parts.isNotEmpty()) parts.removeLast()
                else -> parts.addLast(seg)
            }
        }
    }
    push(base)
    if (segment != null) {
        if (segment.startsWith('/')) parts.clear()
        push(segment)
    }
    return "/" + parts.joinToString("/")
}

/**
 * Alt-dizine iniş (saf — test edilir; kanonik-hapsetmeli).
 * Kaçış/dosya/bozuk-ad → null. rootfs-içi symlinkler serbesttir
 * (modern debian `/bin → usr/bin`).
 */
fun childSandboxLocation(
    config: SandboxConfig,
    parent: BrowserLocation.Sandbox,
    name: String,
): BrowserLocation.Sandbox? {
    if (name.isEmpty() || name == "." || name == ".." || '/' in name || '\\' in name) {
        return null
    }
    val next = normalizeGuestPath(parent.guestPath, name)
    val dir = if (next == "/") {
        config.rootfsDir
    } else {
        config.guestToHost(next) ?: return null
    }
    return try {
        val rootCanon = config.rootfsDir.canonicalPath
        val dirCanon = dir.canonicalPath
        val inside = dirCanon == rootCanon || dirCanon.startsWith("$rootCanon/")
        if (inside && dir.isDirectory) BrowserLocation.Sandbox(next) else null
    } catch (_: Exception) {
        null
    }
}

/** Kasa dosya-adı temizliği (saf — test edilir). */
internal fun sanitizeFileName(displayName: String): String {
    val base = displayName.substringAfterLast('/').substringAfterLast('\\')
        .trim().trim('.')
    if (base.isEmpty()) return ""
    val sb = StringBuilder(base.length)
    for (c in base) {
        sb.append(if (c.isLetterOrDigit() || c in "._- +(),") c else '_')
    }
    val t = sb.toString().trim().trim('.')
    if (t.isEmpty()) return ""
    return t.take(64).trimEnd('.').ifEmpty { "dosya" }
}

/** POSIX tek-tırnak alıntısı (saf — test edilir). */
internal fun shellQuote(s: String): String = "'" + s.replace("'", "'\\''") + "'"

/** Betik-çalıştırma satırı: `cd <dizin> && <koşucu> <dosya>` (saf). */
internal fun buildRunCommand(guestDir: String, fileName: String): String {
    val runner = when {
        fileName.endsWith(".py") -> "python3"
        fileName.endsWith(".sh") -> "sh"
        else -> null
    }
    val cd = "cd ${shellQuote(guestDir)}"
    return if (runner != null) {
        "$cd && $runner ${shellQuote(fileName)}"
    } else {
        "$cd && ./${shellQuote(fileName)}"
    }
}

/**
 * XVF1 başlık-önizlemesi (SADECE GÖRÜNTÜLEME — yetkili doğrulama
 * çözme-anında `VaultFileFormat.parseHeader` ile yapılır).
 * @return açık-veri boyutu ya da tanınamazsa null.
 */
internal fun peekXvf1PlainLen(prefix: ByteArray): Long? {
    if (prefix.size < 12) return null
    if (prefix[0] != 'X'.code.toByte() || prefix[1] != 'V'.code.toByte() ||
        prefix[2] != 'F'.code.toByte() || prefix[3] != '1'.code.toByte()
    ) {
        return null
    }
    fun u16(i: Int): Int =
        ((prefix[i].toInt() and 0xFF) shl 8) or (prefix[i + 1].toInt() and 0xFF)
    if (u16(4) != 1) return null
    val aliasLen = u16(8)
    if (aliasLen <= 0 || aliasLen > 256) return null
    val wrappedOff = 10 + aliasLen
    if (prefix.size < wrappedOff + 2) return null
    val wrappedLen = u16(wrappedOff)
    if (wrappedLen < 28 || wrappedLen > 4096) return null
    val plainOff = wrappedOff + 2 + wrappedLen + 12
    if (prefix.size < plainOff + 8) return null
    var v = 0L
    for (i in 0 until 8) v = (v shl 8) or (prefix[plainOff + i].toLong() and 0xFF)
    return if (v < 0) null else v
}

/** Kasadaki zaman damgalı adın kullanıcıya gösterilecek özgün dosya adı. */
internal fun vaultDisplayName(storedName: String): String {
    val wrappedName = storedName.removeSuffix(".xvf1")
    val original = wrappedName.replace(Regex("-\\d{13}$"), "")
    return original.ifBlank { wrappedName.ifBlank { "dosya" } }
}

/** Liste satırı (ölümsüz). */
data class VaultEntry(
    val name: String,
    val location: BrowserLocation,
    val isDir: Boolean,
    val size: Long,
    val kind: VaultKind,
    val extra: String? = null,
)

/**
 * RAM'deki belge (izole izleyiciye verilir).
 * Baytlar memfd'den okunmuştur — açık-veri DİSKE YAZILMAMIŞTIR.
 * Düz sınıf (data değil): `ByteArray` değer-anlami taşımaz.
 */
class RamDocument(
    val name: String,
    val kind: VaultKind,
    val bytes: ByteArray,
    val fullSize: Long,
    val truncated: Boolean,
)

/**
 * X-Vault Dosya Yöneticisi — kasa + sandbox deposu (tekil).
 *
 *  - Kasa (`files/vault` dizinindeki `*.xvf1` blobları): şifreli liste; açılış
 *    `decryptToRam` → memfd → [RamDocument] (açık-veri RAM'dedir).
 *  - Sandbox (`<rootfs>/…`): konuk dosya-gezgini; TÜM yollar kanonik
 *    hapsetmelidir (symlink kaçışı dahil — [confinedGuestFile]).
 *  - İçe-aktarma: harici bayt → `VaultCrypto.encrypt` → `.xvf1`.
 *
 * Silme YALNIZCA `File.delete()` ile yapılır (dolu-dizin/symlink
 * özyinelemesi YOK — `deleteRecursively` kasıtlı yasak).
 */
@Singleton
class VaultFileRepository @Inject constructor(
    @ApplicationContext private val context: Context,
    private val config: SandboxConfig,
    private val crypto: VaultCrypto,
) {

    companion object {
        const val MAX_IMPORT_BYTES: Long = 64L * 1024L * 1024L
        const val MAX_EXPORT_BYTES: Long = MAX_IMPORT_BYTES
        const val MAX_VIEWER_BYTES: Long = 8L * 1024L * 1024L
        private const val MAX_LIST_ENTRIES = 2_000
        private const val HEADER_PEEK_BYTES = 16 * 1024
        private const val MAX_DESKTOP_BYTES = 256 * 1024

        fun formatSize(bytes: Long): String {
            val b = bytes.coerceAtLeast(0)
            return when {
                b < 1024 -> "$b B"
                b < 1024 * 1024 -> "${(b + 512) / 1024} KB"
                b < 1024 * 1024 * 1024 -> "${(b + 512 * 1024) / (1024 * 1024)} MB"
                else -> "${(b + 512 * 1024 * 1024) / (1024 * 1024 * 1024)} GB"
            }
        }
    }

    val vaultDir: File
        get() = File(context.filesDir, "vault")

    suspend fun list(location: BrowserLocation): List<VaultEntry> =
        withContext(Dispatchers.IO) {
            when (location) {
                is BrowserLocation.Vault -> listVault()
                is BrowserLocation.Sandbox -> listSandbox(location.guestPath)
            }
        }

    fun parentOf(location: BrowserLocation): BrowserLocation? =
        when (location) {
            is BrowserLocation.Vault -> null
            is BrowserLocation.Sandbox -> {
                val parent = normalizeGuestPath(location.guestPath, "..")
                if (parent == location.guestPath) null else BrowserLocation.Sandbox(parent)
            }
        }

    /**
     * Alt-dizine iniş (kanonik-hapsetmeli; kaçış/dosya → null).
     * rootfs-içi symlinkler serbesttir (modern debian `/bin → usr/bin`).
     */
    fun childLocation(parent: BrowserLocation.Sandbox, name: String): BrowserLocation.Sandbox? =
        childSandboxLocation(config, parent, name)

    /**
     * Kaynak URI baytını AES-256-GCM ile şifreleyip doğrular; kaynak sağlayıcı
     * silmeyi onaylarsa taşıma tamamlanır. Sağlayıcı silmeyi reddederse şifreli
     * staging kopyası geri alınır; sonuç belirsizse olası veri kaybını önlemek
     * için şifreli kopya korunur ve hata kullanıcıya bildirilir.
     */
    @Throws(VaultException::class)
    suspend fun importToVault(
        displayName: String,
        bytes: ByteArray,
        sourceUri: Uri,
    ): VaultEntry = withContext(Dispatchers.IO) {
        if (bytes.size.toLong() > MAX_IMPORT_BYTES) {
            throw VaultException(
                com.xfolder.secure.vault.crypto.VaultStatus.TOO_LARGE,
                "içe-aktarma sınırı aşıldı: ${bytes.size}",
            )
        }
        val safe = sanitizeFileName(displayName).ifEmpty { "dosya" }
        val stored = "$safe-${System.currentTimeMillis()}-${java.util.UUID.randomUUID().toString().take(8)}.xvf1"
        val blob = crypto.encrypt(bytes)
        var dest: File? = null
        var committed = false
        try {
            val dir = vaultDir
            if ((!dir.isDirectory && !dir.mkdirs()) || !dir.isDirectory) {
                throw IOException("Güvenli Depolama Kullanıcı Verileri dizini oluşturulamadı")
            }
            val encryptedFile = File(dir, stored)
            dest = encryptedFile
            if (!encryptedFile.createNewFile()) throw IOException("şifreli kasa dosyası oluşturulamadı")
            encryptedFile.outputStream().use { output ->
                output.write(blob)
                output.flush()
            }
            val storedBlob = encryptedFile.readBytes()
            try {
                if (!encryptedBlobMatches(storedBlob, bytes)) {
                    throw IOException("şifreli kopya doğrulanamadı; kaynak dosya değiştirilmedi")
                }
            } finally {
                storedBlob.fill(0)
            }

            when (VaultMoveTransaction.finishImport(encryptedFile) { deleteExternalSource(sourceUri) }) {
                VaultMoveTransaction.ImportOutcome.MOVED -> committed = true
                VaultMoveTransaction.ImportOutcome.SOURCE_REMAINS ->
                    throw IOException(
                        "kaynak sağlayıcı silmeyi reddetti; taşıma geri alındı ve kaynak yerinde kaldı",
                    )
                VaultMoveTransaction.ImportOutcome.OUTCOME_UNCERTAIN -> {
                    committed = true
                    throw IOException(
                        "kaynak silme sonucu belirsiz; veri kaybını önlemek için şifreli kopya kasada " +
                            "korundu ($stored); kaynakta kopya kalıp kalmadığını denetleyin",
                    )
                }
            }
            VaultEntry(
                name = stored,
                location = BrowserLocation.Vault,
                isDir = false,
                size = blob.size.toLong(),
                kind = VaultKind.ENCRYPTED,
                extra = "AES-256-GCM · ${formatSize(bytes.size.toLong())}",
            )
        } finally {
            blob.fill(0)
            if (!committed) dest?.let { runCatching { it.delete() } }
        }
    }

    private fun deleteExternalSource(uri: Uri): Boolean =
        if (DocumentsContract.isDocumentUri(context, uri)) {
            DocumentsContract.deleteDocument(context.contentResolver, uri)
        } else {
            context.contentResolver.delete(uri, null, null) > 0
        }

    /** GCM doğrulaması + uzunluk/hash eşitliğiyle saklanan payload'u denetler. */
    private fun encryptedBlobMatches(blob: ByteArray, plain: ByteArray): Boolean {
        return try {
            val header = VaultFileFormat.parseHeader(blob)
            if (header.plainLen != plain.size.toLong()) return false
            val expected = MessageDigest.getInstance("SHA-256").digest(plain)
            crypto.decryptToRam(blob, keyAlias = header.keyAlias).use { ram ->
                if (ram.sizeBytes != plain.size.toLong()) return false
                val actual = ram.openInputStream().use { input ->
                    val digest = MessageDigest.getInstance("SHA-256")
                    val buffer = ByteArray(32 * 1024)
                    try {
                        while (true) {
                            val count = input.read(buffer)
                            if (count < 0) break
                            digest.update(buffer, 0, count)
                        }
                        digest.digest()
                    } finally {
                        buffer.fill(0)
                    }
                }
                MessageDigest.isEqual(expected, actual)
            }
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Kasa girdisini, kullanıcının SAF ile seçtiği hedefe düz biçimde dışa
     * aktarır. Açık veri yalnızca mühürlü memfd ve akış tamponlarında bulunur;
     * uygulama kendi özel dizinine hiçbir zaman plaintext yazmaz.
     */
    suspend fun exportVaultFile(entry: VaultEntry, destination: Uri): String =
        withContext(Dispatchers.IO) {
            require(entry.location is BrowserLocation.Vault && !entry.isDir) {
                "yalnızca kasa dosyaları dışa aktarılabilir"
            }
            requireValidStoredName(entry.name)
            val source = vaultFileOf(entry)
            if (!source.isFile || source.length() > MAX_EXPORT_BYTES + 8192L) {
                throw IOException("kasa dosyası yok veya dışa aktarma sınırını aşıyor")
            }
            if (destination.scheme != "content") {
                throw IOException("belge seçici geçerli bir hedef döndürmedi")
            }

            val blob = source.readBytes()
            try {
                crypto.decryptToRam(blob).use { ram ->
                    if (ram.sizeBytes > MAX_EXPORT_BYTES) {
                        throw IOException(
                            "dışa aktarma sınırı aşıldı (${formatSize(MAX_EXPORT_BYTES)})",
                        )
                    }
                    val output = context.contentResolver.openOutputStream(destination, "wt")
                        ?: throw IOException("hedef dosya yazmaya açılamadı")
                    try {
                        output.use { out ->
                            val buffer = ByteArray(64 * 1024)
                            try {
                                ram.openInputStream().use { input ->
                                    var written = 0L
                                    while (written < ram.sizeBytes) {
                                        val n = input.read(
                                            buffer,
                                            0,
                                            minOf(buffer.size.toLong(), ram.sizeBytes - written).toInt(),
                                        )
                                        if (n < 0) {
                                            throw IOException("çözülmüş dosya eksik okundu")
                                        }
                                        out.write(buffer, 0, n)
                                        written += n
                                    }
                                    if (input.read() != -1) {
                                        throw IOException("çözülmüş dosya beklenenden uzun")
                                    }
                                }
                            } finally {
                                buffer.fill(0)
                            }
                        }
                    } catch (t: Throwable) {
                        runCatching { context.contentResolver.delete(destination, null, null) }
                        throw t
                    }
                    val displayName = vaultDisplayName(entry.name)
                    if (!source.delete()) {
                        val destinationRemoved = runCatching {
                            context.contentResolver.delete(destination, null, null) > 0
                        }.getOrDefault(false)
                        val rollback = if (destinationRemoved) {
                            "dış kopya geri alındı; şifreli kasa kopyası korundu"
                        } else {
                            "dış kopya oluşturuldu ve şifreli kasa kopyası korundu; iki konumu da denetleyin"
                        }
                        throw IOException("dışa aktarma tamamlandı ancak kasa kopyası silinemedi; $rollback")
                    }
                    displayName
                }
            } finally {
                blob.fill(0)
            }
        }

    /**
     * Dosya yöneticisindeki dışa aktarma eylemi: Kasa girdisi çözülür, Sandbox
     * girdisi ise rootfs hapsedilmesini koruyarak ham dosyadan akıtılır.
     */
    suspend fun exportFile(entry: VaultEntry, destination: Uri): String =
        when (entry.location) {
            is BrowserLocation.Vault -> exportVaultFile(entry, destination)
            is BrowserLocation.Sandbox -> exportSandboxFile(entry, destination)
        }

    private suspend fun exportSandboxFile(entry: VaultEntry, destination: Uri): String =
        withContext(Dispatchers.IO) {
            val location = entry.location as? BrowserLocation.Sandbox
                ?: throw IOException("Sandbox konumu gerekli")
            if (entry.isDir) throw IOException("dizin dışa aktarılamaz")
            if (destination.scheme != "content") {
                throw IOException("belge seçici geçerli bir hedef döndürmedi")
            }
            val source = confinedGuestFile(location.guestPath, entry.name)
                ?: throw IOException("Sandbox dosyası yok veya güvenli yol dışında")
            val expected = source.length()
            if (expected < 0 || expected > MAX_EXPORT_BYTES) {
                throw IOException("dışa aktarma sınırı aşıldı (${formatSize(MAX_EXPORT_BYTES)})")
            }
            val output = context.contentResolver.openOutputStream(destination, "wt")
                ?: throw IOException("hedef dosya yazmaya açılamadı")
            val buffer = ByteArray(64 * 1024)
            try {
                output.use { out ->
                    source.inputStream().use { input ->
                        var written = 0L
                        while (written < expected) {
                            val n = input.read(
                                buffer,
                                0,
                                minOf(buffer.size.toLong(), expected - written).toInt(),
                            )
                            if (n < 0) throw IOException("Sandbox dosyası eksik okundu")
                            out.write(buffer, 0, n)
                            written += n
                        }
                        if (input.read() != -1) {
                            throw IOException("Sandbox dosyası kopyalanırken değişti")
                        }
                    }
                }
            } catch (t: Throwable) {
                runCatching { context.contentResolver.delete(destination, null, null) }
                throw t
            } finally {
                buffer.fill(0)
            }
            sanitizeFileName(entry.name).ifBlank { "dosya" }
        }

    /**
     * Kasa dosyasını RAM'de açar (memfd → [RamDocument]).
     * @throws VaultException okuma/çözme arızasında.
     */
    // ════════════════════════════════════════════════════════════════
    //  KURTARMA ZARFI API'Sİ (Crypt14 modeli — bkz. RecoveryEnvelope)
    // ════════════════════════════════════════════════════════════════

    private val RECOVERY_SUFFIX: String = ".rec"

    private fun vaultFileOf(entry: VaultEntry): File = File(vaultDir, entry.name)

    private fun recoveryFileOf(entry: VaultEntry): File =
        File(vaultDir, entry.name + RECOVERY_SUFFIX)

    /** Bu kasa girdisi için parola-kurtarma zarfı var mı? */
    fun hasRecoveryEnvelope(entry: VaultEntry): Boolean =
        runCatching { recoveryFileOf(entry).isFile }.getOrDefault(false)

    /**
     * Parola-kurtarmayı ETKİNLEŞTİRİR: mevcut DEK, kullanıcının parolasından
     * türetilen anahtarla ikinci kez sarılıp `.rec` yan-dosyasına yazılır.
     * Ana XVF1 DEĞİŞMEZ. Parola saklanmaz (Crypt14 modeli).
     *
     * @throws VaultException KEYSTORE/MALFORMED — DEK çözülemediyse vb.
     */
    suspend fun enableRecoveryPassphrase(entry: VaultEntry, passphrase: CharArray): Unit =
        withContext(Dispatchers.IO) {
            requireValidStoredName(entry.name)
            val f = vaultFileOf(entry)
            if (!f.isFile) {
                throw VaultException(
                    com.xfolder.secure.vault.crypto.VaultStatus.MALFORMED,
                    "kasa dosyası yok: ${entry.name}",
                )
            }
            val (alias, wrapped) = crypto.extractDekParts(f.readBytes())
            val dek = crypto.unwrapDekByKeystore(alias, wrapped)
            try {
                val envelope = com.xfolder.secure.vault.crypto.RecoveryEnvelope.create(
                    dek = dek,
                    passphrase = passphrase,
                    aad = entry.name,
                )
                recoveryFileOf(entry).writeBytes(envelope)
            } finally {
                dek.fill(0)
            }
        }

    /** Parola-kurtarmayı KAPATIR (`.rec` silinir; ana dosya korunur). */
    fun disableRecoveryPassphrase(entry: VaultEntry): Boolean =
        runCatching { recoveryFileOf(entry).delete() }.getOrDefault(false)

    /**
     * KURTARMA PAROLASINI DOĞRULAR (KEK'e dokunmadan): zarf açılıp DEK
     * çözülür ve sabit-zamanlı karşılaşırmayla mevcut sarılı DEK ile
     * tutarlılık denetlenir → UI "parola doğru" göstergesi.
     */
    suspend fun verifyRecoveryPassphrase(entry: VaultEntry, passphrase: CharArray): Boolean =
        withContext(Dispatchers.IO) {
            val rec = recoveryFileOf(entry)
            if (!rec.isFile) return@withContext false
            runCatching {
                val dek = com.xfolder.secure.vault.crypto.RecoveryEnvelope.unwrap(
                    rec.readBytes(), passphrase, aad = entry.name,
                )
                try {
                    val (alias, wrapped) = crypto.extractDekParts(vaultFileOf(entry).readBytes())
                    val keystoreDek = crypto.unwrapDekByKeystore(alias, wrapped)
                    try { constantTimeEquals(dek, keystoreDek) } finally { keystoreDek.fill(0) }
                } finally { dek.fill(0) }
            }.getOrDefault(false)
        }

    /**
     * KASA TAŞIMA/KURTARMA: Keystore kaybında (cihaz değişimi) parola-zarfı
     * ile DEK çözülür, blob GÜNCEL cihaz-anahtarıyla yeniden sarılır ve ana
     * dosya yerinde değiştirilir. Yük baytları değişmez (aynı DEK).
     */
    suspend fun restoreWithRecoveryPassphrase(entry: VaultEntry, passphrase: CharArray): Unit =
        withContext(Dispatchers.IO) {
            requireValidStoredName(entry.name)
            val rec = recoveryFileOf(entry)
            if (!rec.isFile) {
                throw VaultException(
                    com.xfolder.secure.vault.crypto.VaultStatus.MALFORMED,
                    "kurtarma zarfı yok: ${entry.name}",
                )
            }
            val f = vaultFileOf(entry)
            val newBlob = crypto.rekeyWithRecovery(
                oldBlob = f.readBytes(),
                envelope = rec.readBytes(),
                passphrase = passphrase,
                aad = entry.name,
            )
            // Atomik-değişim: tmp → rename (yarım-yazma riski yok).
            val tmp = File(vaultDir, entry.name + ".tmp")
            tmp.writeBytes(newBlob)
            if (!tmp.renameTo(f)) {
                tmp.delete()
                throw VaultException(
                    com.xfolder.secure.vault.crypto.VaultStatus.KEYSTORE,
                    "kasa dosyası değiştirilemedi",
                )
            }
        }

    private fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) diff = diff or (a[i].toInt() xor b[i].toInt())
        return diff == 0
    }

    /**
     * Kasa dosyasını RAM'de açar (memfd → [RamDocument]).
     * @throws VaultException okuma/çözme arızasında.
     */
    @Throws(VaultException::class)
    suspend fun openVaultFile(entry: VaultEntry): RamDocument =
        withContext(Dispatchers.IO) {
            requireValidStoredName(entry.name)
            val f = File(vaultDir, entry.name)
            if (!f.isFile || f.length() > MAX_IMPORT_BYTES + 8192) {
                throw VaultException(
                    com.xfolder.secure.vault.crypto.VaultStatus.TOO_LARGE,
                    "kasa dosyası açılamaz: ${entry.name}",
                )
            }
            val blob = f.readBytes()
            crypto.decryptToRam(blob).use { ram ->
                val display = vaultDisplayName(entry.name)
                val kind = kindOf(display, false)
                readRamCapped(ram, display, kind)
            }
        }

    /**
     * Sandbox dosyasını izleyiciye okur (hapsetmeli, tavanlı).
     * @return null: yol kaçışı/kayıp dosya.
     */
    suspend fun readSandboxFile(guestPath: String, name: String): RamDocument? =
        withContext(Dispatchers.IO) {
            val f = confinedGuestFile(guestPath, name) ?: return@withContext null
            val len = try {
                f.length()
            } catch (_: Exception) {
                return@withContext null
            }
            if (len < 0 || len > MAX_VIEWER_BYTES * 8) return@withContext null
            val cap = MAX_VIEWER_BYTES.coerceAtMost(len.coerceAtLeast(0))
            val bytes = try {
                f.inputStream().use { stream -> readCapped(stream, cap) }
            } catch (_: Exception) {
                return@withContext null
            }
            RamDocument(name, kindOf(name, false), bytes, len, len > bytes.size)
        }

    /** `.desktop` dosyasını başlatılabilir uygulamaya çevirir (null: bozuk). */
    suspend fun readDesktopApp(guestPath: String, name: String): DesktopApp? =
        withContext(Dispatchers.IO) {
            val f = confinedGuestFile(guestPath, name) ?: return@withContext null
            val len = try {
                f.length()
            } catch (_: Exception) {
                return@withContext null
            }
            if (len <= 0 || len > MAX_DESKTOP_BYTES) return@withContext null
            val text = try {
                f.readText(Charsets.UTF_8)
            } catch (_: Exception) {
                return@withContext null
            }
            val e = DesktopEntryParser.parse(text, name) ?: return@withContext null
            DesktopApp(
                id = "fm:$guestPath/$name",
                name = e.name,
                comment = e.comment,
                execArgv = e.execArgv,
                iconFile = GuiIconResolver.resolve(e.icon, config),
                categories = e.categories,
                terminalApp = e.terminalApp,
                sourceName = name,
            )
        }

    /**
     * Silme: YALNIZCA düz-dosya + `File.delete()`.
     * Dizinler reddedilir (v1 — özyineleme yok).
     */
    suspend fun delete(entry: VaultEntry): Boolean =
        withContext(Dispatchers.IO) {
            if (entry.isDir) return@withContext false
            try {
                when (val loc = entry.location) {
                    is BrowserLocation.Vault -> {
                        requireValidStoredName(entry.name)
                        File(vaultDir, entry.name).delete()
                    }
                    is BrowserLocation.Sandbox -> {
                        val f = confinedGuestFile(loc.guestPath, entry.name)
                            ?: return@withContext false
                        if (!f.isFile) return@withContext false
                        f.delete()
                    }
                }
            } catch (_: Exception) {
                false
            }
        }

    // ─────────────────────────────────────────────
    //  İç yardımcılar
    // ─────────────────────────────────────────────

    private fun listVault(): List<VaultEntry> {
        val dir = vaultDir
        try {
            dir.mkdirs()
        } catch (_: Exception) {
            return emptyList()
        }
        val files = try {
            dir.listFiles()
                ?.filter { it.isFile && it.name.endsWith(".xvf1") }
                ?.sortedBy { it.name.lowercase() }
                ?: emptyList()
        } catch (_: Exception) {
            return emptyList()
        }
        return files.take(MAX_LIST_ENTRIES).map { f ->
            VaultEntry(
                name = f.name,
                location = BrowserLocation.Vault,
                isDir = false,
                size = safeLength(f),
                kind = VaultKind.ENCRYPTED,
                extra = peekPlainText(f),
            )
        }
    }

    private fun listSandbox(guestPath: String): List<VaultEntry> {
        val loc = BrowserLocation.Sandbox(normalizeGuestPath("/", guestPath))
        val dir = if (loc.guestPath == "/") {
            config.rootfsDir
        } else {
            config.guestToHost(loc.guestPath) ?: return emptyList()
        }
        val files = try {
            dir.listFiles()
                ?.sortedWith(compareBy({ !it.isDirectory }, { it.name.lowercase() }))
                ?: emptyList()
        } catch (_: Exception) {
            return emptyList()
        }
        return files.take(MAX_LIST_ENTRIES).map { f ->
            val link = try {
                Files.isSymbolicLink(f.toPath())
            } catch (_: Exception) {
                false
            }
            // Bağlantılar izlenir (debian `/bin → usr/bin`); kaçış-güvenliği
            // iniş-anında kanonik-içerme ile sağlanır (childLocation).
            val isDir = f.isDirectory
            VaultEntry(
                name = f.name,
                location = loc,
                isDir = isDir,
                size = if (isDir) 0 else safeLength(f),
                kind = kindOf(f.name, isDir),
                extra = if (link) "bağlantı" else desktopDisplayName(f),
            )
        }
    }

    /** `.desktop` görünen-adı (liste zenginleştirmesi; arızada null). */
    private fun desktopDisplayName(f: File): String? {
        if (!f.name.endsWith(".desktop")) return null
        return try {
            if (!f.isFile || f.length() > MAX_DESKTOP_BYTES || f.length() <= 0) return null
            val e = DesktopEntryParser.parse(f.readText(Charsets.UTF_8), f.name)
                ?: return null
            e.name.takeIf { it != f.name }
        } catch (_: Exception) {
            null
        }
    }

    /** XVF1 açık-boyut önizlemesi (`açık 12 KB` ya da null). */
    private fun peekPlainText(f: File): String? {
        return try {
            if (!f.isFile || f.length() <= 0) return null
            val n = HEADER_PEEK_BYTES.toLong().coerceAtMost(f.length()).toInt()
            val prefix = ByteArray(n)
            var off = 0
            f.inputStream().use { stream ->
                while (off < n) {
                    val r = stream.read(prefix, off, n - off)
                    if (r < 0) break
                    off += r
                }
            }
            val plain = peekXvf1PlainLen(prefix.copyOf(off)) ?: return null
            "açık ${formatSize(plain)}"
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Hapsetmeli konuk-dosyası çözümleme: ad-temizliği + kanonik-içerme.
     * rootfs-dışı hedef (symlink kaçışı dahil) → null.
     */
    private fun confinedGuestFile(guestPath: String, name: String): File? {
        if (name.isEmpty() || name == "." || name == ".." || '/' in name || '\\' in name) {
            return null
        }
        val next = normalizeGuestPath(guestPath, name)
        val f = config.guestToHost(next) ?: return null
        return try {
            val rootCanon = config.rootfsDir.canonicalPath
            val canon = f.canonicalPath
            val inside = canon == rootCanon || canon.startsWith("$rootCanon/")
            if (inside && f.isFile) f else null
        } catch (_: Exception) {
            null
        }
    }

    private fun requireValidStoredName(name: String) {
        require(name.isNotEmpty() && '/' !in name && '\\' !in name && name != "." && name != "..") {
            "geçersiz kasa adı"
        }
    }

    private fun safeLength(f: File): Long =
        try {
            f.length().coerceAtLeast(0)
        } catch (_: Exception) {
            0
        }

    private fun readRamCapped(
        ram: com.xfolder.secure.vault.crypto.SecureRamFile,
        display: String,
        kind: VaultKind,
    ): RamDocument {
        val full = ram.sizeBytes.coerceAtLeast(0)
        return if (full <= MAX_VIEWER_BYTES) {
            RamDocument(display, kind, ram.copyToHeap(), full, false)
        } else {
            val bytes = ram.openInputStream().use { stream ->
                readCapped(stream, MAX_VIEWER_BYTES)
            }
            RamDocument(display, kind, bytes, full, true)
        }
    }

    private fun readCapped(stream: java.io.InputStream, cap: Long): ByteArray {
        val out = java.io.ByteArrayOutputStream(cap.coerceAtMost(1024 * 1024).toInt().coerceAtLeast(1024))
        val buf = ByteArray(32 * 1024)
        var remaining = cap
        while (remaining > 0) {
            val r = stream.read(buf, 0, buf.size.toLong().coerceAtMost(remaining).toInt())
            if (r < 0) break
            out.write(buf, 0, r)
            remaining -= r
        }
        return out.toByteArray()
    }
}
