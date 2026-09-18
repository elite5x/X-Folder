package com.xfolder.secure.vault.crypto

import android.os.ParcelFileDescriptor
import java.io.Closeable
import java.io.FileInputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel

/**
 * X-Vault Modül 1 — RAM-disk dosya tanıtıcısı.
 *
 * Çözülmüş veri fiziksel depolamada DEĞİL, anonim bellekte (memfd) yaşar;
 * bu sınıf FD'nin sahipliğini üstlenir ([Closeable] — `use {}` ile kapatın).
 *
 * Tüketim yolları (güvenli → daha az güvenli sırayla):
 *  1. [fdInt] + görüntüleyiciye FD aktarma (sıfır kopya, önerilen).
 *  2. [mapReadOnly] — salt-okunur bellek eşleme (kopyasız okuma).
 *  3. [openInputStream] — akışla okuma (ara tamponlar oluşur).
 *  4. [copyToHeap] — DİKKAT: veriyi Java heap'ine çıkarır; son çaredir.
 *
 * Sahiplik kuralı: okuma yardımcıları ([mapReadOnly], [copyToHeap]) içeride
 * FD'yi dup'lar; bu nesnenin FD'si yalnızca [close] ya da [openInputStream]
 * (sahiplik devri) ile kapanır.
 */
class SecureRamFile private constructor(
    private var pfd: ParcelFileDescriptor?,
    /** Açık veri boyutu (bayt). */
    val sizeBytes: Long,
) : Closeable {

    companion object {
        /**
         * Native'den dönen ham FD'nin sahipliğini alır.
         * @throws VaultException fd negatifse (native hata kodu içerir).
         */
        @Throws(VaultException::class)
        fun adopt(fd: Int, sizeBytes: Long): SecureRamFile {
            if (fd < 0) {
                throw VaultException(
                    -fd,
                    "native decrypt başarısız: ${VaultStatus.messageFor(-fd)}",
                )
            }
            require(sizeBytes >= 0) { "negatif boyut" }
            return try {
                SecureRamFile(ParcelFileDescriptor.adoptFd(fd), sizeBytes)
            } catch (e: Exception) {
                // Adopt başarısızsa FD'yi sızdırmadan kapat.
                runCatching { NativeVault.nativeCloseFd(fd) }
                throw VaultException(VaultStatus.IO, "FD sahiplenilemedi: ${e.message}", e)
            }
        }
    }

    /** Ham FD numarası (görüntüleyici/işleyici bileşenlere aktarmak için). */
    val fdInt: Int get() = pfd?.fd ?: -1

    val isClosed: Boolean get() = pfd == null

    /**
     * Paylaşım için bağımsız FD kopyası (orijinal bu nesnede kalır,
     * dönen nesne ayrı kapatılmalıdır).
     */
    @Throws(VaultException::class)
    fun duplicateForSharing(): ParcelFileDescriptor {
        val current = pfd ?: throw VaultException(VaultStatus.IO, "dosya kapalı")
        return dupFd(current)
    }

    /**
     * Salt-okunur akış. DİKKAT: sahiplik akışa geçer — akış kapatıldığında
     * FD kapanır ve bu nesne artık kullanılamaz (use zincirine dikkat).
     * Native katman offset'i 0'a sarmıştır; akış baştan okur.
     */
    @Throws(VaultException::class)
    fun openInputStream(): InputStream {
        val current = pfd ?: throw VaultException(VaultStatus.IO, "dosya kapalı")
        pfd = null // Sahiplik akışa devredildi.
        return try {
            ParcelFileDescriptor.AutoCloseInputStream(current)
        } catch (e: Exception) {
            runCatching { current.close() }
            throw VaultException(VaultStatus.IO, "akış açılamadı: ${e.message}", e)
        }
    }

    /**
     * Salt-okunur bellek eşleme (kopyasız okuma).
     *
     * NOT (dürüst API): public Android API'sinde deterministik munmap yoktur
     * (eşleme GC ile çözülür). Kısa ömürlü, küçük-orta Yüklerde kullanın;
     * deterministik imha gerekiyorsa ham FD'yi native tüketiciye aktarın ve
     * [close] ile FD'yi kapatın (sayfalar çekirdeğe iade edilir).
     */
    @Throws(VaultException::class)
    fun mapReadOnly(): ByteBuffer {
        val current = pfd ?: throw VaultException(VaultStatus.IO, "dosya kapalı")
        if (sizeBytes == 0L) {
            // Boş yük: eşleme yerine boş salt-okunur tampon (birörnek API).
            return ByteBuffer.allocate(0).asReadOnlyBuffer()
        }
        if (sizeBytes > Int.MAX_VALUE) {
            throw VaultException(VaultStatus.TOO_LARGE, "mmap için çok büyük: $sizeBytes")
        }
        // Dup üzerinde eşleme: kanal kapansa bile eşleme yaşar
        // (mmap fd'den bağımsızdır); orijinal FD bu nesnede kalır.
        val dup = dupFd(current)
        try {
            FileInputStream(dup.fileDescriptor).use { fis ->
                return fis.channel.map(FileChannel.MapMode.READ_ONLY, 0, sizeBytes)
            }
        } catch (e: Exception) {
            throw VaultException(VaultStatus.IO, "mmap başarısız: ${e.message}", e)
        } finally {
            // Akış kapanışı dup'u kapatmıştır; ikinci kapatma zararsızdır.
            runCatching { dup.close() }
        }
    }

    /**
     * TEHLİKELİ: tüm içeriği Java heap'ine kopyalar. GC'ye kadar bellek
     * temizlenemez; büyük dosyalar OOM'a yol açabilir. Yalnızca küçük
     * metin/JSON gibi yüklerde, son çare olarak kullanın.
     */
    @Throws(VaultException::class)
    fun copyToHeap(): ByteArray {
        val current = pfd ?: throw VaultException(VaultStatus.IO, "dosya kapalı")
        if (sizeBytes > Int.MAX_VALUE) {
            throw VaultException(VaultStatus.TOO_LARGE, "heap'e çıkarılamayacak kadar büyük")
        }
        // Dup üzerinde okuma: orijinal FD ve offset'i etkilenmez.
        val dup = dupFd(current)
        try {
            ParcelFileDescriptor.AutoCloseInputStream(dup).use { stream ->
                val out = stream.readBytes()
                if (out.size.toLong() != sizeBytes) {
                    out.fill(0)
                    throw VaultException(
                        VaultStatus.IO,
                        "eksik okuma: ${out.size}/$sizeBytes",
                    )
                }
                return out
            }
        } catch (e: VaultException) {
            throw e
        } catch (e: Exception) {
            throw VaultException(VaultStatus.IO, "okuma başarısız: ${e.message}", e)
        }
    }

    /** FD'yi kapatır ve RAM sayfalarını çekirdeğe iade eder (idempotent). */
    override fun close() {
        val current = pfd
        pfd = null
        if (current != null) {
            runCatching { current.close() }
        }
    }

    /**
     * FD kopyalama: `ParcelFileDescriptor.dup()` (API 13+).
     * NOT: API 37'de `ParcelFileDescriptor(FileDescriptor)` YAPICISI KALDIRILDI
     * (artık tek public yapıcı `ParcelFileDescriptor(ParcelFileDescriptor)`);
     * bu yüzden fabrika metodu kullanılır.
     */
    @Throws(VaultException::class)
    private fun dupFd(src: ParcelFileDescriptor): ParcelFileDescriptor {
        return try {
            src.dup()
        } catch (e: Exception) {
            throw VaultException(VaultStatus.IO, "FD dup'lanamadı: ${e.message}", e)
        }
    }
}
