package com.xfolder.secure.vault.virt

import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption

/** Tek bir üst dizine sarılmış Linux rootfs arşivini güvenli biçimde açar. */
internal object RootfsArchiveLayout {
    /**
     * [extractedRoot] doğrudan rootfs değilse, yalnızca içinde tam bir rootfs
     * barındıran tek bir gerçek dizin varsa bu dizinin çocuklarını köke taşır.
     * Sembolik bağ sarmalayıcılar, karışık üst içerik ve eksik yapılar olduğu
     * gibi bırakılır; normal bütünlük denetimi bunları reddeder.
     *
     * @return Düzleştirme yapıldıysa sarmalayıcı dizinin adı, aksi hâlde null.
     */
    fun unwrapSingleRootfsDirectory(extractedRoot: File): String? {
        if (RootfsIntegrity.checkLayout(extractedRoot).ok) return null

        val children = extractedRoot.listFiles()?.toList() ?: return null
        if (children.size != 1) return null

        val wrapper = children.single()
        if (!wrapper.isDirectory || Files.isSymbolicLink(wrapper.toPath())) return null
        if (!RootfsIntegrity.checkLayout(wrapper).ok) return null

        val contents = wrapper.listFiles()
            ?: throw IOException("rootfs üst dizini okunamadı: ${safeName(wrapper.name)}")
        for (source in contents) {
            val destination = File(extractedRoot, source.name).toPath()
            if (Files.exists(destination, LinkOption.NOFOLLOW_LINKS)) {
                throw IOException("rootfs kökünde çakışan girdi: ${safeName(source.name)}")
            }
        }
        for (source in contents) {
            Files.move(source.toPath(), File(extractedRoot, source.name).toPath())
        }
        if (!Files.deleteIfExists(wrapper.toPath())) {
            throw IOException("rootfs üst dizini kaldırılamadı: ${safeName(wrapper.name)}")
        }
        return wrapper.name
    }

    private fun safeName(value: String): String = value
        .map { char -> if (char.code < 0x20 || char.code in 0x7f..0x9f) '?' else char }
        .joinToString("")
        .take(80)
}
