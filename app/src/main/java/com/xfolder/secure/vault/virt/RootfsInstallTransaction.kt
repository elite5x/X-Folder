package com.xfolder.secure.vault.virt

import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption

/** Rootfs yerleşimini yedekli ve yarıda-kalmaya dayanıklı yapar. */
internal object RootfsInstallTransaction {
    enum class RecoveryAction {
        NONE,
        RESTORED_PREVIOUS,
        PROMOTED_STAGING,
        STALE_FILES_CLEANED,
        CLEANUP_PENDING,
    }

    fun stagingPath(rootfs: File): File = sibling(rootfs, ".staging")

    /** Staging'i takip etmeden temizler; yoksa başarı sayılır. */
    fun clearStaging(rootfs: File): Boolean = deleteNoFollow(stagingPath(rootfs))

    private fun previousPath(rootfs: File): File = sibling(rootfs, ".previous")

    /**
     * Önceki kurulum sonrasında süreç kapanmışsa sağlam rootfs'i geri alır.
     * Rootfs geçerliyse yarım kalmış staging/backup artıkları temizlenir.
     */
    fun recover(rootfs: File): RecoveryAction {
        val staging = stagingPath(rootfs)
        val previous = previousPath(rootfs)
        if (RootfsIntegrity.check(rootfs).ok) {
            val stale = listOf(staging, previous).filter(::existsNoFollow)
            if (stale.isEmpty()) return RecoveryAction.NONE
            val cleaned = stale.all(::deleteNoFollow)
            return if (cleaned) RecoveryAction.STALE_FILES_CLEANED else RecoveryAction.CLEANUP_PENDING
        }

        if (RootfsIntegrity.check(previous).ok) {
            val displaced = moveAsideIfPresent(rootfs, "recovery")
            if (!previous.renameTo(rootfs)) {
                restoreAside(displaced, rootfs)
                throw IOException("önceki rootfs geri yüklenemedi: ${previous.path}")
            }
            if (existsNoFollow(staging)) deleteNoFollow(staging)
            return RecoveryAction.RESTORED_PREVIOUS
        }

        if (RootfsIntegrity.check(staging).ok) {
            val displaced = moveAsideIfPresent(rootfs, "recovery")
            if (!staging.renameTo(rootfs)) {
                restoreAside(displaced, rootfs)
                throw IOException("doğrulanmış staging rootfs yerleştirilemedi: ${staging.path}")
            }
            return RecoveryAction.PROMOTED_STAGING
        }
        return RecoveryAction.NONE
    }

    /**
     * Doğrulanmış staging'i etkin rootfs yapar. Eski rootfs, yeni yerleşim
     * doğrulanana dek `.previous` altında kalır; rename hatasında geri alınır.
     * @return Eski rootfs yedeği başarıyla temizlendiyse true.
     */
    fun promote(rootfs: File, staging: File = stagingPath(rootfs)): Boolean {
        val stagedCheck = RootfsIntegrity.check(staging)
        if (!stagedCheck.ok) {
            throw IOException("staging rootfs doğrulanmadı: ${stagedCheck.detail}")
        }

        val previous = previousPath(rootfs)
        if (existsNoFollow(previous) && !deleteNoFollow(previous)) {
            throw IOException("eski rootfs yedeği temizlenemedi: ${previous.path}")
        }

        val hadRootfs = existsNoFollow(rootfs)
        if (hadRootfs && !rootfs.renameTo(previous)) {
            throw IOException("mevcut rootfs yedeğe taşınamadı: ${rootfs.path}")
        }

        try {
            if (!staging.renameTo(rootfs)) {
                throw IOException("staging rootfs yerleştirilemedi: ${staging.path}")
            }
            val installedCheck = RootfsIntegrity.check(rootfs)
            if (!installedCheck.ok) {
                throw IOException("yerleştirilen rootfs doğrulanmadı: ${installedCheck.detail}")
            }
        } catch (failure: IOException) {
            val failedRoot = runCatching { moveAsideIfPresent(rootfs, "failed") }.getOrNull()
            if (hadRootfs && existsNoFollow(previous) && !previous.renameTo(rootfs)) {
                failure.addSuppressed(IOException("önceki rootfs geri alınamadı: ${previous.path}"))
            } else if (!hadRootfs && failedRoot != null) {
                // İlk kurulum başarısızsa hatalı yerleşimi silme; tanı/kurtarma için sakla.
            }
            throw failure
        }

        return !existsNoFollow(previous) || deleteNoFollow(previous)
    }

    private fun sibling(file: File, suffix: String): File {
        val parent = file.parentFile ?: throw IOException("rootfs üst dizini yok: ${file.path}")
        return File(parent, file.name + suffix)
    }

    private fun existsNoFollow(file: File): Boolean =
        Files.exists(file.toPath(), LinkOption.NOFOLLOW_LINKS)

    private fun deleteNoFollow(file: File): Boolean = try {
        if (Files.isSymbolicLink(file.toPath())) Files.deleteIfExists(file.toPath())
        else !file.exists() || file.deleteRecursively()
    } catch (_: Exception) {
        false
    }

    private fun moveAsideIfPresent(file: File, suffix: String): File? {
        if (!existsNoFollow(file)) return null
        val parent = file.parentFile ?: throw IOException("rootfs üst dizini yok: ${file.path}")
        val base = "${file.name}.$suffix"
        var target = File(parent, "$base-${System.currentTimeMillis()}")
        var serial = 0
        while (existsNoFollow(target)) {
            serial++
            target = File(parent, "$base-${System.currentTimeMillis()}-$serial")
        }
        if (!file.renameTo(target)) throw IOException("rootfs artığı korunamadı: ${file.path}")
        return target
    }

    private fun restoreAside(displaced: File?, destination: File) {
        if (displaced != null && !displaced.renameTo(destination)) {
            throw IOException("rootfs kurtarma artığı geri alınamadı: ${displaced.path}")
        }
    }
}
