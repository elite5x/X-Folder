package com.xfolder.secure.vault.file

import java.io.File

/** Fail-safe source-removal transaction for moves into encrypted storage. */
internal object VaultMoveTransaction {
    enum class ImportOutcome {
        /** Encrypted destination is committed and the source provider confirmed deletion. */
        MOVED,
        /** Source confirmed it was not deleted and the encrypted staging copy was rolled back. */
        SOURCE_REMAINS,
        /** Deletion outcome is uncertain, or rollback failed; retain ciphertext to prevent loss. */
        OUTCOME_UNCERTAIN,
    }

    /**
     * Delete the source only after its encrypted destination is complete.
     * If deletion is denied, roll the destination back. If the provider throws
     * or rollback fails, retain the ciphertext because the source may already
     * have been removed.
     */
    fun finishImport(encryptedDestination: File, deleteSource: () -> Boolean): ImportOutcome {
        val sourceDeleted = try {
            deleteSource()
        } catch (_: Exception) {
            return ImportOutcome.OUTCOME_UNCERTAIN
        }
        if (sourceDeleted) return ImportOutcome.MOVED
        return if (encryptedDestination.delete() || !encryptedDestination.exists()) {
            ImportOutcome.SOURCE_REMAINS
        } else {
            ImportOutcome.OUTCOME_UNCERTAIN
        }
    }
}
