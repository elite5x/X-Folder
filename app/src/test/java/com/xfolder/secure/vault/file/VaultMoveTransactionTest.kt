package com.xfolder.secure.vault.file

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class VaultMoveTransactionTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun confirmedSourceDeletionCommitsEncryptedCopy() {
        val encrypted = File(tmp.newFolder("move"), "item.xvf1").apply { writeText("ciphertext") }

        val outcome = VaultMoveTransaction.finishImport(encrypted) { true }

        assertEquals(VaultMoveTransaction.ImportOutcome.MOVED, outcome)
        assertTrue(encrypted.exists())
    }

    @Test
    fun deniedSourceDeletionRollsBackEncryptedCopy() {
        val encrypted = File(tmp.newFolder("move"), "item.xvf1").apply { writeText("ciphertext") }

        val outcome = VaultMoveTransaction.finishImport(encrypted) { false }

        assertEquals(VaultMoveTransaction.ImportOutcome.SOURCE_REMAINS, outcome)
        assertFalse(encrypted.exists())
    }

    @Test
    fun uncertainProviderFailureKeepsEncryptedCopy() {
        val encrypted = File(tmp.newFolder("move"), "item.xvf1").apply { writeText("ciphertext") }

        val outcome = VaultMoveTransaction.finishImport(encrypted) {
            throw SecurityException("provider result unknown")
        }

        assertEquals(VaultMoveTransaction.ImportOutcome.OUTCOME_UNCERTAIN, outcome)
        assertTrue(encrypted.exists())
    }
}
