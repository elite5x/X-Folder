package com.xfolder.secure.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

/** [RecoveryPolicy] birim testleri (saf mantık). */
class RecoveryPolicyTest {

    @Test
    fun `kisa parola reddedilir`() {
        val e = RecoveryPolicy.validate("kısa".toCharArray(), "kısa".toCharArray())
        assertNotNull(e)
        assertEquals("Parola en az 8 karakter olmalı", e)
    }

    @Test
    fun `onay uyuşmazlığı reddedilir`() {
        val e = RecoveryPolicy.validate(
            "uzun-parola-1".toCharArray(),
            "uzun-parola-2".toCharArray(),
        )
        assertNotNull(e)
        assertEquals("Parola ile onay uyuşmuyor", e)
    }

    @Test
    fun `geçerli çift kabul edilir`() {
        assertNull(
            RecoveryPolicy.validate(
                "uzun-parola".toCharArray(),
                "uzun-parola".toCharArray(),
            ),
        )
    }
}
