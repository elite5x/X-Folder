package com.xfolder.secure.power

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [BatteryPolicy] saf karar testleri (Samsung Device Care senaryoları).
 */
class BatteryPolicyTest {

    @Test
    fun `kisitlamasiz - tam calisma`() {
        val r = BatteryPolicy.evaluate(
            ignoringOptimizations = true,
            standbyBucket = BatteryPolicy.BUCKET_ACTIVE,
            powerSaveMode = false,
        )
        assertEquals(BatteryReport.State.UNRESTRICTED, r.state)
        assertFalse(r.shouldPrompt)
    }

    @Test
    fun `RESTRICTED demeti - derin uyku riski ve izin istemi`() {
        val r = BatteryPolicy.evaluate(
            ignoringOptimizations = false,
            standbyBucket = BatteryPolicy.BUCKET_RESTRICTED,
            powerSaveMode = false,
        )
        assertEquals(BatteryReport.State.RESTRICTED, r.state)
        assertTrue(r.shouldPrompt)
        assertTrue(r.detail.contains("KISITLI"))
    }

    @Test
    fun `standart optimizasyon - OPTIMIZED ve istem`() {
        val r = BatteryPolicy.evaluate(
            ignoringOptimizations = false,
            standbyBucket = BatteryPolicy.BUCKET_WORKING_SET,
            powerSaveMode = false,
        )
        assertEquals(BatteryReport.State.OPTIMIZED, r.state)
        assertTrue(r.shouldPrompt)
    }

    @Test
    fun `gucc tasarrufu modu once gelir (gecici kisit)`() {
        val r = BatteryPolicy.evaluate(
            ignoringOptimizations = true, // kisitlamasiz olsa bile
            standbyBucket = BatteryPolicy.BUCKET_EXEMPTED,
            powerSaveMode = true,
        )
        assertEquals(BatteryReport.State.POWER_SAVE, r.state)
        assertTrue(r.shouldPrompt)
    }

    @Test
    fun `demet bilinmiyorsa (null) OPTIMIZED varsayilir`() {
        val r = BatteryPolicy.evaluate(
            ignoringOptimizations = false,
            standbyBucket = null,
            powerSaveMode = false,
        )
        assertEquals(BatteryReport.State.OPTIMIZED, r.state)
        assertTrue(r.detail.contains("demet=?"))
    }

    @Test
    fun `RESTRICTED demeti degeri Android ile uyumlu (45)`() {
        assertEquals(45, BatteryPolicy.BUCKET_RESTRICTED)
    }
}
