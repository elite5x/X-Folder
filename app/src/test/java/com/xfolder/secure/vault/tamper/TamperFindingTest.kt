package com.xfolder.secure.vault.tamper

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * X-Vault Modül 4 — saf-JVM testleri (bulgu-ayna + kilit-kararları).
 *
 * Kısıt: [TamperState.linkFailure] Android-SystemClock içerir → burada
 * ÇAĞRILMAZ; linkFailed-durumları kurucuyla (`linkFailed=true`) kurulur.
 */
class TamperFindingTest {

    @Test
    fun `bulgu-bitleri native aynayla birebir eslesir`() {
        // anti_tamper.h: kTfDebuggerTracerpid=1u<<0 ... kTfSignerNoCrypto=1u<<15.
        val expected = listOf(
            TamperFinding.DEBUGGER_TRACERPID to 0,
            TamperFinding.DEBUGGER_TRACEME to 1,
            TamperFinding.FRIDA_PORT to 2,
            TamperFinding.FRIDA_PROC to 3,
            TamperFinding.FRIDA_MAPS to 4,
            TamperFinding.FRIDA_FILES to 5,
            TamperFinding.XPOSED_MAPS to 6,
            TamperFinding.XPOSED_FILES to 7,
            TamperFinding.ROOT_SU to 8,
            TamperFinding.ROOT_MAGISK to 9,
            TamperFinding.ROOT_KSU to 10,
            TamperFinding.SIGNER_MISMATCH to 11,
            TamperFinding.DEBUGGABLE_BUILD to 12,
            TamperFinding.APK_UNREADABLE to 13,
            TamperFinding.SIGNER_UNPINNED to 14,
            TamperFinding.SIGNER_NO_CRYPTO to 15,
        )
        assertEquals(16, TamperFinding.entries.size)
        for ((finding, bit) in expected) {
            assertEquals("$finding", bit, finding.bit)
            assertEquals("$finding", 1 shl bit, finding.mask)
        }
    }

    @Test
    fun `fatal ve degraded maskeleri ayrık ve tam kapsar`() {
        // Fatal: bit 0 + 2-7 + 11 → 0x08FD (TRACEME = bit 1, 2026-09-22'de degraded).
        // Degraded: 1,8,9,10,12,13,14,15 → 0xF702.
        assertEquals(0x08FD, TamperFinding.FATAL_MASK)
        assertEquals(0xF702, TamperFinding.DEGRADED_MASK)
        assertEquals(0, TamperFinding.FATAL_MASK and TamperFinding.DEGRADED_MASK)
        assertEquals(0xFFFF, TamperFinding.FATAL_MASK or TamperFinding.DEGRADED_MASK)
    }

    @Test
    fun `olumluluk bayraklari siddet-tablosuyla eslesir`() {
        val fatal = setOf(
            TamperFinding.DEBUGGER_TRACERPID,
            TamperFinding.FRIDA_PORT, TamperFinding.FRIDA_PROC,
            TamperFinding.FRIDA_MAPS, TamperFinding.FRIDA_FILES,
            TamperFinding.XPOSED_MAPS, TamperFinding.XPOSED_FILES,
            TamperFinding.SIGNER_MISMATCH,
        )
        for (f in TamperFinding.entries) {
            assertEquals("$f", f in fatal, f.fatal)
        }
        assertTrue(TamperFinding.entries.all { it.description.isNotEmpty() })
    }

    @Test
    fun `decode maskeyi cozup bilinmeyen-bitleri yoksayar`() {
        val mask = TamperFinding.FRIDA_PORT.mask or TamperFinding.ROOT_SU.mask
        assertEquals(
            setOf(TamperFinding.FRIDA_PORT, TamperFinding.ROOT_SU),
            TamperFinding.decode(mask),
        )
        assertEquals(emptySet<TamperFinding>(), TamperFinding.decode(0))
        // Bilinmeyen-yüksek-bitler (bit 16+) yoksayılır.
        assertEquals(
            setOf(TamperFinding.XPOSED_MAPS),
            TamperFinding.decode(TamperFinding.XPOSED_MAPS.mask or (1 shl 20) or Int.MIN_VALUE),
        )
    }

    @Test
    fun `levelFor native TamperLevelFor aynasidir`() {
        assertEquals(SecurityLevel.CLEAN, TamperFinding.levelFor(0))
        assertEquals(
            SecurityLevel.DEGRADED,
            TamperFinding.levelFor(TamperFinding.ROOT_MAGISK.mask),
        )
        assertEquals(
            SecurityLevel.DEGRADED,
            TamperFinding.levelFor(
                TamperFinding.ROOT_SU.mask or TamperFinding.SIGNER_UNPINNED.mask,
            ),
        )
        assertEquals(
            SecurityLevel.FATAL,
            TamperFinding.levelFor(TamperFinding.FRIDA_PROC.mask),
        )
        // Fatal degraded'i bastırır.
        assertEquals(
            SecurityLevel.FATAL,
            TamperFinding.levelFor(
                TamperFinding.ROOT_KSU.mask or TamperFinding.SIGNER_MISMATCH.mask,
            ),
        )
    }

    @Test
    fun `seviye kodlari JNI sozlesmesiyle eslesir`() {
        assertEquals(0, SecurityLevel.CLEAN.code)
        assertEquals(1, SecurityLevel.DEGRADED.code)
        assertEquals(2, SecurityLevel.FATAL.code)
        assertEquals(SecurityLevel.CLEAN, SecurityLevel.fromCode(0))
        assertEquals(SecurityLevel.DEGRADED, SecurityLevel.fromCode(1))
        assertEquals(SecurityLevel.FATAL, SecurityLevel.fromCode(2))
        // Bilinmeyen-kod fail-closed: FATAL.
        assertEquals(SecurityLevel.FATAL, SecurityLevel.fromCode(99))
        assertEquals(SecurityLevel.FATAL, SecurityLevel.fromCode(-1))
    }

    @Test
    fun `strict-derlemede yalniz FATAL kilitler (DEGRADED uyari)`() {
        val clean = TamperState(
            findingsMask = 0, level = SecurityLevel.CLEAN, enforced = true,
        )
        assertFalse(clean.isLockedDown)
        val degraded = TamperState(
            findingsMask = TamperFinding.ROOT_SU.mask,
            level = SecurityLevel.DEGRADED,
            decoded = setOf(TamperFinding.ROOT_SU),
            enforced = true,
        )
        // DEGRADED yalnız uyarıdır (Sistem Durumu'nda görünür; kasa açık kalır).
        assertFalse(degraded.isLockedDown)
        val fatal = TamperState(
            findingsMask = TamperFinding.FRIDA_PORT.mask,
            level = SecurityLevel.FATAL,
            decoded = setOf(TamperFinding.FRIDA_PORT),
            enforced = true,
        )
        assertTrue(fatal.isLockedDown)
    }

    @Test
    fun `debug-derlemede bulgular log-only kilitlemez`() {
        val fatalDebug = TamperState(
            findingsMask = TamperFinding.DEBUGGER_TRACERPID.mask,
            level = SecurityLevel.FATAL,
            decoded = setOf(TamperFinding.DEBUGGER_TRACERPID),
            enforced = false,
        )
        assertFalse(fatalDebug.isLockedDown)
    }

    @Test
    fun `native-yok her-derlemede fail-closed kilitler`() {
        val noNativeStrict = TamperState(
            level = SecurityLevel.FATAL, linkFailed = true, enforced = true,
        )
        assertTrue(noNativeStrict.isLockedDown)
        val noNativeDebug = TamperState(
            level = SecurityLevel.FATAL, linkFailed = true, enforced = false,
        )
        assertTrue(noNativeDebug.isLockedDown)
    }

    @Test
    fun `birincil-aciklama fatal-oncelikli secilir`() {
        val mixed = TamperState(
            decoded = setOf(TamperFinding.ROOT_SU, TamperFinding.FRIDA_MAPS),
        )
        assertEquals(TamperFinding.FRIDA_MAPS.description, mixed.primaryDescription())
        assertEquals(null, TamperState().primaryDescription())
    }
}
