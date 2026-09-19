package com.xfolder.secure.vault.virt

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [EngineSelectionPolicy] karar-matrisi testleri.
 *
 * Politika SAF olduğu için Android'siz doğrulanır; her dal için
 * "tür + gerekçe" ikisi birden denetlenir (kullanıcıya gösterilen
 * gerekçe ürün çıktısıdır).
 */
class EngineSelectionPolicyTest {

    // ── Yetenek üreticileri ──────────────────────────────────────────

    private fun cap(
        api: Int = 35,
        feature: Boolean = true,
        vmApi: Boolean = true,
        service: Boolean = true,
        protectedVm: Boolean = true,
        nonProtected: Boolean = true,
    ) = VirtCapability(
        apiLevel = api,
        avfFeatureDeclared = feature,
        avfApiPresent = vmApi,
        avfServiceReachable = service,
        protectedVmSupported = protectedVm,
        nonProtectedVmSupported = nonProtected,
        customImageSupported = false,
    )

    // ── 1) Tam donanım yolu ──────────────────────────────────────────

    @Test
    fun `pKVM + payload varsa korumali pVM secilir`() {
        val d = EngineSelectionPolicy.select(
            capability = cap(protectedVm = true),
            payloadAvailable = true,
            prootAvailable = true,
        )
        assertEquals(EngineKind.AVF_PROTECTED_VM, d.kind)
        assertTrue(d.reason.contains("pKVM"))
        assertTrue(d.kind.hardwareIsolated)
    }

    // ── 2) AVF var, pKVM yok ─────────────────────────────────────────

    @Test
    fun `pKVM yoksa korumasiz AVF secilir (gevsek politika)`() {
        val d = EngineSelectionPolicy.select(
            capability = cap(protectedVm = false, nonProtected = true),
            payloadAvailable = true,
            prootAvailable = true,
        )
        assertEquals(EngineKind.AVF_NON_PROTECTED_VM, d.kind)
        assertFalse(d.kind.hardwareIsolated)
    }

    @Test
    fun `pKVM yoksa ve kat politika etkinken PRoot'a dusulur`() {
        val d = EngineSelectionPolicy.select(
            capability = cap(protectedVm = false),
            payloadAvailable = true,
            prootAvailable = true,
            requireHardwareIsolation = true,
        )
        assertEquals(EngineKind.PROOT_FALLBACK, d.kind)
        assertTrue(d.reason.contains("katı"))
    }

    @Test
    fun `kat politika + PRoot yoksa hicbir motor secilmez`() {
        val d = EngineSelectionPolicy.select(
            capability = cap(protectedVm = false),
            payloadAvailable = true,
            prootAvailable = false,
            requireHardwareIsolation = true,
        )
        assertEquals(EngineKind.NONE, d.kind)
    }

    // ── 3) Eksik parçalar → dürüst PRoot düşüşü ─────────────────────

    @Test
    fun `payload yoksa PRoot'a dusulur ve gerekce payload der`() {
        val d = EngineSelectionPolicy.select(
            capability = cap(),
            payloadAvailable = false,
            prootAvailable = true,
        )
        assertEquals(EngineKind.PROOT_FALLBACK, d.kind)
        assertTrue(d.reason.contains("payload"))
    }

    @Test
    fun `API 33'te VM API yokken PRoot'a dusulur`() {
        val d = EngineSelectionPolicy.select(
            capability = cap(api = 33, vmApi = false, service = false),
            payloadAvailable = true,
            prootAvailable = true,
        )
        assertEquals(EngineKind.PROOT_FALLBACK, d.kind)
        assertTrue(d.reason.contains("API"))
    }

    @Test
    fun `eski cihazda (API 32) PRoot secilir`() {
        val d = EngineSelectionPolicy.select(
            capability = cap(api = 32, feature = false, vmApi = false, service = false),
            payloadAvailable = false,
            prootAvailable = true,
        )
        assertEquals(EngineKind.PROOT_FALLBACK, d.kind)
        assertTrue(d.reason.contains("AVF yok"))
    }

    @Test
    fun `ozellik bildirilmemis modern cihazda dusus gerekcesi firmware'dir`() {
        val d = EngineSelectionPolicy.select(
            capability = cap(api = 35, feature = false, vmApi = false, service = false),
            payloadAvailable = false,
            prootAvailable = true,
        )
        assertEquals(EngineKind.PROOT_FALLBACK, d.kind)
        assertTrue(d.reason.contains("firmware"))
    }

    // ── 4) Hiçbir yol yok ────────────────────────────────────────────

    @Test
    fun `hicbir yol yoksa NONE doner (fail-closed)`() {
        val d = EngineSelectionPolicy.select(
            capability = VirtCapability.unknown(apiLevel = 33),
            payloadAvailable = false,
            prootAvailable = false,
        )
        assertEquals(EngineKind.NONE, d.kind)
        assertFalse(d.kind.hardwareIsolated)
        assertTrue(d.reason.contains("ne AVF"))
    }

    // ── 5) Yetenek modeli tutarlılığı ────────────────────────────────

    @Test
    fun `avfUsable bayraklari dogru birlestirir`() {
        // Servis erişilemezse AVF kullanılamaz.
        assertFalse(cap(service = false).avfUsable)
        // Hem korumalı hem korumasız kapalıysa kullanılamaz.
        assertFalse(cap(protectedVm = false, nonProtected = false).avfUsable)
        // Tam donanım yolu.
        assertTrue(cap().avfUsable)
        assertTrue(cap().protectedPathUsable)
        assertFalse(cap(protectedVm = false).protectedPathUsable)
    }

    @Test
    fun `unknown yetenek en-kisitli varsayimdir`() {
        val u = VirtCapability.unknown(apiLevel = 33)
        assertFalse(u.avfUsable)
        assertTrue(u.legacyPathRequired)
        assertEquals(33, u.apiLevel)
    }
}
