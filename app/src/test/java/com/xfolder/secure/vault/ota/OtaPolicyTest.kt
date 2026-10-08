package com.xfolder.secure.vault.ota

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * OTA politikası (saf JVM): dondurma/geri sarma, tazelik, APK ve payload kararları.
 * Rapor §10.3 sonuç kriterleri: "dondurma, geri sarma, yanlış imza ve hedef
 * uyuşmazlığı testlerle kanıtlanır".
 */
class OtaPolicyTest {

    private val now = 1_790_000_000L
    private val url = OtaIndexParser.URL_PREFIX + "v1.0.0/"
    private val sha = "b".repeat(64)

    private fun index(
        seq: Long = 10,
        issuedAt: Long = now - 3600,
        appVc: Int = 10000,
        payloads: List<OtaIndexPayload> = emptyList(),
    ) = OtaIndex(
        seq = seq,
        issuedAt = issuedAt,
        keyId = "release-2026-01",
        app = OtaIndexApp(
            versionCode = appVc,
            versionName = "${appVc / 10000}.${(appVc / 100) % 100}.${appVc % 100}",
            minSdk = 26,
            apkUrl = url + "XFolder.apk",
            apkSha256Hex = sha,
            apkSize = 1000,
        ),
        payloads = payloads,
    )

    private fun payload(target: String, pkg: Int = 10000, minApp: Int = 10000) = OtaIndexPayload(
        target = target,
        packageVersion = pkg,
        minAppVersion = minApp,
        critical = false,
        payloadSize = 4096,
        payloadSha256Hex = sha,
        payloadUrl = url + "$target.bin",
        envelopeUrl = url + "$target.otm1",
    )

    private fun expectStatus(status: Int, block: () -> Unit) {
        try {
            block()
            fail("durum $status bekleniyordu")
        } catch (e: OtaException) {
            assertEquals(status, e.status)
        }
    }

    // ── Dondurma / geri sarma ──

    @Test
    fun older_index_than_stored_is_rollback() = expectStatus(OtaStatus.ROLLBACK) {
        OtaPolicy.checkIndexFreshness(index(seq = 9), storedSeq = 10, nowEpochSec = now)
    }

    @Test
    fun same_index_seq_is_accepted_again() {
        OtaPolicy.checkIndexFreshness(index(seq = 10), storedSeq = 10, nowEpochSec = now)
    }

    @Test
    fun newer_index_seq_is_accepted() {
        OtaPolicy.checkIndexFreshness(index(seq = 11), storedSeq = 10, nowEpochSec = now)
    }

    @Test
    fun first_contact_accepts_any_fresh_seq() {
        OtaPolicy.checkIndexFreshness(index(seq = 1), storedSeq = 0, nowEpochSec = now)
    }

    // ── Tazelik ──

    @Test
    fun issued_far_in_future_is_rejected() = expectStatus(OtaStatus.MANIFEST_FUTURE) {
        OtaPolicy.checkIndexFreshness(
            index(issuedAt = now + OtaPolicy.MAX_FUTURE_SKEW_SEC + 1), 0, now,
        )
    }

    @Test
    fun issued_within_skew_is_accepted() {
        OtaPolicy.checkIndexFreshness(index(issuedAt = now + OtaPolicy.MAX_FUTURE_SKEW_SEC), 0, now)
    }

    @Test
    fun stale_index_is_rejected() = expectStatus(OtaStatus.MANIFEST_STALE) {
        OtaPolicy.checkIndexFreshness(
            index(issuedAt = now - OtaPolicy.MAX_INDEX_AGE_SEC - 1), 0, now,
        )
    }

    @Test
    fun index_at_age_limit_is_accepted() {
        OtaPolicy.checkIndexFreshness(index(issuedAt = now - OtaPolicy.MAX_INDEX_AGE_SEC), 0, now)
    }

    // ── APK kararı ──

    @Test
    fun newer_app_version_offers_apk() {
        val upd = OtaPolicy.appUpdate(index(appVc = 10100), currentVersionCode = 10000)
        assertTrue(upd != null)
        assertEquals(10100, upd!!.versionCode)
        assertEquals(1000L, upd.apkSize)
    }

    @Test
    fun equal_app_version_offers_nothing() {
        assertNull(OtaPolicy.appUpdate(index(appVc = 10000), currentVersionCode = 10000))
    }

    @Test
    fun older_app_version_is_never_offered() {
        // Düşürme (downgrade) asla önerilmez.
        assertNull(OtaPolicy.appUpdate(index(appVc = 9900), currentVersionCode = 10000))
    }

    // ── Payload kararı ──

    @Test
    fun abi_maps_to_rootfs_suffix() {
        assertEquals("aarch64", OtaPolicy.archSuffix("arm64-v8a"))
        assertEquals("armv7", OtaPolicy.archSuffix("armeabi-v7a"))
        assertEquals("x86_64", OtaPolicy.archSuffix("x86_64"))
        assertNull(OtaPolicy.archSuffix("riscv64"))
        assertNull(OtaPolicy.archSuffix(null))
    }

    @Test
    fun only_matching_architecture_is_offered() {
        val idx = index(
            payloads = listOf(
                payload("alpine-minirootfs-3.22.2-aarch64"),
                payload("alpine-minirootfs-3.22.2-x86_64"),
            ),
        )
        val out = OtaPolicy.payloadUpdates(idx, "arm64-v8a", 10000) { 0 }
        assertEquals(listOf("alpine-minirootfs-3.22.2-aarch64"), out.map { it.target })
    }

    @Test
    fun unknown_abi_offers_no_payload() {
        val idx = index(payloads = listOf(payload("alpine-minirootfs-3.22.2-aarch64")))
        assertTrue(OtaPolicy.payloadUpdates(idx, "mips", 10000) { 0 }.isEmpty())
    }

    @Test
    fun installed_same_version_is_not_offered() {
        val idx = index(payloads = listOf(payload("alpine-minirootfs-3.22.2-aarch64", pkg = 10000)))
        val out = OtaPolicy.payloadUpdates(idx, "arm64-v8a", 10000) { 10000 }
        assertTrue(out.isEmpty())
    }

    @Test
    fun installed_newer_version_blocks_rollback() {
        // Kayıtlı 10100, indeks 10000: geri sarma yok.
        val idx = index(payloads = listOf(payload("alpine-minirootfs-3.22.2-aarch64", pkg = 10000)))
        val out = OtaPolicy.payloadUpdates(idx, "arm64-v8a", 10000) { 10100 }
        assertTrue(out.isEmpty())
    }

    @Test
    fun newer_payload_is_offered_with_its_integrity_fields() {
        val idx = index(payloads = listOf(payload("alpine-minirootfs-3.22.2-aarch64", pkg = 10100)))
        val out = OtaPolicy.payloadUpdates(idx, "arm64-v8a", 10000) { 10000 }
        assertEquals(1, out.size)
        assertEquals(10100, out[0].packageVersion)
        assertEquals(sha, out[0].payloadSha256Hex)
        assertTrue(out[0].envelopeUrl.endsWith(".otm1"))
    }

    @Test
    fun payload_requiring_newer_app_is_not_offered() {
        // min_app_version > bu uygulama: payload bu sürümle uyumsuz.
        val idx = index(
            payloads = listOf(payload("alpine-minirootfs-3.22.2-aarch64", pkg = 10100, minApp = 10100)),
        )
        assertTrue(OtaPolicy.payloadUpdates(idx, "arm64-v8a", 10000) { 0 }.isEmpty())
    }

    @Test
    fun installed_version_lookup_is_per_target() {
        val idx = index(
            payloads = listOf(
                payload("alpine-minirootfs-3.22.2-aarch64", pkg = 10100),
                payload("other-rootfs-aarch64", pkg = 10100),
            ),
        )
        val out = OtaPolicy.payloadUpdates(idx, "arm64-v8a", 10000) { target ->
            if (target.startsWith("alpine")) 10100 else 0
        }
        assertEquals(listOf("other-rootfs-aarch64"), out.map { it.target })
    }
}
