package com.xfolder.secure.vault.ota

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * İndeks ayrıştırıcı (saf JVM). Şema, scripts/ota_tool.py `release` çıktısıyla
 * birebir aynıdır (anahtarlar sıralı, boşluksuz, ASCII). İmza doğrulaması
 * native katmanda; burada yalnızca yapı/tip/sınır/URL kuralları sınanır.
 */
class OtaIndexParserTest {

    private val base = OtaIndexParser.URL_PREFIX + "v1.0.0/"
    private val zeros = "a".repeat(64)

    private fun payloadJson(
        target: String = "alpine-minirootfs-3.22.2-aarch64",
        pkg: Int = 10000,
        url: String = base,
    ): String =
        "{\"critical\":false,\"envelope_url\":\"$url$target-$pkg.otm1\"," +
            "\"min_app_version\":10000,\"package_version\":$pkg," +
            "\"payload_sha256\":\"$zeros\",\"payload_size\":4096," +
            "\"payload_url\":\"$url$target-$pkg.bin\",\"target\":\"$target\"}"

    private fun indexJson(
        format: String = OtaIndexParser.FORMAT,
        seq: String = "5",
        versionName: String = "1.0.0",
        versionCode: String = "10000",
        apkUrl: String = base + "XFolder-1.0.0.apk",
        apkSha: String = zeros,
        payloads: String = "[" + payloadJson() + "]",
    ): ByteArray = (
        "{\"app\":{\"apk_sha256\":\"$apkSha\",\"apk_size\":123456," +
            "\"apk_url\":\"$apkUrl\",\"min_sdk\":26," +
            "\"version_code\":$versionCode,\"version_name\":\"$versionName\"}," +
            "\"format\":\"$format\",\"issued_at\":1790000000," +
            "\"key_id\":\"release-2026-01\",\"payloads\":$payloads,\"seq\":$seq}"
        ).toByteArray(Charsets.UTF_8)

    private fun assertMalformed(bytes: ByteArray) {
        try {
            OtaIndexParser.parse(bytes)
            fail("MALFORMED bekleniyordu")
        } catch (e: OtaException) {
            assertEquals(OtaStatus.MALFORMED, e.status)
        }
    }

    // ── Mutlu yol ──

    @Test
    fun valid_index_parses_all_fields() {
        val idx = OtaIndexParser.parse(indexJson())
        assertEquals(5L, idx.seq)
        assertEquals(1790000000L, idx.issuedAt)
        assertEquals("release-2026-01", idx.keyId)
        assertEquals(10000, idx.app.versionCode)
        assertEquals("1.0.0", idx.app.versionName)
        assertEquals(26, idx.app.minSdk)
        assertEquals(123456L, idx.app.apkSize)
        assertEquals(1, idx.payloads.size)
        val p = idx.payloads[0]
        assertEquals("alpine-minirootfs-3.22.2-aarch64", p.target)
        assertEquals(10000, p.packageVersion)
        assertEquals(4096L, p.payloadSize)
        assertTrue(!p.critical)
    }

    @Test
    fun empty_payload_list_is_valid() {
        val idx = OtaIndexParser.parse(indexJson(payloads = "[]"))
        assertTrue(idx.payloads.isEmpty())
    }

    @Test
    fun unknown_extra_fields_are_ignored() {
        val raw = String(indexJson(), Charsets.UTF_8).replace("\"seq\":5", "\"seq\":5,\"future\":{\"x\":1}")
        assertEquals(5L, OtaIndexParser.parse(raw.toByteArray()).seq)
    }

    // ── Biçim / tip ──

    @Test
    fun not_json_rejected() = assertMalformed("bu json değil".toByteArray())

    @Test
    fun json_array_root_rejected() = assertMalformed("[1,2]".toByteArray())

    @Test
    fun unknown_format_rejected() = assertMalformed(indexJson(format = "xfolder-ota-index/2"))

    @Test
    fun string_typed_number_rejected() = assertMalformed(indexJson(versionCode = "\"10000\""))

    @Test
    fun fractional_seq_rejected() = assertMalformed(indexJson(seq = "5.5"))

    @Test
    fun zero_seq_rejected() = assertMalformed(indexJson(seq = "0"))

    @Test
    fun oversize_index_rejected() {
        val big = ByteArray(OtaIndexParser.MAX_INDEX_BYTES + 1) { ' '.code.toByte() }
        assertMalformed(big)
    }

    @Test
    fun empty_index_rejected() = assertMalformed(ByteArray(0))

    // ── Sürüm şeması ──

    @Test
    fun version_code_must_match_version_name() = assertMalformed(indexJson(versionCode = "10001"))

    @Test
    fun minor_above_99_rejected() = assertMalformed(indexJson(versionName = "1.100.0", versionCode = "20000"))

    @Test
    fun malformed_version_name_rejected() = assertMalformed(indexJson(versionName = "v1.0.0"))

    // ── URL / sha / hedef ──

    @Test
    fun foreign_host_rejected() =
        assertMalformed(indexJson(apkUrl = "https://evil.example/XFolder-1.0.0.apk"))

    @Test
    fun http_scheme_rejected() =
        assertMalformed(indexJson(apkUrl = "http://github.com/a23521745-hub/X-Folder/releases/download/v1.0.0/x.apk"))

    @Test
    fun path_traversal_url_rejected() =
        assertMalformed(indexJson(apkUrl = base + "../../../etc/passwd"))

    @Test
    fun uppercase_sha_rejected() = assertMalformed(indexJson(apkSha = "A".repeat(64)))

    @Test
    fun short_sha_rejected() = assertMalformed(indexJson(apkSha = "a".repeat(63)))

    @Test
    fun duplicate_payload_target_rejected() {
        val two = "[" + payloadJson() + "," + payloadJson() + "]"
        assertMalformed(indexJson(payloads = two))
    }

    @Test
    fun invalid_payload_target_rejected() =
        assertMalformed(indexJson(payloads = "[" + payloadJson(target = "../evil") + "]"))

    @Test
    fun payload_with_foreign_url_rejected() =
        assertMalformed(indexJson(payloads = "[" + payloadJson(url = "https://evil.example/") + "]"))

    @Test
    fun missing_required_field_rejected() {
        val raw = String(indexJson(), Charsets.UTF_8).replace("\"key_id\":\"release-2026-01\",", "")
        assertMalformed(raw.toByteArray())
    }

    @Test
    fun other_repository_prefix_rejected() =
        assertMalformed(indexJson(apkUrl = "https://github.com/other/repo/releases/download/v1.0.0/x.apk"))
}
