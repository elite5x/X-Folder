package com.xfolder.secure.vault.ota

import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.JsonPrimitive

/** İmzalı indeksteki uygulama (APK) girdisi. */
data class OtaIndexApp(
    val versionCode: Int,
    val versionName: String,
    val minSdk: Int,
    val apkUrl: String,
    val apkSha256Hex: String,
    val apkSize: Long,
)

/** İmzalı indeksteki payload (rootfs) girdisi. */
data class OtaIndexPayload(
    val target: String,
    val packageVersion: Int,
    val minAppVersion: Int,
    val critical: Boolean,
    val payloadSize: Long,
    val payloadSha256Hex: String,
    val payloadUrl: String,
    val envelopeUrl: String,
)

/** Doğrulanmış indeks (imzası [NativeOta.nativeVerifyIndex] ile sınanmış baytlardan). */
data class OtaIndex(
    val seq: Long,
    val issuedAt: Long,
    val keyId: String,
    val app: OtaIndexApp,
    val payloads: List<OtaIndexPayload>,
)

/** Denetim sonucu: yalnız karar; hiçbir şey indirilmez/uygulanmaz. */
data class OtaAppUpdate(
    val versionName: String,
    val versionCode: Int,
    val apkUrl: String,
    val apkSha256Hex: String,
    val apkSize: Long,
)

data class OtaPayloadUpdate(
    val target: String,
    val packageVersion: Int,
    val minAppVersion: Int,
    val critical: Boolean,
    val payloadSize: Long,
    val payloadSha256Hex: String,
    val payloadUrl: String,
    val envelopeUrl: String,
)

data class OtaCheckReport(
    val seq: Long,
    val issuedAt: Long,
    val currentAppVersionCode: Int,
    val indexAppVersionCode: Int,
    val appUpdate: OtaAppUpdate?,
    val payloadUpdates: List<OtaPayloadUpdate>,
) {
    val hasUpdates: Boolean get() = appUpdate != null || payloadUpdates.isNotEmpty()
}

/**
 * index.json ayrıştırıcı. YALNIZCA imzası doğrulanmış baytlara uygulanır.
 *
 * Sıkı (fail-closed) kurallar: format sabiti, tam sayı/metin/boolean tipleri,
 * sürüm metni ↔ sürüm kodu eşleşmesi (major*10000 + minor*100 + patch), hedef
 * adı alfabesi, yinelenen hedef yok, sha256 biçimi (küçük harf hex), URL'ler
 * YALNIZ [URL_PREFIX] ile başlayan, yol geçişi içermeyen https adresleri.
 * Bilinmeyen ek alanlar yok sayılır (ileri uyumluluk; imza yine tüm baytı kapsar).
 */
object OtaIndexParser {
    const val FORMAT = "xfolder-ota-index/1"

    /** Tek izinli URL öneki (CI/Python ile birebir aynı). */
    const val URL_PREFIX = "https://github.com/a23521745-hub/X-Folder/releases/download/"

    const val MAX_INDEX_BYTES = 256 * 1024

    /** Ed25519 imza dosyası: [u8 key_id_len][key_id][64 bayt imza]. */
    const val MAX_SIG_BYTES = 1 + 128 + 64

    const val MAX_APK_BYTES: Long = 300L * 1024L * 1024L
    const val MAX_PAYLOAD_BYTES: Long = 256L * 1024L * 1024L

    private val TARGET_RE = Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
    private val HEX64_RE = Regex("[0-9a-f]{64}")
    private val VERSION_NAME_RE = Regex("(\\d{1,2})\\.(\\d{1,2})\\.(\\d{1,2})")
    private val KEY_ID_RE = Regex("[\\x21-\\x7E]{1,128}")

    @Throws(OtaException::class)
    fun parse(bytes: ByteArray): OtaIndex {
        if (bytes.isEmpty() || bytes.size > MAX_INDEX_BYTES) {
            throw malformed("boyut sınırı dışında: ${bytes.size}")
        }
        val root = try {
            JsonParser.parseString(String(bytes, Charsets.UTF_8))
        } catch (e: Exception) {
            throw malformed("JSON ayrıştırılamadı", e)
        }
        if (!root.isJsonObject) throw malformed("kök nesne değil")
        val o = root.asJsonObject

        val format = o.str("format")
        if (format != FORMAT) throw malformed("bilinmeyen indeks biçimi: $format")
        val seq = o.long("seq")
        if (seq < 1) throw malformed("seq en az 1 olmalı")
        val issuedAt = o.long("issued_at")
        if (issuedAt < 1) throw malformed("issued_at geçersiz")
        val keyId = o.str("key_id")
        if (!KEY_ID_RE.matches(keyId)) throw malformed("key_id biçimi")

        val a = o.obj("app")
        val appVc = a.int("version_code")
        val appVn = a.str("version_name")
        val m = VERSION_NAME_RE.matchEntire(appVn) ?: throw malformed("version_name biçimi: $appVn")
        val (maj, mnr, pat) = m.destructured.toList().map { it.toInt() }
        if (mnr > 99 || pat > 99) throw malformed("MINOR/PATCH 0..99 olmalı")
        val expectedVc = maj * 10000 + mnr * 100 + pat
        if (appVc != expectedVc) throw malformed("version_code=$appVc ≠ sürüm şeması=$expectedVc")
        val minSdk = a.int("min_sdk")
        if (minSdk !in 1..64) throw malformed("min_sdk aralık dışı: $minSdk")
        val apkUrl = a.url("apk_url")
        val apkSha = a.hex("apk_sha256")
        val apkSize = a.long("apk_size")
        if (apkSize !in 1L..MAX_APK_BYTES) throw malformed("apk_size aralık dışı: $apkSize")

        val seen = HashSet<String>()
        val payloads = o.arr("payloads").map { el ->
            if (!el.isJsonObject) throw malformed("payload nesne değil")
            val p = el.asJsonObject
            val target = p.str("target")
            if (!TARGET_RE.matches(target)) throw malformed("hedef adı geçersiz: $target")
            if (!seen.add(target)) throw malformed("yinelenen hedef: $target")
            val pkg = p.int("package_version")
            if (pkg < 1) throw malformed("package_version en az 1 olmalı")
            val minApp = p.int("min_app_version")
            if (minApp < 1) throw malformed("min_app_version en az 1 olmalı")
            val size = p.long("payload_size")
            if (size !in 0L..MAX_PAYLOAD_BYTES) throw malformed("payload_size aralık dışı: $size")
            OtaIndexPayload(
                target = target,
                packageVersion = pkg,
                minAppVersion = minApp,
                critical = p.bool("critical"),
                payloadSize = size,
                payloadSha256Hex = p.hex("payload_sha256"),
                payloadUrl = p.url("payload_url"),
                envelopeUrl = p.url("envelope_url"),
            )
        }

        return OtaIndex(
            seq = seq,
            issuedAt = issuedAt,
            keyId = keyId,
            app = OtaIndexApp(
                versionCode = appVc,
                versionName = appVn,
                minSdk = minSdk,
                apkUrl = apkUrl,
                apkSha256Hex = apkSha,
                apkSize = apkSize,
            ),
            payloads = payloads,
        )
    }

    private fun malformed(detail: String, cause: Throwable? = null): OtaException =
        OtaException(OtaStatus.MALFORMED, "indeks: $detail", cause)

    private fun JsonObject.prim(name: String): JsonPrimitive {
        val e = get(name) ?: throw malformed("alan yok: $name")
        if (!e.isJsonPrimitive) throw malformed("alan ilkel değil: $name")
        return e.asJsonPrimitive
    }

    private fun JsonObject.str(name: String): String {
        val p = prim(name)
        if (!p.isString) throw malformed("alan metin değil: $name")
        return p.asString
    }

    private fun JsonObject.long(name: String): Long {
        val p = prim(name)
        if (!p.isNumber) throw malformed("alan sayı değil: $name")
        // Ondalık/üstel gösterim reddedilir: yalnızca tam sayı literalleri.
        return p.asString.toLongOrNull() ?: throw malformed("alan tam sayı değil: $name")
    }

    private fun JsonObject.int(name: String): Int {
        val v = long(name)
        if (v < Int.MIN_VALUE || v > Int.MAX_VALUE) throw malformed("aralık dışı: $name")
        return v.toInt()
    }

    private fun JsonObject.bool(name: String): Boolean {
        val p = prim(name)
        if (!p.isBoolean) throw malformed("alan boolean değil: $name")
        return p.asBoolean
    }

    private fun JsonObject.obj(name: String): JsonObject {
        val e = get(name) ?: throw malformed("alan yok: $name")
        if (!e.isJsonObject) throw malformed("alan nesne değil: $name")
        return e.asJsonObject
    }

    private fun JsonObject.arr(name: String): JsonArray {
        val e = get(name) ?: throw malformed("alan yok: $name")
        if (!e.isJsonArray) throw malformed("alan dizi değil: $name")
        return e.asJsonArray
    }

    private fun JsonObject.url(name: String): String {
        val u = str(name)
        val printable = u.all { it.code in 0x21..0x7E }
        if (!u.startsWith(URL_PREFIX) || u.length > 512 || !printable || u.contains("..")) {
            throw malformed("izinsiz URL ($name)")
        }
        return u
    }

    private fun JsonObject.hex(name: String): String {
        val h = str(name)
        if (!HEX64_RE.matches(h)) throw malformed("sha256 biçimi ($name)")
        return h
    }
}
