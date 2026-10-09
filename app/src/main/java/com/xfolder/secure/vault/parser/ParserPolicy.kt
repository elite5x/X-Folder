package com.xfolder.secure.vault.parser

/**
 * X-Vault L3.1 — Ayrıştırıcı POLITİKASI (saf mantık).
 *
 * İzole sürece GİRMEDEN önce uygulanır: aşımı/red'i servis çağrısı
 * bile yapılmaz (fail-closed, erken-red). Sınırlar bilinçli olarak
 * sıkıdır; L3.2'de PFD-akışıyla büyütülür.
 */
object ParserPolicy {

    /** İzolasyona girecek snapshot üst sınırı (Binder 1 MB / async-yarı güvenliği). */
    const val MAX_SNAPSHOT_BYTES: Int = 256_000

    /** Girdi adı üst sınırı (savunma-derinliği). */
    const val MAX_NAME_CHARS: Int = 255

    /** Servisten dönen metin-örneği üst sınırı. */
    const val MAX_TEXT_SAMPLE_CHARS: Int = 2_000

    /** İzole-ayrıştırıcıya KABUL edilen MIME'lar (her şey else → red). */
    val ALLOWED_MIMES: Set<String> = setOf(
        "image/png", "image/jpeg", "image/gif", "image/bmp", "image/webp",
        "text/plain; charset=utf-8", "application/zip",
    )

    /** null → kabul; değilse kullanıcıya gidebilir Türkçe neden. */
    fun check(bytes: ByteArray, name: String?): String? {
        checkName(name)?.let { return it }
        return when {
            bytes.isEmpty() -> "boş veri"
            bytes.size > MAX_SNAPSHOT_BYTES ->
                "çok büyük (${bytes.size} B > $MAX_SNAPSHOT_BYTES) — akış yolu gerekli"
            else -> null
        }
    }

    /** Yalnızca ad-sınırı (L3.2 akış yolu boyut-sınırı YOKTUR — servis
     *  yalnızca ilk MAX_SNAPSHOT_BYTES'ı okur; boyuttan bağımsız). */
    fun checkName(name: String?): String? =
        if (name != null && name.length > MAX_NAME_CHARS) "ad çok uzun" else null

    /** MIME allowlist'i (ZIP yalnızca sınırlı ad listesi olarak gösterilir). */
    fun isAllowed(mime: String): Boolean = mime in ALLOWED_MIMES
}
