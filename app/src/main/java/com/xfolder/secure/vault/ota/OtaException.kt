package com.xfolder.secure.vault.ota

/**
 * X-Vault OTA — durum kodları ve istisna türü.
 *
 * Değerler `app/src/main/cpp/include/xvault/ota_status.h` (OtaStatus) ile
 * BİREBİR eşleşir; native ↔ Kotlin API sözleşmesidir, değiştirilemez.
 */
object OtaStatus {
    const val OK = 0
    const val GENERIC = 1
    const val BAD_ARG = 2
    const val MALFORMED = 3
    const val SIG_INVALID = 4
    const val KEY_UNKNOWN = 5
    const val ROLLBACK = 6
    const val MIN_APP = 7
    const val MANIFEST_FUTURE = 8
    const val MANIFEST_STALE = 9
    const val HASH_MISMATCH = 10
    const val TOO_LARGE = 11
    const val IO = 12
    const val MEMFD = 13
    const val SEAL = 14
    const val NETWORK = 15
    const val NOT_SUPPORTED = 16
    const val JNI = 17
    const val APPLY = 18
    const val STATE = 19

    fun messageFor(status: Int): String = when (status) {
        OK -> "ok"
        GENERIC -> "generic failure"
        BAD_ARG -> "invalid argument"
        MALFORMED -> "malformed ota envelope"
        SIG_INVALID -> "ed25519 signature invalid"
        KEY_UNKNOWN -> "unknown ota signing key"
        ROLLBACK -> "rollback detected"
        MIN_APP -> "package requires newer app version"
        MANIFEST_FUTURE -> "manifest issued in the future"
        MANIFEST_STALE -> "manifest too old"
        HASH_MISMATCH -> "payload sha-256 mismatch"
        TOO_LARGE -> "payload exceeds ram safety limit"
        IO -> "file descriptor i/o failure"
        MEMFD -> "verified-ram staging failed"
        SEAL -> "memfd sealing failed"
        NETWORK -> "download failure"
        NOT_SUPPORTED -> "not supported on this build"
        JNI -> "jni invocation failure"
        APPLY -> "atomic apply failure"
        STATE -> "version-store failure"
        else -> "unknown ota status($status)"
    }

    /** Bütünlük/kimlik arızası mı? (Saldırı ya da bozulma şüphesi — alarm.) */
    fun isIntegrityFailure(status: Int): Boolean =
        status == SIG_INVALID || status == HASH_MISMATCH ||
            status == MALFORMED || status == KEY_UNKNOWN

    /** Geçici arıza mı? (Yeniden deneme anlamlı.) */
    fun isRetryable(status: Int): Boolean =
        status == NETWORK || status == IO || status == GENERIC
}

/**
 * Tüm X-Vault OTA hataları. Native katman da bu türü fırlatır
 * (ctor imzası JNI sözleşmesidir: `(Int, String?)` — DEĞİŞTİRMEYİN).
 */
class OtaException(
    val status: Int,
    message: String?,
    cause: Throwable? = null,
) : SecurityException(
    message ?: "ota/$status: ${OtaStatus.messageFor(status)}",
    cause,
) {
    /** JNI tarafından kullanılan ctor: `NewObject(cls, "(ILjava/lang/String;)V")`. */
    @Suppress("unused")
    constructor(status: Int, message: String?) : this(status, message, null)

    val isIntegrityFailure: Boolean get() = OtaStatus.isIntegrityFailure(status)
    val isRetryable: Boolean get() = OtaStatus.isRetryable(status)

    override fun toString(): String =
        "OtaException(status=$status [${OtaStatus.messageFor(status)}], message=$message)"
}
