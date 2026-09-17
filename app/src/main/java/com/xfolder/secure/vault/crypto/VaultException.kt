package com.xfolder.secure.vault.crypto

/**
 * X-Vault Modül 1 — durum kodları ve istisna türü.
 *
 * Değerler `app/src/main/cpp/include/xvault/status.h` (XvStatus) ile
 * BİREBİR eşleşir; native ↔ Kotlin API sözleşmesidir, değiştirilemez.
 */
object VaultStatus {
    const val OK = 0
    const val GENERIC = 1
    const val JNI = 2
    const val KEYSTORE = 3
    const val CRYPTO = 4
    const val AUTH_TAG = 5
    const val MEMFD = 6
    const val IO = 7
    const val NO_MEMORY = 8
    const val BAD_ARG = 9
    const val MALFORMED = 10
    const val NOT_SUPPORTED = 11
    const val SEAL = 12
    const val LOCK = 13
    const val TAMPER = 14
    const val TOO_LARGE = 15

    fun messageFor(status: Int): String = when (status) {
        OK -> "ok"
        GENERIC -> "generic failure"
        JNI -> "jni invocation failure"
        KEYSTORE -> "android keystore operation failed"
        CRYPTO -> "cryptographic operation failed"
        AUTH_TAG -> "gcm authentication tag mismatch"
        MEMFD -> "ram-backed file creation failed"
        IO -> "file descriptor i/o failure"
        NO_MEMORY -> "out of memory"
        BAD_ARG -> "invalid argument"
        MALFORMED -> "malformed encrypted blob"
        NOT_SUPPORTED -> "not supported on this build/platform"
        SEAL -> "memfd sealing failed"
        LOCK -> "mlock of sensitive buffer failed"
        TAMPER -> "tamper detected"
        TOO_LARGE -> "payload exceeds ram safety limit"
        else -> "unknown status($status)"
    }

    /** Bütünlük ihlali mi? (Yanlış anahtar / bozulmuş veri / saldırı.) */
    fun isIntegrityFailure(status: Int): Boolean =
        status == AUTH_TAG || status == MALFORMED
}

/**
 * Tüm X-Vault kripto hataları. Native katman da bu türü fırlatır
 * (ctor imzası JNI sözleşmesidir: `(Int, String?)` — DEĞİŞTİRMEYİN).
 */
class VaultException(
    val status: Int,
    message: String?,
    cause: Throwable? = null,
) : SecurityException(
    message ?: "xvault/$status: ${VaultStatus.messageFor(status)}",
    cause,
) {
    /** JNI tarafından kullanılan ctor: `NewObject(cls, "(ILjava/lang/String;)V")`. */
    @Suppress("unused")
    constructor(status: Int, message: String?) : this(status, message, null)

    val isIntegrityFailure: Boolean get() = VaultStatus.isIntegrityFailure(status)

    override fun toString(): String =
        "VaultException(status=$status [${VaultStatus.messageFor(status)}], message=$message)"
}
