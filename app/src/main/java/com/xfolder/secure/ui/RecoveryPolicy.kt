package com.xfolder.secure.ui

/**
 * Kurtarma-parolası UI doğrulaması (SAF mantık — Android'siz test edilebilir).
 *
 * Politika: `PassphraseKdfPolicy.MIN_PASSPHRASE_CHARS` (8) + onay-eşleşmesi.
 * Gerçek kriptografik doğrulama `RecoveryEnvelope`/`PassphraseKdfPolicy`
 * içinde yapılır; bu katman yalnızca kullanıcı-hatasını erken yakalar.
 */
object RecoveryPolicy {

    /** Parola asgari uzunluğu (PassphraseKdfPolicy ile uyumlu). */
    const val MIN_CHARS: Int = 8

    /** null → geçerli; değilse kullanıcıya gösterilecek Türkçe neden. */
    fun validate(passphrase: CharArray, confirm: CharArray): String? = when {
        passphrase.size < MIN_CHARS -> "Parola en az $MIN_CHARS karakter olmalı"
        !confirm.contentEquals(passphrase) -> "Parola ile onay uyuşmuyor"
        else -> null
    }
}
