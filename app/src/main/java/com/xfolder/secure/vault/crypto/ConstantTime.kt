package com.xfolder.secure.vault.crypto

import java.security.MessageDigest

/**
 * Sabit zamanlı karşılaştırmalar (parola, özet, etiket).
 *
 * Kural: GİZLİ veriyi (parola, MAC/etiket, anahtar, özet) `==`, `contentEquals`
 * veya erken-çıkışlı döngüyle KARŞILAŞTIRMA. Uzunluk genel bilgidir ve burada
 * sızdırılabilir; içerik zamanlaması sızdırılmaz.
 */
object ConstantTime {

    /** Bayt dizisi eşitliği (JDK `MessageDigest.isEqual`: sabit zamanlı). */
    fun equals(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

    /** Karakter dizisi (parola) eşitliği: XOR birikimi, erken çıkış yok. */
    fun equals(a: CharArray, b: CharArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].code xor b[i].code)
        }
        return diff == 0
    }
}
