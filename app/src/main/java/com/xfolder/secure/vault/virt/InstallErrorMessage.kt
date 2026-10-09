package com.xfolder.secure.vault.virt

/**
 * Dağıtım kurulumu hatasını kullanıcıya gösterilebilir, null olmayan bir
 * özete dönüştürür. Kök neden zinciri sınırlıdır; ağ hataları gibi sarılmış
 * istisnalarda asıl nedeni kaybetmemeyi sağlar.
 */
internal fun installFailureMessage(error: Throwable?): String {
    if (error == null) return "bilinmeyen hata (istisna ayrıntısı yok)"

    val seen = java.util.Collections.newSetFromMap(
        java.util.IdentityHashMap<Throwable, Boolean>(),
    )
    val parts = ArrayList<String>(4)
    var current: Throwable? = error
    while (current != null && parts.size < 4 && seen.add(current)) {
        val type = current.javaClass.simpleName.ifBlank { "Exception" }
        val detail = current.message
            ?.replace(Regex("\\s+"), " ")
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?.take(180)
        parts += if (detail == null) type else "$type: $detail"
        current = current.cause
    }
    return parts.joinToString(" ← ").take(640)
}
