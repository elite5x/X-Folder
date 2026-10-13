package com.xfolder.secure.vault.virt

import java.io.File

/**
 * Konuk dağıtımı — paket yöneticisi ve depo adresi buna göre seçilir.
 *
 * ## NEDEN VAR
 * X-Folder başlangıçta **yalnızca Alpine** ile çalışıyordu ve bu birçok
 * yerde SABİT kodlanmıştı:
 *   - [com.xfolder.secure.vault.virt.SandboxManager]: sabit Alpine CDN
 *     adresi + `alpine-minirootfs-*` arşivi,
 *   - [com.xfolder.secure.vault.vnc.VncGuest]: sabit `/sbin/apk update` /
 *     `/sbin/apk add tigervnc`.
 *
 * Sonuç: kullanıcı Kali/Debian rootfs'i kurduğunda masaüstü kurulumu
 * `/sbin/apk`'yi arıyor, o dağıtımda böyle bir komut olmadığı için
 * **başarısız** oluyordu. Yani "Desktop UI Alpine'a mı bağlı?" sorusunun
 * yanıtı EVET'ti — bu enum ve [detect] o sabitliği kaldırır: dağıtım
 * artık rootfs'in KENDİSİNDEN okunur.
 *
 * ## MİMARİ (Termux `proot-distro login <distro>` modeli)
 * Rootfs'ler `files/sandbox/<distro>` altında yaşar; etkin olan seçilir.
 * Terminal ve masaüstü kurulumu **etkin dağıtımın** paket yöneticisini
 * kullanır — böylece Kali'de `apt`, Alpine'de `apk` çalışır.
 */
enum class GuestDistro(
    /** Dağıtım kimliği (dizin adı ve `login <id>` argümanı). */
    val id: String,
    /** `apk` (Alpine) veya `apt` (Debian/Kali/Ubuntu); bilinmiyorsa boş. */
    val packageManager: String,
    /** Arayüzde gösterilen insan-okur ad. */
    val label: String,
) {
    ALPINE("alpine", "apk", "Alpine Linux"),
    DEBIAN("debian", "apt", "Debian"),
    KALI("kali", "apt", "Kali Linux"),
    UBUNTU("ubuntu", "apt", "Ubuntu"),
    UNKNOWN("unknown", "", "bilinmeyen");

    val usesApk: Boolean get() = packageManager == "apk"
    val usesApt: Boolean get() = packageManager == "apt"

    /** Paket yöneticisi biliniyorsa kurulum komutu üretilebilir. */
    val isSupported: Boolean get() = packageManager.isNotEmpty()

    companion object {
        fun fromId(id: String): GuestDistro {
            val k = id.trim().lowercase()
            return entries.firstOrNull { it.id == k } ?: UNKNOWN
        }

        /**
         * Rootfs içindeki dağıtım imlerinden dağıtımı çıkarır.
         *
         * Sıra önemli: Kali kendi `os-release`unda `ID=kali` yazar ama
         * Debian imlerini de taşır; bu yüzden [KALI], [DEBIAN]'dan önce
         * değerlendirilmelidir.
         *
         *   1. `/etc/os-release` → `ID=` alanı (en güvenilir kaynak)
         *   2. `/etc/alpine-release` (Alpine minirootfs'in imzası)
         *   3. `/etc/debian_version` (Debian ve türevleri)
         */
        fun detect(rootfsDir: File): GuestDistro {
            // 1) os-release: ID= (tırnaklı veya tırnaksız)
            val osRelease = GuestPath.resolve(rootfsDir, "/etc/os-release")
            if (osRelease != null && osRelease.isFile) {
                val text = runCatching { osRelease.readText(Charsets.UTF_8) }.getOrNull().orEmpty()
                val id = OS_RELEASE_ID.find(text)?.groupValues?.get(1)?.trim()?.lowercase().orEmpty()

                // ID açıkça bir türevi işaret ediyorsa onu kullan.
                when (id) {
                    "kali" -> return KALI
                    "ubuntu" -> return UBUNTU
                    "alpine" -> return ALPINE
                    "debian" -> {
                        // Debian imi taşıyan ama kendini duyuran türev: bazı
                        // Kali fork'u ID=debian bırakır. PRETTY_NAME/NAME'e
                        // bakılmazsa apt kaynağı Kali yerine Debian'e yazılır
                        // ve tigervnc sürümü uyuşmaz.
                        if (text.contains("kali", ignoreCase = true)) return KALI
                        if (text.contains("ubuntu", ignoreCase = true)) return UBUNTU
                        return DEBIAN
                    }
                }

                // ID yok/bilinmiyor: metin imlerinden çıkar.
                if (text.contains("kali", ignoreCase = true)) return KALI
                if (text.contains("ubuntu", ignoreCase = true)) return UBUNTU
                if (text.contains("debian", ignoreCase = true)) return DEBIAN
                if (text.contains("alpine", ignoreCase = true)) return ALPINE
                val fromText = fromId(id)
                if (fromText != UNKNOWN) return fromText
            }

            // 2) Alpine minirootfs imzası
            val alpineRelease = GuestPath.resolve(rootfsDir, "/etc/alpine-release")
            if (alpineRelease != null && alpineRelease.isFile) return ALPINE

            // 3) Debian türevi
            val debianVersion = GuestPath.resolve(rootfsDir, "/etc/debian_version")
            if (debianVersion != null && debianVersion.isFile) return DEBIAN

            return UNKNOWN
        }

        private val OS_RELEASE_ID = Regex("""(?m)^\s*ID\s*=\s*"?([A-Za-z0-9._-]+)"?""")
    }
}
