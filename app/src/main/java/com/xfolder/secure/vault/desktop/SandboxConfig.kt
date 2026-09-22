package com.xfolder.secure.vault.desktop

import java.io.File

/**
 * X-Vault Masaüstü — PRoot sandbox yapılandırması (saf `java.io` mantığı).
 *
 * İki çalıştırma kipi desteklenir:
 *  1. **proot-distro kipi** (varsayılan): `proot-distro login <dağıtım> --
 *     <komut>` önekiyle çalıştırma. Bağlamalar `--bind host:konuk`
 *     bayraklarıyla öneke eklenir.
 *  2. **Doğrudan proot kipi** ([useDirectProot]): paketlenmiş `proot`
 *     ikilisi `-r <rootfs> -b …` ile çağrılır (proot-distro betiği yoksa).
 *
 * Tüm konuk-mutlak yollar ([guestToHost]) rootfs içine hapsedilir: `..`
 * bileşeni içeren yol reddedilir (dizin-kaşışı yok).
 */
data class SandboxConfig(
    /** Dağıtım adı (örn. `debian`); yalnızca proot-distro kipinde kullanılır. */
    val distroName: String = "debian",
    /** Konuk kök dosya sistemi (`/` karşılığı, host tarafı). */
    val rootfsDir: File,
    /** Konuk ev dizini (host tarafı karşılığı, örn. `<rootfs>/root`). */
    val guestHomeDir: File,
    /** Konuk komutunun önüne eklenen giriş öneki (kabuk YOK, argv dizisi). */
    val loginPrefix: List<String> = listOf("proot-distro", "login", distroName),
    /** Doğrudan kipte kullanılacak `proot` ikilisi (host yolu). */
    val directProotBinary: File? = null,
    /** true ise [directProotBinary] kullanılır, [loginPrefix] yoksayılır. */
    val useDirectProot: Boolean = false,
    /**
     * Harici X11 sağlayıcı uygulama paketi (örn. Termux-X11 tabanlı).
     * null ise gömülü sunucu beklenir ([EmbeddedX11Backend] stub'u
     * fail-closed hata verir — bkz. `docs/MODULE_DESKTOP_GUI.md`).
     */
    val x11ProviderPackage: String? = null,
    /**
     * Ek bağlamalar: (hostYolu → konukYolu) çiftleri.
     *
     * ⚠️ GÜVENLİK: Bu liste [bindAllowRoots] ile doğrulanır; kök dizin (`/`),
     * `/system`, `/proc`, `/data` gibi sistem yolları ve `..` içeren yollar
     * REDDEDİLİR (PRoot kaçışı / host dosya-sistemi sızıntısı). argv kurucuları
     * doğrulanmış liste için [effectiveExtraBinds] kullanır.
     */
    val extraBinds: List<Pair<String, String>> = emptyList(),
    /**
     * Bağlamaya izin verilen host kökleri (uygulama-özel dizinler).
     *
     * Boş ise yalnızca kötüye-kullanım listesi ([DENIED_HOST_BIND_ROOTS])
     * uygulanır (geriye dönük uyum). Uygulamada [default] bunu `filesDir` ile
     * doldurur → katı allowlist.
     */
    val bindAllowRoots: List<File> = emptyList(),
) {

    /**
     * Verilen host yolunun sandbox'a bağlanması güvenli mi?
     *  - mutlak olmalı, `..` bileşeni içermemeli, kök dizin olmamalı
     *  - [bindAllowRoots] doluysa: kanonik yol bu köklerden birinin ALTINDA
     *  - aksi hâlde: [DENIED_HOST_BIND_ROOTS] altındaki yollar reddedilir
     */
    fun isBindAllowed(hostPath: String): Boolean {
        if (hostPath.isEmpty() || !hostPath.startsWith("/")) return false
        if (hostPath.split('/').any { it == ".." }) return false
        val canon = try {
            File(hostPath).canonicalPath
        } catch (_: Exception) {
            return false
        }
        if (canon == "/") return false
        if (bindAllowRoots.isNotEmpty()) {
            return bindAllowRoots.any { root ->
                val rc = try {
                    root.canonicalPath
                } catch (_: Exception) {
                    return@any false
                }
                canon == rc || canon.startsWith("$rc/")
            }
        }
        return DENIED_HOST_BIND_ROOTS.none { denied ->
            canon == denied || canon.startsWith("$denied/")
        }
    }

    /** Konuk-mutlak yol güvenli mi? (`/` ile başlar, `..` yok, uzunluk sınırı). */
    fun isSafeGuestPath(guestPath: String): Boolean =
        guestPath.startsWith("/") &&
            guestPath.length <= MAX_GUEST_PATH &&
            guestPath.split('/').none { it == ".." }

    /**
     * Yalnızca doğrulanmış bağlamalar (argv kurucuları bunu kullanır).
     * Reddedilenler argv'ye ASLA girmez.
     */
    val effectiveExtraBinds: List<Pair<String, String>>
        get() = extraBinds.filter { (h, g) -> isBindAllowed(h) && isSafeGuestPath(g) }

    /** İzlenen uygulama dizinleri: sistem + kullanıcı (sıralama önemli). */
    fun applicationsDirs(): List<File> = listOf(
        File(File(rootfsDir.absolutePath), "usr/share/applications"),
        File(File(guestHomeDir.absolutePath), ".local/share/applications"),
    )

    /** En azından kök dizin + kurulum markerı mevcutsa sandbox "kurulu" sayılır. */
    fun isInstalled(): Boolean = try {
        val rootAbs = File(rootfsDir.absolutePath)
        rootAbs.isDirectory && File(rootAbs.absolutePath, INSTALL_MARKER).isFile
    } catch (_: Exception) {
        false
    }

    /**
     * Konuk-mutlak yolu (`/usr/bin/x`) host `File` karşılığına çevirir.
     * `..` bileşeni, göreli yol veya boş girdi → null (red).
     */
    fun guestToHost(guestAbsPath: String): File? {
        if (!guestAbsPath.startsWith("/")) return null
        val parts = guestAbsPath.split('/')
            .filter { it.isNotEmpty() && it != "." }
        if (parts.isEmpty() || ".." in parts) return null
        var f = File(rootfsDir.absolutePath)
        for (p in parts) f = File(f, p)
        return f
    }

    companion object {
        /** Konuk yol uzunluk sınırı (savunma-derinliği). */
        const val MAX_GUEST_PATH: Int = 4096

        /**
         * Kurulum tamamı markerı: SandboxManager kurulumu bitince yazar.
         * Marker YOKSA dizin "yarı-kalmış" sayılır ve yeniden kurulur.
         */
        const val INSTALL_MARKER: String = ".xv-rootfs-ok"

        /**
         * Sandbox'a ASLA bağlanmaması gereken host kökleri: PRoot kaçışı ve
         * host dosya-sistemi / çekirdek arayüzü sızıntısı riski taşırlar.
         */
        val DENIED_HOST_BIND_ROOTS: List<String> = listOf(
            "/data", "/system", "/vendor", "/product", "/apex", "/proc", "/sys",
            "/dev", "/etc", "/root", "/sbin", "/init", "/metadata", "/config",
        )

        /**
         * Uygulama-özel dizin altında varsayılan yerleşim.
         *
         * [bindAllowRoots] = `filesDir` → sandbox'a YALNIZCA uygulamanın kendi
         * özel dizini bağlanabilir (katı allowlist).
         */
        fun default(filesDir: File, distroName: String = "debian"): SandboxConfig {
            // KRİTİK: tüm path'ler mutlak — "./" kaynaklı SafeTar
            // "güvensiz dizin adı: ./" hatası engellenir.
            val filesAbs = File(filesDir.absolutePath)
            val root = File(filesAbs.absolutePath, "sandbox/$distroName")
            return SandboxConfig(
                distroName = distroName,
                rootfsDir = File(root.absolutePath),
                guestHomeDir = File(File(root.absolutePath), "root"),
                bindAllowRoots = listOf(filesAbs),
            )
        }
    }
}
