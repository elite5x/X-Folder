package com.xfolder.secure.vault.desktop

import com.xfolder.secure.vault.virt.RootfsCheck
import com.xfolder.secure.vault.virt.RootfsIntegrity
import java.io.File

/**
 * X-Vault İzole Alan — PRoot sandbox yapılandırması (saf `java.io` mantığı).
 *
 * TEK çalıştırma kipi: paketlenmiş `libproot.so` ikilisi doğrudan çağrılır
 * (`proot -r <rootfs> -0 …`). `proot-distro` ve X11 kipleri KALDIRILDI.
 *
 *  - [prootBinary]: `nativeLibraryDir/libproot.so` (yürütülebilir tek
 *    kullanıcı-alanı dizini; targetSdk 29+ W^X kısıtı nedeniyle).
 *  - [prootLoaderBinary]: `nativeLibraryDir/libproot-loader.so`. PRoot,
 *    konuk süreçleri bu ikili üzerinden başlatır; `PROOT_LOADER` ile
 *    gösterilmezse PRoot onu geçici dizine yazmaya çalışır ve Android'de
 *    (yürütme yasağı) başarısız olur.
 *  - [prootTmpDir]: `PROOT_TMP_DIR` (uygulamaya ait, yazılabilir dizin).
 *    Android'de `/tmp` yoktur; varsayılan `P_tmpdir` çalışmaz.
 *
 * Tüm konuk-mutlak yollar rootfs içine hapsedilir: `..` bileşeni reddedilir.
 */
data class SandboxConfig(
    /** Dağıtım adı (kurulum dizini ve marker'da kullanılır). */
    val distroName: String = "alpine",
    /** Konuk kök dosya sistemi (`/` karşılığı, host tarafı). */
    val rootfsDir: File,
    /** Konuk ev dizini (host tarafı karşılığı, örn. `<rootfs>/root`). */
    val guestHomeDir: File,
    /** PRoot ikilisi (host yolu). */
    val prootBinary: File? = null,
    /** PRoot konuk-yükleyici ikilisi (`PROOT_LOADER`). */
    val prootLoaderBinary: File? = null,
    /** PRoot geçici dizini (`PROOT_TMP_DIR`). */
    val prootTmpDir: File? = null,
    /**
     * Ek bağlamalar: (hostYolu → konukYolu) çiftleri.
     * ⚠️ GÜVENLİK: [bindAllowRoots] ile doğrulanır; `/`, `/system`, `/proc`,
     * `/data` gibi sistem yolları ve `..` içeren yollar REDDEDİLİR.
     */
    val extraBinds: List<Pair<String, String>> = emptyList(),
    /**
     * Bağlamaya izin verilen host kökleri (uygulama-özel dizinler).
     * Boş ise yalnızca kötüye-kullanım listesi ([DENIED_HOST_BIND_ROOTS]) uygulanır.
     */
    val bindAllowRoots: List<File> = emptyList(),
) {

    /**
     * Verilen host yolunun sandbox'a bağlanması güvenli mi?
     *  - mutlak olmalı, `..` bileşeni ve `:` içermemeli, kök dizin olmamalı
     *  - [bindAllowRoots] doluysa: kanonik yol bu köklerden birinin ALTINDA
     *  - aksi hâlde: [DENIED_HOST_BIND_ROOTS] altındaki yollar reddedilir
     *    (ham ve çözümlenmiş yol birlikte; sembolik bağ denylist'i aşamaz)
     */
    fun isBindAllowed(hostPath: String): Boolean {
        if (hostPath.isEmpty() || !hostPath.startsWith("/")) return false
        if (hostPath.contains(':')) return false  // PRoot "host:guest" ayracı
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
        val literal = hostPath.trimEnd('/')
        return DENIED_HOST_BIND_ROOTS.none { denied ->
            canon == denied || canon.startsWith("$denied/") ||
                literal == denied || literal.startsWith("$denied/")
        }
    }

    /** Konuk-mutlak yol güvenli mi? (`/` ile başlar, `..` yok, uzunluk sınırı). */
    fun isSafeGuestPath(guestPath: String): Boolean =
        guestPath.startsWith("/") &&
            guestPath.length <= MAX_GUEST_PATH &&
            !guestPath.contains(':') &&
            guestPath.split('/').none { it == ".." }

    /** Yalnızca doğrulanmış bağlamalar (argv kurucuları bunu kullanır). */
    val effectiveExtraBinds: List<Pair<String, String>>
        get() = extraBinds.filter { (h, g) -> isBindAllowed(h) && isSafeGuestPath(g) }

    /** İzlenen uygulama dizinleri: sistem + kullanıcı (sıralama önemli). */
    fun applicationsDirs(): List<File> = listOf(
        File(rootfsDir, "usr/share/applications"),
        File(guestHomeDir, ".local/share/applications"),
    )

    /** Rootfs bütünlük denetimi (marker + yapı; ayrıntılı neden içerir). */
    fun rootfsCheck(): RootfsCheck = RootfsIntegrity.check(rootfsDir)

    /** Sandbox kurulu VE bütünlüklü mü? (asla fırlatmaz.) */
    fun isInstalled(): Boolean = try {
        rootfsCheck().ok
    } catch (_: Exception) {
        false
    }

    /**
     * Konuk-mutlak yolu host `File` karşılığına çevirir (sözcüksel; sembolik
     * bağ İZLENMEZ). `..` bileşeni, göreli yol veya boş girdi → null.
     */
    fun guestToHost(guestAbsPath: String): File? {
        if (!guestAbsPath.startsWith("/")) return null
        val parts = guestAbsPath.split('/')
            .filter { it.isNotEmpty() && it != "." }
        if (parts.isEmpty() || ".." in parts) return null
        var f = rootfsDir
        for (p in parts) f = File(f, p)
        return f
    }

    companion object {
        /** Konuk yol uzunluk sınırı (savunma-derinliği). */
        const val MAX_GUEST_PATH: Int = 4096

        /**
         * Kurulum tamamı markerı: SandboxManager kurulumu bitince yazar.
         * İçerik biçimi [RootfsIntegrity] tarafından doğrulanır.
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

        /** PRoot ikili adları (nativeLibraryDir içinde). */
        const val PROOT_LIB_NAME: String = "libproot.so"
        const val PROOT_LOADER_LIB_NAME: String = "libproot-loader.so"

        /**
         * Uygulama-özel dizin altında varsayılan yerleşim.
         * [bindAllowRoots] = `filesDir` → katı allowlist.
         */
        fun default(
            filesDir: File,
            distroName: String = "alpine",
            nativeLibDir: File? = null,
        ): SandboxConfig {
            val root = File(filesDir, "sandbox/$distroName")
            return SandboxConfig(
                distroName = distroName,
                rootfsDir = root,
                guestHomeDir = File(root, "root"),
                prootBinary = nativeLibDir?.let { File(it, PROOT_LIB_NAME) },
                prootLoaderBinary = nativeLibDir?.let { File(it, PROOT_LOADER_LIB_NAME) },
                prootTmpDir = File(filesDir, "sandbox/tmp"),
                bindAllowRoots = listOf(filesDir),
            )
        }
    }
}
