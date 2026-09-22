package com.xfolder.secure.vault.desktop

import java.io.File

/**
 * X-Vault Masaüstü — simge arama (saf yol mantığı; kod-çözme YOK).
 *
 * freedesktop.org "Icon Theme Specification"ın basitleştirilmiş altkümesi:
 *  - Mutlak yol (`/…`) → doğrudan konuk-içi karşılık ([SandboxConfig.guestToHost]).
 *  - Tema adı (`firefox`) → `hicolor`/`Adwaita`/`gnome` + boyut dizinleri,
 *    ardından `/usr/share/pixmaps` (şartname yedeği).
 *  - Göreli alt-yol (`../x`, `a/b`) → reddedilir.
 *
 * Gerçek bitmap kod-çözme [GuiIconLoader]'dadır (boyut/piksel tavanlı).
 * `svg`/`xpm` adayları listelenir ama v1'de kod-çözülmez → yer-tutucu
 * simge gösterilir (gelecek: coil-svg).
 */
object GuiIconResolver {

    /** Kod-çözmeye girecek en büyük dosya. */
    const val MAX_ICON_BYTES: Long = 2L * 1024L * 1024L

    /** Hedef simge boyutu (px); büyük resimler örneklenir. */
    const val MAX_ICON_PX: Int = 256

    private val EXTENSIONS = listOf("png", "svg", "xpm")
    private val THEME_DIRS = listOf("hicolor", "Adwaita", "gnome")
    private val SIZE_DIRS = listOf(
        "48x48", "32x32", "scalable", "64x64",
        "24x24", "16x16", "128x128", "256x256",
    )

    /**
     * Öncelik-sıralı aday dosya listesi (varlık kontrolü YOK — saf mantık,
     * JVM testiyle doğrulanır).
     */
    fun candidates(icon: String, config: SandboxConfig): List<File> {
        if (icon.isBlank() || icon.length > 512) return emptyList()
        // Mutlak konuk yolu: hapsetme denetiminden geçir.
        if (icon.startsWith("/")) {
            return listOfNotNull(config.guestToHost(icon))
        }
        // Göreli yollar (özellikle `..` içerenler) yasaktır.
        if ('/' in icon || '\\' in icon) return emptyList()
        val base = icon
            .removeSuffix(".png")
            .removeSuffix(".svg")
            .removeSuffix(".xpm")
            .trim()
        if (base.isEmpty() || base == "." || base == "..") return emptyList()

        val out = ArrayList<File>(THEME_DIRS.size * SIZE_DIRS.size * EXTENSIONS.size + 4)
        val iconRoots = listOf(
            File(config.guestHomeDir, ".local/share/icons"),
            File(config.rootfsDir, "usr/share/icons"),
        )
        for (root in iconRoots) {
            for (theme in THEME_DIRS) {
                for (size in SIZE_DIRS) {
                    for (ext in EXTENSIONS) {
                        out.add(File(root, "$theme/$size/apps/$base.$ext"))
                    }
                }
            }
        }
        // Şartname yedeği: sınırsız pixmaps dizini.
        for (ext in EXTENSIONS) {
            out.add(File(config.rootfsDir, "usr/share/pixmaps/$base.$ext"))
        }
        return out
    }

    /**
     * İlk mevcut + boyut-sınırlı adayı döndürür; yoksa null
     * (arayüz yer-tutucu simge gösterir).
     */
    fun resolve(icon: String?, config: SandboxConfig): File? {
        if (icon.isNullOrBlank()) return null
        return try {
            candidates(icon, config).firstOrNull { f ->
                try {
                    f.isFile && f.length() in 1..MAX_ICON_BYTES
                } catch (_: Exception) {
                    false
                }
            }
        } catch (_: Exception) {
            null
        }
    }
}
