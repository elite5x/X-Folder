package com.xfolder.secure.vault.vnc

import com.xfolder.secure.vault.desktop.SandboxConfig
import com.xfolder.secure.vault.virt.GuestDistro
import com.xfolder.secure.vault.virt.GuestPath
import java.io.File

/**
 * Guest tarafı VNC sabitleri ve argv kurucuları (saf; JVM testli).
 *
 * MİMARİ (rootless, X11 köprüsü YOK):
 *  - Guest'te `Xvnc` (TigerVNC, GPL-2.0) AYRI BİR SÜREÇTİR; APK'ya bağlanmaz.
 *    Konuk X çekirdeği yalnız guest içinde kalır; uygulama X protokolü konuşmaz.
 *  - RFB, guest'in UNIX soketinde (`-rfbunixpath`) sunulur. Host (APK), soketi
 *    `rootfs/tmp/.xv-vnc/rfb.sock` üzerinden açar; TCP dinleyicisi KAPALIDIR
 *    (`-rfbport -1`), X11 TCP dinleyicisi kapalıdır (`-nolisten tcp`).
 *  - Kimlik doğrulama: yalnız None; soket uygulamanın özel dizininde (0600)
 *    ve sandbox dışından erişilemez. Güvenlik sınırı PRoot + seccomp'tur.
 *
 * Paket kaynağı: Alpine 3.22 `community/tigervnc` (1.15.0, GPL-2.0-or-later).
 */
object VncGuest {
    /** Xvnc görüntü numarası (guest içi). */
    const val DISPLAY: String = ":1"

    /** Guest'teki soket dizini ve dosyası (host: rootfs altında). */
    const val GUEST_SOCKET_DIR: String = "/tmp/.xv-vnc"
    const val GUEST_SOCKET: String = "$GUEST_SOCKET_DIR/rfb.sock"

    /** sun_path sınırı (108 bayt, NUL dahil → 107 karakter). */
    const val MAX_SOCKET_PATH_BYTES: Int = 107

    /** Alpine dalı ve depo adresleri (rootfs sürümüyle AYNI dal olmalı). */
    const val ALPINE_BRANCH: String = "v3.22"
    const val ALPINE_MIRROR: String = "https://dl-cdn.alpinelinux.org/alpine"

    /** `/etc/alpine-release` içeriğinden "3.19.1" gibi sürümü yakalar. */
    private val ALPINE_VERSION_RE = Regex("""^(\d+)\.(\d+)""")

    /**
     * Masaüstü için kurulacak paketler (geriye dönük uyumluluk).
     * Yeni kod [desktopPackages] kullanmalı: paket adları dağıtıma göre değişir.
     */
    val PACKAGES: List<String> = listOf("tigervnc")

    /** Varsayılan geometri ve sınırlar (istemci boyutu ile kırpılır). */
    const val DEFAULT_WIDTH: Int = 1280
    const val DEFAULT_HEIGHT: Int = 720

    /** Geometriyi güvenli aralığa sıkıştırır (çok büyük çerçeve → bellek). */
    fun clampGeometry(width: Int, height: Int): Pair<Int, Int> =
        width.coerceIn(320, 2560) to height.coerceIn(240, 1600)

    /**
     * Alpine `/etc/apk/repositories` içeriği. Minirootfs yalnız `main` deposunu
     * içerir; `tigervnc` `community` deposundadır.
     */
    fun repositoriesFile(branch: String = ALPINE_BRANCH): String =
        "$ALPINE_MIRROR/$branch/main\n$ALPINE_MIRROR/$branch/community\n"

    /**
     * Rootfs'in GERÇEK Alpine sürümünü okur (örn. "3.19.1" → "v3.19").
     *
     * KÖK NEDEN (cihazda gözlendi): `apk update` sabit [ALPINE_BRANCH] ile
     * "kod=1" çıkıyordu. Rootfs minirootfs'in sürümü depoda yazan sürümden
     * farklıysa apk indeks imzalarını/sürümünü eşleştiremez ve HİÇBİR paket
     * kurulamaz — tigervnc de kuramayınca Xvnc bulunamaz, VNC açılmaz.
     * Dosya yoksa/okunamazsa [ALPINE_BRANCH]'e düşer.
     */
    fun alpineBranch(rootfsDir: File): String {
        val f = GuestPath.resolve(rootfsDir, "/etc/alpine-release") ?: return ALPINE_BRANCH
        val raw = runCatching { f.readText(Charsets.UTF_8).trim() }.getOrNull()
            ?: return ALPINE_BRANCH
        val m = ALPINE_VERSION_RE.find(raw) ?: return ALPINE_BRANCH
        return "v${m.groupValues[1]}.${m.groupValues[2]}"
    }

    /**
     * Xvnc argv'si (kabuksuz). Tüm seçenekler TigerVNC `Xvnc` tarafından tanınır:
     * `-rfbunixpath/-rfbunixmode` (UNIX soketi RFB), `-rfbport -1` (TCP RFB kapalı),
     * `-SecurityTypes None` (yalnız yerel soket), `-AlwaysShared`, `-nolisten tcp`.
     */
    fun xvncArgv(xvncPath: String, width: Int, height: Int): List<String> {
        val (w, h) = clampGeometry(width, height)
        return listOf(
            xvncPath,
            DISPLAY,
            "-rfbport", "-1",
            "-rfbunixpath", GUEST_SOCKET,
            "-rfbunixmode", "0600",
            "-SecurityTypes", "None",
            "-AlwaysShared",
            "-geometry", "${w}x$h",
            "-depth", "24",
            "-nolisten", "tcp",
        )
    }

    /** Host tarafındaki soket dosyası (rootfs içinde; sembolik bağ çözümlü). */
    fun hostSocket(config: SandboxConfig): File? =
        GuestPath.resolve(config.rootfsDir, GUEST_SOCKET)

    /** Soket yolu UNIX sınırına sığıyor mu? (sun_path uzunluğu.) */
    fun socketPathFits(hostSocket: File): Boolean =
        hostSocket.absolutePath.toByteArray(Charsets.UTF_8).size <= MAX_SOCKET_PATH_BYTES

    /** Paket kurulum komutu (ağ GEREKİR; yalnız açık kullanıcı eyleminde). */
    /**
     * Paket listesi güncelleme komutu — DAĞITIMA GÖRE.
     *
     * Eskiden sabit `/sbin/apk update` vardı; Kali/Debian rootfs'inde bu
     * komut * olmadığı için masaüstü kurulumu "update başarısız" ile
     * düşüyordu. Yani "Desktop UI Alpine'a mı bağlı?" sorusunun yanıtı
     * EVET'ti — bu fonksiyon o sabitliği kaldırır.
     */
    fun updateArgv(distro: GuestDistro): List<String> = when {
        distro.usesApk -> listOf("/sbin/apk", "update")
        // apt-get daha kararlı (apt'un CLI çıktısı sürümler arası değişir).
        distro.usesApt -> listOf("apt-get", "update")
        else -> listOf(
            "/bin/sh", "-c",
            "echo 'bilinmeyen paket yöneticisi' >&2; exit 1",
        )
    }

    /**
     * Masaüstü paketlerini kurma komutu — DAĞITIMA GÖRE.
     *
     * Paket adları da dağıtımdan dağıtıma değişir: Alpine'de `tigervnc`,
     * Debian/Kali'de `tigervnc-standalone-server`.
     */
    fun addArgv(distro: GuestDistro): List<String> = when {
        distro.usesApk ->
            listOf("/sbin/apk", "add", "--no-cache") + desktopPackages(distro)
        distro.usesApt ->
            listOf("apt-get", "install", "-y", "--no-install-recommends") +
                desktopPackages(distro)
        else -> listOf(
            "/bin/sh", "-c",
            "echo 'bilinmeyen paket yöneticisi' >&2; exit 1",
        )
    }

    /** Dağıtımın Xvnc sağlayan paket adları (bağımlılıklar yönetici çözer). */
    fun desktopPackages(distro: GuestDistro): List<String> = when (distro) {
        GuestDistro.ALPINE -> listOf("tigervnc")
        GuestDistro.DEBIAN, GuestDistro.KALI, GuestDistro.UBUNTU ->
            listOf("tigervnc-standalone-server", "dbus-x11")
        GuestDistro.UNKNOWN -> emptyList()
    }

    /**
     * Debian türevi için `/etc/apt/sources.list` içeriği (yalnızca boşsa yazılır).
     *
     * Kali kendi aynasını kullanır; Debian/Ubuntu resmi ana+güvenlik dalı.
     */
    fun debianSources(distro: GuestDistro): String = when (distro) {
        GuestDistro.KALI ->
            "deb http://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware\n"
        GuestDistro.UBUNTU ->
            "deb http://archive.ubuntu.com/ubuntu noble main universe\n" +
                "deb http://security.ubuntu.com/ubuntu noble-security main universe\n"
        else ->
            "deb http://deb.debian.org/debian stable main contrib non-free non-free-firmware\n"
    }
}
