package com.xfolder.secure

/**
 * X-Vault Masaüstü — VNC facade (paket `com.xfolder.secure`).
 *
 * VNC tabanlı DisplayService gerçeklemesi `com.xfolder.secure.vault.desktop`
 * paketindedir; bu dosya, istenen `com.xfolder.secure` paketi altında
 * tip diğer-adları (typealiases) sunarak görev kabulündeki
 * “paket `com.xfolder.secure`” şartını doğrudan karşılar.
 *
 * Kullanım:
 * ```
 * import com.xfolder.secure.VncDisplayService
 * import com.xfolder.secure.VncEndpoint
 * import com.xfolder.secure.VncStatus
 * ```
 * Hepsi `vault.desktop`'taki gerçek sınıflara yönlenir.
 *
 * Mimari:
 *  - proot başlarken `Xvfb :1 -screen 0 1024x768x24` + `x11vnc -display :1 -rfbport 5900 -localhost -nopw -forever`
 *    (veya TigerVNC `Xvnc :1 -rfbport 5900 …`) başlatılır.
 *  - Android tarafı `127.0.0.1:5900`'e VNC client ([VncSurfaceView]) ile bağlanır.
 *  - [DesktopScreen] VNC akışını `SurfaceView` üzerinde render eder.
 *  - `x11_bridge` (NDK stub) bağımlılığı tamamen kaldırıldı — CMake `XV_DESKTOP_X11` OFF.
 */

typealias VncDisplayService = com.xfolder.secure.vault.desktop.VncDisplayService
typealias VncEndpoint = com.xfolder.secure.vault.desktop.VncEndpoint
typealias VncStatus = com.xfolder.secure.vault.desktop.VncStatus
typealias VncError = com.xfolder.secure.vault.desktop.VncError
typealias VncServerBackend = com.xfolder.secure.vault.desktop.VncServerBackend
typealias ProotVncBackend = com.xfolder.secure.vault.desktop.ProotVncBackend

typealias VncSurfaceView = com.xfolder.secure.vault.desktop.VncSurfaceView
typealias StubVncRenderer = com.xfolder.secure.vault.desktop.StubVncRenderer
