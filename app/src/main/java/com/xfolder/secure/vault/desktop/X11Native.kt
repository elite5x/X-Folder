package com.xfolder.secure.vault.desktop

import android.view.Surface

/**
 * X-Vault Masaüstü — NDK X11 köprüsü (`x11_bridge.cpp`, `libxvault` içi) — DEPRECATED.
 *
 * `x11_bridge` tamamen kaldırıldı (CMake `XV_DESKTOP_X11` OFF); yerine VNC
 * (`Xvfb :1 + x11vnc → localhost:5900`) kullanılır. Bu nesne yalnızca
 * geriye dönük derleme uyumu için korunur — [isBridgePresent] her zaman
 * false döner (native `x11_bridge.cpp` derlenmediğinden `nativePing`
 * bulunamaz). Yeni kod [VncDisplayService] / [VncSurfaceView] kullanmalıdır.
 */
@Deprecated("x11_bridge kaldırıldı — VNC kullanın")
object X11Native {

    /** Köprü ABI sürümü (C++ `XV_X11_PROTOCOL_VERSION` ile eşleşir). */
    const val PROTOCOL_VERSION: Int = 1

    init {
        // libxvault: NDK çekirdeği (Modül 1 + OTA + x11_bridge).
        // System.loadLibrary idempotent'tir (çoklu çağrı zararsız).
        try {
            System.loadLibrary("xvault")
        } catch (_: UnsatisfiedLinkError) {
            // isBridgePresent false verecek; arayüz stub çizer.
        } catch (_: Exception) {
            // Aynısı.
        }
    }

    /** Köprü çağrılabilir mi? (Kitaplık + ABI sürüm yoklaması.) */
    val isBridgePresent: Boolean by lazy {
        try {
            nativePing() == PROTOCOL_VERSION
        } catch (_: UnsatisfiedLinkError) {
            false
        } catch (_: Exception) {
            false
        }
    }

    external fun nativePing(): Int

    /**
     * @param surface hedef `Surface` (native global-ref tutar).
     * @return 0 başarı, negatif `-errno` (stub: `-ENOSYS` = sunucu yok).
     */
    external fun nativeAttach(surface: Surface, width: Int, height: Int): Int

    external fun nativeDetach(): Int

    /**
     * @param action `MotionEvent.actionMasked`, @param buttons
     * `MotionEvent.buttonState`, @param pointerId izleme kimliği.
     */
    external fun nativePointer(
        action: Int,
        x: Float,
        y: Float,
        pointerId: Int,
        buttons: Int,
    ): Int

    /** @param keyCode Android tuş kodu, @param down basma/bırakma. */
    external fun nativeKey(keyCode: Int, down: Boolean): Int
}
