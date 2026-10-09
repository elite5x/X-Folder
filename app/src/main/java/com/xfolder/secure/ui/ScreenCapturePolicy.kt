package com.xfolder.secure.ui

import android.view.Window
import android.view.WindowManager

/**
 * Ekran yakalama koruması: varsayılan güvenli kalır; tanı için geçici izin
 * yalnızca uygulama süreci yaşadığı sürece sürer. Süreç yeniden başlayınca
 * FLAG_SECURE tekrar etkin olur.
 */
object ScreenCapturePolicy {
    @Volatile
    var screenshotsAllowed: Boolean = false
        private set

    fun setScreenshotsAllowed(allowed: Boolean) {
        screenshotsAllowed = allowed
    }

    fun apply(window: Window) {
        if (screenshotsAllowed) {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }
}
