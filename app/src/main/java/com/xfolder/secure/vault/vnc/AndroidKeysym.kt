package com.xfolder.secure.vault.vnc

/**
 * Android tuşlarını X11 keysym değerlerine çevirir (RFB KeyEvent alanı).
 *
 * Android `KeyEvent.KEYCODE_*` sabitleri (Android API dokümantasyonundaki
 * değerler) ve X11 `keysymdef.h` değerleri sabit kodlanmıştır; böylece bu
 * eşleme Android bağımlılığı olmadan JVM'de test edilir.
 */
object AndroidKeysym {
    // Android KeyEvent.KEYCODE_* (kararlı sayısal değerler).
    const val KEYCODE_SHIFT_LEFT = 59
    const val KEYCODE_SHIFT_RIGHT = 60
    const val KEYCODE_ALT_LEFT = 57
    const val KEYCODE_ALT_RIGHT = 58
    const val KEYCODE_CTRL_LEFT = 113
    const val KEYCODE_CTRL_RIGHT = 114
    const val KEYCODE_META_LEFT = 117
    const val KEYCODE_META_RIGHT = 118
    const val KEYCODE_TAB = 61
    const val KEYCODE_ENTER = 66
    const val KEYCODE_DEL = 67            // Geri silme (Backspace)
    const val KEYCODE_ESCAPE = 111
    const val KEYCODE_FORWARD_DEL = 112   // Delete
    const val KEYCODE_DPAD_UP = 19
    const val KEYCODE_DPAD_DOWN = 20
    const val KEYCODE_DPAD_LEFT = 21
    const val KEYCODE_DPAD_RIGHT = 22
    const val KEYCODE_PAGE_UP = 92
    const val KEYCODE_PAGE_DOWN = 93
    const val KEYCODE_MOVE_HOME = 122
    const val KEYCODE_MOVE_END = 123
    const val KEYCODE_INSERT = 124
    const val KEYCODE_NUMPAD_ENTER = 160
    const val KEYCODE_F1 = 131
    const val KEYCODE_F12 = 142

    // X11 keysym (X11/keysymdef.h).
    const val XK_BACKSPACE = 0xff08
    const val XK_TAB = 0xff09
    const val XK_RETURN = 0xff0d
    const val XK_KP_ENTER = 0xff8d
    const val XK_ESCAPE = 0xff1b
    const val XK_HOME = 0xff50
    const val XK_LEFT = 0xff51
    const val XK_UP = 0xff52
    const val XK_RIGHT = 0xff53
    const val XK_DOWN = 0xff54
    const val XK_PAGE_UP = 0xff55
    const val XK_PAGE_DOWN = 0xff56
    const val XK_END = 0xff57
    const val XK_INSERT = 0xff63
    const val XK_DELETE = 0xffff
    const val XK_F1 = 0xffbe
    const val XK_SHIFT_L = 0xffe1
    const val XK_SHIFT_R = 0xffe2
    const val XK_CONTROL_L = 0xffe3
    const val XK_CONTROL_R = 0xffe4
    const val XK_ALT_L = 0xffe9
    const val XK_ALT_R = 0xffea
    const val XK_SUPER_L = 0xffeb
    const val XK_SUPER_R = 0xffec

    /** Bir Unicode kod noktası için keysym (Latin-1 doğrudan; diğerleri 0x01000000 + cp). */
    fun unicodeKeysym(codePoint: Int): Int? = when (codePoint) {
        in 0x20..0x7e -> codePoint
        in 0xa0..0xff -> codePoint
        in 0x100..0x10ffff -> 0x01000000 or codePoint
        else -> null
    }

    /**
     * Android tuşu → keysym. Özel tuşlar tabloda; diğer basılabilir karakterler
     * [unicode] üzerinden çözülür. Eşleşmeyen tuş → null (olay gönderilmez).
     */
    fun map(keyCode: Int, unicode: Int): Int? {
        special(keyCode)?.let { return it }
        if (keyCode in KEYCODE_F1..KEYCODE_F12) return XK_F1 + (keyCode - KEYCODE_F1)
        if (unicode <= 0) return null
        return unicodeKeysym(unicode)
    }

    private fun special(keyCode: Int): Int? = when (keyCode) {
        KEYCODE_DEL -> XK_BACKSPACE
        KEYCODE_TAB -> XK_TAB
        KEYCODE_ENTER -> XK_RETURN
        KEYCODE_NUMPAD_ENTER -> XK_KP_ENTER
        KEYCODE_ESCAPE -> XK_ESCAPE
        KEYCODE_FORWARD_DEL -> XK_DELETE
        KEYCODE_DPAD_UP -> XK_UP
        KEYCODE_DPAD_DOWN -> XK_DOWN
        KEYCODE_DPAD_LEFT -> XK_LEFT
        KEYCODE_DPAD_RIGHT -> XK_RIGHT
        KEYCODE_MOVE_HOME -> XK_HOME
        KEYCODE_MOVE_END -> XK_END
        KEYCODE_PAGE_UP -> XK_PAGE_UP
        KEYCODE_PAGE_DOWN -> XK_PAGE_DOWN
        KEYCODE_INSERT -> XK_INSERT
        KEYCODE_SHIFT_LEFT -> XK_SHIFT_L
        KEYCODE_SHIFT_RIGHT -> XK_SHIFT_R
        KEYCODE_CTRL_LEFT -> XK_CONTROL_L
        KEYCODE_CTRL_RIGHT -> XK_CONTROL_R
        KEYCODE_ALT_LEFT -> XK_ALT_L
        KEYCODE_ALT_RIGHT -> XK_ALT_R
        KEYCODE_META_LEFT -> XK_SUPER_L
        KEYCODE_META_RIGHT -> XK_SUPER_R
        else -> null
    }
}
