package com.xfolder.secure.vault.vnc

import com.xfolder.secure.vault.vnc.AndroidKeysym.KEYCODE_DEL
import com.xfolder.secure.vault.vnc.AndroidKeysym.KEYCODE_DPAD_LEFT
import com.xfolder.secure.vault.vnc.AndroidKeysym.KEYCODE_ENTER
import com.xfolder.secure.vault.vnc.AndroidKeysym.KEYCODE_F1
import com.xfolder.secure.vault.vnc.AndroidKeysym.KEYCODE_F12
import com.xfolder.secure.vault.vnc.AndroidKeysym.KEYCODE_FORWARD_DEL
import com.xfolder.secure.vault.vnc.AndroidKeysym.KEYCODE_SHIFT_LEFT
import com.xfolder.secure.vault.vnc.AndroidKeysym.XK_BACKSPACE
import com.xfolder.secure.vault.vnc.AndroidKeysym.XK_DELETE
import com.xfolder.secure.vault.vnc.AndroidKeysym.XK_F1
import com.xfolder.secure.vault.vnc.AndroidKeysym.XK_LEFT
import com.xfolder.secure.vault.vnc.AndroidKeysym.XK_RETURN
import com.xfolder.secure.vault.vnc.AndroidKeysym.XK_SHIFT_L
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Android tuş → X11 keysym eşlemesi (RFB KeyEvent). */
class AndroidKeysymTest {

    @Test
    fun ozelTuslarTabloyaGore() {
        assertEquals(XK_RETURN, AndroidKeysym.map(KEYCODE_ENTER, 0))
        assertEquals(XK_BACKSPACE, AndroidKeysym.map(KEYCODE_DEL, 0))
        assertEquals(XK_DELETE, AndroidKeysym.map(KEYCODE_FORWARD_DEL, 0))
        assertEquals(XK_LEFT, AndroidKeysym.map(KEYCODE_DPAD_LEFT, 0))
        assertEquals(XK_SHIFT_L, AndroidKeysym.map(KEYCODE_SHIFT_LEFT, 0))
    }

    @Test
    fun fonksiyonTuslariSirali() {
        assertEquals(XK_F1, AndroidKeysym.map(KEYCODE_F1, 0))
        assertEquals(XK_F1 + 11, AndroidKeysym.map(KEYCODE_F12, 0))
        assertEquals(0xffc9, AndroidKeysym.map(KEYCODE_F12, 0))
    }

    @Test
    fun basilabilirKarakterUnicodeTuruyla() {
        // Latin-1 ve ASCII doğrudan kod noktasıdır.
        assertEquals(0x61, AndroidKeysym.map(29 /* KEYCODE_A */, 'a'.code))
        assertEquals(0xe9, AndroidKeysym.map(0, 0xe9))
        // Latin-1 dışı: 0x01000000 + kod noktası.
        assertEquals(0x010020ac, AndroidKeysym.map(0, 0x20ac))
        // Denetim karakteri / sıfır → eşleşmez.
        assertNull(AndroidKeysym.map(0, 0))
        assertNull(AndroidKeysym.unicodeKeysym(0x0a))
    }

    @Test
    fun eslesmeyenTusNull() {
        assertNull(AndroidKeysym.map(999, 0))
    }
}
