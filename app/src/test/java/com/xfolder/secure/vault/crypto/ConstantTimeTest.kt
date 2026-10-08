package com.xfolder.secure.vault.crypto

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Sabit zamanlı eşitlik: doğruluk (zamanlama ölçümü birim testiyle güvenilir değildir). */
class ConstantTimeTest {

    @Test
    fun bayt_esitlikDogru() {
        assertTrue(ConstantTime.equals(byteArrayOf(1, 2, 3), byteArrayOf(1, 2, 3)))
        assertFalse(ConstantTime.equals(byteArrayOf(1, 2, 3), byteArrayOf(1, 2, 4)))
        assertFalse(ConstantTime.equals(byteArrayOf(1, 2), byteArrayOf(1, 2, 3)))
        assertTrue(ConstantTime.equals(ByteArray(0), ByteArray(0)))
    }

    @Test
    fun karakter_parolaEsitligiDogru() {
        assertTrue(ConstantTime.equals("parola123".toCharArray(), "parola123".toCharArray()))
        assertFalse(ConstantTime.equals("parola123".toCharArray(), "parola124".toCharArray()))
        assertFalse(ConstantTime.equals("parola".toCharArray(), "parola1".toCharArray()))
        assertFalse(ConstantTime.equals("Parola".toCharArray(), "parola".toCharArray()))
    }
}
