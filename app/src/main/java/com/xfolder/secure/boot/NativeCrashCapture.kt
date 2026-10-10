package com.xfolder.secure.boot

import java.io.File

/**
 * X-Vault — native çökme yakalayıcı Kotlin tarafı.
 *
 * `libxvault` içindeki `crash_capture.cpp` ile SIGABRT/SIGBUS/SIGILL/SIGFPE
 * sinyallerini `files/diag/last_native_crash.txt`'e yazar (SIGSEGV/SIGQUIT
 * ART sahipliğinde olduğundan KASITLI yakalanmaz — bkz. C++ dosyası).
 *
 * Amaç: "uygulama çöküyor ama nedeni bilinmiyor" durumunda native ölümlerin
 * de kanıtla kayda geçmesi; rapor sonraki açılışta Sistem Durumu → Canlı
 * X-Folder Kayıtları akışına aktarılır ve kullanıcı tarafından kopyalanabilir.
 *
 * Her yol `runCatching` içinde: kütüphane yüklenemezse sessizce false —
 * asla çökme KAYNAĞI olmaz.
 */
object NativeCrashCapture {

    private const val LIB = "xvault"
    private const val DIAG_DIR = "diag"
    private const val FILE_NAME = "last_native_crash.txt"

    @Volatile
    private var loaded = false

    /** Çökme-kayıt dosyasının yolu (UI gösterimi için). */
    fun crashFile(filesDir: File): File = File(File(filesDir, DIAG_DIR), FILE_NAME)

    /**
     * Sinyal handler'larını kurar.
     *
     * @return kurulum başarılıysa true (kütüphane yoksa/kurulum atlanırsa false).
     */
    fun install(filesDir: File): Boolean {
        if (!loaded) {
            loaded = runCatching { System.loadLibrary(LIB) }.isSuccess
        }
        if (!loaded) return false
        return runCatching {
            val dir = File(filesDir, DIAG_DIR)
            if (!dir.exists()) dir.mkdirs()
            nativeInstall(crashFile(filesDir).absolutePath)
            true
        }.getOrDefault(false)
    }

    private external fun nativeInstall(dumpPath: String)
}
