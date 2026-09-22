# NOT: net.sqlcipher / androidx.sqlite.db / androidx.room keep kuralları
# KALDIRILDI — bu kütüphaneler projeden söküldü (2026-09-22). X-Vault
# SQL yığını kullanmaz: XVF1 özel ikili format + Android Keystore
# (bkz. vault/crypto). WorkManager da söküldü: hiç kullanılmıyordu ama
# her açılışta startup provider'ı üzerinden otomatik başlıyor ve R8 altında
# yansımayla kurulan WorkDatabase_Impl çökmesine yol açıyordu.

# ══════════════════════════════════════════════════════════
#  X-Vault Modül 1 — JNI sözleşmesi (KESİNLİKLE DARALTMAYIN)
#  Native taraf RegisterNatives + FindClass ile bu adları kullanır;
#  obfuscation/optimizasyon JNI'yı kırar.
# ══════════════════════════════════════════════════════════
-keep class com.xfolder.secure.vault.crypto.NativeVault { *; }
-keep class com.xfolder.secure.vault.crypto.KeystoreManager { *; }
-keep class com.xfolder.secure.vault.crypto.VaultException {
    <init>(...);
    *;
}
-keep class com.xfolder.secure.vault.crypto.VaultStatus { *; }
-keep class com.xfolder.secure.vault.crypto.VaultCrypto { *; }
-keep class com.xfolder.secure.vault.crypto.SecureRamFile { *; }
-keep class com.xfolder.secure.vault.crypto.VaultFileFormat { *; }
-dontwarn com.xfolder.secure.vault.crypto.**

# ══════════════════════════════════════════════════════════
#  X-Vault OTA — JNI sözleşmesi (KESİNLİKLE DARALTMAYIN)
#  OtaManifestInfo JNI ile NewObject ile kurulur (ctor korunmalı).
# ══════════════════════════════════════════════════════════
-keep class com.xfolder.secure.vault.ota.NativeOta { *; }
-keep class com.xfolder.secure.vault.ota.OtaManifestInfo {
    <init>(...);
    *;
}
-keep class com.xfolder.secure.vault.ota.OtaException {
    <init>(...);
    *;
}
-keep class com.xfolder.secure.vault.ota.OtaStatus { *; }
-keep class com.xfolder.secure.vault.ota.OtaManager { *; }
-keep class com.xfolder.secure.vault.ota.OtaApplier { *; }
-keep class com.xfolder.secure.vault.ota.OtaStateStore { *; }
-dontwarn com.xfolder.secure.vault.ota.**

# ══════════════════════════════════════════════════════════
#  X-Vault Masaüstü/GUI — statik JNI sözleşmesi
#  x11_bridge.cpp Java_… sembolleriyle bu adı kullanır; sınıf ya da
#  yöntem adları değişirse UnsatisfiedLinkError alınır.
# ══════════════════════════════════════════════════════════
-keep class com.xfolder.secure.vault.desktop.X11Native { *; }
-dontwarn com.xfolder.secure.vault.desktop.**

# ══════════════════════════════════════════════════════════
#  X-Vault Modül 4 — anti-tamper JNI sözleşmesi (KESİNLİKLE DARALTMAYIN)
#  NativeTamper self-bootstrap + RegisterNatives bu adları kullanır.
# ══════════════════════════════════════════════════════════
-keep class com.xfolder.secure.vault.tamper.NativeTamper { *; }
-keep class com.xfolder.secure.vault.tamper.AntiTamperManager { *; }
-keep class com.xfolder.secure.vault.tamper.TamperFinding { *; }
-keep class com.xfolder.secure.vault.tamper.SecurityLevel { *; }
-keep class com.xfolder.secure.vault.tamper.TamperState { *; }
-keep class com.xfolder.secure.vault.tamper.TamperGate { *; }
-dontwarn com.xfolder.secure.vault.tamper.**

# ══════════════════════════════════════════════════════════
#  X-Vault Terminal — statik JNI sözleşmesi (pty_bridge.cpp)
# ══════════════════════════════════════════════════════════
-keep class com.xfolder.secure.vault.terminal.PtyNative { *; }
-dontwarn com.xfolder.secure.vault.terminal.**
-dontwarn com.xfolder.secure.vault.file.**
