#!/system/bin/sh
# ══════════════════════════════════════════════════════════════════
#  X FOLDER — KernelSU service.sh (System Integration Script)
#  Target: /data/adb/modules/xfolder/service.sh
#  Purpose: Set up system environment, permissions, and SELinux contexts
# ══════════════════════════════════════════════════════════════════

# Wait for boot completion to ensure Package Manager is ready
until [ "$(getprop sys.boot_completed)" = "1" ]; do
    sleep 2
done

# Path variables
MODPATH="/data/adb/modules/xfolder"
APP_DIR="/system/priv-app/XFolder"
PERM_DIR="/system/etc/permissions"

# 1. SELINUX CONTEXTS & PERMISSIONS
# System apps in priv-app must have system_file context and 644/755 permissions.
# Wrong contexts or overly permissive permissions will cause boot loops or silent package ignore.

if [ -d "$MODPATH/system" ]; then
    # Set directory permissions
    chmod 755 "$MODPATH/system"
    chmod 755 "$MODPATH$APP_DIR"
    chmod 755 "$MODPATH$PERM_DIR"

    # Set file permissions
    chmod 644 "$MODPATH$APP_DIR/XFolder.apk"
    chmod 644 "$MODPATH$PERM_DIR/privapp-permissions-xfolder.xml"

    # Restore SELinux contexts matching standard AOSP system files
    # u:object_r:system_file:s0 is required for /system files
    chcon -R u:object_r:system_file:s0 "$MODPATH/system"
fi

# 2. RUNTIME ENVIRONMENT SETUP
# Verify that the package is correctly recognized as a system application
# Force package manager to scan the directory if needed (or let overlayfs handle it on next reboot)
pm path com.xfolder.secure >/dev/null 2>&1
if [ $? -ne 0 ]; then
    # Log failure for diagnostics
    echo "[XFolder] Warning: com.xfolder.secure not detected by PackageManager" >> /data/local/tmp/xfolder_debug.log
else
    echo "[XFolder] Service successfully initialized" >> /data/local/tmp/xfolder_debug.log
fi
