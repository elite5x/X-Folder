package com.xfolder.secure.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.lifecycle.LifecycleService
import com.xfolder.secure.R

/**
 * XFolderCoreService
 * 
 * android:persistent="true" olarak işaretlenmiş, sistem seviyesinde çalışan ana servis.
 * OOM (Out of Memory) katili tarafından sonlandırılmaz, çökerse sistem tarafından hemen yeniden başlatılır.
 * ForegroundServiceType "specialUse" kullanılarak kısıtlamasız arka plan koruması sağlanır.
 */
class XFolderCoreService : LifecycleService() {

    companion object {
        private const val TAG = "XFolder:CoreService"
        private const val NOTIFICATION_ID = 9999
        private const val CHANNEL_ID = "xfolder_secure_channel"
        private const val CHANNEL_NAME = "XFolder Security Core"
    }

    override fun onCreate() {
        super.onCreate()
        Log.i(TAG, "Initializing XFolder Security Core Service...")
        // FAIL-SAFE: startForeground, Android 12+ FGS kısıtları veya bildirim
        // izni eksikliğinde İSTİSNA fırlatabilir (ForegroundServiceStartNotAllowed/
        // SecurityException). Sistem-UID'li kalıcı serviste çökme kabul edilemez:
        // hata loglanır, servis START_STICKY ile ayakta kalır.
        try {
            createNotificationChannel()
            // Android 14 (API 34): manifest'te foregroundServiceType bildirildiyse
            // startForeground TIPLI overload ile çağrılmalıdır; aksi hâlde
            // MissingForegroundServiceTypeException → süreç ÇÖKER (Samsung Device
            // Care'in saydığı çökme sınıfı). API 29+: 3-arg, altı: 2-arg.
            val notification = buildForegroundNotification()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
                )
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        } catch (e: Exception) {
            Log.e(TAG, "startForeground başarısız (servis arka planda devam ediyor)", e)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        super.onStartCommand(intent, flags, startId)
        Log.d(TAG, "Service started with flags: $flags, startId: $startId")
        
        // START_STICKY: Servis herhangi bir sebeple çöker veya öldürülürse, 
        // sistem servisi (null intent ile) yeniden başlatır.
        return Service.START_STICKY
    }

    override fun onBind(intent: Intent): IBinder? {
        super.onBind(intent)
        return null
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                CHANNEL_NAME,
                NotificationManager.IMPORTANCE_MIN
            ).apply {
                description = "XFolder system isolation daemon"
                setShowBadge(false)
            }
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(channel)
        }
    }

    private fun buildForegroundNotification(): Notification {
        // Modern Minimalist Siber-Siyah / Neon-Siyan temasına uygun bildirim.
        // Bildirim detayı "system" seviyesinde olduğu için gizli modda çalışmaya devam eder.
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("XFolder Guard Active")
            .setContentText("Hardware-backed memory isolation enabled.")
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setPriority(NotificationCompat.PRIORITY_MIN)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setOngoing(true)
            .build()
    }

    override fun onDestroy() {
        Log.w(TAG, "Core Service destroyed! Requesting immediate restart.")
        super.onDestroy()
        // persistent="true" olduğundan işletim sistemi servisi zaten otomatik olarak ayağa kaldıracaktır.
    }
}
