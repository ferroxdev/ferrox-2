package dev.ferrox.client.vpn

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import dev.ferrox.client.MainActivity
import dev.ferrox.client.R
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.bestEffort
import dev.ferrox.client.model.ConnectionState
import dev.ferrox.client.model.ProxyMode
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch

/**
 * Owns a local-proxy connection's lifetime: without a foreground service the
 * in-process connection dies the moment Android reclaims the cached app
 * process, which is exactly when the user switches to the app they meant to
 * proxy. The service keeps the process foreground, holds a wakelock, shows
 * the bound ports, and stops itself once the connection settles disconnected.
 */
class ProxyService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val client by lazy { FerroxClient.get(this) }
    private var wakeLock: PowerManager.WakeLock? = null
    private var sawActive = false

    override fun onCreate() {
        super.onCreate()
        val manager = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notification_channel),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.notification_channel_description)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            client.disconnect()
            stopSelf()
            return START_NOT_STICKY
        }
        val settings = client.state.value.settings
        if (settings.tun || settings.mode == ProxyMode.TUN) {
            // TUN mode is owned by FerroxVpnService; a proxy service started against those settings has nothing to keep alive.
            stopSelf()
            return START_NOT_STICKY
        }
        startForegroundCompat(proxyText())
        acquireWakeLock()
        val connection = client.state.value.connection
        if (connection is ConnectionState.Disconnected || connection is ConnectionState.Failed) {
            client.connect()
        }
        scope.launch {
            client.state.collect { state ->
                val current = state.connection
                if (current.isConnected || current.isBusy) {
                    sawActive = true
                    updateNotification(proxyText(state.socksPort, state.httpPort, state.settings.allowLan))
                } else if (sawActive && !state.restarting &&
                    (current is ConnectionState.Disconnected || current is ConnectionState.Failed)
                ) {
                    stopSelf()
                }
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        releaseWakeLock()
        scope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun proxyText(socksPort: Int = 0, httpPort: Int = 0, allowLan: Boolean = false): String {
        val state = client.state.value
        val ports = listOf(
            state.socksPort.takeIf { it > 0 } ?: socksPort.takeIf { it > 0 },
            state.httpPort.takeIf { it > 0 } ?: httpPort.takeIf { it > 0 },
        ).filterNotNull()
        val lan = allowLan || state.settings.allowLan
        val where = if (lan) "LAN" else "127.0.0.1"
        return if (ports.isEmpty()) {
            "Local proxy starting"
        } else {
            "Proxy $where:${ports.joinToString(", ")}"
        }
    }

    private fun buildNotification(text: String) =
        NotificationCompat.Builder(this, CHANNEL_ID)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(text)
            .setContentIntent(
                PendingIntent.getActivity(
                    this,
                    3,
                    Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                ),
            )
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setColor(getColor(R.color.ferrox_accent))
            .addAction(
                0,
                getString(R.string.action_disconnect),
                PendingIntent.getService(
                    this,
                    4,
                    Intent(this, ProxyService::class.java).setAction(ACTION_STOP),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                ),
            )
            .build()

    private fun startForegroundCompat(text: String) {
        val notification = buildNotification(text)
        val attempts = mutableListOf<() -> Unit>()
        if (Build.VERSION.SDK_INT >= 34) {
            attempts += {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
                )
            }
        }
        attempts += { startForeground(NOTIFICATION_ID, notification) }
        if (attempts.none { runCatching { it() }.isSuccess }) {
            stopSelf()
        }
    }

    private fun updateNotification(text: String) {
        bestEffort {
            androidx.core.app.NotificationManagerCompat.from(this)
                .notify(NOTIFICATION_ID, buildNotification(text))
        }
    }

    private fun acquireWakeLock() {
        if (wakeLock?.isHeld == true) return
        val manager = getSystemService(PowerManager::class.java) ?: return
        wakeLock = manager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ferrox:proxy").apply {
            setReferenceCounted(false)
            acquire()
        }
    }

    private fun releaseWakeLock() {
        bestEffort {
            if (wakeLock?.isHeld == true) wakeLock?.release()
        }
        wakeLock = null
    }

    companion object {
        private const val CHANNEL_ID = "ferrox_vpn"
        private const val NOTIFICATION_ID = 4711
        private const val ACTION_STOP = "dev.ferrox.client.vpn.ProxyService.STOP"
    }
}
