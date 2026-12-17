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
import dev.ferrox.client.ui.screens.lanAddress
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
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
    private var observing: Job? = null
    private var stopJob: Job? = null
    private var latestStartId = 0
    private var lastText: String? = null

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
        latestStartId = startId
        if (intent?.action == ACTION_STOP) {
            client.disconnect()
            stopSelfResult(startId)
            return START_NOT_STICKY
        }
        // A reused instance must re-derive both from the replayed state: a stale sawActive from the previous session could otherwise stop this start on the first disconnected emission.
        sawActive = false
        lastText = null
        stopJob?.cancel()
        stopJob = null
        // Foreground first, before any client/store IO on the main thread.
        if (!startForegroundCompat("Local proxy starting")) {
            stopSelfResult(startId)
            return START_NOT_STICKY
        }
        val settings = client.state.value.settings
        if (settings.tun || settings.mode == ProxyMode.TUN) {
            // TUN mode is owned by FerroxVpnService; a proxy service started against those settings has nothing to keep alive.
            stopSelfResult(startId)
            return START_NOT_STICKY
        }
        acquireWakeLock()
        // Only a boot start (explicit action) or a sticky restart (null intent) drives a connect from here: a plain start from FerroxClient.connect() already queued its own attempt, and re-calling connect() would invalidate that generation. A sticky restart after an explicit user disconnect must not resurrect the connection.
        val shouldConnect = intent == null || intent.action == ACTION_START
        if (shouldConnect) {
            if (intent == null && client.userDisconnected()) {
                stopSelfResult(startId)
                return START_NOT_STICKY
            }
            val connection = client.state.value.connection
            if (connection is ConnectionState.Disconnected || connection is ConnectionState.Failed) {
                client.connect()
            }
        }
        observing?.cancel()
        observing = scope.launch {
            client.state.collect { state ->
                val current = state.connection
                val wantsTun = state.settings.tun || state.settings.mode == ProxyMode.TUN
                if (wantsTun) {
                    stopJob?.cancel()
                    stopJob = null
                    stopSelfResult(latestStartId)
                } else if (current.isConnected || current.isBusy) {
                    stopJob?.cancel()
                    stopJob = null
                    sawActive = true
                    updateNotification(proxyText(state.socksPort, state.httpPort, state.settings.allowLan))
                } else if (state.restarting) {
                    stopJob?.cancel()
                    stopJob = null
                } else if (sawActive && current is ConnectionState.Disconnected) {
                    stopSelfResult(latestStartId)
                } else if (sawActive && current is ConnectionState.Failed) {
                    if (!state.settings.autoReconnect) {
                        stopSelfResult(latestStartId)
                    } else if (stopJob?.isActive != true) {
                        val id = latestStartId
                        stopJob = scope.launch {
                            delay(2_500)
                            val latest = client.state.value
                            if (!latest.restarting &&
                                (latest.connection is ConnectionState.Disconnected ||
                                    latest.connection is ConnectionState.Failed)
                            ) {
                                stopSelfResult(id)
                            }
                        }
                    }
                }
            }
        }
        // A connect attempt that settles straight back to Disconnected (early return before Connecting) never sets sawActive: recheck once shortly after start so the service does not linger foreground with its wakelock held.
        scope.launch {
            delay(3_000)
            val state = client.state.value
            if ((state.connection is ConnectionState.Disconnected ||
                    state.connection is ConnectionState.Failed) && !state.restarting
            ) {
                stopSelfResult(latestStartId)
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        observing?.cancel()
        observing = null
        stopJob?.cancel()
        stopJob = null
        releaseWakeLock()
        scope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun proxyText(socksPort: Int = 0, httpPort: Int = 0, allowLan: Boolean = false): String {
        val state = client.state.value
        val socks = state.socksPort.takeIf { it > 0 } ?: socksPort.takeIf { it > 0 }
        val http = state.httpPort.takeIf { it > 0 } ?: httpPort.takeIf { it > 0 }
        val lan = allowLan || state.settings.allowLan
        val where = if (lan) lanAddress() ?: "this device's LAN address" else "127.0.0.1"
        val parts = listOfNotNull(
            socks?.let { "SOCKS $where:$it" },
            http?.let { "HTTP $where:$it" },
        )
        return if (parts.isEmpty()) {
            "Local proxy starting"
        } else {
            "Proxy ${parts.joinToString(" · ")}"
        }
    }

    private fun buildNotification(text: String, locked: Boolean): android.app.Notification {
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setVisibility(
                if (locked) NotificationCompat.VISIBILITY_SECRET
                else NotificationCompat.VISIBILITY_PUBLIC,
            )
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
    }

    private fun startForegroundCompat(text: String): Boolean {
        // The initial foreground notification must not touch the client (store load) before the deadline: visibility is refined by the first observer update.
        val notification = buildNotification(text, locked = false)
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
        return attempts.any { runCatching { it() }.isSuccess }
    }

    private fun updateNotification(text: String) {
        if (text == lastText) return
        val locked = runCatching { client.state.value.settings.biometricLock }.getOrDefault(false)
        val ok = runCatching {
            androidx.core.app.NotificationManagerCompat.from(this)
                .notify(NOTIFICATION_ID, buildNotification(text, locked))
        }.isSuccess
        if (ok) lastText = text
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

        /** Boot-time start: the one intent (besides sticky null-intent restarts) that may drive a connect from the service. */
        const val ACTION_START = "dev.ferrox.client.vpn.ProxyService.START"
    }
}
