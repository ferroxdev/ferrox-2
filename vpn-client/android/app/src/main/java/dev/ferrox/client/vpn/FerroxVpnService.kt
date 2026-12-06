package dev.ferrox.client.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import dev.ferrox.client.MainActivity
import dev.ferrox.client.R
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.model.ConnectionState
import dev.ferrox.client.model.LaneKind
import dev.ferrox.client.model.ProxyMode
import dev.ferrox.client.model.Settings
import java.net.InetAddress
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch

class FerroxVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val client by lazy { FerroxClient.get(this) }

    private var tunnel: ParcelFileDescriptor? = null
    private var observing: Job? = null
    private var stopping = false
    private var starting = false
    private var startWatchdog: Job? = null
    private var retryJob: Job? = null
    private var retryAttempts = 0
    private var startId = 0
    private var wakeLock: PowerManager.WakeLock? = null
    private var underlyingLost = false
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var unlockReceiver: BroadcastReceiver? = null

    private val underlyingCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            onUnderlying(network)
        }

        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            if (!capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                runCatching { setUnderlyingNetworks(arrayOf(network)) }
            }
        }

        override fun onLost(network: Network) {
            underlyingLost = true
            runCatching { setUnderlyingNetworks(null) }
        }
    }

    private val screenOnReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (stopping || starting || tunnel == null) return
            val connection = client.state.value.connection
            if (connection is ConnectionState.Failed || connection is ConnectionState.Disconnected) {
                startVpn(replace = true)
            }
        }
    }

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
        registerNetworkTracking()
        registerUnlockReceiver()
    }

    private fun registerNetworkTracking() {
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching {
            getSystemService(ConnectivityManager::class.java)
                ?.registerNetworkCallback(request, underlyingCallback)
        }.onSuccess { networkCallback = underlyingCallback }
    }

    private fun registerUnlockReceiver() {
        val filter = IntentFilter(Intent.ACTION_USER_PRESENT).apply {
            addAction(Intent.ACTION_SCREEN_ON)
        }
        runCatching {
            androidx.core.content.ContextCompat.registerReceiver(
                this,
                screenOnReceiver,
                filter,
                androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED,
            )
        }.onSuccess { unlockReceiver = screenOnReceiver }
    }

    private fun onUnderlying(network: Network) {
        if (tunnel != null) runCatching { setUnderlyingNetworks(arrayOf(network)) }
        if (!underlyingLost || stopping || starting || tunnel == null) return
        underlyingLost = false
        if (!client.state.value.connection.isConnected) return
        retryJob?.cancel()
        retryJob = scope.launch {
            delay(1_000)
            if (!stopping && client.state.value.connection.isConnected) {
                startVpn(replace = true)
            }
        }
    }

    private fun acquireWakeLock() {
        if (wakeLock?.isHeld == true) return
        val manager = getSystemService(PowerManager::class.java) ?: return
        wakeLock = manager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ferrox:vpn").apply {
            setReferenceCounted(false)
            acquire()
        }
    }

    private fun releaseWakeLock() {
        runCatching {
            if (wakeLock?.isHeld == true) wakeLock?.release()
        }
        wakeLock = null
    }

    private fun closeTunnel() {
        runCatching { tunnel?.close() }
        tunnel = null
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        this.startId = startId
        val action = intent?.action
        if (action != ACTION_STOP && action != ACTION_RECONNECT && starting) return START_STICKY
        when (action) {
            ACTION_STOP -> {
                stopVpn()
                return START_NOT_STICKY
            }
            ACTION_RECONNECT -> {
                stopping = false
                acquireWakeLock()
                startForegroundCompat(getString(R.string.notification_disconnected))
                startVpn(replace = true)
                return START_STICKY
            }
        }
        stopping = false
        acquireWakeLock()
        startForegroundCompat(getString(R.string.notification_disconnected))
        val current = tunnel
        if (current == null) {
            startVpn()
        } else {
            val connection = client.state.value.connection
            if (!connection.isConnected && !connection.isBusy) {
                observing?.cancel()
                observing = null
                runCatching { current.close() }
                tunnel = null
                startVpn()
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        if (!stopping) {
            stopping = true
            observing?.cancel()
            observing = null
            client.disconnect()
            closeTunnel()
        }
        releaseWakeLock()
        networkCallback?.let {
            runCatching {
                getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(it)
            }
        }
        networkCallback = null
        unlockReceiver?.let { runCatching { unregisterReceiver(it) } }
        unlockReceiver = null
        scope.cancel()
        super.onDestroy()
    }

    private fun startVpn(replace: Boolean = false) {
        if (stopping || (starting && !replace) || (tunnel != null && !replace)) return
        starting = true
        try {
            if (replace) {
                retryJob?.cancel()
                retryJob = null
                startWatchdog?.cancel()
                startWatchdog = null
                observing?.cancel()
                observing = null
                closeTunnel()
            }
            val settings = client.state.value.settings
            if (!settings.tun && settings.mode != ProxyMode.TUN) {
                stopVpn()
                return
            }
            val store = client.state.value.store
            val laneActive = !store.settings.lane.kind.isOff
            if (!laneActive && store.profiles.none { it.enabled }) {
                updateNotification("Add a profile or choose a lane first")
                stopVpn()
                return
            }
            if (laneActive && store.settings.lane.kind == LaneKind.FOXY && client.state.value.foxyEmail.isBlank()) {
                updateNotification("Sign in to Foxy first")
                stopVpn()
                return
            }
            val builder = Builder()
                .setSession("Ferrox")
                .setMtu(settings.tunMtu.coerceIn(576, 9000))
                .addAddress("10.0.0.2", 32)
            val ipv6 = runCatching { builder.addAddress("fd00::2", 128) }.isSuccess
            applyDns(builder, settings, settings.tunIpv6)?.let { message ->
                updateNotification(message)
                stopVpn()
                return
            }
            if (!applySplitTunnel(builder, settings)) {
                updateNotification("Select at least one app for include mode")
                stopVpn()
                return
            }
            if (!applyRoutes(builder, settings, ipv6)) {
                updateNotification("Cannot install the tunnel routes")
                stopVpn()
                return
            }
            val descriptor = try {
                builder.establish()
            } catch (_: Exception) {
                null
            }
            if (descriptor == null) {
                updateNotification("VPN permission is not granted")
                stopVpn()
                return
            }
            tunnel = descriptor
            client.reconnect(descriptor)
            observe()
            startWatchdog?.cancel()
            startWatchdog = scope.launch {
                var disconnectedPolls = 0
                repeat(150) {
                    delay(1_000)
                    if (stopping) return@launch
                    val latest = client.state.value
                    when {
                        latest.connection.isConnected -> {
                            starting = false
                            return@launch
                        }
                        latest.connection is ConnectionState.Failed -> return@launch
                        latest.connection is ConnectionState.Disconnected && !latest.restarting -> {
                            disconnectedPolls++
                            if (disconnectedPolls >= 3) {
                                stopVpn()
                                return@launch
                            }
                        }
                        else -> disconnectedPolls = 0
                    }
                }
                starting = false
            }
        } finally {
            if (tunnel == null) starting = false
        }
    }

    private fun applyDns(builder: Builder, settings: Settings, ipv6: Boolean): String? {
        var added = 0
        for (server in settings.dns.servers) {
            val address = literalAddress(server) ?: continue
            if (address is java.net.Inet6Address && !ipv6) continue
            if (runCatching { builder.addDnsServer(address) }.isSuccess) added++
        }
        if (added > 0) return null
        if (settings.dns.servers.isEmpty() &&
            (settings.dns.dohServers.isNotEmpty() || settings.dns.dotServers.isNotEmpty())
        ) {
            for (fallback in listOf("1.1.1.1", "8.8.8.8")) {
                runCatching { builder.addDnsServer(InetAddress.getByName(fallback)) }
            }
            return null
        }
        if (settings.dns.servers.isEmpty()) {
            for (fallback in listOf("1.1.1.1", "8.8.8.8")) {
                runCatching { builder.addDnsServer(InetAddress.getByName(fallback)) }
            }
            return null
        }
        return "TUN DNS needs at least one plain IPv${if (ipv6) "4 or IPv6" else "4"} resolver"
    }

    private fun applyRoutes(builder: Builder, settings: Settings, ipv6: Boolean): Boolean {
        val plan = RoutePlan.included(settings.tunExclude, ipv6)
        var added = 0
        for (route in plan) {
            if (runCatching { builder.addRoute(route.address, route.prefix) }.isSuccess) added++
        }
        return plan.isNotEmpty() && added == plan.size
    }

    private fun applySplitTunnel(builder: Builder, settings: Settings): Boolean {
        if (settings.perApp && settings.perAppMode == "include") {
            var allowed = 0
            for (pkg in settings.perAppPackages) {
                if (pkg == packageName) continue
                if (runCatching { builder.addAllowedApplication(pkg) }.isSuccess) allowed++
            }
            return allowed > 0
        }
        if (runCatching { builder.addDisallowedApplication(packageName) }.isFailure) return false
        if (settings.perApp) {
            for (pkg in settings.perAppPackages) {
                if (pkg == packageName) continue
                runCatching { builder.addDisallowedApplication(pkg) }
            }
        }
        return true
    }

    private fun observe() {
        observing?.cancel()
        observing = scope.launch {
            var active = false
            var sawBusy = false
            var lastConnection: ConnectionState? = null
            var lastRestarting: Boolean? = null
            var lastNotification: String? = null
            client.state.collect { state ->
                if (state.connection == lastConnection && state.restarting == lastRestarting) {
                    return@collect
                }
                lastConnection = state.connection
                lastRestarting = state.restarting
                if (state.connection !is ConnectionState.Disconnected) active = true
                if (state.connection is ConnectionState.Connected) {
                    sawBusy = false
                    starting = false
                    startWatchdog?.cancel()
                    startWatchdog = null
                } else if (state.connection.isBusy) {
                    sawBusy = true
                } else if (sawBusy) {
                    starting = false
                    startWatchdog?.cancel()
                    startWatchdog = null
                }
                val text = when (val connection = state.connection) {
                    is ConnectionState.Connected -> getString(R.string.notification_connected)
                    is ConnectionState.Connecting -> "Connecting"
                    is ConnectionState.Disconnecting -> "Disconnecting"
                    is ConnectionState.Failed -> connection.message
                    is ConnectionState.Disconnected -> null
                }
                if (text != null && text != lastNotification) {
                    updateNotification(text)
                    lastNotification = text
                }
                if (state.connection is ConnectionState.Connected) {
                    retryAttempts = 0
                    retryJob?.cancel()
                    retryJob = null
                }
                if (state.connection is ConnectionState.Failed && !state.restarting) {
                    if (state.settings.autoReconnect && retryAttempts < MAX_RESTARTS && tunnel != null) {
                        retryAttempts++
                        closeTunnel()
                        starting = false
                        retryJob?.cancel()
                        retryJob = scope.launch {
                            updateNotification("Reconnecting")
                            delay(2_000)
                            val latest = client.state.value
                            if (latest.connection is ConnectionState.Failed && !latest.restarting) {
                                startVpn(replace = true)
                            }
                        }
                    } else {
                        stopVpn()
                    }
                }
                if (state.connection is ConnectionState.Disconnected &&
                    active && !state.restarting
                ) {
                    stopVpn()
                }
            }
        }
    }

    private fun stopVpn() {
        if (stopping) return
        stopping = true
        starting = false
        retryJob?.cancel()
        retryJob = null
        retryAttempts = 0
        startWatchdog?.cancel()
        startWatchdog = null
        observing?.cancel()
        observing = null
        client.disconnect()
        closeTunnel()
        releaseWakeLock()
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        if (startId == 0) stopSelf() else stopSelfResult(startId)
    }

    private fun startForegroundCompat(text: String) {
        val notification = buildNotification(text)
        val started = runCatching {
            when {
                Build.VERSION.SDK_INT >= 34 -> startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
                )
                Build.VERSION.SDK_INT >= 29 -> startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_NONE,
                )
                else -> startForeground(NOTIFICATION_ID, notification)
            }
        }.isSuccess
        if (!started) stopVpn()
    }

    private fun updateNotification(text: String) {
        runCatching {
            NotificationManagerCompat.from(this).notify(NOTIFICATION_ID, buildNotification(text))
        }
    }

    private fun buildNotification(text: String): Notification {
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stop = PendingIntent.getService(
            this,
            1,
            Intent(this, FerroxVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val reconnect = PendingIntent.getService(
            this,
            2,
            Intent(this, FerroxVpnService::class.java).setAction(ACTION_RECONNECT),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setColor(getColor(R.color.ferrox_accent))
            .addAction(0, "Reconnect", reconnect)
            .addAction(0, getString(R.string.action_disconnect), stop)
            .build()
    }

    private fun literalAddress(text: String): InetAddress? {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return null
        if (!trimmed.matches(Regex("^[0-9a-fA-F:.]+$"))) return null
        return runCatching { InetAddress.getByName(trimmed) }.getOrNull()
    }

    companion object {
        const val ACTION_STOP = "dev.ferrox.client.vpn.STOP"
        const val ACTION_RECONNECT = "dev.ferrox.client.vpn.RECONNECT"
        private const val CHANNEL_ID = "ferrox_vpn"
        private const val NOTIFICATION_ID = 7
        private const val MAX_RESTARTS = 3
    }
}
