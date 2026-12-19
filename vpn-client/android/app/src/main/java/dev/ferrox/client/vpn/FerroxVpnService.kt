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
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import dev.ferrox.client.data.bestEffort
import dev.ferrox.client.MainActivity
import dev.ferrox.client.R
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.model.ConnectionState
import dev.ferrox.client.model.LaneKind
import dev.ferrox.client.model.ProxyMode
import dev.ferrox.client.model.Settings
import dev.ferrox.client.model.effectiveTunMtu
import java.net.InetAddress
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch

class FerroxVpnService : VpnService() {
    private val scope = CoroutineScope(
        SupervisorJob() + Dispatchers.Main.immediate +
            CoroutineExceptionHandler { _, error ->
                bestEffort { updateNotification("Error: ${error.message}") }
            },
    )
    private val client by lazy { FerroxClient.get(this) }

    private var tunnel: ParcelFileDescriptor? = null
    private var observing: Job? = null
    private var stopping = false
    private var starting = false
    private var sawConnected = false
    private var startWatchdog: Job? = null
    private var retryJob: Job? = null
    private var retryAttempts = 0
    private var startId = 0
    private var wakeLock: PowerManager.WakeLock? = null
    private var unlockReceiver: BroadcastReceiver? = null
    private var connectivity: ConnectivityManager? = null
    private var networkWatch: ConnectivityManager.NetworkCallback? = null
    private var anchor: Network? = null
    private var reported: Network? = null
    private var handover: Job? = null

    private val screenOnReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (stopping || starting || tunnel == null) return
            // A wake after an explicit disconnect must not resurrect the tunnel the user just stopped.
            if (client.userDisconnected()) return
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
        registerUnlockReceiver()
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

    private fun acquireWakeLock() {
        if (wakeLock?.isHeld == true) return
        val manager = getSystemService(PowerManager::class.java) ?: return
        wakeLock = manager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ferrox:vpn").apply {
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

    // Detach only: FerroxClient.ownedTun is the sole closer of the shared descriptor, so the service never closes an fd the engine may still be adopting.
    private fun closeTunnel() {
        tunnel = null
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        this.startId = startId
        val action = intent?.action
        if (starting && tunnel == null) {
            val current = client.state.value
            if (current.connection is ConnectionState.Disconnected && !current.restarting) {
                starting = false
            }
        }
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
        if (intent == null && client.userDisconnected()) {
            stopVpn()
            return START_NOT_STICKY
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
        unwatchNetworks()
        unlockReceiver?.let { bestEffort { unregisterReceiver(it) } }
        unlockReceiver = null
        scope.cancel()
        super.onDestroy()
    }

    private fun startVpn(replace: Boolean = false, resetRetries: Boolean = true) {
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
                // A manual reconnect earns a fresh retry budget; an automatic retry keeps the budget that scheduled it.
                if (resetRetries) retryAttempts = 0
                closeTunnel()
            }
            client.clearUserDisconnected()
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
                .setBlocking(true)
                .setMtu(settings.effectiveTunMtu().coerceIn(576, 9000))
                .addAddress("10.0.0.2", 32)
            if (Build.VERSION.SDK_INT >= 29) {
                builder.setMetered(false)
                builder.setBlocking(false)
            }
            val ipv6 =
                settings.tunIpv6 && runCatching { builder.addAddress("fd00::2", 128) }.isSuccess
            if (settings.tunIpv6 && !ipv6) {
                // Fail closed: silently continuing without the v6 address would route IPv6 outside the tunnel while the UI claims it is carried.
                Log.w("ferrox-vpn", "factory IPv6 address fd00::2 could not be added; refusing to start with IPv6 outside the tunnel")
                updateNotification("IPv6 could not be enabled; refusing to start with IPv6 outside the tunnel")
                stopVpn()
                return
            }
            applyDns(builder, settings, ipv6)?.let { message ->
                Log.w("ferrox-vpn", message)
                updateNotification(message)
                stopVpn()
                return
            }
            if (!applySplitTunnel(builder, settings)) {
                Log.w("ferrox-vpn", "Select at least one app for include mode")
                updateNotification("Select at least one app for include mode")
                stopVpn()
                return
            }
            if (!applyRoutes(builder, settings, ipv6)) {
                Log.w("ferrox-vpn", "Cannot install the tunnel routes")
                updateNotification("Cannot install the tunnel routes")
                stopVpn()
                return
            }
            var establishError: Exception? = null
            val descriptor = try {
                builder.establish()
            } catch (error: Exception) {
                establishError = error
                Log.w("ferrox-vpn", "tunnel establish failed", error)
                null
            }
            if (descriptor == null) {
                updateNotification("VPN permission is not granted or the tunnel could not be established: ${establishError?.message ?: "unknown error"}")
                stopVpn()
                return
            }
            tunnel = descriptor
            client.reconnect(descriptor)
            observe()
            watchNetworks()
            reported?.let { bestEffort { setUnderlyingNetworks(arrayOf(it)) } }
            anchor = reported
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
        } catch (error: Exception) {
            updateNotification("Cannot start: ${error.message}")
            stopVpn()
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
        // No usable literal resolver (empty settings, or hostnames only, which the engine resolves via its own DNS block): fall back to public resolvers at the Builder instead of failing the tunnel outright.
        for (fallback in listOf("1.1.1.1", "8.8.8.8")) {
            bestEffort { builder.addDnsServer(InetAddress.getByName(fallback)) }
        }
        return null
    }

    private fun applyRoutes(builder: Builder, settings: Settings, ipv6: Boolean): Boolean {
        // With IPv6 off the route plan carries no IPv6 default at all: a best-effort v6 route into an address-less tunnel stalls rather than blackholes, so v6 stays direct.
        val plan = RoutePlan.included(settings.tunExclude, ipv6)
        var required = 0
        var added = 0
        for (route in plan) {
            val captured = route.address.contains(':')
            val ok = runCatching { builder.addRoute(route.address, route.prefix) }.isSuccess
            if (!captured || ipv6) {
                required++
                if (ok) added++
            }
        }
        return plan.isNotEmpty() && required > 0 && added == required
    }

    private fun applySplitTunnel(builder: Builder, settings: Settings): Boolean {
        if (settings.perApp && settings.perAppMode == "include") {
            var allowed = 0
            for (pkg in settings.perAppPackages) {
                if (pkg == packageName) continue
                if (runCatching { builder.addAllowedApplication(pkg) }.isSuccess) {
                    allowed++
                } else {
                    Log.w("ferrox-vpn", "per-app package not applied (include): $pkg")
                }
            }
            return allowed > 0
        }
        if (runCatching { builder.addDisallowedApplication(packageName) }.isFailure) {
            Log.w("ferrox-vpn", "own package cannot be excluded from the tunnel; continuing")
        }
        if (settings.perApp) {
            for (pkg in settings.perAppPackages) {
                if (pkg == packageName) continue
                if (runCatching { builder.addDisallowedApplication(pkg) }.isFailure) {
                    Log.w("ferrox-vpn", "per-app package not applied (exclude): $pkg")
                }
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
                    sawConnected = true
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
                    // A VPN-mode tunnel is the whole feature: an engine that drops after the first success still earns its retry budget.
                    val vpnMode = state.settings.tun || state.settings.mode == ProxyMode.TUN
                    if ((state.settings.autoReconnect || !sawConnected || vpnMode) &&
                        retryAttempts < MAX_RESTARTS && tunnel != null
                    ) {
                        retryAttempts++
                        starting = false
                        retryJob?.cancel()
                        retryJob = scope.launch {
                            updateNotification("Reconnecting")
                            delay(2_000)
                            val latest = client.state.value
                            if (!stopping &&
                                latest.connection is ConnectionState.Failed &&
                                !latest.restarting
                            ) {
                                retryJob = null
                                startVpn(replace = true, resetRetries = false)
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

    private fun watchNetworks() {
        if (networkWatch != null) return
        val manager = getSystemService(ConnectivityManager::class.java) ?: return
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                scope.launch { consider(network) }
            }

            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                if (capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                    scope.launch { consider(network) }
                }
            }

            override fun onLost(network: Network) {
                scope.launch { lost(network) }
            }
        }
        if (runCatching { manager.registerDefaultNetworkCallback(callback) }.isSuccess) {
            connectivity = manager
            networkWatch = callback
            // The tunnel is already on the default network: report it without treating the start as a handover.
            consider(manager.activeNetwork, restart = false)
        }
    }

    /// Folds the validated default network into the tunnel, on Main where the service's own state lives: it becomes the underlying network, and a move off the network the tunnel was established on rebinds it once the new default has settled.
    private fun consider(network: Network?, restart: Boolean = true) {
        val manager = connectivity ?: return
        if (network == null || manager.activeNetwork != network) return
        val capabilities = manager.getNetworkCapabilities(network) ?: return
        if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
        if (!capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) return
        if (reported != network) {
            reported = network
            if (tunnel != null) bestEffort { setUnderlyingNetworks(arrayOf(network)) }
        }
        if (!restart || stopping || tunnel == null) return
        if (client.state.value.connection !is ConnectionState.Connected) return
        if (anchor == network) return
        rebind()
    }

    /// The default network went away: drop it as the underlying one, and clear the anchor if it was the network the tunnel rode so a validated replacement rebinds.
    private fun lost(network: Network) {
        val manager = connectivity ?: return
        if (reported == network) {
            reported = null
            if (tunnel != null) bestEffort { setUnderlyingNetworks(null) }
        }
        if (anchor == network) {
            anchor = null
            handover?.cancel()
            handover = null
        }
        val active = manager.activeNetwork
        if (active != null && active != network) consider(active)
    }

    /// Settles the new default before rebuilding: a handover reports the network first, and the engine is restarted on it only once no further move arrives.
    private fun rebind() {
        handover?.cancel()
        handover = scope.launch {
            delay(HANDOVER_SETTLE_MS)
            val manager = connectivity ?: return@launch
            if (stopping || tunnel == null) return@launch
            if (reported == null || manager.activeNetwork != reported) return@launch
            if (anchor == reported) return@launch
            if (client.state.value.connection !is ConnectionState.Connected) return@launch
            startVpn(replace = true)
        }
    }

    private fun unwatchNetworks() {
        handover?.cancel()
        handover = null
        val manager = connectivity
        if (manager != null) {
            networkWatch?.let { bestEffort { manager.unregisterNetworkCallback(it) } }
        }
        connectivity = null
        networkWatch = null
        anchor = null
        reported = null
    }

    private fun stopVpn() {
        if (stopping) return
        stopping = true
        starting = false
        sawConnected = false
        retryJob?.cancel()
        retryJob = null
        retryAttempts = 0
        startWatchdog?.cancel()
        startWatchdog = null
        observing?.cancel()
        observing = null
        unwatchNetworks()
        client.disconnect()
        closeTunnel()
        releaseWakeLock()
        bestEffort { stopForeground(STOP_FOREGROUND_REMOVE) }
        if (startId == 0) stopSelf() else stopSelfResult(startId)
    }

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
        val started = attempts.any { runCatching { it() }.isSuccess }
        if (!started) stopVpn()
    }

    private fun updateNotification(text: String) {
        bestEffort {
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
        val locked = runCatching { client.state.value.settings.biometricLock }.getOrDefault(false)
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setVisibility(
                if (locked) NotificationCompat.VISIBILITY_SECRET
                else NotificationCompat.VISIBILITY_PUBLIC,
            )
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
        private const val HANDOVER_SETTLE_MS = 500L
    }
}
