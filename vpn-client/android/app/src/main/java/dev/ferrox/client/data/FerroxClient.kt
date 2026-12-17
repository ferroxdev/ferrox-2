package dev.ferrox.client.data

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.PersistableBundle
import androidx.core.content.ContextCompat
import dev.ferrox.client.vpn.FerroxVpnService
import dev.ferrox.client.vpn.FerroxWidgetProvider
import dev.ferrox.client.model.AppState
import dev.ferrox.client.model.ConfigValid
import dev.ferrox.client.model.ConnectionState
import dev.ferrox.client.model.DnsSettings
import dev.ferrox.client.model.ExitInfo
import dev.ferrox.client.model.LaneKind
import dev.ferrox.client.model.LaneRegion
import dev.ferrox.client.model.LaneSettings
import dev.ferrox.client.model.Language
import dev.ferrox.client.model.LogEntry
import dev.ferrox.client.model.LogLevel
import dev.ferrox.client.model.Profile
import dev.ferrox.client.model.ProxyMode
import dev.ferrox.client.model.RoutingRule
import dev.ferrox.client.model.Settings
import dev.ferrox.client.model.Stats
import dev.ferrox.client.model.Store
import dev.ferrox.client.model.Subscription
import dev.ferrox.client.model.SubscriptionFormat
import dev.ferrox.client.model.ToastLevel
import dev.ferrox.client.model.ToastMessage
import dev.ferrox.client.model.UpdateInfo
import dev.ferrox.client.model.newId
import dev.ferrox.client.model.nowMs
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import java.net.URL
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request

private const val LOG_CAPACITY = 1000
private const val MAX_RESPONSE_BYTES = 16 * 1024 * 1024

private val clientJson = Json {
    ignoreUnknownKeys = true
    isLenient = true
    encodeDefaults = true
    prettyPrint = true
    coerceInputValues = true
}

data class LogsViewState(val language: Language, val logs: List<LogEntry>)

data class TrafficViewState(
    val language: Language,
    val stats: Stats,
    val statsDetail: Boolean,
)

private data class WidgetState(
    val connection: ConnectionState,
    val language: Language,
    val selectedProfile: Long?,
    val lane: LaneSettings,
    val profiles: List<Profile>,
    val tun: Boolean,
    val mode: ProxyMode,
)

private fun JsonObject.text(key: String): String? =
    (this[key] as? JsonPrimitive)?.contentOrNull

class FerroxClient(context: Context) {
    private val appContext = context.applicationContext
    private val repository = StoreRepository(appContext)
    private val pendingLogs = mutableListOf<LogEntry>()
    private val tickerWake = Channel<Unit>(Channel.CONFLATED)
    private val engine = Engine(appContext, repository) { line -> onEngineLog(line) }
    private val scope = CoroutineScope(
        SupervisorJob() + Dispatchers.IO +
            CoroutineExceptionHandler { _, error ->
                bestEffort { log(LogLevel.ERROR, "client", "internal error: ${error.message}") }
            },
    )
    private val connectMutex = Mutex()
    private val storeMutex = Mutex()

    private val _state = MutableStateFlow(AppState())
    val state: StateFlow<AppState> = _state.asStateFlow()
    val coreState: StateFlow<AppState> = state
        .map { it.copy(stats = Stats(), logs = emptyList()) }
        .distinctUntilChanged()
        .stateIn(
            scope,
            SharingStarted.Eagerly,
            _state.value.copy(stats = Stats(), logs = emptyList()),
        )

    val logsState: StateFlow<LogsViewState> = state
        .map { LogsViewState(it.settings.language, it.logs) }
        .distinctUntilChanged()
        .stateIn(
            scope,
            SharingStarted.Eagerly,
            LogsViewState(_state.value.settings.language, _state.value.logs),
        )

    val trafficState: StateFlow<TrafficViewState> = state
        .map { TrafficViewState(it.settings.language, it.stats, it.statsDetail) }
        .distinctUntilChanged()
        .stateIn(
            scope,
            SharingStarted.Eagerly,
            TrafficViewState(
                _state.value.settings.language,
                _state.value.stats,
                _state.value.statsDetail,
            ),
        )

    private val _toasts = MutableSharedFlow<ToastMessage>(extraBufferCapacity = 64)
    val toasts: SharedFlow<ToastMessage> = _toasts.asSharedFlow()

    @Volatile
    private var prepared = false

    @Volatile
    private var started = false

    @Volatile
    private var currentFront: Front? = null

    @Volatile
    private var lastTun: ParcelFileDescriptor? = null

    @Volatile
    private var ownedTun: ParcelFileDescriptor? = null

    // Atomic: incremented from Main and IO threads alike; `@Volatile var` ++ is a read-modify-write that loses updates and collides generations.
    private val connectionGeneration = java.util.concurrent.atomic.AtomicLong(0)

    private val restartLock = Any()

    private var activeRestarts = 0

    @Volatile
    private var connectedAt = 0L

    @Volatile
    private var engineBaseUp = 0L

    @Volatile
    private var engineBaseDown = 0L

    @Volatile
    private var validationGeneration = 0L
    private var validateJob: kotlinx.coroutines.Job? = null

    private val versionName: String by lazy {
        runCatching {
            appContext.packageManager.getPackageInfo(appContext.packageName, 0).versionName
        }.getOrNull().orEmpty().ifBlank { "0" }
    }

    @Synchronized
    fun prepare() {
        if (prepared) return
        prepared = true
        repository.clearConfigs()
        val hadSavedStore = repository.hasSavedStore
        val loaded = repository.load()
        var migrated = loaded.settings
        if (migrated.mode == ProxyMode.MANUAL) {
            migrated = migrated.copy(mode = ProxyMode.SYSTEM)
        }
        if (!migrated.vpnDefaultMigrated && !migrated.tun && migrated.mode == ProxyMode.SYSTEM) {
            // Only a fresh install defaults to TUN: an existing store that chose the local proxy keeps that choice instead of being flipped to a mode that demands VPN permission.
            migrated = if (hadSavedStore) {
                migrated.copy(vpnDefaultMigrated = true)
            } else {
                migrated.copy(tun = true, mode = ProxyMode.TUN, vpnDefaultMigrated = true)
            }
        }
        run {
            var normalized = migrated
            if (normalized.localSocksPort !in 0..65535) {
                normalized = normalized.copy(localSocksPort = 10808)
            }
            if (normalized.localHttpPort !in 0..65535) {
                normalized = normalized.copy(localHttpPort = 10809)
            }
            if (normalized.engineSocksPort !in 0..65535) {
                normalized = normalized.copy(engineSocksPort = 0)
            }
            if (normalized.localHttpPort != 0 &&
                normalized.localHttpPort == normalized.localSocksPort
            ) {
                normalized = normalized.copy(localHttpPort = 0)
            }
            if (normalized.localMixedPort !in 0..65535) {
                normalized = normalized.copy(localMixedPort = 10810)
            }
            if (normalized.localMixedEnabled &&
                ((normalized.localSocksEnabled && normalized.localMixedPort == normalized.localSocksPort) ||
                    (normalized.localHttpEnabled && normalized.localMixedPort == normalized.localHttpPort))
            ) {
                normalized = normalized.copy(localMixedEnabled = false)
            }
            if (normalized.engineSocksPort != 0 &&
                (normalized.engineSocksPort == normalized.localSocksPort ||
                    normalized.engineSocksPort == normalized.localHttpPort)
            ) {
                normalized = normalized.copy(engineSocksPort = 0)
            }
            migrated = normalized
        }
        val store = if (migrated != loaded.settings) {
            loaded.copy(settings = migrated).also { repository.save(it) }
        } else {
            loaded
        }
        _state.value = AppState(
            ready = true,
            store = store,
            foxyEmail = Foxy.email(repository),
        )
        repository.loadError?.let { message ->
            log(LogLevel.ERROR, "store", message)
            toast(ToastLevel.ERROR, message)
        }
    }

    @Synchronized
    fun start() {
        prepare()
        beginRunning()
    }

    fun startAsync() {
        scope.launch {
            prepare()
            beginRunning()
        }
    }

    @Synchronized
    private fun beginRunning() {
        if (started) return
        started = true
        scope.launch {
            _state
                .map {
                    WidgetState(
                        connection = it.connection,
                        language = it.settings.language,
                        selectedProfile = it.settings.selectedProfile,
                        lane = it.settings.lane,
                        profiles = it.profiles,
                        tun = it.settings.tun,
                        mode = it.settings.mode,
                    )
                }
                .distinctUntilChanged()
                .collect {
                    bestEffort { FerroxWidgetProvider.refresh(appContext, _state.value) }
                }
        }
        scope.launch { ticker() }
        scope.launch { autoUpdate() }
        scope.launch { watchdog() }
    }

    fun autoConnect() {
        val snapshot = _state.value
        val settings = snapshot.settings
        if (!settings.autoConnect) return
        if (wantsTun(settings)) {
            autoConnectTun()
            return
        }
        if (snapshot.connection.isConnected || snapshot.connection.isBusy) return
        connect()
    }

    private fun startProxyService() {
        bestEffort {
            androidx.core.content.ContextCompat.startForegroundService(
                appContext,
                Intent(appContext, dev.ferrox.client.vpn.ProxyService::class.java),
            )
        }
    }

    fun autoConnectTun() {
        val snapshot = _state.value
        val settings = snapshot.settings
        if (!settings.autoConnect || !wantsTun(settings)) return
        if (snapshot.connection.isConnected || snapshot.connection.isBusy) return
        val store = snapshot.store
        val laneActive = !store.settings.lane.kind.isOff
        if (!laneActive && store.profiles.none { it.enabled }) return
        if (laneActive && store.settings.lane.kind == LaneKind.FOXY && snapshot.foxyEmail.isBlank()) return
        if (VpnService.prepare(appContext) != null) return
        setUserDisconnected(false)
        bestEffort {
            ContextCompat.startForegroundService(
                appContext,
                Intent(appContext, FerroxVpnService::class.java),
            )
        }
    }

    fun shutdown() {
        scope.cancel()
        bestEffort { currentFront?.stop() }
        currentFront = null
        bestEffort { engine.stop() }
        lastTun = null
        closeTunnel(ownedTun)
        ownedTun = null
    }

    private fun sessionPrefs() =
        appContext.getSharedPreferences("ferrox-session", Context.MODE_PRIVATE)

    fun userDisconnected(): Boolean =
        sessionPrefs().getBoolean("user-disconnected", false)

    fun clearUserDisconnected() = setUserDisconnected(false)

    private fun setUserDisconnected(value: Boolean) {
        sessionPrefs().edit().putBoolean("user-disconnected", value).apply()
    }

    fun connect(tun: ParcelFileDescriptor? = null, select: Long? = null) {
        setUserDisconnected(false)
        if (tun == null && !wantsTun(_state.value.settings)) {
            startProxyService()
        }
        val generation = connectionGeneration.incrementAndGet()
        scope.launch {
            try {
                if (select != null && persistSelection(select) && _state.value.connection.isConnected) {
                    restartIfConnected()
                    return@launch
                }
                connectMutex.withLock {
                    val active = _state.value.connection
                    if (connectionGeneration.get() != generation || active.isConnected || active.isBusy) {
                        closeTunnel(tun)
                    } else {
                        val previous = ownedTun
                        ownedTun = tun
                        if (previous !== tun) closeTunnel(previous)
                        connectNow(tun, generation)
                    }
                }
            } finally {
                if (connectionGeneration.get() != generation && ownedTun === tun) {
                    ownedTun = null
                    closeTunnel(tun)
                }
            }
        }
    }

    fun disconnect() {
        setUserDisconnected(true)
        bestEffort {
            appContext.stopService(Intent(appContext, dev.ferrox.client.vpn.ProxyService::class.java))
        }
        val generation = connectionGeneration.incrementAndGet()
        val requested = ownedTun
        scope.launch {
            connectMutex.withLock {
                if (connectionGeneration.get() == generation) {
                    disconnectNow(notify = true)
                } else if (requested != null && ownedTun === requested) {
                    // Only the still-owned descriptor may be closed here: a reconnect that already replaced it owns the close for the superseded one, and closing the replacement would kill the new tunnel.
                    ownedTun = null
                    closeTunnel(requested)
                }
            }
        }
    }

    fun reconnect(tun: ParcelFileDescriptor) {
        val generation = connectionGeneration.incrementAndGet()
        beginRestart()
        scope.launch {
            try {
                connectMutex.withLock {
                    if (connectionGeneration.get() != generation) {
                        closeTunnel(tun)
                        return@withLock
                    }
                    disconnectNow(notify = false)
                    ownedTun = tun
                    connectNow(tun, generation)
                }
            } finally {
                endRestart()
            }
        }
    }

    private fun closeTunnel(tun: ParcelFileDescriptor?) {
        if (tun == null) return
        bestEffort { tun.close() }
    }

    fun toggle(tun: ParcelFileDescriptor? = null) {
        val snapshot = _state.value
        if (snapshot.connection.isConnected || snapshot.connection.isBusy) disconnect() else connect(tun)
    }

    private suspend fun connectNow(tun: ParcelFileDescriptor?, generation: Long) {
        val snapshot = _state.value
        if (snapshot.connection.isBusy || snapshot.connection.isConnected) return
        val settings = snapshot.settings
        if (wantsTun(settings) && tun == null) {
            toast(ToastLevel.WARNING, "Start the VPN from the main switch")
            return
        }
        val lane = settings.lane
        val usingLane = !lane.kind.isOff
        val profile = selectedProfile(snapshot.store)
        if (!usingLane && profile == null) {
            toast(ToastLevel.WARNING, "Add a profile first")
            return
        }
        val foxy = if (usingLane && lane.kind == LaneKind.FOXY) Foxy.readAccount(repository) else null
        if (lane.kind == LaneKind.FOXY && foxy?.email.isNullOrBlank()) {
            toast(ToastLevel.WARNING, "Sign in to Foxy first")
            return
        }
        _state.update {
            it.copy(connection = ConnectionState.Connecting, socksPort = 0, mixedPort = 0, httpPort = 0)
        }
        val target = if (usingLane) "lane `${lane.kind.label}`" else "profile `${profile?.name}`"
        log(LogLevel.INFO, "client", "connecting to $target")
        try {
            currentFront?.stop()
            currentFront = null
            val launch = if (usingLane) {
                engine.startLane(lane, settings, tun, foxy)
            } else {
                engine.start(profile!!, settings, tun)
            }
            if (generation != connectionGeneration.get()) {
                engine.stop()
                if (ownedTun === tun) {
                    ownedTun = null
                    lastTun = null
                    closeTunnel(tun)
                }
                _state.update {
                    if (it.connection is ConnectionState.Connecting) {
                        it.copy(
                            connection = ConnectionState.Disconnected,
                            enginePid = 0,
                            socksPort = 0, mixedPort = 0,
                            httpPort = 0,
                        )
                    } else {
                        it
                    }
                }
                return
            }
            val front = try {
                Front.start(
                    settings.localSocksPort,
                    settings.localHttpPort,
                    settings.allowLan,
                    launch.socksPort,
                    settings.proxyUsername,
                    settings.proxyPassword,
                    socksEnabled = settings.localSocksEnabled,
                    httpEnabled = settings.localHttpEnabled,
                    mixedPort = settings.localMixedPort,
                    mixedEnabled = settings.localMixedEnabled,
                    onError = { message -> log(LogLevel.WARN, "front", message) },
                )
            } catch (error: Exception) {
                if (
                    (settings.localSocksPort == 0 && settings.localHttpPort == 0 &&
                        !settings.localMixedEnabled) ||
                    (!settings.localSocksEnabled && !settings.localHttpEnabled &&
                        !settings.localMixedEnabled)
                ) {
                    engine.stop()
                    throw error
                }
                // A squatted or colliding local port must not kill an otherwise healthy engine (in TUN mode the front is not even the tunnel path): retry on ephemeral ports.
                log(
                    LogLevel.WARN,
                    "front",
                    "local proxy ports unavailable (${error.message}); using ephemeral ports",
                )
                try {
                    Front.start(
                        0,
                        0,
                        settings.allowLan,
                        launch.socksPort,
                        settings.proxyUsername,
                        settings.proxyPassword,
                        socksEnabled = settings.localSocksEnabled,
                        httpEnabled = settings.localHttpEnabled,
                        mixedPort = 0,
                        mixedEnabled = settings.localMixedEnabled,
                        onError = { message -> log(LogLevel.WARN, "front", message) },
                    )
                } catch (retryError: Exception) {
                    engine.stop()
                    throw retryError
                }
            }
            currentFront = front
            lastTun = tun
            connectedAt = nowMs()
            engineBaseUp = 0
            engineBaseDown = 0
            _state.update {
                it.copy(
                    connection = ConnectionState.Connected,
                    enginePid = launch.pidValue,
                    socksPort = front?.socksPort?.takeIf { it > 0 } ?: launch.socksPort,
                    mixedPort = front?.mixedPort ?: 0,
                    httpPort = front?.httpPort ?: 0,
                    stats = Stats(startedMs = connectedAt),
                )
            }
            profile?.let { markUsed(it.id) }
            toast(ToastLevel.SUCCESS, "Connected")
            // Name a live but useless tunnel on the device itself: the engine's own exit is the first leg an excluded dial must cross.
            scope.launch {
                if (!runCatching { probeTunnel(launch.socksPort) }.getOrDefault(false) &&
                    generation == connectionGeneration.get() &&
                    _state.value.connection.isConnected
                ) {
                    log(LogLevel.WARN, "client", "the engine is up but cannot reach 1.1.1.1:443")
                    toast(ToastLevel.WARNING, "Connected, but the tunnel cannot reach the internet")
                }
            }
        } catch (error: Exception) {
            engine.stop()
            currentFront?.stop()
            currentFront = null
            lastTun = null
            closeTunnel(ownedTun)
            ownedTun = null
            connectedAt = 0L
            engineBaseUp = 0
            engineBaseDown = 0
            val message = error.message ?: "Connection failed"
            _state.update {
                it.copy(
                    connection = ConnectionState.Failed(message),
                    enginePid = 0,
                    socksPort = 0, mixedPort = 0,
                    httpPort = 0,
                    stats = Stats(),
                )
            }
            log(LogLevel.ERROR, "client", message)
            toast(ToastLevel.ERROR, message)
        }
    }

    private fun disconnectNow(notify: Boolean, keepTunnel: Boolean = false) {
        val tun = ownedTun
        if (!keepTunnel) {
            ownedTun = null
            lastTun = null
        }
        if (_state.value.connection is ConnectionState.Disconnected) {
            if (!keepTunnel) closeTunnel(tun)
            return
        }
        _state.update { it.copy(connection = ConnectionState.Disconnecting) }
        currentFront?.stop()
        currentFront = null
        engine.stop()
        if (!keepTunnel) closeTunnel(tun)
        connectedAt = 0L
        engineBaseUp = 0
        engineBaseDown = 0
        _state.update {
            it.copy(
                connection = ConnectionState.Disconnected,
                enginePid = 0,
                socksPort = 0, mixedPort = 0,
                httpPort = 0,
                stats = Stats(),
            )
        }
        if (notify) toast(ToastLevel.INFO, "Disconnected")
    }

    private suspend fun restartIfConnected() {
        if (!_state.value.connection.isConnected) return
        connectMutex.withLock {
            if (!_state.value.connection.isConnected) return@withLock
            val generation = connectionGeneration.get()
            beginRestart()
            try {
                val tun = lastTun
                disconnectNow(notify = false, keepTunnel = true)
                ownedTun = tun
                connectNow(tun, generation)
                if (generation == connectionGeneration.get()) {
                    _state.update {
                        if (it.connection is ConnectionState.Disconnected) {
                            it.copy(connection = ConnectionState.Failed("Not connected"))
                        } else {
                            it
                        }
                    }
                }
            } finally {
                endRestart()
            }
        }
    }

    private fun beginRestart() {
        synchronized(restartLock) {
            activeRestarts++
            _state.update { it.copy(restarting = true) }
        }
    }

    private fun endRestart() {
        synchronized(restartLock) {
            if (activeRestarts > 0) activeRestarts--
            if (activeRestarts == 0) _state.update { it.copy(restarting = false) }
        }
    }

    private fun rebuildTunnel() {
        if (VpnService.prepare(appContext) != null) {
            toast(ToastLevel.WARNING, "Grant VPN permission before using TUN mode")
            return
        }
        bestEffort {
            ContextCompat.startForegroundService(
                appContext,
                Intent(appContext, FerroxVpnService::class.java)
                    .setAction(FerroxVpnService.ACTION_RECONNECT),
            )
        }
    }

    private suspend fun ticker() {
        var lastUp = 0L
        var lastDown = 0L
        var lastAt = nowMs()
        var frontRef: Front? = null
        var pollCount = 0L
        var idlePolls = 0L
        var tunUp = 0L
        var tunDown = 0L
        var tunAt = 0L
        while (scope.isActive) {
            flushLogs()
            val live = _state.value.connection
            withTimeoutOrNull(if (live.isConnected || live.isBusy || currentFront != null) 1000L else 4000L) {
                tickerWake.receive()
            }
            pollCount++
            val tick = nowMs()
            if (!_state.value.connection.isConnected && _state.value.exitInfo != null) {
                _state.update { it.copy(exitInfo = null) }
            }
            val front = currentFront
            if (front == null) {
                frontRef = null
                lastUp = 0
                lastDown = 0
                lastAt = nowMs()
                // TUN mode has no loopback meter: the engine's own counters are the only traffic source, so an absent front must not zero a live tunnel.
                val connection = _state.value.connection
                if (connection.isConnected && wantsTun(_state.value.settings) && pollCount % 4L == 0L) {
                    val traffic = engine.traffic()
                    val now = nowMs()
                    if (traffic != null && tunAt > 0L) {
                        val elapsed = (now - tunAt).coerceAtLeast(1)
                        val speedUp = (traffic.up - tunUp).coerceAtLeast(0) * 1000 / elapsed
                        val speedDown = (traffic.down - tunDown).coerceAtLeast(0) * 1000 / elapsed
                        _state.update {
                            it.copy(
                                stats = it.stats.copy(
                                    upBytes = (traffic.up - engineBaseUp).coerceAtLeast(0),
                                    downBytes = (traffic.down - engineBaseDown).coerceAtLeast(0),
                                    upSpeed = speedUp,
                                    downSpeed = speedDown,
                                    startedMs = if (connectedAt > 0) connectedAt else it.stats.startedMs,
                                ),
                            )
                        }
                    }
                    if (traffic != null) {
                        tunUp = traffic.up
                        tunDown = traffic.down
                        tunAt = now
                    }
                } else if (!connection.isConnected) {
                    tunAt = 0L
                }
                continue
            }
            tunAt = 0L
            if (front !== frontRef) {
                frontRef = front
                lastUp = 0
                lastDown = 0
                lastAt = nowMs()
            }
            val now = nowMs()
            val totalsNow = front.meter.totals()
            val moved = totalsNow.up != lastUp || totalsNow.down != lastDown
            if (moved) idlePolls = 0 else idlePolls++
            val pollEvery = if (idlePolls > 20) 8L else 4L
            val traffic = if (moved || pollCount % pollEvery == 0L) engine.traffic() else null
            if (traffic != null) {
                if (traffic.up < lastUp && lastUp > 0) {
                    engineBaseUp = 0
                    engineBaseDown = 0
                }
                val elapsed = (now - lastAt).coerceAtLeast(1)
                val upSpeed = (traffic.up - lastUp).coerceAtLeast(0) * 1000 / elapsed
                val downSpeed = (traffic.down - lastDown).coerceAtLeast(0) * 1000 / elapsed
                lastUp = traffic.up
                lastDown = traffic.down
                lastAt = now
                val base = front.meter.snapshot(0, 0, _state.value.statsDetail)
                val started = if (connectedAt > 0) connectedAt else base.startedMs
                _state.update {
                    it.copy(
                        stats = base.copy(
                            upBytes = (traffic.up - engineBaseUp).coerceAtLeast(0),
                            downBytes = (traffic.down - engineBaseDown).coerceAtLeast(0),
                            upSpeed = upSpeed,
                            downSpeed = downSpeed,
                            startedMs = started,
                        ),
                    )
                }
                continue
            }
            val totals = front.meter.totals()
            val elapsed = (now - lastAt).coerceAtLeast(1)
            val upSpeed = (totals.up - lastUp).coerceAtLeast(0) * 1000 / elapsed
            val downSpeed = (totals.down - lastDown).coerceAtLeast(0) * 1000 / elapsed
            lastUp = totals.up
            lastDown = totals.down
            lastAt = now
            val snapshot = front.meter.snapshot(upSpeed, downSpeed, _state.value.statsDetail)
            val stats = if (snapshot.startedMs == 0L) snapshot.copy(startedMs = connectedAt) else snapshot
            _state.update { it.copy(stats = stats) }
        }
    }

    private suspend fun autoUpdate() {
        while (scope.isActive) {
            delay(60_000)
            refreshDueSubscriptions()
        }
    }

    suspend fun refreshDueSubscriptions(): Boolean {
        var ok = true
        val store = _state.value.store
        for (subscription in store.subscriptions) {
            if (!subscription.enabled || subscription.url.isBlank()) continue
            val minutes = if (subscription.autoUpdateMinutes > 0) {
                subscription.autoUpdateMinutes
            } else {
                store.settings.autoUpdateMinutes
            }
            if (minutes <= 0) continue
            val last = subscription.lastUpdated ?: 0L
            if (last == 0L || nowMs() - last >= minutes * 60_000L) {
                if (!refreshSubscriptionNow(subscription.id, silent = true)) ok = false
            }
        }
        return ok
    }

    private suspend fun watchdog() {
        var stallTotal = -1L
        var stallSince = 0L
        var restartAttempts = 0
        var restartDelayMs = 2000L
        while (scope.isActive) {
            delay(1000)
            val snapshot = _state.value
            if (!snapshot.connection.isConnected) {
                stallTotal = -1L
                val connection = snapshot.connection
                if (connection is ConnectionState.Failed &&
                    !snapshot.restarting &&
                    snapshot.settings.autoReconnect &&
                    !wantsTun(snapshot.settings) &&
                    restartAttempts < 10
                ) {
                    val (attempts, delayMs) =
                        retryProxy(connection, restartAttempts, restartDelayMs)
                    restartAttempts = attempts
                    restartDelayMs = delayMs
                }
                continue
            }
            if (engine.isRunning()) {
                if (connectedAt > 0L && nowMs() - connectedAt >= 45_000L) {
                    restartAttempts = 0
                    restartDelayMs = 2000L
                }
                val total = snapshot.stats.upBytes + snapshot.stats.downBytes
                val now = nowMs()
                if (total != stallTotal) {
                    stallTotal = total
                    stallSince = now
                } else if ((snapshot.stats.activeConnections > 0 || wantsTun(snapshot.settings)) &&
                    connectedAt > 0L && now - stallSince >= 180_000L && now - connectedAt >= 180_000L
                ) {
                    stallSince = now
                    // TUN mode has no front counter, so the SOCKS control path is the only honest liveness check.
                    val port = snapshot.socksPort
                    val alive = port > 0 && runCatching { probeTunnel(port) }.getOrDefault(false)
                    if (!alive) {
                        log(LogLevel.WARN, "client", "connection stalled; restarting")
                        toast(ToastLevel.WARNING, "Connection stalled; restarting")
                        restartIfConnected()
                    }
                }
                continue
            }
            if (snapshot.settings.autoReconnect && wantsTun(snapshot.settings) &&
                lastTun != null && restartAttempts < 10
            ) {
                val generation = connectionGeneration.get()
                delay(restartDelayMs)
                restartAttempts++
                restartDelayMs = (restartDelayMs * 2).coerceAtMost(60_000L)
                if (connectionGeneration.get() != generation) continue
                if (_state.value.connection !== snapshot.connection || engine.isRunning()) continue
                log(LogLevel.WARN, "client", "the engine stopped; restarting the tunnel")
                toast(ToastLevel.WARNING, "The engine stopped; restarting")
                restartIfConnected()
                continue
            }
            val generationAtSnapshot = connectionGeneration.get()
            connectMutex.withLock {
                // A restart published since the snapshot owns the successor engine/front: stopping here would kill it, so act only if this generation is still the live one and the engine is still dead.
                if (connectionGeneration.get() == generationAtSnapshot &&
                    _state.value.connection === snapshot.connection && !engine.isRunning()
                ) {
                    engine.stop()
                    currentFront?.stop()
                    currentFront = null
                    connectedAt = 0L
                    engineBaseUp = 0
                    engineBaseDown = 0
                    _state.update {
                        it.copy(
                            connection = ConnectionState.Failed("the engine stopped"),
                            enginePid = 0,
                            socksPort = 0, mixedPort = 0,
                            httpPort = 0,
                            stats = Stats(),
                        )
                    }
                    log(LogLevel.ERROR, "client", "the engine stopped")
                    toast(ToastLevel.ERROR, "The engine stopped")
                }
            }
        }
    }

    private suspend fun retryProxy(
        initial: ConnectionState.Failed,
        attempts: Int,
        delayMs: Long,
    ): Pair<Int, Long> {
        var attempt = attempts
        var backoff = delayMs
        var failure: ConnectionState = initial
        var expected = connectionGeneration.get()
        beginRestart()
        try {
            while (scope.isActive && attempt < 10) {
                var remaining = backoff
                while (remaining > 0L && connectionGeneration.get() == expected) {
                    val step = minOf(remaining, 500L)
                    delay(step)
                    remaining -= step
                }
                if (connectionGeneration.get() != expected) break
                val current = _state.value
                if (current.connection !== failure ||
                    !current.settings.autoReconnect ||
                    wantsTun(current.settings) ||
                    engine.isRunning()
                ) {
                    break
                }
                attempt++
                backoff = (backoff * 2).coerceAtMost(60_000L)
                var attempted = false
                connectMutex.withLock {
                    val live = _state.value
                    if (connectionGeneration.get() == expected &&
                        live.connection === failure &&
                        live.settings.autoReconnect &&
                        !wantsTun(live.settings) &&
                        !engine.isRunning()
                    ) {
                        expected = connectionGeneration.incrementAndGet()
                        attempted = true
                        connectNow(null, expected)
                    }
                }
                if (!attempted || connectionGeneration.get() != expected) break
                when (val outcome = _state.value.connection) {
                    is ConnectionState.Connected -> break
                    is ConnectionState.Failed -> failure = outcome
                    else -> break
                }
            }
        } finally {
            endRestart()
        }
        return attempt to backoff
    }

    private fun profileIdentity(profile: Profile): String {
        val link = profile.link?.trim().orEmpty()
        if (link.isNotEmpty()) return "link:$link"
        val raw = profile.raw?.trim().orEmpty()
        if (raw.isNotEmpty()) return "raw:$raw"
        return "endpoint:${profile.protocol}:${profile.address}:${profile.port}"
    }

    private fun selectedProfile(store: Store): Profile? {
        val enabled = store.profiles.filter { it.enabled }
        val selected = store.settings.selectedProfile
        if (selected != null) enabled.firstOrNull { it.id == selected }?.let { return it }
        return enabled.firstOrNull { it.favorite } ?: enabled.firstOrNull()
    }

    private fun wantsTun(settings: Settings): Boolean =
        settings.tun || settings.mode == ProxyMode.TUN

    private suspend fun markUsed(id: Long) {
        mutateStore { store ->
            Unit to store.copy(
                profiles = store.profiles.map {
                    if (it.id == id) it.copy(lastUsed = nowMs()) else it
                },
            )
        }
    }

    private fun persist(store: Store) {
        repository.save(store)
        _state.update { it.copy(store = store) }
    }

    private suspend fun <T> mutateStore(block: (Store) -> Pair<T, Store?>?): T? =
        storeMutex.withLock {
            val current = _state.value.store
            val (result, next) = block(current) ?: return@withLock null
            if (next != null && next != current) persist(next)
            result
        }

    private fun log(level: LogLevel, source: String, message: String) {
        val capped = if (message.length > 2048) message.take(2048) + "…[truncated]" else message
        val entry = LogEntry(atMs = nowMs(), level = level, source = source, message = capped)
        val shouldFlush = synchronized(pendingLogs) {
            pendingLogs.add(entry)
            pendingLogs.size >= 256
        }
        tickerWake.trySend(Unit)
        if (shouldFlush) flushLogs()
    }

    private fun flushLogs() {
        val drained: List<LogEntry>
        synchronized(pendingLogs) {
            if (pendingLogs.isEmpty()) return
            drained = pendingLogs.toList()
            pendingLogs.clear()
        }
        _state.update { current ->
            val merged = current.logs + drained
            val trimmed = if (merged.size > LOG_CAPACITY) {
                merged.subList(merged.size - LOG_CAPACITY, merged.size).toList()
            } else {
                merged
            }
            current.copy(logs = trimmed)
        }
    }

    private fun onEngineLog(line: String) {
        val level = when {
            line.contains("ERROR", ignoreCase = true) -> LogLevel.ERROR
            line.startsWith("dns bootstrap:") -> LogLevel.WARN
            line.contains("WARN", ignoreCase = true) -> LogLevel.WARN
            line.contains("DEBUG", ignoreCase = true) -> LogLevel.DEBUG
            line.contains("TRACE", ignoreCase = true) -> LogLevel.TRACE
            else -> LogLevel.INFO
        }
        log(level, "engine", line)
    }

    private fun toast(level: ToastLevel, message: String) {
        _toasts.tryEmit(ToastMessage(level = level, message = message))
    }

    private suspend fun persistSelection(id: Long): Boolean =
        mutateStore { store ->
            when {
                store.profiles.none { it.id == id && it.enabled } -> false to null
                store.settings.selectedProfile == id && store.settings.lane.kind.isOff -> false to null
                else -> true to store.copy(
                    settings = store.settings.copy(
                        selectedProfile = id,
                        lane = store.settings.lane.copy(kind = LaneKind.OFF),
                    ),
                )
            }
        } ?: false

    fun selectProfile(id: Long) {
        scope.launch {
            if (persistSelection(id)) restartIfConnected()
        }
    }

    fun connectProfile(id: Long) {
        scope.launch {
            if (_state.value.connection.isBusy) return@launch
            val wantsTun = wantsTun(_state.value.settings)
            if (wantsTun && VpnService.prepare(appContext) != null) {
                toast(ToastLevel.WARNING, "Grant VPN permission before using TUN mode")
                return@launch
            }
            if (_state.value.store.profiles.none { it.id == id && it.enabled }) {
                toast(ToastLevel.WARNING, "Enable the profile first")
                return@launch
            }
            setUserDisconnected(false)
            val changed = persistSelection(id)
            val connected = _state.value.connection.isConnected
            if (wantsTun) {
                if (connected && !changed) {
                    toast(ToastLevel.INFO, "Already connected to this profile")
                    return@launch
                }
                rebuildTunnel()
            } else if (connected) {
                if (changed) restartIfConnected()
            } else {
                connect()
            }
        }
    }

    fun selectFastestProfile() {
        scope.launch {
            val fastest = _state.value.profiles
                .filter { it.enabled && it.latencyMs != null }
                .minByOrNull { it.latencyMs ?: Int.MAX_VALUE }
            if (fastest == null) {
                toast(ToastLevel.INFO, "Test latency first to rank profiles")
                return@launch
            }
            val changed = mutateStore { store ->
                if (store.settings.selectedProfile == fastest.id) {
                    false to null
                } else {
                    true to store.copy(
                        settings = store.settings.copy(selectedProfile = fastest.id),
                    )
                }
            } ?: false
            if (changed) restartIfConnected()
            toast(ToastLevel.SUCCESS, "Selected ${fastest.name} (${fastest.latencyMs} ms)")
        }
    }

    fun saveProfile(profile: Profile) {
        scope.launch {
            var existing = false
            var wasEffective = false
            val savedId = mutateStore { store ->
                existing = profile.id != 0L && store.profiles.any { it.id == profile.id }
                val id = if (existing) profile.id else newId()
                wasEffective = selectedProfile(store)?.id == id
                val saved = profile.copy(id = id)
                val profiles = if (existing) {
                    store.profiles.map { if (it.id == id) saved else it }
                } else {
                    store.profiles + saved
                }
                val currentSelected = store.settings.selectedProfile
                    ?.takeIf { selected -> profiles.any { it.id == selected } }
                val updated = store.copy(
                    profiles = profiles,
                    settings = store.settings.copy(selectedProfile = currentSelected ?: id),
                )
                // Became-effective counts too: with no explicit selection the save itself assigns one, and the engine must follow the now-effective profile.
                wasEffective = wasEffective || selectedProfile(updated)?.id == id
                id to updated
            }
            if (_state.value.connection.isConnected && wasEffective) {
                restartIfConnected()
            }
            toast(ToastLevel.SUCCESS, if (existing) "Profile saved" else "Profile added")
        }
    }

    fun addProfiles(profiles: List<Profile>) {
        if (profiles.isEmpty()) return
        scope.launch { addProfilesNow(profiles) }
    }

    private suspend fun addProfilesNow(profiles: List<Profile>) {
        if (profiles.isEmpty()) {
            toast(ToastLevel.WARNING, "No profiles found")
            return
        }
        val imported = profiles.map { it.copy(id = newId(), lastUsed = null) }
        val changed = mutateStore { store ->
            val currentSelected = store.settings.selectedProfile
                ?.takeIf { selected -> store.profiles.any { it.id == selected } }
            val selected = currentSelected ?: imported.first().id
            (store.settings.selectedProfile != selected) to store.copy(
                profiles = store.profiles + imported,
                settings = store.settings.copy(selectedProfile = selected),
            )
        } ?: false
        if (changed) restartIfConnected()
        val suffix = if (imported.size == 1) "" else "s"
        toast(ToastLevel.SUCCESS, "Imported ${imported.size} profile$suffix")
    }

    fun deleteProfile(id: Long) {
        scope.launch {
            var active: Long? = null
            val removed = mutateStore { store ->
                if (store.profiles.none { it.id == id }) return@mutateStore (false to null)
                active = selectedProfile(store)?.id
                val profiles = store.profiles.filter { it.id != id }
                val selected = store.settings.selectedProfile
                    ?.takeIf { current -> current != id && profiles.any { it.id == current } }
                    ?: profiles.firstOrNull { it.favorite }?.id
                    ?: profiles.firstOrNull()?.id
                true to store.copy(
                    profiles = profiles,
                    settings = store.settings.copy(selectedProfile = selected),
                )
            } ?: false
            if (!removed) return@launch
            if (_state.value.connection.isConnected && active == id) {
                restartIfConnected()
            }
            toast(ToastLevel.INFO, "Profile removed")
        }
    }

    fun duplicateProfile(id: Long) {
        scope.launch {
            val copied = mutateStore { store ->
                val profile = store.profiles.firstOrNull { it.id == id }
                    ?: return@mutateStore (false to null)
                val copy = profile.copy(
                    id = newId(),
                    name = "${profile.name} copy",
                    favorite = false,
                    lastUsed = null,
                )
                true to store.copy(profiles = store.profiles + copy)
            }
            if (copied == true) toast(ToastLevel.SUCCESS, "Profile duplicated")
        }
    }

    fun moveProfile(id: Long, to: Int) {
        scope.launch {
            mutateStore { store ->
                val from = store.profiles.indexOfFirst { it.id == id }
                if (from < 0) return@mutateStore null
                val target = to.coerceIn(0, store.profiles.lastIndex)
                if (target == from) return@mutateStore null
                val profiles = store.profiles.toMutableList()
                val profile = profiles.removeAt(from)
                profiles.add(target, profile)
                Unit to store.copy(profiles = profiles)
            }
        }
    }

    fun toggleFavorite(id: Long) {
        scope.launch {
            val restart = mutateStore { store ->
                val active = selectedProfile(store)?.id
                val profiles = store.profiles.map {
                    if (it.id == id) it.copy(favorite = !it.favorite) else it
                }
                val next = store.copy(profiles = profiles)
                val changed = selectedProfile(next)?.id != active
                changed to next
            } ?: false
            if (restart && _state.value.connection.isConnected) restartIfConnected()
        }
    }

    fun updateSettings(settings: Settings) {
        val current = _state.value.settings
        val normalized = if (settings.mode == ProxyMode.MANUAL) {
            settings.copy(mode = ProxyMode.SYSTEM)
        } else {
            settings
        }
        val next = normalized.copy(
            lane = current.lane,
            dns = current.dns,
            routing = current.routing,
            selectedProfile = current.selectedProfile,
            window = current.window,
            perAppMode = normalized.perAppMode.takeIf { it == "include" || it == "exclude" }
                ?: "exclude",
        )
        if (next.allowLan && (next.proxyUsername.isBlank() || next.proxyPassword.isEmpty())) {
            toast(ToastLevel.WARNING, "LAN mode requires both a proxy username and password")
            return
        }
        val localPorts = listOf(next.localSocksPort, next.localHttpPort, next.engineSocksPort)
            .filter { it != 0 }
        if (localPorts.any { it !in 1..65535 } || localPorts.size != localPorts.toSet().size) {
            toast(ToastLevel.WARNING, "Local proxy ports must be distinct and within 1..65535 (0 = automatic)")
            return
        }
        scope.launch {
            val previous = mutateStore { store ->
                val before = store.settings
                before to store.copy(settings = next)
            } ?: return@launch
            val changed = previous.tun != next.tun ||
                previous.mode != next.mode ||
                previous.localSocksPort != next.localSocksPort ||
                previous.localHttpPort != next.localHttpPort ||
                previous.localMixedPort != next.localMixedPort ||
                previous.localMixedEnabled != next.localMixedEnabled ||
                previous.localSocksEnabled != next.localSocksEnabled ||
                previous.localHttpEnabled != next.localHttpEnabled ||
                previous.engineSocksPort != next.engineSocksPort ||
                previous.allowLan != next.allowLan ||
                previous.proxyUsername != next.proxyUsername ||
                previous.proxyPassword != next.proxyPassword ||
                previous.perApp != next.perApp ||
                previous.perAppMode != next.perAppMode ||
                previous.perAppPackages != next.perAppPackages ||
                previous.tunExclude != next.tunExclude ||
                previous.tunMtu != next.tunMtu ||
                previous.tunIpv6 != next.tunIpv6 ||
                previous.logLevel != next.logLevel ||
                previous.enginePath != next.enginePath
            if (changed) {
                if (wantsTun(previous) && !wantsTun(next)) {
                    appContext.stopService(Intent(appContext, FerroxVpnService::class.java))
                    connectMutex.withLock { disconnectNow(notify = false) }
                } else if (wantsTun(next) && _state.value.connection.isConnected) {
                    bestEffort {
                        appContext.stopService(
                            Intent(appContext, dev.ferrox.client.vpn.ProxyService::class.java),
                        )
                    }
                    rebuildTunnel()
                } else {
                    restartIfConnected()
                }
            }
        }
    }

    fun updateDns(dns: DnsSettings) {
        if (_state.value.settings.dns == dns) return
        scope.launch {
            val changed = mutateStore { store ->
                if (store.settings.dns == dns) {
                    false to null
                } else {
                    true to store.copy(settings = store.settings.copy(dns = dns))
                }
            } ?: false
            if (!changed) return@launch
            if (wantsTun(_state.value.settings) && _state.value.connection.isConnected) {
                rebuildTunnel()
            } else {
                restartIfConnected()
            }
        }
    }

    fun updateLane(lane: LaneSettings) {
        scope.launch {
            val snapshot = _state.value
            val changed = mutateStore { store ->
                val active = store.settings.lane != lane
                if (active && snapshot.connection.isConnected &&
                    lane.kind == LaneKind.FOXY && snapshot.foxyEmail.isBlank()
                ) {
                    toast(ToastLevel.WARNING, "Sign in to Foxy first")
                    return@mutateStore null
                }
                active to store.copy(settings = store.settings.copy(lane = lane))
            } ?: return@launch
            if (changed) restartIfConnected()
            if (lane.kind.needsRegion) fetchLaneRegions(lane.kind)
        }
    }

    fun quickConnectLane(lane: LaneSettings) {
        scope.launch {
            connectMutex.withLock {
                if (lane.kind.isOff) {
                    toast(ToastLevel.WARNING, "choose a lane first")
                    return@withLock
                }
                val snapshot = _state.value
                if (snapshot.connection.isBusy) {
                    toast(ToastLevel.INFO, "a connection is already in progress")
                    return@withLock
                }
                if (snapshot.settings.lane == lane && snapshot.connection.isConnected) {
                    toast(ToastLevel.INFO, "already connected through ${lane.kind.label}")
                    return@withLock
                }
                if (lane.kind == LaneKind.FOXY && snapshot.foxyEmail.isBlank()) {
                    toast(ToastLevel.WARNING, "Sign in to Foxy first")
                    return@withLock
                }
                mutateStore { store ->
                    Unit to store.copy(settings = store.settings.copy(lane = lane))
                }
                if (wantsTun(snapshot.settings)) {
                    if (VpnService.prepare(appContext) != null) {
                        toast(ToastLevel.WARNING, "Grant VPN permission before using TUN mode")
                        return@withLock
                    }
                    setUserDisconnected(false)
                    bestEffort {
                        ContextCompat.startForegroundService(
                            appContext,
                            Intent(appContext, FerroxVpnService::class.java)
                                .setAction(FerroxVpnService.ACTION_RECONNECT),
                        )
                    }
                    return@withLock
                }
                if (lane.kind.needsRegion) fetchLaneRegions(lane.kind)
                setUserDisconnected(false)
                startProxyService()
                val generation = connectionGeneration.incrementAndGet()
                if (snapshot.connection.isConnected) disconnectNow(notify = false)
                connectNow(null, generation)
            }
        }
    }

    fun fetchLaneRegions(kind: LaneKind = _state.value.settings.lane.kind) {
        if (!kind.needsRegion) {
            _state.update { it.copy(laneRegions = emptyList(), laneRegionKind = kind) }
            return
        }
        scope.launch {
            val settings = _state.value.settings
            try {
                val regions = when (kind) {
                    LaneKind.FOXY -> foxyRegions(settings)
                    LaneKind.VEEPN -> veepnRegions()
                    LaneKind.PSIPHON, LaneKind.PSIPHON_CDN -> psiphonRegions(settings)
                    LaneKind.OFF, LaneKind.WARP -> emptyList()
                }
                _state.update { it.copy(laneRegions = regions, laneRegionKind = kind) }
            } catch (error: Exception) {
                log(LogLevel.ERROR, "lane", error.message ?: "region lookup failed")
                toast(ToastLevel.ERROR, error.message ?: "Region lookup failed")
            }
        }
    }

    private fun foxyRegions(settings: Settings): List<LaneRegion> {
        val output = engine.command(settings, listOf("edges", "--ping"), 60_000L)
        val best = mutableMapOf<String, Long?>()
        for (line in output.lineSequence()) {
            val value = runCatching { clientJson.parseToJsonElement(line) as? JsonObject }
                .getOrNull() ?: continue
            val code = value.text("country").orEmpty().uppercase()
            if (code.isEmpty()) continue
            val ms = (value["ms"] as? JsonPrimitive)?.contentOrNull?.toLongOrNull()
            val previous = best[code]
            if (!best.containsKey(code) || (ms != null && (previous == null || ms < previous))) {
                best[code] = ms
            }
        }
        return best.entries.map { (code, ms) ->
            LaneRegion(code = code, name = if (ms != null) "$ms ms" else code)
        }.sortedBy {
            if (it.name == it.code) Long.MAX_VALUE
            else it.name.removeSuffix(" ms").toLongOrNull() ?: Long.MAX_VALUE
        }
    }

    private fun veepnRegions(): List<LaneRegion> {
        val text = fetch("https://antpeak.com/v3/location/extension/")
        val document = clientJson.parseToJsonElement(text) as? JsonObject
            ?: throw IOException("the VeePN list was not JSON")
        val locations = document["locations"] as? JsonArray ?: return emptyList()
        return locations.mapNotNull { item ->
            val value = item as? JsonObject ?: return@mapNotNull null
            val code = value.text("region").orEmpty()
            if (code.isEmpty()) null else LaneRegion(
                code = code,
                name = value.text("name").orEmpty(),
            )
        }.distinctBy { it.code }.sortedBy { it.code }
    }

    private fun psiphonRegions(settings: Settings): List<LaneRegion> {
        val file = repository.writeConfig(
            "psiphon-regions-${System.currentTimeMillis()}.json",
            psiphonRegionConfig(repository.laneDir),
        )
        try {
            val output = engine.command(settings, listOf("psiphon-regions", "-c", file.absolutePath))
            return output.lineSequence().mapNotNull { line ->
                val code = line.substringBefore('\t').trim().uppercase()
                if (code.isEmpty()) return@mapNotNull null
                val count = line.substringAfter('\t', "0").trim()
                LaneRegion(code = code, name = "$count entries")
            }.toList()
        } finally {
            file.delete()
        }
    }

    fun clearRoutingRules() {
        scope.launch {
            val cleared = mutateStore { store ->
                if (store.settings.routing.isEmpty()) return@mutateStore (false to null)
                true to store.copy(settings = store.settings.copy(routing = emptyList()))
            } ?: false
            if (!cleared) return@launch
            restartIfConnected()
            toast(ToastLevel.INFO, "Routing rules cleared")
        }
    }

    fun addRoutingRule(rule: RoutingRule) {
        scope.launch {
            mutateStore { store ->
                val saved = rule.copy(id = if (rule.id == 0L) newId() else rule.id)
                Unit to store.copy(
                    settings = store.settings.copy(routing = store.settings.routing + saved),
                )
            }
            restartIfConnected()
        }
    }

    fun addRoutingRules(presets: List<RoutingRule>) {
        if (presets.isEmpty()) return
        scope.launch {
            val added = mutateStore { store ->
                val rules = store.settings.routing.toMutableList()
                var count = 0
                for (preset in presets) {
                    val duplicate = rules.any {
                        it.kind == preset.kind &&
                            it.value.equals(preset.value, ignoreCase = true) &&
                            it.action == preset.action
                    }
                    if (duplicate) continue
                    rules += preset.copy(id = if (preset.id == 0L) newId() else preset.id)
                    count++
                }
                if (count == 0) return@mutateStore 0 to null
                count to store.copy(settings = store.settings.copy(routing = rules))
            } ?: 0
            if (added == 0) {
                toast(ToastLevel.INFO, "Every preset rule is already present")
                return@launch
            }
            restartIfConnected()
            toast(ToastLevel.SUCCESS, "Added $added routing rules")
        }
    }

    fun updateRoutingRule(rule: RoutingRule) {
        scope.launch {
            mutateStore { store ->
                Unit to store.copy(
                    settings = store.settings.copy(
                        routing = store.settings.routing.map {
                            if (it.id == rule.id) rule else it
                        },
                    ),
                )
            }
            restartIfConnected()
        }
    }

    fun deleteRoutingRule(id: Long) {
        scope.launch {
            mutateStore { store ->
                Unit to store.copy(
                    settings = store.settings.copy(
                        routing = store.settings.routing.filter { it.id != id },
                    ),
                )
            }
            restartIfConnected()
        }
    }

    fun moveRoutingRule(id: Long, to: Int) {
        scope.launch {
            mutateStore { store ->
                val from = store.settings.routing.indexOfFirst { it.id == id }
                if (from < 0) return@mutateStore null
                val target = to.coerceIn(0, store.settings.routing.lastIndex)
                if (target == from) return@mutateStore null
                val rules = store.settings.routing.toMutableList()
                val rule = rules.removeAt(from)
                rules.add(target, rule)
                Unit to store.copy(settings = store.settings.copy(routing = rules))
            }
            restartIfConnected()
        }
    }

    fun importFromText(text: String, hint: ImportHint = ImportHint.AUTO) {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) {
            toast(ToastLevel.WARNING, "Nothing to import")
            return
        }
        scope.launch {
            val foxyAttempt = runCatching { Foxy.parseAccount(trimmed, repository.laneDir) }
            val foxy = foxyAttempt.getOrNull()
            if (foxy != null) {
                applyFoxyImport(foxy)
                return@launch
            }
            val foxyLike = trimmed.startsWith("foxy://") ||
                trimmed.contains("FOXY_EMAIL=") ||
                trimmed.contains("FOXY_PASS=")
            if (foxyLike) {
                toast(
                    ToastLevel.ERROR,
                    foxyAttempt.exceptionOrNull()?.message ?: "Invalid Foxy account",
                )
                return@launch
            }
            when (val result = importText(trimmed, hint)) {
                is ImportResult.Profiles -> {
                    addProfilesNow(result.profiles)
                    if (result.warnings.isNotEmpty()) {
                        toast(ToastLevel.WARNING, result.warnings.take(3).joinToString("; "))
                    }
                }
                is ImportResult.SubscriptionUrl -> addSubscriptionNow(result.url, "", SubscriptionFormat.V2RAY)
                is ImportResult.Error -> toast(ToastLevel.ERROR, result.message)
            }
        }
    }

    private suspend fun applyFoxyImport(foxyImport: FoxyImport) {
        val saved = runCatching {
            Foxy.saveAccount(repository, foxyImport.account, foxyImport.token)
        }
        if (saved.isFailure) {
            toast(ToastLevel.ERROR, saved.exceptionOrNull()?.message ?: "Cannot save the Foxy account")
            return
        }
        val current = _state.value.settings.lane
        val lane = foxyImport.lane
            ?: current.takeIf { it.kind == LaneKind.FOXY }
            ?: LaneSettings(kind = LaneKind.FOXY)
        mutateStore { store ->
            Unit to store.copy(settings = store.settings.copy(lane = lane))
        }
        _state.update { it.copy(foxyEmail = Foxy.email(repository)) }
        if (_state.value.connection.isConnected) {
            restartIfConnected()
        }
        toast(ToastLevel.SUCCESS, "Foxy account imported")
    }

    fun addSubscription(url: String, name: String, format: SubscriptionFormat = SubscriptionFormat.V2RAY) {
        val trimmed = url.trim()
        if (trimmed.isEmpty()) {
            toast(ToastLevel.WARNING, "Enter a subscription URL")
            return
        }
        scope.launch { addSubscriptionNow(trimmed, name.trim(), format) }
    }

    fun addSubscription(subscription: Subscription) {
        val url = subscription.url.trim()
        if (url.isEmpty()) {
            toast(ToastLevel.WARNING, "Enter a subscription URL")
            return
        }
        scope.launch {
            val saved = subscription.copy(
                id = newId(),
                url = url,
                name = subscription.name.ifBlank { url },
            )
            mutateStore { store ->
                Unit to store.copy(subscriptions = store.subscriptions + saved)
            }
            refreshSubscriptionNow(saved.id, silent = false)
        }
    }

    private suspend fun addSubscriptionNow(url: String, name: String, format: SubscriptionFormat) {
        val subscription = Subscription(
            id = newId(),
            name = name.ifBlank { url },
            url = url,
            format = format,
            autoUpdateMinutes = 0,
        )
        val saved = mutateStore { store ->
            val value = subscription.copy(autoUpdateMinutes = store.settings.autoUpdateMinutes)
            value to store.copy(subscriptions = store.subscriptions + value)
        } ?: return
        refreshSubscriptionNow(saved.id, silent = false)
    }

    fun refreshSubscription(id: Long, silent: Boolean = false) {
        scope.launch { refreshSubscriptionNow(id, silent) }
    }

    private suspend fun refreshSubscriptionNow(id: Long, silent: Boolean): Boolean {
        val store = _state.value.store
        val subscription = store.subscriptions.firstOrNull { it.id == id } ?: return true
        try {
            val text = fetch(subscription.url)
            val format = if (subscription.format == SubscriptionFormat.V2RAY) {
                detectFormat(text)
            } else {
                subscription.format
            }
            val parsed = parseSubscription(text, format)
            if (parsed.isEmpty()) throw IOException("the subscription returned no profiles")
            val restart = mutateStore { current ->
                val active = current.subscriptions.firstOrNull { it.id == id }
                    ?: return@mutateStore null
                val existing = current.profiles.filter { it.subscription == id }
                val previous = existing.associateBy { profileIdentity(it) }
                val usedIds = mutableSetOf<Long>()
                val imported = parsed.map { fresh ->
                    val old = previous[profileIdentity(fresh)]?.takeIf { usedIds.add(it.id) }
                    fresh.copy(
                        id = old?.id ?: newId(),
                        subscription = id,
                        latencyMs = old?.latencyMs,
                        lastUsed = old?.lastUsed,
                        favorite = old?.favorite ?: fresh.favorite,
                        enabled = old?.enabled ?: fresh.enabled,
                    )
                }
                val kept = current.profiles.filter { it.subscription != id }
                val all = kept + imported
                val updated = active.copy(
                    format = format,
                    lastUpdated = nowMs(),
                    profileCount = imported.size,
                    lastError = null,
                )
                val subscriptions = current.subscriptions.map { if (it.id == id) updated else it }
                val selected = current.settings.selectedProfile
                    ?.takeIf { selectedId -> all.any { it.id == selectedId } }
                    ?: imported.firstOrNull()?.id
                    ?: kept.firstOrNull()?.id
                val before = current.profiles.firstOrNull { it.id == current.settings.selectedProfile }
                val after = all.firstOrNull { it.id == selected }
                val activeChanged = before != null && after != null &&
                    (before.link != after.link ||
                        before.raw != after.raw ||
                        before.protocol != after.protocol ||
                        before.address != after.address ||
                        before.port != after.port)
                (current.settings.selectedProfile != selected || activeChanged) to current.copy(
                    profiles = all,
                    subscriptions = subscriptions,
                    settings = current.settings.copy(selectedProfile = selected),
                )
            } ?: return true
            if (restart && _state.value.connection.isConnected) restartIfConnected()
            if (!silent) toast(ToastLevel.SUCCESS, "Updated ${subscription.name}")
            return true
        } catch (error: Exception) {
            val message = error.message ?: "subscription failed"
            mutateStore { current ->
                if (current.subscriptions.none { it.id == id }) return@mutateStore null
                Unit to current.copy(
                    subscriptions = current.subscriptions.map {
                        if (it.id == id) it.copy(lastError = message) else it
                    },
                )
            }
            log(LogLevel.ERROR, "subscription", message)
            if (!silent) toast(ToastLevel.ERROR, message)
            return false
        }
    }

    fun updateAllSubscriptions() {
        scope.launch {
            val subscriptions = _state.value.store.subscriptions
                .filter { it.enabled && it.url.isNotBlank() }
            if (subscriptions.isEmpty()) {
                toast(ToastLevel.WARNING, "No enabled subscriptions")
                return@launch
            }
            for (subscription in subscriptions) {
                refreshSubscriptionNow(subscription.id, silent = true)
            }
            val ids = subscriptions.mapTo(mutableSetOf()) { it.id }
            val failed = _state.value.store.subscriptions.count { it.id in ids && it.lastError != null }
            if (failed == 0) {
                toast(ToastLevel.SUCCESS, "Subscription update finished")
            } else {
                toast(ToastLevel.WARNING, "Updated ${subscriptions.size - failed}, $failed failed")
            }
        }
    }

    fun updateSubscription(subscription: Subscription) {
        scope.launch {
            val refresh = mutateStore { store ->
                val existing = store.subscriptions.firstOrNull { it.id == subscription.id }
                val changed = existing != null &&
                    (existing.url != subscription.url || existing.format != subscription.format)
                changed to store.copy(
                    subscriptions = store.subscriptions.map {
                        if (it.id == subscription.id) subscription else it
                    },
                )
            } ?: false
            if (refresh) refreshSubscriptionNow(subscription.id, silent = false)
        }
    }

    fun deleteSubscription(id: Long) {
        scope.launch {
            val removed = mutateStore { store ->
                val subscription = store.subscriptions.firstOrNull { it.id == id }
                    ?: return@mutateStore null
                val profiles = store.profiles.filter { it.subscription != id }
                val activeSubscription = selectedProfile(store)?.subscription
                val selected = selectedProfile(store.copy(profiles = profiles))?.id
                (subscription.name to activeSubscription) to store.copy(
                    subscriptions = store.subscriptions.filter { it.id != id },
                    profiles = profiles,
                    settings = store.settings.copy(selectedProfile = selected),
                )
            } ?: return@launch
            if (_state.value.connection.isConnected && removed.second == id) {
                restartIfConnected()
            }
            toast(ToastLevel.INFO, "Removed ${removed.first}")
        }
    }

    fun testLatency(id: Long) {
        scope.launch {
            val store = _state.value.store
            val profile = store.profiles.firstOrNull { it.id == id } ?: return@launch
            val frontPort = if (_state.value.connection.isConnected &&
                store.settings.selectedProfile == id
            ) {
                _state.value.socksPort
            } else {
                null
            }
            val latency = measure(profile, store.settings, frontPort)
            mutateStore { current ->
                Unit to current.copy(
                    profiles = current.profiles.map {
                        if (it.id == id) it.copy(latencyMs = latency) else it
                    },
                )
            }
            toast(
                if (latency != null) ToastLevel.SUCCESS else ToastLevel.WARNING,
                if (latency != null) "${profile.name}: $latency ms" else "${profile.name}: no answer",
            )
        }
    }

    fun testAllLatency() {
        scope.launch {
            val snapshot = _state.value
            val settings = snapshot.settings
            val profiles = snapshot.store.profiles.filter { it.enabled }
            if (profiles.isEmpty()) {
                toast(ToastLevel.INFO, "No enabled profiles to test")
                return@launch
            }
            val selected = settings.selectedProfile
            val frontPort = if (snapshot.connection.isConnected) snapshot.socksPort else null
            val gate = Semaphore(8)
            val results = coroutineScope {
                profiles.map { profile ->
                    async {
                        gate.withPermit {
                            profile.id to measure(
                                profile,
                                settings,
                                frontPort?.takeIf { profile.id == selected },
                            )
                        }
                    }
                }.awaitAll()
            }.toMap()
            mutateStore { current ->
                Unit to current.copy(
                    profiles = current.profiles.map { profile ->
                        if (!results.containsKey(profile.id)) return@map profile
                        val latency = results[profile.id]
                        val disable = settings.autoDisableFailed && latency == null &&
                            profile.id != settings.selectedProfile
                        profile.copy(
                            latencyMs = latency,
                            enabled = profile.enabled && !disable,
                        )
                    },
                )
            }
            val failed = results.values.count { it == null }
            val disabled = if (settings.autoDisableFailed) {
                " · $failed disabled"
            } else {
                ""
            }
            toast(
                if (failed == 0) ToastLevel.SUCCESS else ToastLevel.WARNING,
                "Tested ${profiles.size} profiles · $failed failed$disabled",
            )
        }
    }

    fun refreshStats() {
        scope.launch {
            val traffic = engine.traffic()
            val front = currentFront
            if (front == null) {
                // TUN mode reads the engine's counters directly; there is no front meter to snapshot.
                if (!_state.value.connection.isConnected || traffic == null) return@launch
                _state.update {
                    it.copy(
                        stats = it.stats.copy(
                            upBytes = (traffic.up - engineBaseUp).coerceAtLeast(0),
                            downBytes = (traffic.down - engineBaseDown).coerceAtLeast(0),
                            startedMs = if (connectedAt > 0) connectedAt else it.stats.startedMs,
                        ),
                    )
                }
                return@launch
            }
            val snapshot = front.meter.snapshot(0, 0, _state.value.statsDetail)
            val started = if (connectedAt > 0) connectedAt else snapshot.startedMs
            val stats = if (traffic != null) {
                snapshot.copy(
                    upBytes = (traffic.up - engineBaseUp).coerceAtLeast(0),
                    downBytes = (traffic.down - engineBaseDown).coerceAtLeast(0),
                    startedMs = started,
                )
            } else {
                snapshot.copy(startedMs = started)
            }
            _state.update { it.copy(stats = stats) }
        }
    }

    fun resetStats() {
        scope.launch {
            currentFront?.meter?.reset()
            val traffic = engine.traffic()
            if (traffic != null) {
                engineBaseUp = traffic.up
                engineBaseDown = traffic.down
            }
            _state.update { it.copy(stats = Stats(startedMs = connectedAt)) }
        }
    }

    fun setStatsDetail(enabled: Boolean) {
        _state.update { it.copy(statsDetail = enabled) }
    }

    fun clearLogs() {
        _state.update { it.copy(logs = emptyList()) }
    }

    fun clearConfigValid() {
        validationGeneration++
        _state.update { it.copy(configValid = null) }
    }

    fun validateConfig(text: String) {
        val generation = ++validationGeneration
        val trimmed = text.trim()
        val result = runCatching {
            if (trimmed.isEmpty()) error("the config is empty")
            when {
                Foxy.parseAccount(trimmed, repository.laneDir) != null -> ConfigValid(true, "Valid Foxy account")
                looksLikeClash(trimmed) -> when (val parsed = parseClash(trimmed)) {
                    is ImportResult.Profiles -> ConfigValid(true, "${parsed.profiles.size} proxies")
                    is ImportResult.Error -> ConfigValid(false, parsed.message)
                    is ImportResult.SubscriptionUrl -> ConfigValid(false, "unexpected subscription URL")
                }
                looksLikeSingBox(trimmed) -> when (val parsed = parseSingBox(trimmed)) {
                    is ImportResult.Profiles -> ConfigValid(true, "${parsed.profiles.size} outbounds")
                    is ImportResult.Error -> ConfigValid(false, parsed.message)
                    is ImportResult.SubscriptionUrl -> ConfigValid(false, "unexpected subscription URL")
                }
                !trimmed.startsWith("{") && !trimmed.startsWith("[") &&
                    trimmed.contains("://") -> {
                    val profile = parseLink(trimmed)
                    if (profile != null) {
                        ConfigValid(true, "Valid ${profile.protocol.label} link")
                    } else {
                        ConfigValid(false, "Unrecognised link")
                    }
                }
                else -> {
                    val element = clientJson.parseToJsonElement(trimmed)
                    val obj = element as? JsonObject ?: error("the config is not a JSON object")
                    if (obj.containsKey("outbounds") || obj.containsKey("protocol") || obj.containsKey("type")) {
                        ConfigValid(true, "Valid outbound")
                    } else {
                        ConfigValid(false, "no outbounds")
                    }
                }
            }
        }.getOrElse { ConfigValid(false, it.message ?: "Invalid config") }
        _state.update { it.copy(configValid = result) }
        if (!result.ok || !isFerroxDocument(trimmed)) return
        _state.update {
            it.copy(configValid = ConfigValid(true, "Syntax is valid; checking with ferrox-app…"))
        }
        validateJob?.cancel()
        validateJob = scope.launch {
            if (validationGeneration != generation) return@launch
            val checked = runCatching {
                val settings = _state.value.settings
                engine.validate(settings, prepareForValidation(trimmed, settings))
            }.fold(
                onSuccess = { message ->
                    ConfigValid(true, message.trim().ifBlank { "ferrox-app accepted the config" })
                },
                onFailure = { error ->
                    ConfigValid(false, error.message ?: "ferrox-app rejected the config")
                },
            )
            if (validationGeneration == generation) {
                _state.update { it.copy(configValid = checked) }
            }
        }
    }

    private fun isFerroxDocument(text: String): Boolean {
        val root = runCatching { clientJson.parseToJsonElement(text) as? JsonObject }
            .getOrNull() ?: return false
        if (root.containsKey("protocol")) return true
        if (root.containsKey("type")) return true
        val outbounds = root["outbounds"] as? JsonArray ?: return false
        if (outbounds.isEmpty()) return false
        return outbounds.all { outbound ->
            val obj = outbound as? JsonObject ?: return@all false
            obj.containsKey("protocol") && !obj.containsKey("type")
        }
    }

    fun checkExit() {
        val snapshot = _state.value
        val port = snapshot.socksPort
        if (!snapshot.connection.isConnected || port <= 0) {
            toast(ToastLevel.WARNING, "Connect first, then check the exit")
            return
        }
        val generation = connectionGeneration.get()
        scope.launch {
            runCatching { fetchExit(port) }
                .onSuccess { info ->
                    if (generation != connectionGeneration.get()) return@onSuccess
                    val latest = _state.value
                    if (!latest.connection.isConnected || latest.socksPort != port) return@onSuccess
                    _state.update { it.copy(exitInfo = info) }
                    log(LogLevel.INFO, "client", "exit ${info.ip} ${info.countryCode}")
                }
                .onFailure {
                    if (generation == connectionGeneration.get()) {
                        log(LogLevel.WARN, "client", "exit check failed: ${it.message}")
                    }
                }
        }
    }

    // One SOCKS5 CONNECT to a well-known address, closed at once: a fast liveness check of the whole relay without a full trace fetch.
    private fun probeTunnel(port: Int): Boolean {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 4_000)
            socket.soTimeout = 6_000
            val out = socket.getOutputStream()
            val input = DataInputStream(socket.getInputStream())
            out.write(byteArrayOf(5, 1, 0))
            out.flush()
            val method = ByteArray(2)
            input.readFully(method)
            if (method[1].toInt() != 0) return false
            out.write(byteArrayOf(5, 1, 0, 1, 1, 1, 1, 1, 0x01, 0xBB.toByte()))
            out.flush()
            val head = ByteArray(4)
            input.readFully(head)
            return head[1].toInt() == 0
        }
    }

    private fun fetchExit(port: Int): ExitInfo {
        val started = System.nanoTime()
        var lastFailure: IOException? = null
        val targets: List<Pair<String, ByteArray?>> = listOf(
            "www.cloudflare.com" to null,
            "www.cloudflare.com" to byteArrayOf(104, 16, 132.toByte(), 229.toByte()),
            "www.cloudflare.com" to byteArrayOf(104, 16, 133.toByte(), 229.toByte()),
            "1.1.1.1" to byteArrayOf(1, 1, 1, 1),
        )
        for ((traceHost, traceIp) in targets) {
          try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress("127.0.0.1", port), 10_000)
            socket.soTimeout = 30_000
            val out = socket.getOutputStream()
            val input = DataInputStream(socket.getInputStream())
            out.write(byteArrayOf(5, 1, 0))
            out.flush()
            val method = ByteArray(2)
            input.readFully(method)
            if (method[1].toInt() != 0) throw IOException("the front refused authentication")
            val connect = ByteArrayOutputStream()
            connect.write(byteArrayOf(5, 1, 0))
            if (traceIp == null) {
                val name = traceHost.toByteArray(Charsets.US_ASCII)
                connect.write(3)
                connect.write(name.size)
                connect.write(name)
            } else {
                connect.write(1)
                connect.write(traceIp)
            }
            connect.write(byteArrayOf(1, 0xBB.toByte()))
            out.write(connect.toByteArray())
            out.flush()
            val head = ByteArray(4)
            input.readFully(head)
            if (head[1].toInt() != 0) {
                throw IOException("the front could not reach the trace endpoint")
            }
            val addressBytes = when (head[3].toInt()) {
                1 -> 4
                4 -> 16
                3 -> input.readUnsignedByte()
                else -> 0
            }
            input.readFully(ByteArray(addressBytes + 2))
            val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(socket, traceHost, 443, true) as SSLSocket
            tls.soTimeout = 30_000
            val parameters = tls.sslParameters
            parameters.endpointIdentificationAlgorithm = "HTTPS"
            tls.sslParameters = parameters
            tls.startHandshake()
            val tlsOut = tls.outputStream
            tlsOut.write(
                "GET /cdn-cgi/trace HTTP/1.1\r\nHost: $traceHost\r\nConnection: close\r\n\r\n"
                    .toByteArray(Charsets.US_ASCII),
            )
            tlsOut.flush()
            val body = ByteArrayOutputStream()
            val buffer = ByteArray(4096)
            val tlsIn = tls.inputStream
            while (body.size() <= 16 * 1024) {
                val read = tlsIn.read(buffer)
                if (read < 0) break
                body.write(buffer, 0, read)
            }
            var ip = ""
            var country = ""
            var warp = false
            for (line in body.toString("UTF-8").lineSequence()) {
                when {
                    line.startsWith("ip=") -> ip = line.removePrefix("ip=").trim()
                    line.startsWith("loc=") -> country = line.removePrefix("loc=").trim()
                    line.startsWith("warp=") -> warp = line.removePrefix("warp=").trim() == "on"
                }
            }
            if (ip.isEmpty() || !(ip.contains('.') || ip.contains(':'))) {
                throw IOException("the trace response carried no exit address")
            }
            val latencyMs = ((System.nanoTime() - started) / 1_000_000L).toInt()
            return ExitInfo(ip, country.uppercase(), warp, latencyMs)
          }
          } catch (error: IOException) {
            lastFailure = error
          }
        }
        throw lastFailure ?: IOException("the trace endpoint did not answer")
    }

    fun generateUuid() = generateTool("UUID", listOf("uuid"))

    fun generateWgKeys() = generateTool("WireGuard keypair", listOf("wg"))

    private fun generateTool(title: String, args: List<String>) {
        val settings = _state.value.settings
        scope.launch {
            runCatching { engine.command(settings, args, 20_000L).trim() }
                .onSuccess { text ->
                    if (text.isEmpty()) {
                        toast(ToastLevel.ERROR, "$title failed")
                        return@onSuccess
                    }
                    val clip = ClipData.newPlainText(title, text)
                    clip.description.extras = PersistableBundle().apply {
                        putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                    }
                    appContext.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(clip)
                    log(LogLevel.INFO, "tools", "$title generated")
                    toast(ToastLevel.SUCCESS, "$title copied")
                }
                .onFailure { toast(ToastLevel.ERROR, it.message ?: "$title failed") }
        }
    }

    fun checkUpdate() {
        scope.launch {
            val url = _state.value.settings.updateUrl.trim()
            if (url.isEmpty()) {
                toast(ToastLevel.INFO, "No update URL configured")
                return@launch
            }
            try {
                val text = fetch(url).trim()
                val obj = runCatching { clientJson.parseToJsonElement(text) as? JsonObject }.getOrNull()
                val latest = obj?.text("version")
                    ?: obj?.text("tag_name")
                    ?: text.lineSequence().firstOrNull { it.isNotBlank() }.orEmpty()
                val link = httpUrlOrNull(obj?.text("url"))
                    ?: httpUrlOrNull(obj?.text("html_url"))
                    ?: url
                if (latest.isBlank()) throw IOException("the update response has no version")
                _state.update {
                    it.copy(update = UpdateInfo(current = versionName, latest = latest, url = link))
                }
                if (latest.removePrefix("v") != versionName.removePrefix("v")) {
                    toast(ToastLevel.INFO, "Update $latest is available")
                } else {
                    toast(ToastLevel.SUCCESS, "You are up to date")
                }
            } catch (error: Exception) {
                toast(ToastLevel.ERROR, error.message ?: "Update check failed")
            }
        }
    }

    fun exportBackup(): String =
        clientJson.encodeToString(Store.serializer(), _state.value.store)

    fun exportProfiles(): String = buildString {
        for (profile in _state.value.profiles) {
            val value = profile.link ?: profile.raw ?: continue
            appendLine(value)
        }
    }

    fun previewConfig(profile: Profile): String = runCatching {
        val settings = _state.value.settings
        val port = settings.engineSocksPort.takeIf { it > 0 } ?: 1080
        build(profile, settings, port, null).json
    }.getOrElse { it.message ?: "Cannot build the config" }

    fun restoreBackup(text: String) {
        scope.launch {
            val store = runCatching {
                clientJson.decodeFromString(Store.serializer(), text)
            }.getOrNull()
            if (store == null) {
                toast(ToastLevel.ERROR, "Invalid backup")
                return@launch
            }
            val current = _state.value.store
            val (safe, warning) = sanitizeRestoredStore(store, current)
            connectMutex.withLock {
                mutateStore { Unit to safe }
                if (_state.value.connection !is ConnectionState.Disconnected) {
                    disconnectNow(notify = false)
                }
            }
            _state.update { it.copy(foxyEmail = Foxy.email(repository)) }
            warning?.let { toast(ToastLevel.WARNING, it) }
            toast(ToastLevel.SUCCESS, "Backup restored")
        }
    }

    private fun sanitizeRestoredStore(store: Store, current: Store): Pair<Store, String?> {
        var warning: String? = null
        fun port(value: Int, fallback: Int): Int = value.takeIf { it in 1..65535 } ?: fallback
        fun httpUrl(value: String, fallback: String, requireHttps: Boolean = false): String {
            val trimmed = value.trim()
            val schemeOk = if (requireHttps) {
                trimmed.startsWith("https://", true)
            } else {
                trimmed.startsWith("http://", true) || trimmed.startsWith("https://", true)
            }
            val authority = trimmed.substringAfter("://", "")
                .substringBefore('/').substringBefore('?').substringBefore('#')
            val ok = trimmed.length in 1..2048 &&
                trimmed.none { it.isWhitespace() || it.isISOControl() } &&
                schemeOk && authority.isNotEmpty()
            return if (ok) trimmed else fallback
        }
        val usedProfiles = mutableSetOf<Long>()
        val profiles = store.profiles.mapNotNull { profile ->
            var id = profile.id
            if (id == 0L || !usedProfiles.add(id)) {
                id = newId()
                usedProfiles += id
            }
            val valid = profile.port == 0 || profile.port in 1..65535
            profile.copy(
                id = id,
                name = profile.name.ifBlank { profile.endpoint() }.take(256),
                address = profile.address.take(512),
                link = profile.link?.take(65536),
                raw = profile.raw?.take(65536),
                port = if (valid) profile.port else 0,
                latencyMs = profile.latencyMs?.coerceAtLeast(0),
            ).takeIf {
                it.address.isNotBlank() || it.link?.isNotBlank() == true || it.raw?.isNotBlank() == true
            }
        }.take(4096)
        val usedSubscriptions = mutableSetOf<Long>()
        val subscriptions = store.subscriptions.map { subscription ->
            var id = subscription.id
            if (id == 0L || !usedSubscriptions.add(id)) {
                id = newId()
                usedSubscriptions += id
            }
            subscription.copy(
                id = id,
                name = subscription.name.ifBlank { subscription.url }.take(256),
                url = subscription.url.take(2048),
                autoUpdateMinutes = subscription.autoUpdateMinutes.coerceIn(0, 7 * 24 * 60),
                lastUpdated = subscription.lastUpdated ?: nowMs(),
                lastError = subscription.lastError?.take(512),
            )
        }.take(4096)
        val subscriptionIdSet = subscriptions.map { it.id }.toSet()
        val cleanedProfiles = profiles.map { profile ->
            val subscription = profile.subscription
            if (subscription != null && subscription !in subscriptionIdSet) {
                profile.copy(subscription = null)
            } else {
                profile
            }
        }
        val socks = port(store.settings.localSocksPort, 10808)
        var http = port(store.settings.localHttpPort, 10809)
        if (http == socks) http = if (socks == 10809) 10810 else 10809
        var engine = store.settings.engineSocksPort
        if (engine !in 0..65535 || engine == socks || engine == http) engine = 0
        val allowLan = store.settings.allowLan &&
            store.settings.proxyUsername.isNotBlank() &&
            store.settings.proxyPassword.isNotEmpty()
        if (store.settings.allowLan && !allowLan) {
            warning = "LAN proxy disabled: backup has no credentials"
        }
        val selected = store.settings.selectedProfile?.takeIf { id ->
            cleanedProfiles.any { it.id == id && it.enabled }
        }
        val settings = store.settings.copy(
            mode = if (store.settings.mode == ProxyMode.MANUAL) ProxyMode.SYSTEM else store.settings.mode,
            localSocksPort = socks,
            localHttpPort = http,
            engineSocksPort = engine,
            allowLan = allowLan,
            proxyUsername = if (allowLan) store.settings.proxyUsername else "",
            proxyPassword = if (allowLan) store.settings.proxyPassword else "",
            updateUrl = httpUrl(store.settings.updateUrl, current.settings.updateUrl, requireHttps = true),
            latencyUrl = httpUrl(store.settings.latencyUrl, current.settings.latencyUrl),
            tunMtu = store.settings.tunMtu.coerceIn(576, 9000),
            tunExclude = store.settings.tunExclude.map { it.trim() }.filter { it.isNotEmpty() }
                .distinct().take(256),
            autoUpdateMinutes = store.settings.autoUpdateMinutes.coerceIn(0, 7 * 24 * 60),
            enginePath = null,
            singboxPath = null,
            dns = store.settings.dns.copy(
                servers = store.settings.dns.servers.map { it.trim() }.filter { it.isNotEmpty() }
                    .distinct().take(16),
                dohServers = store.settings.dns.dohServers.map { it.trim() }
                    .filter { it.isNotEmpty() }.distinct().take(16),
                dotServers = store.settings.dns.dotServers.map { it.trim() }
                    .filter { it.isNotEmpty() }.distinct().take(16),
            ),
            routing = store.settings.routing.take(256),
            perAppMode = if (store.settings.perAppMode == "include") "include" else "exclude",
            perAppPackages = store.settings.perAppPackages.map { it.trim() }
                .filter { it.matches(Regex("^[A-Za-z0-9_.]+$")) }
                .filter { pkg ->
                    runCatching {
                        appContext.packageManager.getPackageInfo(pkg, 0)
                        true
                    }.getOrDefault(false)
                }
                .distinct().take(512),
            biometricLock = current.settings.biometricLock || store.settings.biometricLock,
            selectedProfile = selected,
        )
        return Store(settings = settings, profiles = cleanedProfiles, subscriptions = subscriptions) to warning
    }

    fun foxyLogin(email: String, password: String, connect: Boolean = false) {
        val clean = email.trim()
        if (clean.isEmpty()) {
            toast(ToastLevel.WARNING, "Enter the Foxy email")
            return
        }
        scope.launch {
            val saved = runCatching { Foxy.saveAccount(repository, clean, password) }
            if (saved.isFailure) {
                toast(ToastLevel.ERROR, saved.exceptionOrNull()?.message ?: "Cannot save the Foxy account")
                return@launch
            }
            val lane = mutateStore { store ->
                val next = if (connect) {
                    store.settings.lane.copy(kind = LaneKind.FOXY)
                } else {
                    store.settings.lane
                }
                next to store.copy(settings = store.settings.copy(lane = next))
            } ?: return@launch
            _state.update { it.copy(foxyEmail = clean) }
            if (_state.value.connection.isConnected && lane.kind == LaneKind.FOXY) {
                restartIfConnected()
            } else if (connect) {
                quickConnectLane(lane)
            }
            toast(ToastLevel.SUCCESS, "Foxy account saved")
        }
    }

    fun foxyLogout() {
        scope.launch {
            Foxy.clear(repository)
            _state.update { it.copy(foxyEmail = "") }
            if (_state.value.connection !is ConnectionState.Disconnected &&
                _state.value.settings.lane.kind == LaneKind.FOXY
            ) {
                connectMutex.withLock { disconnectNow(notify = false) }
            }
            toast(ToastLevel.INFO, "Foxy account cleared")
        }
    }

    private val httpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(20, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .followRedirects(false)
            .dns(ValidatingDns())
            .build()
    }

    private fun fetch(url: String): String {
        // The JDK's malformed-URL message embeds the full spec (token included): never let it reach lastError/logs/toasts.
        var parsed = try {
            URL(url)
        } catch (error: Exception) {
            throw IOException("malformed subscription URL")
        }
        repeat(6) {
            if (parsed.protocol != "https") {
                throw IOException("Unsupported URL scheme; subscription and update URLs must be https")
            }
            requirePublicHost(parsed.host.orEmpty())
            val request = Request.Builder()
                .url(parsed.toString())
                .header("User-Agent", "ferrox-android/$versionName")
                .header("Accept", "*/*")
                .build()
            // While connected, fetches ride the local front instead of the app UID's VPN exclusion: subscription/VeePN hosts must not learn the real IP or leak through the underlying resolver. The front port is the actually-bound one from state.
            val frontPort = if (_state.value.connection.isConnected) {
                _state.value.socksPort.takeIf { it > 0 }
            } else {
                null
            }
            val client = if (frontPort != null) {
                httpClient.newBuilder()
                    .proxy(java.net.Proxy(java.net.Proxy.Type.SOCKS, java.net.InetSocketAddress("127.0.0.1", frontPort)))
                    .build()
            } else {
                httpClient
            }
            client.newCall(request).execute().use { response ->
                val code = response.code
                if (code in 300..399) {
                    val location = response.header("Location")
                    if (location.isNullOrBlank()) throw IOException("Redirect without a location")
                    val next = try {
                        URL(parsed, location)
                    } catch (error: Exception) {
                        throw IOException("malformed redirect URL")
                    }
                    if (parsed.protocol == "https" && next.protocol != "https") {
                        throw IOException("Refusing an insecure redirect")
                    }
                    parsed = next
                    return@repeat
                }
                if (code !in 200..299) throw IOException("HTTP $code")
                val body = response.body ?: throw IOException("Empty response")
                return body.byteStream().use { readLimited(it) }
            }
        }
        throw IOException("Too many redirects")
    }

    /// Validate every address OkHttp may dial, so the guard sees the IP the connection uses instead of a second, unguarded resolution.
    private inner class ValidatingDns : Dns {
        override fun lookup(hostname: String): List<InetAddress> {
            val bare = hostname.trim('[', ']')
            // The local front proxy is our own loopback listener, never a subscription target: resolving it is not the guarded path (requirePublicHost still vets the target host).
            runCatching { java.net.InetAddress.getByName(bare) }.getOrNull()
                ?.takeIf { it.isLoopbackAddress && bare.any { ch -> ch.isDigit() || ch == '.' } }
                ?.let { return listOf(it) }
            if (bare.equals("localhost", ignoreCase = true) || bare.endsWith(".localhost")) {
                throw UnknownHostException("Refusing a subscription host on a local address")
            }
            val addresses = try {
                InetAddress.getAllByName(bare)
            } catch (error: Exception) {
                throw UnknownHostException("Cannot resolve subscription host: ${error.message}")
            }
            if (addresses.isEmpty() || addresses.any { isRefusedAddress(it) }) {
                throw UnknownHostException("Refusing a subscription host on a local address")
            }
            return addresses.toList()
        }
    }

    /// Refuse a subscription hop whose host is, or resolves to, a local address: an auto-polled cleartext-capable fetch must never probe the LAN or loopback services by URL.
    private fun requirePublicHost(host: String) {
        val bare = host.trim('[', ']')
        if (bare.equals("localhost", ignoreCase = true) || bare.endsWith(".localhost")) {
            throw IOException("Refusing a subscription URL on a local address")
        }
        val addresses = try {
            InetAddress.getAllByName(bare)
        } catch (error: Exception) {
            throw IOException("Cannot resolve subscription host: ${error.message}")
        }
        if (addresses.isEmpty() || addresses.any { isRefusedAddress(it) }) {
            throw IOException("Refusing a subscription URL on a local address")
        }
    }

    private fun isRefusedAddress(address: InetAddress): Boolean {
        val bytes = address.address
        return address.isLoopbackAddress ||
            address.isSiteLocalAddress ||
            address.isLinkLocalAddress ||
            address.isAnyLocalAddress ||
            (address is Inet6Address && (bytes[0].toInt() and 0xfe) == 0xfc) ||
            (address is Inet4Address && isRefusedIpv4(bytes))
    }

    /// The IPv4 set the Rust guard refuses: 0/8, broadcast, multicast,
    /// documentation ranges and carrier NAT.
    private fun isRefusedIpv4(bytes: ByteArray): Boolean {
        if (bytes.size < 4) return true
        val first = bytes[0].toInt() and 0xff
        val second = bytes[1].toInt() and 0xff
        val third = bytes[2].toInt() and 0xff
        return first == 0 ||
            (first == 255 && second == 255 && third == 255) ||
            first in 224..239 ||
            (first == 192 && second == 0 && third == 2) ||
            (first == 198 && (second == 18 || second == 19)) ||
            (first == 198 && second == 51 && third == 100) ||
            (first == 203 && second == 0 && third == 113) ||
            (first == 100 && second in 64..127)
    }

    private fun readLimited(input: InputStream): String {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            total += read
            if (total > MAX_RESPONSE_BYTES) throw IOException("Response is too large")
            output.write(buffer, 0, read)
        }
        return output.toString(Charsets.UTF_8.name())
    }

    private fun httpUrlOrNull(value: String?): String? {
        val trimmed = value?.trim().orEmpty()
        val authority = trimmed.substringAfter("://", "")
            .substringBefore('/').substringBefore('?').substringBefore('#')
        return trimmed.takeIf {
            it.length in 1..2048 &&
                it.none { ch -> ch.isWhitespace() || ch.isISOControl() } &&
                it.startsWith("https://", true) && authority.isNotEmpty()
        }
    }

    companion object {
        @Volatile
        private var instance: FerroxClient? = null

        fun get(context: Context, start: Boolean = true): FerroxClient {
            val client = instance ?: synchronized(this) {
                instance ?: FerroxClient(context.applicationContext).also { instance = it }
            }
            if (start) client.start()
            return client
        }
    }
}
