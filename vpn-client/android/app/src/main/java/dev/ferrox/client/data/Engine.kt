package dev.ferrox.client.data

import android.content.Context
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import dev.ferrox.client.model.FoxyAccount
import dev.ferrox.client.model.LaneKind
import dev.ferrox.client.model.LaneSettings
import dev.ferrox.client.model.Profile
import dev.ferrox.client.model.Settings
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject

class EngineException(message: String, val retryEphemeral: Boolean = false) : Exception(message)

data class EngineLaunch(
    val process: Process?,
    val pidValue: Int,
    val socksPort: Int,
    val configFile: File,
    val stopFile: File,
    val metricsPort: Int?,
)

data class EngineTraffic(val up: Long, val down: Long)

internal class SpawnThread {
    private val executor = Executors.newSingleThreadExecutor { work ->
        Thread(work, "ferrox-engine-spawn").apply { isDaemon = true }
    }

    // PR_SET_PDEATHSIG follows the spawning thread; this one lives for the process, not a coroutine pool worker.
    fun <T> call(block: () -> T): T {
        val future = executor.submit(Callable<T> { block() })
        var interrupted = false
        try {
            while (true) {
                try {
                    return future.get()
                } catch (_: InterruptedException) {
                    interrupted = true
                }
            }
        } finally {
            if (interrupted) Thread.currentThread().interrupt()
        }
    }
}

/**
 * Whether one engine log line is terminal for a TUN start, mirroring the Rust launchers'
 * classifier: the device could not open, the routes could not install, the handler ended,
 * the inbound was refused by config, or the generic `tun inbound: failed:` line. Warnings
 * under the same prefix (a direct lane, an ignored queue count) precede a healthy up and
 * must not fail the start while the device is still opening.
 */
internal fun tunLineTerminal(line: String): Boolean =
    line.contains("could not open the device") ||
        line.contains("could not install the routes") ||
        line.contains("tun handler ended") ||
        line.contains("tun inbound: failed:") ||
        line.contains("system tun stack is Linux-only") ||
        (line.startsWith("bad config") && line.contains("tun inbound"))

/// One retry with regenerated ephemeral ports when a bind loses the probe-then-bind race: a fixed operator port stays fixed because `ports()` returns it again while metrics and hidden-hop ports are redrawn, and a second failure propagates.
internal fun <T> retryEphemeralOnce(
    ports: () -> Pair<Int, Int>,
    attempt: (Pair<Int, Int>) -> T,
): T {
    val first = ports()
    return try {
        attempt(first)
    } catch (error: EngineException) {
        if (!error.retryEphemeral) throw error
        attempt(ports())
    }
}

internal fun parseEngineTraffic(
    response: String,
    tun: Boolean = false,
    excludedOutbound: Set<String> = emptySet(),
): EngineTraffic? {
    val body = response.substringAfter("\r\n\r\n", response)
    val root = runCatching { Json.parseToJsonElement(body).jsonObject }.getOrNull() ?: return null
    val stats = root["stats"] as? JsonObject ?: return null
    if (tun) {
        var up = 0L
        var down = 0L
        val outbound = stats["outbound"] as? JsonObject ?: return EngineTraffic(0, 0)
        for ((tag, value) in outbound) {
            if (tag in excludedOutbound) continue
            val row = value as? JsonObject ?: continue
            up += metricCounter(row["uplink"])
            down += metricCounter(row["downlink"])
        }
        return EngineTraffic(up, down)
    }
    var up = 0L
    var down = 0L
    val inbound = stats["inbound"] as? JsonObject
    if (inbound != null) {
        for ((tag, value) in inbound) {
            if (tag == WARP_HOP_TAG) continue
            val row = value as? JsonObject ?: continue
            up += metricCounter(row["uplink"])
            down += metricCounter(row["downlink"])
        }
    }
    if (up == 0L && down == 0L) {
        val outbound = stats["outbound"] as? JsonObject
        if (outbound != null) {
            for ((tag, value) in outbound) {
                if (tag == WARP_HOP_TAG || tag in excludedOutbound) continue
                val row = value as? JsonObject ?: continue
                up += metricCounter(row["uplink"])
                down += metricCounter(row["downlink"])
            }
        }
    }
    return EngineTraffic(up, down)
}

private fun metricCounter(value: kotlinx.serialization.json.JsonElement?): Long =
    ((value as? JsonPrimitive)?.contentOrNull?.toLongOrNull() ?: 0L)

internal fun bindRaceLine(line: String): Boolean =
    line.contains("cannot listen") && line.contains("already in use", ignoreCase = true)

internal fun noteTunLine(line: String, ready: AtomicBoolean, failed: AtomicBoolean) {
    if (line.startsWith("tun inbound: interface ") && line.contains(" up (stack ")) {
        ready.set(true)
        // Warnings never latch failure (see tunLineTerminal), so there is nothing to clear here: a terminal line that arrived before the up-line stays latched, because the up-line that follows some terminal prints (queue-spawn failure) does not mean a handler is serving.
    }
    if (tunLineTerminal(line)) {
        failed.set(true)
    }
}

/** Feed lines to `onLine` without ever materialising a whole newline-free stream: at most 8192 chars are retained per line, the rest is counted past and marked truncated. */
internal fun forEachBoundedLine(reader: java.io.Reader, onLine: (String) -> Unit) {
    val line = StringBuilder()
    var truncated = false
    while (true) {
        val ch = reader.read()
        if (ch == -1) {
            if (line.isNotEmpty()) {
                onLine(line.toString())
            }
            break
        }
        if (ch == '\n'.code) {
            onLine(line.toString())
            line.clear()
            truncated = false
        } else if (line.length < 8192) {
            line.append(ch.toChar())
        } else if (!truncated) {
            line.append("\u2026[truncated]")
            truncated = true
        }
    }
}

/**
 * Copy a stream to a unique sibling temp, sync it, optionally mark it executable, then rename it over the target.
 * Any failure (including an expected-length mismatch) leaves the target byte-identical and removes the temp.
 */
internal fun copyAtomically(
    openSource: () -> java.io.InputStream,
    target: java.io.File,
    expectedLength: Long = -1L,
    executable: Boolean = false,
): Boolean {
    val dir = target.parentFile ?: return false
    val tmp = java.io.File(dir, "${target.name}.tmp-${System.nanoTime()}")
    try {
        var copied = 0L
        openSource().use { input ->
            tmp.outputStream().use { out ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    out.write(buffer, 0, read)
                    copied += read
                }
                out.flush()
                out.fd.sync()
            }
        }
        if (expectedLength >= 0 && copied != expectedLength) {
            tmp.delete()
            return false
        }
        if (executable) tmp.setExecutable(true, true)
        if (!tmp.renameTo(target)) {
            tmp.delete()
            return false
        }
        return true
    } catch (error: Exception) {
        bestEffort { tmp.delete() }
        return false
    }
}

/** Close a finished child's pipes and give its reader threads a bounded moment to notice, on every command exit path. */
internal fun closeAndJoinReaders(process: Process, readers: List<Thread>, timeoutMs: Long) {
    bestEffort { process.inputStream.close() }
    bestEffort { process.errorStream.close() }
    for (reader in readers) {
        try {
            reader.join(timeoutMs)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }
}

class Engine(
    private val context: Context,
    private val store: StoreRepository,
    private val onLog: (String) -> Unit,
) {
    @Volatile
    private var current: EngineLaunch? = null

    @Volatile
    private var tunMetered: Boolean = false

    @Volatile
    private var excludedOutbound: Set<String> = emptySet()

    // Keeps the native spawn parent alive: PDEATHSIG terminates the engine when its spawning thread exits.
    private val spawnThread = SpawnThread()

    private val startGeneration = java.util.concurrent.atomic.AtomicLong(0)

    private val tunnelStartLock = Any()

    // The last engine lines, so a failed start names the reason the engine printed instead of only a timeout.
    private val recentEngineLines = java.util.ArrayDeque<String>(64)

    private fun remember(line: String) {
        synchronized(recentEngineLines) {
            if (recentEngineLines.size >= 48) recentEngineLines.removeFirst()
            recentEngineLines.addLast(line)
        }
    }

    private fun forgetEngineLines() {
        synchronized(recentEngineLines) { recentEngineLines.clear() }
    }

    private fun settleLogPump() {
        val pump = logPump ?: return
        if (pump === Thread.currentThread()) return
        try {
            pump.join(250)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    private fun detailFor(base: String): String {
        settleLogPump()
        val detail = engineFailureDetail()
        return if (detail != null && !base.contains(detail)) "$base: $detail" else base
    }

    private fun engineBindRace(): Boolean = synchronized(recentEngineLines) {
        recentEngineLines.any(::bindRaceLine)
    }

    private fun engineFailureDetail(): String? = synchronized(recentEngineLines) {
        recentEngineLines.lastOrNull { line ->
            (line.startsWith("tun inbound:") && !line.contains(" up (stack ")) ||
                line.contains("refused", true) ||
                line.contains("failed", true) ||
                line.contains("error", true)
        }
    }

    // Serializes staged-file publication (geo assets, extracted binary) so concurrent starts/commands cannot interleave copies into one target.
    private val extractLock = Any()

    // The live process log pump and its gate: cleared in stop() so a wedged grandchild-held pipe cannot log into a successor session.
    @Volatile private var logPump: Thread? = null
    // Pumps that outlived their stop join (a grandchild holding the pipe): retained here and reaped opportunistically at the next launch instead of being dropped mid-read.
    private val detachedPumps = mutableListOf<Thread>()
    @Volatile private var logPumpLive: AtomicBoolean? = null
    @Volatile private var logPumpStream: java.io.Closeable? = null

    private var spawnLoaded: Boolean = false

    init {
        spawnLoaded = runCatching { System.loadLibrary("ferrox_spawn") }.isSuccess
        if (!spawnLoaded) {
            onLog("engine: libferrox_spawn.so failed to load; using process launch")
        }
    }

    private external fun nativeSpawn(argv: Array<String>, envPairs: Array<String>, tunFd: Int): Int

    // The log read-end for one spawned pid, taken once by its pump; -1 when that spawn stored none.
    private external fun nativeTakeLogFd(pid: Int): Int

    private external fun nativeCloseFd(fd: Int)

    private external fun nativeStop(pid: Int): Boolean

    private external fun nativeIsRunning(pid: Int): Boolean

    // The native side enforces timeoutMs as a deadline and caps collected output at 1 MiB, killing the child on either breach. Log fds are taken by pid, so overlapping spawns never cross-attribute pumps.
    private external fun nativeRunCommand(argv: Array<String>, envPairs: Array<String>, timeoutMs: Int): String?

    private fun processPid(process: Process): Int =
        runCatching {
            (process.javaClass.getMethod("pid").invoke(process) as? Number)?.toInt() ?: 0
        }.getOrDefault(0)

    fun start(profile: Profile, settings: Settings, tun: ParcelFileDescriptor?): EngineLaunch {
        stop()
        tunMetered = tun != null
        excludedOutbound = emptySet()
        return retryEphemeralOnce(
            {
                val socksPort = enginePort(settings)
                ensureFree(socksPort, settings)
                socksPort to metricsPort(socksPort, settings)
            },
        ) { (socksPort, metricsPort) ->
            launch(
                build(profile, settings, socksPort, tun?.fd, metricsPort),
                socksPort,
                metricsPort,
                settings,
                tun,
            )
        }
    }

    fun startLane(
        lane: LaneSettings,
        settings: Settings,
        tun: ParcelFileDescriptor?,
        foxy: FoxyAccount?,
    ): EngineLaunch {
        stop()
        tunMetered = tun != null
        excludedOutbound = if (lane.chainWarp && lane.kind != LaneKind.WARP) {
            setOf("warp")
        } else {
            emptySet()
        }
        return retryEphemeralOnce(
            {
                val socksPort = enginePort(settings)
                ensureFree(socksPort, settings)
                socksPort to metricsPort(socksPort, settings)
            },
        ) { (socksPort, metricsPort) ->
            launch(
                buildLane(lane, settings, socksPort, tun?.fd, store.laneDir, foxy, metricsPort),
                socksPort,
                metricsPort,
                settings,
                tun,
            )
        }
    }

    private fun launch(
        config: EngineConfig,
        socksPort: Int,
        metricsPort: Int,
        settings: Settings,
        tun: ParcelFileDescriptor?,
    ): EngineLaunch {
        forgetEngineLines()
        // Own the tunnel fd from entry: dup once and fail fast on a closed descriptor, so neither path can alias a reused number if the service closes its end mid-start. The dup closes after the spawn/exec verdict on both paths (the child holds its own copy by then).
        val tunOwned = try {
            tun?.dup()
        } catch (error: Exception) {
            throw EngineException("tunnel descriptor is closed: ${error.message}")
        }
        try {
            return launchOwned(config, socksPort, metricsPort, settings, tunOwned)
        } finally {
            tunOwned?.close()
        }
    }

    private fun launchOwned(
        config: EngineConfig,
        socksPort: Int,
        metricsPort: Int,
        settings: Settings,
        tunOwned: ParcelFileDescriptor?,
    ): EngineLaunch {
        val generation = startGeneration.get()
        val configFile = store.writeConfig(
            "ferrox-client-${System.currentTimeMillis()}.json",
            config.json,
        )
        ensureGeoAssets()
        val stopFile = File(store.stateDir, "engine-${System.nanoTime()}.stop")
        stopFile.delete()
        var lastError: Exception? = null
        var nativePid = -1
        val timeoutMs = if (tunOwned != null) 120_000L else 60_000L
        if (spawnLoaded) {
            val envPairs = arrayOf(
                "FERROX_CONF_DIR=${store.configDir.absolutePath}",
                "FERROX_STATE_DIR=${store.stateDir.absolutePath}",
                "FERROX_ASSET_DIR=${File(store.stateDir, "assets").apply { mkdirs() }.absolutePath}",
                "FERROX_STOP_FILE=${stopFile.absolutePath}",
                "LD_LIBRARY_PATH=${context.applicationInfo.nativeLibraryDir}",
            )
            val binary = File(context.applicationInfo.nativeLibraryDir, "libferrox_app.so")
            val pid = if (binary.isFile) {
                runCatching {
                    spawnThread.call {
                        nativeSpawn(
                            arrayOf(binary.absolutePath, "run", "-c", configFile.absolutePath),
                            envPairs,
                            tunOwned?.fd ?: -1,
                        )
                    }
                }.getOrElse { error ->
                    onLog("engine spawn failed: ${(error.cause ?: error).message}")
                    -1
                }
            } else {
                -1
            }
            nativePid = pid
            if (pid > 0) {
                val tunReady = AtomicBoolean(false)
                val tunFailed = AtomicBoolean(false)
                startNativeLogPump(tunReady, tunFailed, pid)
                if (awaitReady(socksPort, null, pid, timeoutMs, tunOwned != null, tunReady, tunFailed, generation)) {
                    val launch = EngineLaunch(null, pid, socksPort, configFile, stopFile, metricsPort)
                    // Publish before the generation re-check: a stop() landing in between must find this launch (and stop it), and a stop() that already passed sees the generation bump below.
                    current = launch
                    if (generation != startGeneration.get()) {
                        if (current === launch) current = null
                        bestEffort { nativeStop(pid) }
                        configFile.delete()
                        throw EngineException("engine start was cancelled")
                    }
                    onLog("engine serving as pid $pid on 127.0.0.1:$socksPort")
                    return launch
                }
                onLog("spawned engine did not become ready on 127.0.0.1:$socksPort")
                bestEffort { nativeStop(pid) }
            }
        }
        if (tunOwned != null) {
            // Android's forkAndExec closes every fd above stdio in the child regardless of FD_CLOEXEC, so a ProcessBuilder launch can never deliver the tunnel descriptor: fail fast naming the missing shim instead of burning the ready timeout per launch variant on a dead fd.
            configFile.delete()
            stopFile.delete()
            throw EngineException(
                if (nativePid > 0) {
                    detailFor("the spawned engine did not become ready on 127.0.0.1:$socksPort")
                } else {
                    "TUN mode needs the native spawn shim (libferrox_spawn), which is unavailable or failed to spawn; Android cannot pass the tunnel descriptor through ProcessBuilder"
                },
                nativePid > 0 && engineBindRace(),
            )
        }
        val launches = resolveLaunches(settings)
        for ((label, argv) in launches) {
            if (generation != startGeneration.get()) {
                configFile.delete()
                throw EngineException("engine start was cancelled")
            }
            val builder = ProcessBuilder(argv + listOf("run", "-c", configFile.absolutePath))
            builder.directory(store.root)
            builder.redirectErrorStream(true)
            builder.environment()["FERROX_CONF_DIR"] = store.configDir.absolutePath
            builder.environment()["FERROX_STATE_DIR"] = store.stateDir.absolutePath
            builder.environment()["FERROX_ASSET_DIR"] =
                File(store.stateDir, "assets").apply { mkdirs() }.absolutePath
            builder.environment()["FERROX_STOP_FILE"] = stopFile.absolutePath
            builder.environment()["LD_LIBRARY_PATH"] = context.applicationInfo.nativeLibraryDir
            val process = try {
                builder.start()
            } catch (error: Exception) {
                onLog("engine launch via $label failed: ${error.message}")
                if (lastError == null) {
                    lastError = EngineException("engine via $label: ${error.message}")
                }
                continue
            }
            val tunReady = AtomicBoolean(false)
            val tunFailed = AtomicBoolean(false)
            startLogPump(process, tunReady, tunFailed)
            if (
                awaitReady(
                    socksPort,
                    process,
                    processPid(process),
                    timeoutMs,
                    false,
                    tunReady,
                    tunFailed,
                    generation,
                )
            ) {
                // Publish before the generation re-check, as on the native path: a concurrent stop() must find (and stop) this launch rather than race past a still-null current.
                val launch = EngineLaunch(process, processPid(process), socksPort, configFile, stopFile, metricsPort)
                current = launch
                if (generation != startGeneration.get()) {
                    if (current === launch) current = null
                    stopProcess(process, stopFile)
                    configFile.delete()
                    throw EngineException("engine start was cancelled")
                }
                onLog("engine serving as pid ${launch.pidValue} on 127.0.0.1:$socksPort")
                return launch
            }
            onLog("engine via $label did not become ready on 127.0.0.1:$socksPort")
            if (lastError == null) {
                lastError = EngineException(
                    "the engine did not answer on 127.0.0.1:$socksPort within ${timeoutMs / 1000} s",
                )
            }
            stopProcess(process, stopFile)
        }
        configFile.delete()
        stopFile.delete()
        val base = lastError?.message ?: "cannot start ferrox-app"
        throw EngineException(
            detailFor(base),
            engineBindRace(),
        )
    }

    fun stop() {
        startGeneration.incrementAndGet()
        logPumpLive?.set(false)
        val launch = current
        current = null
        if (launch != null) {
            val process = launch.process
            if (process != null) {
                stopProcess(process, launch.stopFile)
            } else {
                bestEffort { launch.stopFile.writeText("stop") }
                if (spawnLoaded) bestEffort { nativeStop(launch.pidValue) }
                launch.stopFile.delete()
            }
            launch.configFile.delete()
        }
        // Close the pump stream first: a reader wedged on a grandchild-held pipe blocks in read() even after the engine dies, and dropping the thread reference would leak thread+fd per restart.
        bestEffort { logPumpStream?.close() }
        logPumpStream = null
        logPump?.let { pump ->
            if (pump !== Thread.currentThread()) {
                try {
                    pump.join(1_000)
                } catch (error: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
                if (pump.isAlive) {
                    synchronized(detachedPumps) { detachedPumps += pump }
                }
            }
        }
        logPump = null
        logPumpLive = null
    }

    private fun ensureGeoAssets() {
        val dir = File(store.stateDir, "assets").apply { mkdirs() }
        for (name in listOf("geosite.dat", "geoip.dat")) {
            // Stage atomically every launch: a torn in-place copy from a killed first run must never satisfy a length-only validity check forever.
            val ok = synchronized(extractLock) {
                copyAtomically({ context.assets.open("geo/$name") }, File(dir, name))
            }
            if (!ok) onLog("engine: could not stage geo asset $name")
        }
    }


    private fun startNativeLogPump(ready: AtomicBoolean, failed: AtomicBoolean, pid: Int) {
        val fd = runCatching { nativeTakeLogFd(pid) }.getOrDefault(-1)
        if (fd < 0) {
            // No log pump will ever drain this engine: its pipe fills and wedges it (and the TUN-ready line never arrives). Stop it like a pump-start failure instead of leaking a live, unreadable child.
            bestEffort { nativeStop(pid) }
            return
        }
        val descriptor = runCatching { ParcelFileDescriptor.adoptFd(fd) }.getOrNull() ?: run {
            // The fd was already taken from the native slot; leaving it open leaks it for the process life.
            bestEffort { nativeCloseFd(fd) }
            bestEffort { nativeStop(pid) }
            return
        }
        val live = AtomicBoolean(true)
        logPumpLive = live
        synchronized(detachedPumps) { detachedPumps.removeAll { !it.isAlive } }
        val pumpStream = ParcelFileDescriptor.AutoCloseInputStream(descriptor)
        logPumpStream = pumpStream
        val thread = Thread {
            runCatching {
                pumpStream.bufferedReader().use { reader ->
                    forEachBoundedLine(reader) { line ->
                        noteTunLine(line, ready, failed)
                        remember(line)
                        if (live.get()) onLog(line)
                    }
                }
            }.onFailure {
                // A dead pump must fail the start fast instead of silently riding out the ready timeout.
                failed.set(true)
            }
        }
        thread.name = "ferrox-engine-log"
        thread.isDaemon = true
        logPump = thread
        val started = runCatching { thread.start() }
        if (started.isFailure) {
            bestEffort { descriptor.close() }
            bestEffort { nativeStop(pid) }
        }
    }

    private fun stopProcess(process: Process, stopFile: File) {
        bestEffort { stopFile.writeText("stop") }
        var interrupted = false
        fun awaitExit(seconds: Long): Boolean = try {
            process.waitFor(seconds, TimeUnit.SECONDS)
        } catch (error: InterruptedException) {
            interrupted = true
            false
        }
        if (!awaitExit(4)) {
            process.destroy()
            if (!awaitExit(1)) process.destroyForcibly()
        }
        awaitExit(1)
        if (process.isAlive) {
            onLog("engine process did not exit after forcible destroy")
        }
        stopFile.delete()
        if (interrupted) Thread.currentThread().interrupt()
    }

    fun isRunning(): Boolean {
        val launch = current ?: return false
        val process = launch.process
        if (process != null) return process.isAlive
        return spawnLoaded && runCatching { nativeIsRunning(launch.pidValue) }.getOrDefault(false)
    }

    fun pid(): Int = current?.pidValue ?: 0

    fun traffic(): EngineTraffic? {
        val port = current?.metricsPort ?: return null
        val response = runCatching { readMetrics(port) }.getOrNull() ?: return null
        return parseEngineTraffic(response, tunMetered, excludedOutbound)
    }

    private fun readMetrics(port: Int): String {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 300)
            socket.soTimeout = 800
            socket.getOutputStream().apply {
                write(
                    "GET /debug/vars HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                        .toByteArray(Charsets.US_ASCII),
                )
                flush()
            }
            return readCappedText(socket.getInputStream(), 256 * 1024)
        }
    }

    fun validate(settings: Settings, document: String): String {
        val configFile = store.writeConfig(
            "validate-${System.currentTimeMillis()}.json",
            document,
        )
        return try {
            command(settings, listOf("-test", "-c", configFile.absolutePath), 20_000L)
        } finally {
            configFile.delete()
        }
    }

    private fun readCappedText(stream: java.io.InputStream, cap: Int = 1024 * 1024): String {
        val out = java.io.ByteArrayOutputStream()
        stream.use { input ->
            val buffer = ByteArray(8192)
            var total = 0
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                total += read
                if (total > cap) break
                out.write(buffer, 0, read)
            }
        }
        return out.toString(Charsets.UTF_8.name())
    }

    fun command(settings: Settings, args: List<String>, timeoutMs: Long = 20_000L): String {
        if (spawnLoaded) {
            val binary = File(context.applicationInfo.nativeLibraryDir, "libferrox_app.so")
            if (binary.isFile) {
                val envPairs = arrayOf(
                    "FERROX_CONF_DIR=${store.configDir.absolutePath}",
                    "FERROX_STATE_DIR=${store.stateDir.absolutePath}",
                    "FERROX_ASSET_DIR=${File(store.stateDir, "assets").apply { mkdirs() }.absolutePath}",
                    "FERROX_STOP_FILE=",
                    "LD_LIBRARY_PATH=${context.applicationInfo.nativeLibraryDir}",
                )
                try {
                    // The native child must not inherit the TUN fd while a launch has CLOEXEC cleared.
                    val out = synchronized(tunnelStartLock) {
                        nativeRunCommand(
                            arrayOf(binary.absolutePath) + args.toTypedArray(),
                            envPairs,
                            timeoutMs.coerceIn(1L, Int.MAX_VALUE.toLong()).toInt(),
                        )
                    }
                    if (out != null) return out
                    onLog("engine command via spawn returned nothing; falling back")
                } catch (error: LinkageError) {
                    // A missing/mismatched native symbol is an Error, not an Exception: it must take the same no-retry path, not escape as a fatal coroutine error.
                    throw EngineException("engine command via spawn failed: ${error.message}")
                } catch (error: Exception) {
                    // The native side throws only for commands that ran and failed (timeout, overflow, invalid arguments); re-running one under another launcher repeats its side effects and its wait.
                    throw EngineException("engine command via spawn failed: ${error.message}")
                }
            }
        }
        var lastError: Exception? = null
        for ((label, argv) in resolveLaunches(settings)) {
            val builder = ProcessBuilder(argv + args)
            builder.directory(store.root)
            builder.environment()["FERROX_CONF_DIR"] = store.configDir.absolutePath
            builder.environment()["FERROX_STATE_DIR"] = store.stateDir.absolutePath
            builder.environment()["FERROX_ASSET_DIR"] =
                File(store.stateDir, "assets").apply { mkdirs() }.absolutePath
            builder.environment()["LD_LIBRARY_PATH"] = context.applicationInfo.nativeLibraryDir
            builder.environment().remove("FERROX_STOP_FILE")
            val process = try {
                synchronized(tunnelStartLock) { builder.start() }
            } catch (error: Exception) {
                onLog("engine command via $label failed: ${error.message}")
                if (lastError == null) {
                    lastError = EngineException("engine via $label: ${error.message}")
                }
                continue
            }
            // Results travel through atomics: the reader threads may still be finishing when the bounded join expires, and plain captured vars would race the reads below.
            val stdout = java.util.concurrent.atomic.AtomicReference("")
            val stderr = java.util.concurrent.atomic.AtomicReference("")
            val out = Thread { stdout.set(readCappedText(process.inputStream)) }
            val err = Thread { stderr.set(readCappedText(process.errorStream)) }
            out.isDaemon = true
            err.isDaemon = true
            try {
                out.start()
                err.start()
            } catch (error: Exception) {
                process.destroyForcibly()
                throw EngineException("engine command reader failed to start: ${error.message}")
            }
            val finished = try {
                process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            } catch (error: InterruptedException) {
                // An interrupted command must not leak the child or its readers: destroy it, close the pipes, give readers a bounded moment, restore the interrupt, and fail.
                process.destroyForcibly()
                closeAndJoinReaders(process, listOf(out, err), 1_000L)
                Thread.currentThread().interrupt()
                throw EngineException("engine command interrupted")
            }
            if (!finished) {
                process.destroyForcibly()
                closeAndJoinReaders(process, listOf(out, err), 1_000L)
                throw EngineException("ferrox-app did not answer within ${timeoutMs / 1000} s")
            }
            out.join(1_000)
            err.join(1_000)
            if (out.isAlive || err.isAlive) {
                // A grandchild still holding a pipe keeps the reader (and its capped text) incomplete: truncated output is a failure, not a result.
                process.destroyForcibly()
                closeAndJoinReaders(process, listOf(out, err), 1_000L)
                throw EngineException("engine command output incomplete")
            }
            if (process.exitValue() != 0) {
                throw EngineException(
                    stderr.get().trim().ifEmpty { "ferrox-app exited with ${process.exitValue()}" },
                )
            }
            return stdout.get()
        }
        throw EngineException("cannot start ferrox-app: ${lastError?.message}")
    }


    private fun ensureFree(port: Int, settings: Settings) {
        if (settings.engineSocksPort !in 1..65535) return
        // A restart can race a slow-dying predecessor still holding the fixed port: wait briefly for it to free instead of failing the start outright.
        val deadline = System.nanoTime() + 3_000_000_000L
        while (true) {
            val probe = try {
                ServerSocket(port, 0, InetAddress.getByName("127.0.0.1"))
            } catch (error: Exception) {
                if (System.nanoTime() >= deadline) {
                    throw EngineException("engine SOCKS port $port is already in use")
                }
                try {
                    Thread.sleep(100)
                } catch (interrupted: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw EngineException("engine start was interrupted while waiting for port $port")
                }
                null
            }
            if (probe != null) {
                // A close failure here must not read as "in use": the bind already proved the port free.
                try {
                    probe.close()
                } catch (_: Exception) {
                }
                return
            }
        }
    }

    private fun startLogPump(process: Process, ready: AtomicBoolean, failed: AtomicBoolean) {
        val live = AtomicBoolean(true)
        logPumpLive = live
        synchronized(detachedPumps) { detachedPumps.removeAll { !it.isAlive } }
        logPumpStream = process.inputStream
        val thread = Thread {
            runCatching {
                BufferedReader(InputStreamReader(process.inputStream)).use { reader ->
                    forEachBoundedLine(reader) { line ->
                        noteTunLine(line, ready, failed)
                        remember(line)
                        if (live.get()) onLog(line)
                    }
                }
            }.onFailure {
                // A dead pump must fail the start fast instead of silently riding out the ready timeout (mirrors the native pump).
                failed.set(true)
            }
        }
        thread.name = "ferrox-engine-log"
        thread.isDaemon = true
        logPump = thread
        val started = runCatching { thread.start() }
        if (started.isFailure) {
            failed.set(true)
            bestEffort { process.destroyForcibly() }
        }
    }

    private fun awaitReady(
        port: Int,
        process: Process?,
        pidValue: Int,
        timeoutMs: Long,
        requireTun: Boolean,
        tunReady: AtomicBoolean,
        tunFailed: AtomicBoolean,
        generation: Long,
    ): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (generation != startGeneration.get()) return false
            if (tunFailed.get()) return false
            val alive = process?.isAlive
                ?: (spawnLoaded && runCatching { nativeIsRunning(pidValue) }.getOrDefault(false))
            if (!alive) return false
            val connected = runCatching {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 120)
                }
            }.isSuccess
            if (connected) {
                // Recheck liveness after the connect: an engine that died on bind while a squatter took the port must not be certified ready by the squatter's answer.
                val stillAlive = process?.isAlive
                    ?: (spawnLoaded && runCatching { nativeIsRunning(pidValue) }.getOrDefault(false))
                if (stillAlive && (!requireTun || tunReady.get())) return true
            }
            Thread.sleep(40)
        }
        return false
    }

    private fun enginePort(settings: Settings): Int =
        settings.engineSocksPort.takeIf { it in 1..65535 } ?: ephemeralPort()

    private fun ephemeralPort(): Int =
        ServerSocket(0, 0, InetAddress.getByName("127.0.0.1")).use { it.localPort }

    private fun metricsPort(socksPort: Int, settings: Settings): Int {
        // The metrics listener must never land on a front port (socks/http/mixed) or the engine port: pick outside the whole local set.
        val avoid = buildSet {
            add(socksPort)
            if (settings.localSocksEnabled) add(settings.localSocksPort)
            if (settings.localHttpEnabled) add(settings.localHttpPort)
            if (settings.localMixedEnabled) add(settings.localMixedPort)
        }
        repeat(16) {
            val port = ephemeralPort()
            if (port !in avoid) return port
        }
        return ephemeralPort()
    }

    private fun resolveLaunches(settings: Settings): List<Pair<String, List<String>>> {
        settings.enginePath?.let { path ->
            val configured = File(path)
            if (!configured.isFile) {
                throw EngineException("configured engine path $path is not a file")
            }
            if (!configured.canExecute()) bestEffort { configured.setExecutable(true, true) }
            return listOf("configured" to listOf(configured.absolutePath))
        }
        val launches = mutableListOf<Pair<String, List<String>>>()
        val native = File(context.applicationInfo.nativeLibraryDir, "libferrox_app.so")
        if (native.isFile) {
            if (!native.canExecute()) bestEffort { native.setExecutable(true, true) }
            launches += "bundled" to listOf(native.absolutePath)
            val linker = File("/system/bin/linker64")
            if (linker.isFile) {
                launches += "bundled via linker64" to listOf(linker.absolutePath, native.absolutePath)
            }
            val target = File(context.filesDir, "engine/ferrox-app")
            val stale = !target.isFile || !target.canExecute() ||
                target.length() != native.length() ||
                target.lastModified() < native.lastModified()
            var extractedOk = !stale
            if (stale) {
                target.parentFile?.mkdirs()
                extractedOk = synchronized(extractLock) {
                    copyAtomically(
                        { native.inputStream() },
                        target,
                        native.length(),
                        executable = true,
                    )
                }
            }
            if (extractedOk && target.isFile && target.canExecute()) {
                launches += "extracted copy" to listOf(target.absolutePath)
            }
        }
        if (launches.isEmpty()) {
            throw EngineException(
                "ferrox-app is missing; run vpn-client/android/scripts/build-engine.sh first",
            )
        }
        return launches
    }
}
