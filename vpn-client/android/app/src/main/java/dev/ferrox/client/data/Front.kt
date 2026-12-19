package dev.ferrox.client.data

import dev.ferrox.client.model.ConnectionStat
import dev.ferrox.client.model.Stats
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

private const val MAX_FLOWS = 2048
private const val BUFFER_SIZE = 16 * 1024

class FlowCounter(val target: String, val startedMs: Long) {
    val up = AtomicLong()
    val down = AtomicLong()
}

data class MeterTotals(
    val up: Long,
    val down: Long,
    val active: Int,
    val total: Long,
)

class Meter {
    private val up = AtomicLong()
    private val down = AtomicLong()
    private val total = AtomicLong()
    private val active = AtomicInteger()
    private val startedMs = AtomicLong()
    private val live = ConcurrentHashMap<Long, FlowCounter>()
    private val nextId = AtomicLong()

    fun begin(target: String): Pair<Long, FlowCounter> {
        val id = nextId.incrementAndGet()
        val counter = FlowCounter(target, System.currentTimeMillis())
        live[id] = counter
        active.incrementAndGet()
        total.incrementAndGet()
        if (startedMs.get() == 0L) startedMs.set(System.currentTimeMillis())
        return id to counter
    }

    fun end(id: Long) {
        live.remove(id)
        active.decrementAndGet()
    }

    fun addUp(counter: FlowCounter, bytes: Long) {
        counter.up.addAndGet(bytes)
        up.addAndGet(bytes)
    }

    fun addDown(counter: FlowCounter, bytes: Long) {
        counter.down.addAndGet(bytes)
        down.addAndGet(bytes)
    }

    fun activeCount(): Int = active.get()

    fun totals(): MeterTotals = MeterTotals(up.get(), down.get(), active.get(), total.get())

    fun reset() {
        up.set(0)
        down.set(0)
        total.set(0)
        startedMs.set(System.currentTimeMillis())
    }

    fun snapshot(upSpeed: Long, downSpeed: Long, includeConnections: Boolean): Stats {
        val connections = if (includeConnections) {
            live.entries.map { (id, counter) ->
                ConnectionStat(
                    id = id,
                    target = counter.target,
                    startedMs = counter.startedMs,
                    upBytes = counter.up.get(),
                    downBytes = counter.down.get(),
                )
            }
        } else {
            emptyList()
        }
        return Stats(
            upBytes = up.get(),
            downBytes = down.get(),
            upSpeed = upSpeed,
            downSpeed = downSpeed,
            activeConnections = active.get(),
            totalConnections = total.get(),
            connections = connections,
            startedMs = startedMs.get(),
        )
    }
}

class Front private constructor(
    val socksPort: Int,
    val httpPort: Int,
    val mixedPort: Int,
    val meter: Meter,
    private val stop: AtomicBoolean,
    private val socksListener: ServerSocket?,
    private val httpListener: ServerSocket?,
    private val mixedListener: ServerSocket?,
    private val flows: MutableSet<Socket>,
    private val threads: List<Thread>,
) {
    fun stop() {
        if (!stop.compareAndSet(false, true)) return
        socksListener?.let { listener -> bestEffort { listener.close() } }
        httpListener?.let { listener -> bestEffort { listener.close() } }
        mixedListener?.let { listener -> bestEffort { listener.close() } }
        for (client in flows) bestEffort { client.close() }
        for (thread in threads) bestEffort { thread.join(1000) }
    }

    companion object {
        fun start(
            socksPort: Int,
            httpPort: Int,
            allowLan: Boolean,
            upstreamPort: Int,
            username: String = "",
            password: String = "",
            socksEnabled: Boolean = true,
            httpEnabled: Boolean = true,
            mixedPort: Int = 0,
            mixedEnabled: Boolean = false,
            onError: (String) -> Unit = {},
        ): Front {
            if (!socksEnabled && !httpEnabled && !mixedEnabled) {
                throw IllegalArgumentException("Enable at least one local proxy")
            }
            if (allowLan && (username.isBlank() || password.isEmpty())) {
                throw IllegalArgumentException("LAN proxy requires a username and password")
            }
            val credential = if (allowLan) ProxyCredential(username.trim(), password) else null
            val bind = if (allowLan) {
                InetAddress.getByName("0.0.0.0")
            } else {
                InetAddress.getByName("127.0.0.1")
            }
            val socks = if (socksEnabled) {
                ServerSocket().apply {
                    reuseAddress = true
                    bind(InetSocketAddress(bind, socksPort))
                }
            } else {
                null
            }
            val http = if (httpEnabled) {
                try {
                    ServerSocket().apply {
                        reuseAddress = true
                        bind(InetSocketAddress(bind, httpPort))
                    }
                } catch (error: IOException) {
                    socks?.let { listener -> bestEffort { listener.close() } }
                    throw error
                }
            } else {
                null
            }
            val mixed = if (mixedEnabled) {
                try {
                    ServerSocket().apply {
                        reuseAddress = true
                        bind(InetSocketAddress(bind, mixedPort))
                    }
                } catch (error: IOException) {
                    socks?.let { listener -> bestEffort { listener.close() } }
                    http?.let { listener -> bestEffort { listener.close() } }
                    throw error
                }
            } else {
                null
            }
            val stop = AtomicBoolean(false)
            val meter = Meter()
            val slots = Semaphore(MAX_FLOWS)
            val flows = ConcurrentHashMap.newKeySet<Socket>()
            val threads = mutableListOf<Thread>()
            socks?.let { listener ->
                threads += acceptLoop("ferrox-front-socks", listener, stop, slots, flows, onError) { client ->
                    serveSocks(client, upstreamPort, meter, credential, onError)
                }
            }
            http?.let { listener ->
                threads += acceptLoop("ferrox-front-http", listener, stop, slots, flows, onError) { client ->
                    serveHttp(client, upstreamPort, meter, credential, onError)
                }
            }
            mixed?.let { listener ->
                threads += acceptLoop("ferrox-front-mixed", listener, stop, slots, flows, onError) { client ->
                    serveMixed(client, upstreamPort, meter, credential, onError)
                }
            }
            return Front(
                socks?.localPort ?: 0,
                http?.localPort ?: 0,
                mixed?.localPort ?: 0,
                meter,
                stop,
                socks,
                http,
                mixed,
                flows,
                threads,
            )
        }
    }
}

private fun acceptLoop(
    name: String,
    listener: ServerSocket,
    stop: AtomicBoolean,
    slots: Semaphore,
    flows: MutableSet<Socket>,
    onError: (String) -> Unit,
    handler: (Socket) -> Unit,
): Thread {
    val thread = Thread {
        while (!stop.get()) {
            val client = try {
                listener.accept()
            } catch (_: IOException) {
                if (stop.get()) break else continue
            }
            if (!slots.tryAcquire()) {
                bestEffort { client.close() }
                continue
            }
            flows += client
            val flow = Thread {
                try {
                    client.tcpNoDelay = true
                    client.soTimeout = 30_000
                    handler(client)
                } catch (error: Exception) {
                    // Ordinary disconnects (health checks, aborted preconnects, LAN scanners) end flows with EOF/reset noise; logging each one floods the log and buries real failures.
                    val message = error.message.orEmpty()
                    val ordinary = error is java.io.EOFException ||
                        message.contains("unexpected end of stream") ||
                        message.contains("Connection reset") ||
                        message.contains("Broken pipe")
                    if (!ordinary) {
                        onError("flow failed: ${error.message}")
                    }
                } finally {
                    flows -= client
                    bestEffort { client.close() }
                    slots.release()
                }
            }
            flow.name = "ferrox-front-flow"
            flow.isDaemon = true
            try {
                flow.start()
            } catch (error: Exception) {
                flows -= client
                bestEffort { client.close() }
                slots.release()
                onError("flow start failed: ${error.message}")
            }
        }
    }
    thread.name = name
    thread.isDaemon = true
    thread.start()
    return thread
}

private data class ProxyCredential(val user: String, val pass: String)

private fun sameSecret(left: String, right: String): Boolean =
    MessageDigest.isEqual(left.toByteArray(Charsets.UTF_8), right.toByteArray(Charsets.UTF_8))

/// RFC 5952 text: `hostAddress` leaves the zero run uncompressed, but a Host header and CONNECT target want `::`.
private fun ipv6Label(bytes: ByteArray): String {
    if (bytes.size != 16) return InetAddress.getByAddress(bytes).hostAddress.orEmpty()
    val groups = IntArray(8) {
        ((bytes[it * 2].toInt() and 0xff) shl 8) or (bytes[it * 2 + 1].toInt() and 0xff)
    }
    var bestStart = -1
    var bestLen = 0
    var index = 0
    while (index < 8) {
        if (groups[index] != 0) {
            index++
            continue
        }
        val start = index
        while (index < 8 && groups[index] == 0) index++
        val length = index - start
        if (length >= 2 && length > bestLen) {
            bestStart = start
            bestLen = length
        }
    }
    if (bestStart < 0) return (0 until 8).joinToString(":") { Integer.toHexString(groups[it]) }
    val before = (0 until bestStart).joinToString(":") { Integer.toHexString(groups[it]) }
    val after = (bestStart + bestLen until 8).joinToString(":") { Integer.toHexString(groups[it]) }
    return "$before::$after"
}

internal sealed class Target {
    abstract val port: Int
    abstract val label: String

    class V4(val address: ByteArray, override val port: Int) : Target() {
        override val label: String = "${InetAddress.getByAddress(address).hostAddress}:$port"
    }

    class V6(val address: ByteArray, override val port: Int) : Target() {
        override val label: String = "[${ipv6Label(address)}]:$port"
    }

    class Domain(val host: String, override val port: Int) : Target() {
        override val label: String = "$host:$port"
    }
}

/// Dispatch on the first byte without consuming it twice: 5 is a SOCKS greeting, anything else is an HTTP head. The byte is handed to the chosen server as its first input byte.
private fun serveMixed(
    client: Socket,
    upstreamPort: Int,
    meter: Meter,
    credential: ProxyCredential?,
    onError: (String) -> Unit = {},
) {
    val first = client.getInputStream().read()
    if (first < 0) return
    if (first == 5) {
        serveSocks(client, upstreamPort, meter, credential, onError, first)
    } else {
        serveHttp(client, upstreamPort, meter, credential, onError, first)
    }
}

private fun serveSocks(
    client: Socket,
    upstreamPort: Int,
    meter: Meter,
    credential: ProxyCredential?,
    onError: (String) -> Unit = {},
    firstByte: Int = -1,
) {
    val input = client.getInputStream()
    val output = client.getOutputStream()
    val greeting = ByteArray(2)
    if (firstByte >= 0) {
        greeting[0] = firstByte.toByte()
        val second = ByteArray(1)
        readFully(input, second)
        greeting[1] = second[0]
    } else {
        readFully(input, greeting)
    }
    if (greeting[0].toInt() != 5) return
    val methods = ByteArray(greeting[1].toInt() and 0xff)
    readFully(input, methods)
    val required = credential?.takeIf { !client.inetAddress.isLoopbackAddress }
    val wanted = if (required != null) 2 else 0
    if (methods.none { (it.toInt() and 0xff) == wanted }) {
        output.write(byteArrayOf(5, 0xff.toByte()))
        output.flush()
        return
    }
    output.write(byteArrayOf(5, wanted.toByte()))
    output.flush()
    if (required != null && !authorizeSocks(input, output, required)) return

    val head = ByteArray(4)
    readFully(input, head)
    if (head[0].toInt() != 5) return
    val target = try {
        readTarget(input, head[3].toInt() and 0xff)
    } catch (_: IOException) {
        output.write(byteArrayOf(5, 8, 0, 1, 0, 0, 0, 0, 0, 0))
        output.flush()
        return
    }
    if (head[1].toInt() == 3) {
        serveSocksUdp(client, upstreamPort, meter)
        return
    }
    if (head[1].toInt() != 1) {
        output.write(byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0))
        output.flush()
        return
    }
    val upstream = try {
        socksConnect(upstreamPort, target)
    } catch (error: IOException) {
        onError("socks connect to ${target.label} failed: ${error.message}")
        bestEffort {
            output.write(byteArrayOf(5, 5, 0, 1, 0, 0, 0, 0, 0, 0))
            output.flush()
        }
        return
    }
    output.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0))
    output.flush()
    relay(client, upstream, target.label, meter)
}

private fun authorizeSocks(
    input: InputStream,
    output: OutputStream,
    credential: ProxyCredential,
): Boolean {
    val version = input.read()
    if (version != 1) return false
    val userLength = input.read()
    if (userLength < 0) return false
    val user = ByteArray(userLength)
    readFully(input, user)
    val passLength = input.read()
    if (passLength < 0) return false
    val pass = ByteArray(passLength)
    readFully(input, pass)
    // Both halves are always compared: short-circuiting on the username would leak which half failed to a timing oracle.
    val userOk = sameSecret(String(user, Charsets.UTF_8), credential.user)
    val passOk = sameSecret(String(pass, Charsets.UTF_8), credential.pass)
    val accepted = userOk && passOk
    output.write(byteArrayOf(1, if (accepted) 0 else 1))
    output.flush()
    return accepted
}

private fun serveSocksUdp(client: Socket, upstreamPort: Int, meter: Meter) {
    val output = client.getOutputStream()
    val (control, relay) = try {
        socksUdpAssociate(upstreamPort)
    } catch (_: IOException) {
        output.write(byteArrayOf(5, 5, 0, 1, 0, 0, 0, 0, 0, 0))
        output.flush()
        return
    }
    val local = client.localAddress
    val clientUdp = try {
        DatagramSocket(0, local)
    } catch (_: IOException) {
        bestEffort { control.close() }
        output.write(byteArrayOf(5, 1, 0, 1, 0, 0, 0, 0, 0, 0))
        output.flush()
        return
    }
    val upstreamUdp = try {
        DatagramSocket().apply {
            connect(relay)
            soTimeout = 500
        }
    } catch (_: IOException) {
        bestEffort { clientUdp.close() }
        bestEffort { control.close() }
        output.write(byteArrayOf(5, 1, 0, 1, 0, 0, 0, 0, 0, 0))
        output.flush()
        return
    }
    val reply = ByteArrayOutputStream()
    reply.write(5)
    reply.write(0)
    reply.write(0)
    val bound = if (local is Inet6Address) {
        Target.V6(local.address, clientUdp.localPort)
    } else {
        Target.V4(local.address, clientUdp.localPort)
    }
    encodeTarget(bound, reply)
    output.write(reply.toByteArray())
    output.flush()

    val (flowId, counter) = meter.begin("udp")
    val stopped = AtomicBoolean(false)
    val peer = AtomicReference<InetSocketAddress?>(null)
    val allowed = client.inetAddress
    client.soTimeout = 0
    control.soTimeout = 0
    val controlWatch = Thread {
        bestEffort {
            while (control.getInputStream().read() >= 0) {
            }
        }
        stopped.set(true)
        bestEffort { clientUdp.close() }
        bestEffort { upstreamUdp.close() }
    }
    controlWatch.isDaemon = true
    controlWatch.start()
    val upstreamThread = Thread {
        val buffer = ByteArray(BUFFER_SIZE)
        while (!stopped.get()) {
            val packet = DatagramPacket(buffer, buffer.size)
            try {
                upstreamUdp.receive(packet)
            } catch (_: IOException) {
                if (stopped.get()) break
                continue
            }
            val to = peer.get() ?: continue
            meter.addDown(counter, packet.length.toLong())
            bestEffort {
                clientUdp.send(DatagramPacket(packet.data, packet.length, to))
            }
        }
    }
    upstreamThread.isDaemon = true
    upstreamThread.start()
    try {
        clientUdp.soTimeout = 500
        val buffer = ByteArray(BUFFER_SIZE)
        var lastSeen = System.currentTimeMillis()
        while (!stopped.get()) {
            val packet = DatagramPacket(buffer, buffer.size)
            try {
                clientUdp.receive(packet)
            } catch (_: IOException) {
                if (stopped.get()) break
                if (System.currentTimeMillis() - lastSeen > 300_000) break
                continue
            }
            if (!allowed.isAnyLocalAddress && packet.address != allowed) continue
            lastSeen = System.currentTimeMillis()
            peer.set(packet.socketAddress as? InetSocketAddress)
            meter.addUp(counter, packet.length.toLong())
            bestEffort {
                upstreamUdp.send(DatagramPacket(packet.data, packet.length))
            }
        }
    } finally {
        stopped.set(true)
        bestEffort { clientUdp.close() }
        bestEffort { upstreamUdp.close() }
        bestEffort { control.close() }
        upstreamThread.join(500)
        meter.end(flowId)
    }
}

private fun socksUdpAssociate(upstreamPort: Int): Pair<Socket, InetSocketAddress> {
    val socket = Socket()
    try {
        socket.tcpNoDelay = true
        socket.connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), upstreamPort), 4000)
        socket.soTimeout = 10_000
        val input = socket.getInputStream()
        val output = socket.getOutputStream()
        output.write(byteArrayOf(5, 1, 0))
        output.flush()
        val greeting = ByteArray(2)
        readFully(input, greeting)
        if (greeting[0].toInt() != 5 || greeting[1].toInt() != 0) {
            throw IOException("the engine refused the SOCKS greeting")
        }
        output.write(byteArrayOf(5, 3, 0, 1, 0, 0, 0, 0, 0, 0))
        output.flush()
        val head = ByteArray(4)
        readFully(input, head)
        if (head[1].toInt() != 0) {
            throw IOException("the engine answered SOCKS status ${head[1]}")
        }
        val address = when (head[3].toInt() and 0xff) {
            1 -> InetAddress.getByAddress(ByteArray(4).also { readFully(input, it) })
            4 -> InetAddress.getByAddress(ByteArray(16).also { readFully(input, it) })
            3 -> {
                val length = input.read()
                if (length < 0) throw IOException("unexpected end of stream")
                InetAddress.getByName(strictUtf8(ByteArray(length).also { readFully(input, it) }))
            }
            else -> throw IOException("the engine answered an unknown address type")
        }
        val port = readPort(input)
        val host = if (address.isAnyLocalAddress) socket.inetAddress else address
        return socket to InetSocketAddress(host, port)
    } catch (error: Exception) {
        bestEffort { socket.close() }
        throw error
    }
}

internal fun readTarget(input: InputStream, atyp: Int): Target = when (atyp) {
    1 -> {
        val address = ByteArray(4)
        readFully(input, address)
        Target.V4(address, readPort(input))
    }
    4 -> {
        val address = ByteArray(16)
        readFully(input, address)
        Target.V6(address, readPort(input))
    }
    3 -> {
        val length = input.read()
        if (length < 0) throw IOException("unexpected end of stream")
        val host = ByteArray(length)
        readFully(input, host)
        Target.Domain(strictUtf8(host), readPort(input))
    }
    else -> throw IOException("unknown address type")
}

private fun readPort(input: InputStream): Int {
    val first = input.read()
    val second = input.read()
    if (first < 0 || second < 0) throw IOException("unexpected end of stream")
    return ((first and 0xff) shl 8) or (second and 0xff)
}

private fun writePort(output: ByteArrayOutputStream, port: Int) {
    output.write((port shr 8) and 0xff)
    output.write(port and 0xff)
}

private fun encodeTarget(target: Target, output: ByteArrayOutputStream) {
    when (target) {
        is Target.V4 -> {
            output.write(1)
            output.write(target.address)
            writePort(output, target.port)
        }
        is Target.V6 -> {
            output.write(4)
            output.write(target.address)
            writePort(output, target.port)
        }
        is Target.Domain -> {
            output.write(3)
            val bytes = target.host.toByteArray(Charsets.UTF_8)
            val length = minOf(bytes.size, 255)
            output.write(length)
            output.write(bytes, 0, length)
            writePort(output, target.port)
        }
    }
}

private fun socksConnect(upstreamPort: Int, target: Target): Socket {
    val socket = Socket()
    try {
        socket.tcpNoDelay = true
        socket.connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), upstreamPort), 4000)
        socket.soTimeout = 10_000
        val input = socket.getInputStream()
        val output = socket.getOutputStream()
        output.write(byteArrayOf(5, 1, 0))
        output.flush()
        val reply = ByteArray(2)
        readFully(input, reply)
        if (reply[0].toInt() != 5 || reply[1].toInt() != 0) {
            throw IOException("the engine refused the SOCKS greeting")
        }
        val request = ByteArrayOutputStream()
        request.write(5)
        request.write(1)
        request.write(0)
        encodeTarget(target, request)
        output.write(request.toByteArray())
        output.flush()
        val head = ByteArray(4)
        readFully(input, head)
        if (head[1].toInt() != 0) {
            throw IOException("the engine answered SOCKS status ${head[1]}")
        }
        when (head[3].toInt() and 0xff) {
            1 -> skip(input, 6)
            4 -> skip(input, 18)
            3 -> {
                val length = input.read()
                if (length < 0) throw IOException("unexpected end of stream")
                skip(input, length + 2)
            }
            else -> throw IOException("the engine answered an unknown address type")
        }
        return socket
    } catch (error: Exception) {
        bestEffort { socket.close() }
        throw error
    }
}

private fun authorizedHttp(lines: List<String>, credential: ProxyCredential): Boolean {
    val value = lines.firstOrNull {
        it.substringBefore(':').trim().equals("Proxy-Authorization", true)
    }?.substringAfter(':', "")?.trim() ?: return false
    if (!value.startsWith("Basic ", true)) return false
    val decoded = runCatching {
        String(Base64.getDecoder().decode(value.substring(6).trim()), Charsets.UTF_8)
    }.getOrNull() ?: return false
    val colon = decoded.indexOf(':')
    if (colon < 0) return false
    return sameSecret(decoded.substring(0, colon), credential.user) &&
        sameSecret(decoded.substring(colon + 1), credential.pass)
}

private fun serveHttp(
    client: Socket,
    upstreamPort: Int,
    meter: Meter,
    credential: ProxyCredential?,
    onError: (String) -> Unit = {},
    firstByte: Int = -1,
) {
    val input = client.getInputStream()
    val output = client.getOutputStream()
    val head = ByteArrayOutputStream()
    if (firstByte >= 0) {
        head.write(firstByte)
    }
    val buffer = ByteArray(4096)
    var extra = ByteArray(0)
    var complete = false
    while (head.size() < 64 * 1024) {
        val read = input.read(buffer)
        if (read <= 0) return
        head.write(buffer, 0, read)
        val bytes = head.toByteArray()
        val end = indexOfHeaderEnd(bytes)
        if (end >= 0) {
            if (bytes.size > end) extra = bytes.copyOfRange(end, bytes.size)
            head.reset()
            head.write(bytes, 0, end)
            complete = true
            break
        }
    }
    if (!complete) return
    val text = head.toString(Charsets.UTF_8.name())
    val lines = text.split("\r\n")
    val request = lines.firstOrNull() ?: return
    val parts = request.split(Regex("\\s+"))
    val method = parts.getOrNull(0) ?: return
    val uri = parts.getOrNull(1) ?: return
    val required = credential?.takeIf { !client.inetAddress.isLoopbackAddress }
    if (required != null && !authorizedHttp(lines, required)) {
        output.write(
            ("HTTP/1.1 407 Proxy Authentication Required\r\n" +
                "Proxy-Authenticate: Basic realm=\"Ferrox\"\r\n" +
                "Content-Length: 0\r\nConnection: close\r\n\r\n").toByteArray(),
        )
        output.flush()
        return
    }

    if (method.equals("CONNECT", true)) {
        val target = parseAuthority(uri) ?: return
        val upstream = try {
            socksConnect(upstreamPort, target)
        } catch (error: IOException) {
            onError("http connect to ${target.label} failed: ${error.message}")
            bestEffort {
                output.write(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray(),
                )
                output.flush()
            }
            return
        }
        output.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
        output.flush()
        if (extra.isNotEmpty()) upstream.getOutputStream().write(extra)
        relay(client, upstream, target.label, meter)
        return
    }

    val hostHeader = lines.firstOrNull {
        it.substringBefore(':').trim().equals("Host", true)
    }?.substringAfter(':', "")?.trim()

    val target: Target
    val path: String
    if (uri.startsWith("http://", true)) {
        val rest = uri.substring(7)
        val cut = listOf(rest.indexOf('/'), rest.indexOf('?')).filter { it >= 0 }.minOrNull()
        val authority = if (cut != null) rest.substring(0, cut) else rest
        path = if (cut != null) {
            val tail = rest.substring(cut)
            if (tail.startsWith('?')) "/$tail" else tail
        } else {
            "/"
        }
        target = parseAuthority(authority, 80) ?: return
    } else {
        val authority = hostHeader ?: return
        target = parseAuthority(authority, 80) ?: return
        path = uri
    }

    val upstream = try {
        socksConnect(upstreamPort, target)
    } catch (error: IOException) {
        onError("http connect to ${target.label} failed: ${error.message}")
        bestEffort {
            output.write(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray(),
            )
            output.flush()
        }
        return
    }
    // Forward the original header bytes: the lossy text view above is for parsing only, and re-encoding it would corrupt obs-text values (bytes >= 0x80) into replacement characters.
    val headBytes = head.toByteArray()
    val rawLines = splitCrlf(headBytes)
    val rewritten = ByteArrayOutputStream()
    // The request line is rebuilt from the original bytes too: method and path keep any obs-text the lossy parse replaced.
    val reqParts = (rawLines.firstOrNull() ?: ByteArray(0)).splitBytes()
    val methodBytes = reqParts.getOrNull(0) ?: ByteArray(0)
    val uriBytes = reqParts.getOrNull(1) ?: ByteArray(0)
    rewritten.write(methodBytes)
    rewritten.write(32)
    rewritten.write(httpPathBytes(uriBytes))
    rewritten.write(" HTTP/1.1\r\n".toByteArray(Charsets.UTF_8))
    for (raw in rawLines.drop(1)) {
        if (raw.isEmpty()) break
        if (hasAsciiPrefixIgnoreCase(raw, "Proxy-Connection:")) continue
        if (hasAsciiPrefixIgnoreCase(raw, "Proxy-Authorization:")) continue
        if (hasAsciiPrefixIgnoreCase(raw, "Connection:")) continue
        if (hasAsciiPrefixIgnoreCase(raw, "Host:")) continue
        rewritten.write(raw)
        rewritten.write(byteArrayOf(13, 10))
    }
    rewritten.write("Host: ${target.label}\r\n".toByteArray(Charsets.UTF_8))
    rewritten.write("Connection: close\r\n\r\n".toByteArray(Charsets.UTF_8))
    val upstreamOutput = upstream.getOutputStream()
    upstreamOutput.write(rewritten.toByteArray())
    if (extra.isNotEmpty()) upstreamOutput.write(extra)
    upstreamOutput.flush()
    relay(client, upstream, target.label, meter)
}

// A domain arriving with malformed UTF-8 is refused, never lossy-decoded into a different name than the client asked for.
internal fun strictUtf8(bytes: ByteArray): String = try {
    Charsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
        .decode(ByteBuffer.wrap(bytes)).toString()
} catch (error: CharacterCodingException) {
    throw IOException("domain is not valid UTF-8", error)
}

internal fun splitCrlf(bytes: ByteArray): List<ByteArray> {
    val lines = mutableListOf<ByteArray>()
    var start = 0
    var at = 0
    while (at + 1 < bytes.size) {
        if (bytes[at] == 13.toByte() && bytes[at + 1] == 10.toByte()) {
            lines += bytes.copyOfRange(start, at)
            at += 2
            start = at
        } else {
            at++
        }
    }
    lines += bytes.copyOfRange(start, bytes.size)
    return lines
}

internal fun ByteArray.splitBytes(): List<ByteArray> {
    val parts = mutableListOf<ByteArray>()
    var start = -1
    for (at in indices) {
        if (this[at] == 32.toByte() || this[at] == 9.toByte()) {
            if (start >= 0) {
                parts += copyOfRange(start, at)
                start = -1
            }
        } else if (start < 0) {
            start = at
        }
    }
    if (start >= 0) parts += copyOfRange(start, size)
    return parts
}

// The origin-form path of a request target, taken from the raw bytes so obs-text in the path survives forwarding.
internal fun httpPathBytes(uri: ByteArray): ByteArray {
    if (uri.size >= 7 && hasAsciiPrefixIgnoreCase(uri, "http://")) {
        var at = 7
        while (at < uri.size && uri[at] != 47.toByte() && uri[at] != 63.toByte()) at++
        if (at >= uri.size) return byteArrayOf(47)
        return if (uri[at] == 63.toByte()) {
            byteArrayOf(47) + uri.copyOfRange(at, uri.size)
        } else {
            uri.copyOfRange(at, uri.size)
        }
    }
    return uri
}

internal fun hasAsciiPrefixIgnoreCase(bytes: ByteArray, prefix: String): Boolean {
    if (bytes.size < prefix.length) return false
    val head = String(bytes, 0, prefix.length, Charsets.US_ASCII)
    return head.equals(prefix, ignoreCase = true)
}

private fun indexOfHeaderEnd(bytes: ByteArray): Int {
    for (index in 0..bytes.size - 4) {
        if (bytes[index] == '\r'.code.toByte() &&
            bytes[index + 1] == '\n'.code.toByte() &&
            bytes[index + 2] == '\r'.code.toByte() &&
            bytes[index + 3] == '\n'.code.toByte()
        ) {
            return index + 4
        }
    }
    return -1
}

internal fun parseAuthority(text: String, defaultPort: Int? = null): Target? {
    val trimmed = text.trim().substringAfterLast('@')
    if (trimmed.isEmpty()) return null
    val host: String
    val port: Int
    if (trimmed.startsWith("[")) {
        val close = trimmed.indexOf(']')
        if (close < 0) return null
        host = trimmed.substring(1, close)
        port = if (close + 1 < trimmed.length && trimmed[close + 1] == ':') {
            trimmed.substring(close + 2).toIntOrNull() ?: return null
        } else {
            defaultPort ?: return null
        }
    } else {
        val colon = trimmed.lastIndexOf(':')
        if (colon >= 0) {
            host = trimmed.substring(0, colon)
            port = trimmed.substring(colon + 1).toIntOrNull() ?: return null
        } else {
            host = trimmed
            port = defaultPort ?: return null
        }
    }
    if (host.isEmpty() || port !in 1..65535) return null
    if (host.any { it <= ' ' || it.isWhitespace() || it == '/' || it == '?' || it == '#' }) return null
    // A domain longer than a SOCKS length byte cannot be encoded: refuse it here instead of truncating to a different host downstream.
    if (!host.contains(':') && host.toByteArray(Charsets.UTF_8).size > 255) return null
    if (host.contains(':')) {
        val address = runCatching { InetAddress.getByName(host) as Inet6Address }.getOrNull()
            ?: return null
        return Target.V6(address.address, port)
    }
    if (host.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))) {
        val address = runCatching { InetAddress.getByName(host) as Inet4Address }.getOrNull()
        if (address != null) return Target.V4(address.address, port)
    }
    return Target.Domain(host, port)
}

private fun relay(client: Socket, upstream: Socket, label: String, meter: Meter) {
    client.soTimeout = 0
    upstream.soTimeout = 0
    val (id, counter) = meter.begin(label)
    val clientInput = client.getInputStream()
    val clientOutput = client.getOutputStream()
    val upstreamInput = upstream.getInputStream()
    val upstreamOutput = upstream.getOutputStream()

    val up = Thread {
        pump(clientInput, upstreamOutput) { meter.addUp(counter, it) }
        bestEffort { upstream.shutdownOutput() }
    }
    up.name = "ferrox-front-up"
    up.isDaemon = true
    up.start()

    try {
        pump(upstreamInput, clientOutput) { meter.addDown(counter, it) }
        bestEffort { client.shutdownOutput() }
        bestEffort { up.join(2000) }
    } finally {
        meter.end(id)
        bestEffort { upstream.close() }
    }
}

private fun pump(from: InputStream, to: OutputStream, count: (Long) -> Unit) {
    val buffer = ByteArray(BUFFER_SIZE)
    while (true) {
        val read = try {
            from.read(buffer)
        } catch (_: IOException) {
            break
        }
        if (read <= 0) break
        try {
            to.write(buffer, 0, read)
            to.flush()
        } catch (_: IOException) {
            break
        }
        count(read.toLong())
    }
}

private fun readFully(input: InputStream, bytes: ByteArray) {
    var offset = 0
    while (offset < bytes.size) {
        val read = input.read(bytes, offset, bytes.size - offset)
        if (read < 0) throw IOException("unexpected end of stream")
        offset += read
    }
}

private fun skip(input: InputStream, count: Int) {
    val buffer = ByteArray(minOf(count, 256))
    var remaining = count
    while (remaining > 0) {
        val read = input.read(buffer, 0, minOf(remaining, buffer.size))
        if (read < 0) throw IOException("unexpected end of stream")
        remaining -= read
    }
}
