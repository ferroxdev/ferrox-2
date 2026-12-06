package dev.ferrox.client.data

import dev.ferrox.client.model.Profile
import dev.ferrox.client.model.Settings
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

private const val TCP_TIMEOUT_MS = 4000
private const val HTTP_TIMEOUT_MS = 6000

fun tcpPing(host: String, port: Int, timeoutMs: Int = TCP_TIMEOUT_MS): Int? {
    if (host.isEmpty() || port == 0) return null
    val addresses = runCatching { InetAddress.getAllByName(host) }.getOrNull() ?: return null
    for (address in addresses) {
        val started = System.nanoTime()
        val connected = runCatching {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(address, port), timeoutMs)
            }
        }.isSuccess
        if (connected) return elapsedMillis(started)
    }
    return null
}

fun httpDelay(proxyPort: Int, url: String, timeoutMs: Int = HTTP_TIMEOUT_MS): Int? {
    val parsed = parseHttp(url) ?: return null
    val started = System.nanoTime()
    return runCatching {
        Socket().use { socket ->
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), proxyPort), timeoutMs)
            socket.soTimeout = timeoutMs
            val input = socket.getInputStream()
            val output = socket.getOutputStream()

            output.write(byteArrayOf(5, 1, 0))
            output.flush()
            val reply = ByteArray(2)
            readFully(input, reply)
            if (reply[0].toInt() != 5 || reply[1].toInt() != 0) throw IOException("greeting")

            val request = ByteArrayOutputStream()
            request.write(5)
            request.write(1)
            request.write(0)
            writeTarget(request, parsed.host, parsed.port)
            output.write(request.toByteArray())
            output.flush()

            val head = ByteArray(4)
            readFully(input, head)
            if (head[1].toInt() != 0) throw IOException("status")
            when (head[3].toInt() and 0xff) {
                1 -> skip(input, 6)
                4 -> skip(input, 18)
                3 -> {
                    val length = input.read()
                    if (length < 0) throw IOException("eof")
                    skip(input, length + 2)
                }
                else -> throw IOException("atyp")
            }

            val secure = if (parsed.tls) {
                val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                    .createSocket(socket, parsed.host, parsed.port, true) as SSLSocket
                ssl.soTimeout = timeoutMs
                ssl.sslParameters = ssl.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                ssl.startHandshake()
                ssl
            } else {
                socket
            }
            val secureInput = secure.getInputStream()
            val secureOutput = secure.getOutputStream()
            val host = if (parsed.host.contains(':')) "[${parsed.host}]" else parsed.host
            val get = "GET ${parsed.path} HTTP/1.1\r\n" +
                "Host: $host\r\n" +
                "User-Agent: ferrox-android\r\n" +
                "Connection: close\r\n\r\n"
            secureOutput.write(get.toByteArray(Charsets.UTF_8))
            secureOutput.flush()
            val status = readStatusLine(secureInput)
            if (!status.startsWith("HTTP/")) throw IOException("not HTTP")
            val code = status.split(' ', limit = 3).getOrNull(1)?.toIntOrNull()
                ?: throw IOException("no status")
            if (code >= 400) throw IOException("HTTP $code")
            elapsedMillis(started)
        }
    }.getOrNull()
}

fun measure(profile: Profile, settings: Settings, frontPort: Int?): Int? {
    val delay = frontPort?.let { httpDelay(it, settings.latencyUrl) }
    return delay ?: tcpPing(profile.address, profile.port)
}

private data class HttpTarget(val host: String, val port: Int, val path: String, val tls: Boolean)

private fun parseHttp(url: String): HttpTarget? {
    val rest = when {
        url.startsWith("http://", true) -> url.substring(7)
        url.startsWith("https://", true) -> url.substring(8)
        else -> return null
    }
    val cut = listOf(rest.indexOf('/'), rest.indexOf('?')).filter { it >= 0 }.minOrNull()
    val authority = if (cut != null) rest.substring(0, cut) else rest
    val path = if (cut != null) {
        val tail = rest.substring(cut)
        if (tail.startsWith('?')) "/$tail" else tail
    } else {
        "/"
    }
    val defaultPort = if (url.startsWith("https://", true)) 443 else 80
    val host: String
    val port: Int
    if (authority.startsWith("[")) {
        val close = authority.indexOf(']')
        if (close < 0) return null
        host = authority.substring(1, close)
        port = if (close + 1 < authority.length && authority[close + 1] == ':') {
            authority.substring(close + 2).toIntOrNull() ?: return null
        } else {
            defaultPort
        }
    } else {
        val colon = authority.lastIndexOf(':')
        if (colon >= 0) {
            host = authority.substring(0, colon)
            port = authority.substring(colon + 1).toIntOrNull() ?: return null
        } else {
            host = authority
            port = defaultPort
        }
    }
    if (host.isEmpty() || port !in 1..65535) return null
    if (host.any { it.isWhitespace() || it < ' ' || it == '/' || it == '?' || it == '#' }) return null
    if (path.any { it.isWhitespace() || it < ' ' || it == '\u007f' }) return null
    if (host.contains(':') && authority.startsWith("[") == false) return null
    return HttpTarget(host, port, path, url.startsWith("https://", true))
}

private fun writeTarget(output: ByteArrayOutputStream, host: String, port: Int) {
    val v4 = if (host.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))) {
        runCatching { InetAddress.getByName(host) as Inet4Address }.getOrNull()
    } else {
        null
    }
    if (v4 != null) {
        output.write(1)
        output.write(v4.address)
    } else {
        val v6 = if (host.contains(':')) {
            runCatching { InetAddress.getByName(host) as Inet6Address }.getOrNull()
        } else {
            null
        }
        if (v6 != null) {
            output.write(4)
            output.write(v6.address)
        } else {
            val bytes = host.toByteArray(Charsets.UTF_8)
            val length = minOf(bytes.size, 255)
            output.write(3)
            output.write(length)
            output.write(bytes, 0, length)
        }
    }
    output.write((port shr 8) and 0xff)
    output.write(port and 0xff)
}

private fun elapsedMillis(started: Long): Int {
    val millis = (System.nanoTime() - started) / 1_000_000
    return millis.coerceIn(0, Int.MAX_VALUE.toLong()).toInt()
}

private fun readStatusLine(input: InputStream): String {
    val line = ByteArrayOutputStream()
    while (line.size() < 1024) {
        val value = input.read()
        if (value < 0) throw IOException("unexpected end of stream")
        if (value == '\n'.code) return line.toString(Charsets.ISO_8859_1.name()).trimEnd('\r')
        line.write(value)
    }
    throw IOException("response line is too long")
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
