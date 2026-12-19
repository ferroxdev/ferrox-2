package dev.ferrox.client.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

class FrontWireTest {
    @Test
    fun malformedUtf8DomainIsRefusedNotLossyDecoded() {
        val invalid = ByteArrayInputStream(byteArrayOf(2, 0xC3.toByte(), 0x28, 0, 80))
        assertThrows(IOException::class.java) { readTarget(invalid, 3) }
        val host = "exämple.test".toByteArray(Charsets.UTF_8)
        val valid = ByteArrayInputStream(byteArrayOf(host.size.toByte()) + host + byteArrayOf(1, 0xBB.toByte()))
        val target = readTarget(valid, 3) as Target.Domain
        assertEquals("exämple.test", target.host)
        assertEquals(443, target.port)
    }

    @Test
    fun forwardedHeaderBytesSurviveObsText() {
        val captured = LinkedBlockingQueue<ByteArray>()
        val engine = ServerSocket(0)
        val enginePort = engine.localPort
        val engineThread = Thread {
            runCatching {
                engine.use { server ->
                    val conn = server.accept()
                    conn.soTimeout = 5_000
                    val input = conn.getInputStream()
                    val output = conn.getOutputStream()
                    val greeting = input.readNBytes(2)
                    val methods = input.readNBytes(greeting[1].toInt() and 0xff)
                    check(methods.size == greeting[1].toInt())
                    output.write(byteArrayOf(5, 0))
                    val head = input.readNBytes(4)
                    readTarget(input, head[3].toInt() and 0xff)
                    output.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0))
                    output.flush()
                    val forwarded = mutableListOf<Byte>()
                    val chunk = ByteArray(512)
                    while (!containsHeaderEnd(forwarded)) {
                        val read = input.read(chunk)
                        if (read <= 0) break
                        for (index in 0 until read) forwarded += chunk[index]
                        if (forwarded.size > 64 * 1024) break
                    }
                    captured.offer(forwarded.toByteArray())
                    output.write("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".toByteArray())
                    output.flush()
                    conn.close()
                }
            }
        }
        engineThread.isDaemon = true
        engineThread.start()
        val front = Front.start(
            socksPort = 0,
            httpPort = 0,
            allowLan = false,
            upstreamPort = enginePort,
            socksEnabled = false,
            httpEnabled = true,
        )
        try {
            Socket().use { client ->
                client.connect(InetSocketAddress("127.0.0.1", front.httpPort), 5_000)
                client.soTimeout = 5_000
                val request = byteArrayOf(
                    *("GET http://example.test:8443/caf".toByteArray()),
                    0xE9.toByte(),
                    *(" HTTP/1.1\r\nX-Test: caf".toByteArray()),
                    0xE9.toByte(),
                    *("\r\n\r\n".toByteArray()),
                )
                client.getOutputStream().write(request)
                client.getOutputStream().flush()
                val response = mutableListOf<Byte>()
                val buffer = ByteArray(512)
                while (true) {
                    val read = client.getInputStream().read(buffer)
                    if (read <= 0) break
                    for (index in 0 until read) response += buffer[index]
                }
                assertTrue(String(response.toByteArray(), Charsets.US_ASCII).contains("200"))
            }
            val forwarded = captured.poll(5, TimeUnit.SECONDS)
                ?: error("engine never captured the forwarded request")
            var sawObsText = false
            var sawReplacement = false
            for (index in 0 until forwarded.size - 2) {
                if (forwarded[index] == 0x63.toByte() &&
                    forwarded[index + 1] == 0x61.toByte() &&
                    forwarded[index + 2] == 0x66.toByte()
                ) {
                    sawObsText = index + 3 < forwarded.size && forwarded[index + 3] == 0xE9.toByte()
                }
                if (forwarded[index] == 0xEF.toByte() &&
                    forwarded[index + 1] == 0xBF.toByte() &&
                    forwarded[index + 2] == 0xBD.toByte()
                ) {
                    sawReplacement = true
                }
            }
            assertTrue("obs-text byte forwarded intact", sawObsText)
            var sawPathObsText = false
            for (index in 0 until forwarded.size - 4) {
                if (forwarded[index] == 47.toByte() &&
                    forwarded[index + 1] == 0x63.toByte() &&
                    forwarded[index + 2] == 0x61.toByte() &&
                    forwarded[index + 3] == 0x66.toByte() &&
                    forwarded[index + 4] == 0xE9.toByte()
                ) {
                    sawPathObsText = true
                }
            }
            assertTrue("obs-text path byte forwarded intact", sawPathObsText)
            assertTrue("no replacement character forwarded", !sawReplacement)
        } finally {
            front.stop()
        }
    }

    private fun containsHeaderEnd(bytes: List<Byte>): Boolean {
        for (index in 0..bytes.size - 4) {
            if (bytes[index] == 13.toByte() && bytes[index + 1] == 10.toByte() &&
                bytes[index + 2] == 13.toByte() && bytes[index + 3] == 10.toByte()
            ) {
                return true
            }
        }
        return false
    }
}
