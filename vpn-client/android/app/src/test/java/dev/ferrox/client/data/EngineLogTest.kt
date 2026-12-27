package dev.ferrox.client.data

import java.io.StringReader
import java.util.concurrent.atomic.AtomicBoolean
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class EngineLogTest {
    @Test
    fun the_spawn_thread_stays_alive_between_spawns() {
        val spawnThread = SpawnThread()
        val first = spawnThread.call { Thread.currentThread() }
        val second = spawnThread.call { Thread.currentThread() }
        assertTrue("the spawning parent thread must outlive the call", first.isAlive)
        assertSame("successive spawns must keep the same parent thread", first, second)
        assertEquals("ferrox-engine-spawn", first.name)
        assertTrue(first.isDaemon)
    }

    @Test
    fun a_warning_before_the_up_line_does_not_fail_the_tun() {
        val ready = AtomicBoolean(false)
        val failed = AtomicBoolean(false)
        noteTunLine("tun inbound: hybrid stack unavailable, using system stack", ready, failed)
        assertFalse("a pre-up warning does not latch failure", failed.get())
        noteTunLine("tun inbound: interface utun0 up (stack system)", ready, failed)
        assertTrue(ready.get())
        assertFalse("the up line leaves no failure latch", failed.get())
    }

    @Test
    fun a_terminal_line_fails_the_tun() {
        for (line in listOf(
            "tun inbound: failed: could not open",
            "tun inbound: could not open the device: permission denied",
            "tun inbound: could not install the routes: x",
        )) {
            val ready = AtomicBoolean(false)
            val failed = AtomicBoolean(false)
            noteTunLine(line, ready, failed)
            assertTrue("$line must fail the start", failed.get())
        }
    }

    @Test
    fun a_terminal_line_latches_failure_but_the_direct_lane_warning_does_not() {
        val ready = AtomicBoolean(false)
        val failed = AtomicBoolean(false)
        noteTunLine(
            "tun inbound: `auto_route` captured the default route and this outbound dials destinations directly",
            ready,
            failed,
        )
        assertFalse(failed.get())
        noteTunLine("tun inbound: could not open the device: permission denied", ready, failed)
        assertTrue(failed.get())
    }

    @Test
    fun a_terminal_line_before_the_up_line_is_not_cleared_by_it() {
        val ready = AtomicBoolean(false)
        val failed = AtomicBoolean(false)
        noteTunLine("tun inbound: failed: cannot start the tun queue thread: resource exhausted", ready, failed)
        assertTrue(failed.get())
        noteTunLine("tun inbound: interface utun0 up (stack system)", ready, failed)
        assertTrue(ready.get())
        assertTrue("the up line must not clear a terminal latch", failed.get())
    }

    @Test
    fun ephemeral_retry_regenerates_ports_once_and_a_second_failure_propagates() {
        val picks = mutableListOf(1111 to 2222, 3333 to 4444)
        var attempts = 0
        val result = retryEphemeralOnce({ picks.removeAt(0) }) { ports ->
            attempts++
            if (attempts == 1) throw EngineException("bind raced", retryEphemeral = true)
            ports
        }
        assertEquals(3333 to 4444, result)
        assertEquals(2, attempts)

        var nonRaceAttempts = 0
        val nonRace = runCatching {
            retryEphemeralOnce({ 1111 to 2222 }) { _ ->
                nonRaceAttempts++
                throw EngineException("config refused")
            }
        }.exceptionOrNull()
        assertEquals(1, nonRaceAttempts)
        assertEquals("config refused", nonRace?.message)

        var secondAttempts = 0
        val second = runCatching {
            retryEphemeralOnce({ 1111 to 2222 }) { _ ->
                secondAttempts++
                throw EngineException("bind raced again", retryEphemeral = true)
            }
        }.exceptionOrNull()
        assertEquals(2, secondAttempts)
        assertEquals("bind raced again", second?.message)
        assertTrue(bindRaceLine("cannot listen on 127.0.0.1:1080: Address already in use (os error 98)"))
        assertTrue(bindRaceLine("bad config default: cannot listen for metrics on `127.0.0.1:9999`: Address already in use"))
        assertFalse(bindRaceLine("tun inbound: failed: address already in use in route"))
        assertFalse(bindRaceLine("cannot listen on 127.0.0.1:1080: Permission denied"))
    }

    @Test
    fun a_handler_end_after_the_up_line_still_fails() {
        val ready = AtomicBoolean(false)
        val failed = AtomicBoolean(false)
        noteTunLine("tun inbound: interface utun0 up (stack system)", ready, failed)
        noteTunLine("tun handler ended", ready, failed)
        assertTrue(failed.get())
    }

    @Test
    fun a_newline_free_stream_is_capped_without_retaining_it() {
        val lines = mutableListOf<String>()
        val huge = "x".repeat(1_000_000)
        forEachBoundedLine(StringReader("$huge\nshort\n")) { lines.add(it) }
        assertEquals(2, lines.size)
        assertTrue(
            "the long line is truncated at the cap, not retained whole: ${lines[0].length}",
            lines[0].length <= 8192 + 16,
        )
        assertTrue(lines[0].endsWith("[truncated]"))
        assertEquals("short", lines[1])
    }

    @Test
    fun a_source_dying_mid_copy_leaves_the_existing_target_byte_identical() {
        val dir = kotlin.io.path.createTempDirectory("copy-atomically").toFile()
        try {
            val target = java.io.File(dir, "geo.dat")
            target.writeText("good")
            val dying = object : java.io.InputStream() {
                private var sent = false
                override fun read(): Int {
                    if (!sent) {
                        sent = true
                        return 'p'.code
                    }
                    throw java.io.IOException("source died")
                }
            }
            assertFalse(copyAtomically({ dying }, target))
            assertEquals("good", target.readText())
            assertTrue(
                "no temp sibling remains",
                dir.listFiles()!!.none { it.name.contains(".tmp-") },
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun a_length_mismatch_is_rejected_without_touching_the_target() {
        val dir = kotlin.io.path.createTempDirectory("copy-atomically-len").toFile()
        try {
            val target = java.io.File(dir, "geo.dat")
            target.writeText("old")
            assertFalse(
                copyAtomically({ "short".byteInputStream() }, target, expectedLength = 10L),
            )
            assertEquals("old", target.readText())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun a_torn_prefix_target_is_replaced_by_the_complete_source() {
        val dir = kotlin.io.path.createTempDirectory("copy-atomically-torn").toFile()
        try {
            val target = java.io.File(dir, "geo.dat")
            target.writeText("trunc")
            assertTrue(copyAtomically({ "complete-data".byteInputStream() }, target))
            assertEquals("complete-data", target.readText())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun the_executable_bit_is_set_before_publishing() {
        val dir = kotlin.io.path.createTempDirectory("copy-atomically-exec").toFile()
        try {
            val target = java.io.File(dir, "ferrox-app")
            assertTrue(
                copyAtomically(
                    { "elf".byteInputStream() },
                    target,
                    expectedLength = 3L,
                    executable = true,
                ),
            )
            assertTrue(target.canExecute())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun close_and_join_returns_promptly_when_a_grandchild_holds_the_pipe() {
        val process = ProcessBuilder("sh", "-c", "(sleep 2; echo late) & echo done")
            .redirectErrorStream(true)
            .start()
        val reader = Thread {
            try {
                while (process.inputStream.read() >= 0) {
                }
            } catch (_: java.io.IOException) {
            }
        }
        reader.isDaemon = true
        reader.start()
        process.destroyForcibly()
        val started = System.nanoTime()
        closeAndJoinReaders(process, listOf(reader), 300L)
        val elapsedMs = (System.nanoTime() - started) / 1_000_000
        assertTrue("close+join bounded, took ${elapsedMs}ms", elapsedMs < 1_500)
    }

    @Test
    fun a_final_line_without_a_newline_is_still_delivered() {
        val lines = mutableListOf<String>()
        forEachBoundedLine(StringReader("one\ntwo")) { lines.add(it) }
        assertEquals(listOf("one", "two"), lines)
    }

    @Test
    fun traffic_counts_custom_inbound_tags_in_proxy_mode() {
        val response = "HTTP/1.0 200 OK\r\n\r\n" +
            """{"stats":{"inbound":{"imported-in":{"uplink":120,"downlink":480}},"outbound":{}}}"""
        assertEquals(EngineTraffic(120, 480), parseEngineTraffic(response))
    }

    @Test
    fun traffic_skips_the_chained_hidden_hop_in_proxy_mode() {
        val response = "HTTP/1.0 200 OK\r\n\r\n" +
            """{"stats":{"inbound":{"ferrox-client-in":{"uplink":100,"downlink":200},"ferrox-warp-hop":{"uplink":110,"downlink":210},"imported-in":{"uplink":5,"downlink":6}},"outbound":{"warp":{"uplink":999,"downlink":999}}}}"""
        assertEquals(EngineTraffic(105, 206), parseEngineTraffic(response, tun = false))
    }

    @Test
    fun traffic_counts_every_tun_outbound_lane() {
        val response = "HTTP/1.0 200 OK\r\n\r\n" +
            """{"stats":{"inbound":{"ferrox-warp-hop":{"uplink":900,"downlink":900}},"outbound":{"custom-proxy":{"uplink":100,"downlink":200},"direct":{"uplink":10,"downlink":20},"udp-direct":{"uplink":1,"downlink":2},"udp-psiphon":{"uplink":3,"downlink":4},"warp":{"uplink":50,"downlink":60}}}}"""
        assertEquals(
            EngineTraffic(114, 226),
            parseEngineTraffic(response, tun = true, excludedOutbound = setOf("warp")),
        )
    }

    @Test
    fun traffic_returns_null_for_a_body_without_stats() {
        assertEquals(null, parseEngineTraffic("HTTP/1.0 200 OK\r\n\r\n{}"))
        assertEquals(null, parseEngineTraffic("not json"))
    }

    @Test
    fun a_fixed_engine_port_still_retries_an_ephemeral_port_race() {
        val picks = mutableListOf<Pair<Int, Int>>()
        var attempts = 0
        val result = runCatching {
            retryEphemeralOnce({
                val pick = 1080 to (41000 + picks.size)
                picks += pick
                pick
            }) { ports ->
                attempts++
                if (attempts == 1) throw EngineException("metrics bind raced", retryEphemeral = true)
                ports
            }
        }
        assertTrue(
            "a fixed engine port must not disable ephemeral retry: ${result.exceptionOrNull()}",
            result.isSuccess,
        )
        assertEquals(2, attempts)
        assertEquals(listOf(1080 to 41000, 1080 to 41001), picks)
        assertEquals(1080 to 41001, result.getOrNull())
    }
}
