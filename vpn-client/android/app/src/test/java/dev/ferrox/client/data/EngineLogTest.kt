package dev.ferrox.client.data

import java.io.StringReader
import java.util.concurrent.atomic.AtomicBoolean
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EngineLogTest {
    @Test
    fun a_warning_before_the_up_line_does_not_fail_the_tun() {
        val ready = AtomicBoolean(false)
        val failed = AtomicBoolean(false)
        noteTunLine("tun inbound: hybrid stack unavailable, using system stack", ready, failed)
        assertTrue(failed.get())
        noteTunLine("tun inbound: interface utun0 up (stack system)", ready, failed)
        assertTrue(ready.get())
        assertFalse("the up-line supersedes the earlier warning", failed.get())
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
    fun a_final_line_without_a_newline_is_still_delivered() {
        val lines = mutableListOf<String>()
        forEachBoundedLine(StringReader("one\ntwo")) { lines.add(it) }
        assertEquals(listOf("one", "two"), lines)
    }
}
