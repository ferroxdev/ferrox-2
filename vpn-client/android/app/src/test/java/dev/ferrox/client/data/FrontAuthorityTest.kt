package dev.ferrox.client.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class FrontAuthorityTest {
    @Test
    fun userinfoIsStrippedFromAnIpv4Authority() {
        val target = requireNotNull(parseAuthority("user:pass@127.0.0.1:8080"))
        assertEquals("127.0.0.1:8080", target.label)
        assertEquals(8080, target.port)
    }

    @Test
    fun userinfoIsStrippedFromADomainAuthority() {
        val target = requireNotNull(parseAuthority("user@host.example:8443"))
        assertEquals("host.example:8443", target.label)
    }

    @Test
    fun userinfoIsStrippedFromAnIpv6Authority() {
        val target = requireNotNull(parseAuthority("user@[2001:db8::1]:8443"))
        assertEquals("[2001:db8::1]:8443", target.label)
    }

    @Test
    fun plainAuthoritiesAreUnchanged() {
        assertEquals("[::1]:8080", requireNotNull(parseAuthority("[::1]:8080")).label)
        assertEquals("host.example:80", requireNotNull(parseAuthority("host.example", 80)).label)
        assertNull(parseAuthority(""))
        assertNull(parseAuthority("user:pass@127.0.0.1:notaport"))
    }
}
