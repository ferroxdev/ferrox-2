package dev.ferrox.client.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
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

    @Test
    fun overlongAndControlCharDomainsAreRefusedNotTruncated() {
        assertNull(parseAuthority("${"a".repeat(256)}:443"))
        assertNull(parseAuthority("ho\u0001st.example:443"))
        assertNotNull(parseAuthority("${"a".repeat(255)}:443"))
    }

    @Test
    fun ipv6ZeroRunsCompressCanonically() {
        assertEquals("[::]:80", requireNotNull(parseAuthority("[::]", 80)).label)
        assertEquals("[2001:db8::]:80", requireNotNull(parseAuthority("[2001:db8::]", 80)).label)
        assertEquals(
            "[2001:0:0:1::1]:80",
            requireNotNull(parseAuthority("[2001:0:0:1:0:0:0:1]", 80)).label,
        )
        assertEquals(
            "[2001:db8:0:1:1:1:1:1]:80",
            requireNotNull(parseAuthority("[2001:db8:0:1:1:1:1:1]", 80)).label,
        )
    }
}
