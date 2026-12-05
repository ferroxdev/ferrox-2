package dev.ferrox.client.data

import dev.ferrox.client.model.LaneKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class FoxyTest {
    @Test
    fun parsesAFoxyLink() {
        val foxy = requireNotNull(
            Foxy.parseAccount("foxy://a%40b.test:p%3Ass@edge.test?country=NL&city=AMS&carrier=h3"),
        )
        assertEquals("a@b.test", foxy.account.email)
        assertEquals("p:ss", foxy.account.password)
        val lane = requireNotNull(foxy.lane)
        assertEquals(LaneKind.FOXY, lane.kind)
        assertEquals("NL", lane.region)
        assertEquals("AMS", lane.city)
        assertEquals("h3", lane.carrier)
    }

    @Test
    fun keepsPlusInAFoxyPassword() {
        val foxy = requireNotNull(Foxy.parseAccount("foxy://a%40b.test:p+ass@edge.test"))
        assertEquals("a@b.test", foxy.account.email)
        assertEquals("p+ass", foxy.account.password)
    }

    @Test
    fun parsesCredentialsAndLeavesProfilesAlone() {
        val foxy = requireNotNull(
            Foxy.parseAccount("FOXY_EMAIL='a@b.test'\nFOXY_PASS='it'\\''s'"),
        )
        assertEquals("a@b.test", foxy.account.email)
        assertEquals("it's", foxy.account.password)
        assertNull(Foxy.parseAccount("vless://11111111-1111-1111-1111-111111111111@example.com:443"))
    }

    @Test
    fun parsesABrowserGrant() {
        val foxy = requireNotNull(
            Foxy.parseAccount("""{"email":"a@b.test","access_token":"token"}"""),
        )
        assertEquals("a@b.test", foxy.account.email)
        assertEquals("""{"email":"a@b.test","access_token":"token"}""", foxy.token)
    }
}
