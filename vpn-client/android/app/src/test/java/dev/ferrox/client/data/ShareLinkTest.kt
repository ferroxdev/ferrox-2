package dev.ferrox.client.data

import dev.ferrox.client.model.Protocol
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ShareLinkTest {
    private fun fields(protocol: Protocol, userinfo: String): ShareFields = ShareFields(
        protocol = protocol,
        name = "manual",
        host = "host.test",
        port = defaultSharePort(protocol),
        userinfo = userinfo,
    )

    @Test
    fun everyProtocolComposesALinkTheImporterUnderstands() {
        val cases = listOf(
            Protocol.VLESS to "11111111-2222-3333-4444-555555555555",
            Protocol.TROJAN to "the-password",
            Protocol.SHADOWSOCKS to "aes-256-gcm:the-password",
            Protocol.SHADOWSOCKS2022 to "2022-blake3-aes-128-gcm:the-key",
            Protocol.HYSTERIA to "the-auth",
            Protocol.HYSTERIA2 to "the-auth",
            Protocol.TUIC to "uuid:the-password",
            Protocol.JUICITY to "uuid:the-password",
            Protocol.ANYTLS to "user:the-password",
            Protocol.SHADOWTLS to "the-password",
            Protocol.SNELL to "the-psk",
            Protocol.NAIVE to "user:the-password",
            Protocol.SOCKS to "user:the-password",
            Protocol.HTTP to "user:the-password",
        )
        for ((protocol, userinfo) in cases) {
            val link = composeShare(fields(protocol, userinfo))
            assertNotNull("$protocol composes", link)
            val back = decomposeShare(link!!)
            assertNotNull("$protocol decomposes", back)
            assertEquals(protocol, back!!.protocol)
            assertEquals("host.test", back.host)
            assertEquals(userinfo, back.userinfo)
            val profile = parseLink(link)
            assertNotNull("$protocol imports", profile)
            assertEquals(protocol, profile!!.protocol)
            assertEquals("host.test", profile.address)
            assertEquals(defaultSharePort(protocol), back.port)
        }
    }

    @Test
    fun vmessRoundTripsThroughBase64Json() {
        val fields = fields(Protocol.VMESS, "11111111-2222-3333-4444-555555555555")
            .copy(
                port = 443,
                params = mapOf("type" to "ws", "path" to "/ws", "sni" to "front.test"),
            )
        val link = composeShare(fields)
        assertNotNull(link)
        assertTrue(link!!.startsWith("vmess://"))
        val back = decomposeShare(link)
        assertNotNull(back)
        assertEquals(Protocol.VMESS, back!!.protocol)
        assertEquals("ws", back.params["type"])
        assertEquals("/ws", back.params["path"])
        assertEquals("front.test", back.params["sni"])
        val profile = parseLink(link)
        assertNotNull(profile)
        assertEquals(Protocol.VMESS, profile!!.protocol)
    }

    @Test
    fun httpMethodAndHeadersRoundTripThroughVmessJson() {
        val fields = fields(Protocol.VMESS, "11111111-2222-3333-4444-555555555555").copy(
            params = mapOf(
                "type" to "http",
                "method" to "POST",
                "headers" to """{"X-Test":"yes","X-List":["one","two"]}""",
            ),
        )
        val link = composeShare(fields)
        assertNotNull(link)
        val back = decomposeShare(link!!)
        assertNotNull(back)
        assertEquals("POST", back!!.params["method"])
        val headers = Json.parseToJsonElement(back.params["headers"]!!).jsonObject
        assertEquals("yes", headers["X-Test"]!!.jsonPrimitive.content)
        assertEquals(
            listOf("one", "two"),
            headers["X-List"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
        val profile = parseLink(link)
        assertNotNull(profile)
        assertEquals(Protocol.VMESS, profile!!.protocol)
    }

    @Test
    fun queryVmessHttpLinkDecomposesAndImports() {
        val link = "vmess://11111111-2222-3333-4444-555555555555@example.com:80" +
            "?type=http&security=none&path=%2Ftunnel&host=carrier.test&method=POST" +
            "&headers=%7B%22X-Test%22%3A%22yes%22%7D#V"
        val back = decomposeShare(link)
        assertNotNull(back)
        assertEquals(Protocol.VMESS, back!!.protocol)
        assertEquals("example.com", back.host)
        assertEquals(80, back.port)
        assertEquals("11111111-2222-3333-4444-555555555555", back.userinfo)
        assertEquals("POST", back.params["method"])
        assertEquals("""{"X-Test":"yes"}""", back.params["headers"])
        val profile = parseLink(link)
        assertNotNull(profile)
        assertEquals(Protocol.VMESS, profile!!.protocol)
    }

    @Test
    fun aCredentialWithAnAtSignSurvivesTheRoundTrip() {
        val link = composeShare(fields(Protocol.TROJAN, "pass@word"))
        assertNotNull(link)
        assertTrue(link!!.contains("pass%40word@host.test"))
        assertEquals("pass@word", decomposeShare(link)!!.userinfo)
    }

    @Test
    fun aBlankHostComposesNothing() {
        assertNull(composeShare(fields(Protocol.VLESS, "id").copy(host = " ")))
    }
}
