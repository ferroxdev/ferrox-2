package dev.ferrox.client.data

import dev.ferrox.client.model.Protocol
import dev.ferrox.client.model.Settings
import dev.ferrox.client.model.SubscriptionFormat
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ImportTest {
    @Test
    fun importAuthorityRefusesControlCharsAndOverlongHosts() {
        assertNull(parseImportAuthority("ho\u0001st.example:443", 443))
        assertNull(parseImportAuthority("${"a".repeat(256)}:443", 443))
        assertEquals("example.com", parseImportAuthority("example.com:443", 443)?.host)
    }

    @Test
    fun importsABareHttpsHostAsAProfile() {
        val result = importText("https://example.com")
        assertTrue(result is ImportResult.Profiles)
        val profile = (result as ImportResult.Profiles).profiles.single()
        assertEquals(Protocol.HTTP, profile.protocol)
        assertEquals("example.com", profile.address)
    }

    @Test
    fun recognisesShadowsocks2022Links() {
        val credentials = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("2022-blake3-aes-128-gcm:secret".toByteArray())
        val result = importText("ss://$credentials@example.com:8388#ss2022")
        assertTrue(result is ImportResult.Profiles)
        val profile = (result as ImportResult.Profiles).profiles.single()
        assertEquals(Protocol.SHADOWSOCKS2022, profile.protocol)
        assertEquals(8388, profile.port)
    }

    @Test
    fun parsesVlessLink() {
        val link = "vless://11111111-1111-1111-1111-111111111111@example.com:443" +
            "?security=tls&type=ws&path=%2Fws#Frankfurt"
        val result = importText(link)
        assertTrue(result is ImportResult.Profiles)
        val profile = (result as ImportResult.Profiles).profiles.single()
        assertEquals(Protocol.VLESS, profile.protocol)
        assertEquals("example.com", profile.address)
        assertEquals(443, profile.port)
        assertEquals("Frankfurt", profile.name)
    }

    @Test
    fun parsesVmessLink() {
        val payload = """{"v":"2","ps":"Frankfurt","add":"example.com","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","scy":"auto","net":"ws","type":"none","host":"example.com","path":"/ws","tls":"tls","sni":"example.com"}"""
        val link = "vmess://" + Base64.getEncoder().encodeToString(payload.toByteArray()) + "#Frankfurt"
        val result = importText(link)
        assertTrue(result is ImportResult.Profiles)
        val profile = (result as ImportResult.Profiles).profiles.single()
        assertEquals(Protocol.VMESS, profile.protocol)
        assertEquals("example.com", profile.address)
        assertEquals(443, profile.port)
        assertEquals("Frankfurt", profile.name)
        assertTrue(profile.raw == null)
    }

    @Test
    fun decodesBase64Subscription() {
        val body = listOf(
            "vless://11111111-1111-1111-1111-111111111111@one.test:443#One",
            "trojan://secret@two.test:443#Two",
        ).joinToString("\n")
        val encoded = Base64.getEncoder().encodeToString(body.toByteArray())
        val result = importText(encoded)
        assertTrue(result is ImportResult.Profiles)
        val profiles = (result as ImportResult.Profiles).profiles
        assertEquals(2, profiles.size)
        assertEquals(Protocol.TROJAN, profiles[1].protocol)
    }

    @Test
    fun parsesClashYaml() {
        val yaml = """
            proxies:
              - name: clash-vless
                type: vless
                server: example.com
                port: 443
                uuid: 11111111-1111-1111-1111-111111111111
        """.trimIndent()
        val result = importText(yaml)
        assertTrue(result is ImportResult.Profiles)
        val profile = (result as ImportResult.Profiles).profiles.single()
        assertEquals("clash-vless", profile.name)
        assertEquals(Protocol.VLESS, profile.protocol)
        assertTrue(profile.raw != null)
    }

    @Test
    fun parsesSingBoxOutbounds() {
        val body = """
            {"outbounds":[
              {"type":"shadowsocks","tag":"ss","server":"example.com","server_port":8388,
               "method":"aes-256-gcm","password":"secret"}
            ]}
        """.trimIndent()
        val result = importText(body, ImportHint.SINGBOX)
        assertTrue(result is ImportResult.Profiles)
        val profile = (result as ImportResult.Profiles).profiles.single()
        assertEquals("ss", profile.name)
        assertEquals(Protocol.SHADOWSOCKS, profile.protocol)
    }

    @Test
    fun parsesHysteria2Link() {
        val result = importText("hy2://secret@example.com:443?sni=example.com#Tokyo")
        assertTrue(result is ImportResult.Profiles)
        val profile = (result as ImportResult.Profiles).profiles.single()
        assertEquals(Protocol.HYSTERIA2, profile.protocol)
        assertEquals("example.com", profile.address)
        assertEquals(443, profile.port)
        assertEquals("Tokyo", profile.name)
    }

    @Test
    fun parsesJuicityLinkAndImports() {
        val result = importText(
            "juicity://11111111-1111-1111-1111-111111111111:pw@example.com:443?peer=edge.example#J",
        )
        assertTrue(result is ImportResult.Profiles)
        val profile = (result as ImportResult.Profiles).profiles.single()
        assertEquals(Protocol.JUICITY, profile.protocol)
        assertEquals("example.com", profile.address)
        assertEquals(443, profile.port)
        assertEquals("J", profile.name)
        val portless = parseLink(
            "juicity://11111111-1111-1111-1111-111111111111:pw@example.com#J",
        )
        assertEquals(443, portless?.port)
    }

    @Test
    fun importsJuicityFromClashAndSingBox() {
        val clash = """
            proxies:
              - name: j-clash
                type: juicity
                server: j.example
                port: 443
                uuid: 11111111-1111-1111-1111-111111111111
                password: pw
        """.trimIndent()
        val clashProfile = (importText(clash) as ImportResult.Profiles).profiles.single()
        assertEquals(Protocol.JUICITY, clashProfile.protocol)
        assertEquals("j.example", clashProfile.address)

        val singbox = """{"outbounds":[{"type":"juicity","tag":"j-sb","server":"s.example","server_port":8443,"uuid":"11111111-1111-1111-1111-111111111111","password":"pw"}]}"""
        val sbProfile = (importText(singbox, ImportHint.SINGBOX) as ImportResult.Profiles)
            .profiles.single()
        assertEquals(Protocol.JUICITY, sbProfile.protocol)
        assertEquals("s.example", sbProfile.address)
        assertEquals(8443, sbProfile.port)
    }

    @Test
    fun importsNewerXrayProtocolsWithFlatOrListedEndpoints() {
        val body = """
            {"outbounds":[
              {"protocol":"juicity","tag":"J","settings":{"address":"j.example","port":443}},
              {"protocol":"hysteria2","tag":"H","settings":{"servers":[{"address":"h.example","port":8443}]}},
              {"protocol":"tuic","tag":"T","settings":{"address":"t.example","port":443}},
              {"protocol":"anytls","tag":"A","settings":{"servers":[{"address":"a.example","port":443}]}},
              {"protocol":"shadow-tls","tag":"S","settings":{"address":"s.example","port":443}},
              {"protocol":"naive","tag":"N","settings":{"servers":[{"address":"n.example","port":443}]}}
            ]}
        """.trimIndent()
        val profiles = (parseXrayConfig(body) as ImportResult.Profiles).profiles
        assertEquals(
            listOf(
                Protocol.JUICITY to "j.example",
                Protocol.HYSTERIA2 to "h.example",
                Protocol.TUIC to "t.example",
                Protocol.ANYTLS to "a.example",
                Protocol.SHADOWTLS to "s.example",
                Protocol.NAIVE to "n.example",
            ),
            profiles.map { it.protocol to it.address },
        )
        assertEquals(listOf(443, 8443, 443, 443, 443, 443), profiles.map { it.port })
    }

    @Test
    fun normalizesShadowsocksLink() {
        val userInfo = Base64.getEncoder().encodeToString("aes-256-gcm:secret".toByteArray())
        val result = importText("ss://$userInfo@example.com:8388#Node")
        assertTrue(result is ImportResult.Profiles)
        val profile = (result as ImportResult.Profiles).profiles.single()
        assertEquals(Protocol.SHADOWSOCKS, profile.protocol)
        assertEquals("example.com", profile.address)
        assertEquals(8388, profile.port)
        assertEquals("Node", profile.name)
        assertTrue(profile.link!!.startsWith("ss://"))
    }

    @Test
    fun percentEncodingRoundTripsUtf8() {
        val name = "東京 · Café"
        val encoded = percentEncode(name)
        assertTrue(encoded.none { it.code > 0x7f })
        assertEquals(name, percentDecode(encoded))
        assertEquals("東京", percentDecode("%E6%9D%B1%E4%BA%AC"))
        assertEquals("😀", percentDecode("😀"))
        assertEquals("😀", percentDecode("%F0%9F%98%80"))
    }

    @Test
    fun rejectsAnInvalidPort() {
        assertNull(parseLink("vless://11111111-1111-1111-1111-111111111111@example.com:notaport#Node"))
        assertNull(parseLink("vless://11111111-1111-1111-1111-111111111111@example.com:70000#Node"))
    }

    @Test
    fun normalizesAnIpv6ShadowsocksLink() {
        val userInfo = Base64.getEncoder().encodeToString("aes-256-gcm:secret".toByteArray())
        val result = importText("ss://$userInfo@[2001:db8::1]:8388#v6")
        assertTrue(result is ImportResult.Profiles)
        val profile = (result as ImportResult.Profiles).profiles.single()
        assertEquals("2001:db8::1", profile.address)
        assertTrue(profile.link!!.contains("@[2001:db8::1]:8388"))
    }

    @Test
    fun defaultsSchemePorts() {
        assertEquals(443, parseLink("vless://11111111-1111-1111-1111-111111111111@example.com:443")!!.port)
        assertEquals(443, parseLink("https://example.com")!!.port)
        assertEquals(80, parseLink("http://example.com")!!.port)
        assertEquals(1080, parseLink("socks://example.com")!!.port)
    }

    @Test
    fun decodesPercentEncodedShadowsocksUserInfo() {
        val result = importText("ss://aes-256-gcm%3Asecret@example.com:8388#Node")
        assertTrue(result is ImportResult.Profiles)
        val profile = (result as ImportResult.Profiles).profiles.single()
        assertEquals(Protocol.SHADOWSOCKS, profile.protocol)
        assertTrue(profile.link!!.contains("YWVzLTI1Ni1nY206c2VjcmV0"))
    }


    @Test
    fun parsesLegacyShadowsocksPayload() {
        val payload = Base64.getEncoder().encodeToString("aes-256-gcm:secret@example.com:8388".toByteArray())
        val result = importText("ss://$payload#Legacy")
        assertTrue(result is ImportResult.Profiles)
        val profile = (result as ImportResult.Profiles).profiles.single()
        assertEquals(Protocol.SHADOWSOCKS, profile.protocol)
        assertEquals("example.com", profile.address)
        assertEquals(8388, profile.port)
        assertEquals("Legacy", profile.name)
    }

    @Test
    fun rejectsBase64ThatIsNotUtf8Text() {
        assertNull(decodeBase64(Base64.getEncoder().encodeToString(byteArrayOf(0xff.toByte(), 0xfe.toByte()))))
    }

    @Test
    fun importsASingleXrayOutbound() {
        val body = """{"protocol":"vless","tag":"single","settings":{"vnext":[{"address":"example.com","port":443}]}}"""
        val result = importText(body)
        assertTrue(result is ImportResult.Profiles)
        val profile = (result as ImportResult.Profiles).profiles.single()
        assertEquals("single", profile.name)
        assertEquals(Protocol.VLESS, profile.protocol)
        assertEquals("example.com", profile.address)
    }

    @Test
    fun importsFlatVlessSettings() {
        val body = """{"protocol":"vless","tag":"flat","settings":{"address":"edge.example","port":443,"id":"11111111-1111-1111-1111-111111111111"}}"""
        val result = importText(body)
        assertTrue(result is ImportResult.Profiles)
        val profile = (result as ImportResult.Profiles).profiles.single()
        assertEquals("flat", profile.name)
        assertEquals(Protocol.VLESS, profile.protocol)
        assertEquals("edge.example", profile.address)
        assertEquals(443, profile.port)
    }

    @Test
    fun flatSettingsWinBesideVnext() {
        val body = """{"protocol":"vless","settings":{"address":"edge.example","port":8443,"vnext":[{"address":"other.example","port":443}]}}"""
        val profile = (importText(body) as ImportResult.Profiles).profiles.single()
        assertEquals("edge.example", profile.address)
        assertEquals(8443, profile.port)
    }

    @Test
    fun importsTheReportedWorkersDocument() {
        val body = """
            {"outbounds":[
              {"tag":"proxy-1","protocol":"vless","settings":{"address":"15nh2leumh6wx2qmbw.og7smln5hx.workers.dev","port":443,"id":"11111111-1111-1111-1111-111111111111","encryption":"none"}},
              {"tag":"proxy-2","protocol":"vless","settings":{"address":"192.0.2.22","port":443,"id":"11111111-1111-1111-1111-111111111111","encryption":"none"}},
              {"tag":"direct","protocol":"freedom","settings":{}}
            ]}
        """.trimIndent()
        val result = importText(body)
        assertTrue(result is ImportResult.Profiles)
        val profiles = (result as ImportResult.Profiles).profiles
        assertEquals(listOf("proxy-1", "proxy-2"), profiles.map { it.name })
        assertEquals(listOf(443, 443), profiles.map { it.port })
    }

    @Test
    fun importsARoutedXrayDocumentAsOneProfile() {
        val body = """
            {"inbounds":[{"protocol":"mixed","port":10808}],
             "outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"edge.example","port":443}},{"protocol":"freedom"}],
             "routing":{"rules":[]},"balancers":[{"tag":"all"}]}
        """.trimIndent()
        val result = importText(body)
        assertTrue(result is ImportResult.Profiles)
        val profile = (result as ImportResult.Profiles).profiles.single()
        assertEquals("proxy", profile.name)
        assertEquals("edge.example", profile.address)
        val raw = profile.raw.orEmpty()
        assertTrue(raw.contains("\"balancers\""))
        assertTrue(raw.contains("\"routing\""))
    }

    @Test
    fun parsesWireGuardConfig() {
        val body = """
            [Interface]
            PrivateKey = private-key
            Address = 10.0.0.2/32, fd00::2/128
            MTU = 1420

            [Peer]
            PublicKey = public-key
            PresharedKey = shared-key
            Endpoint = [2001:db8::1]:51820
            PersistentKeepalive = 25
            AllowedIPs = 10.0.0.0/24, 10.1.0.0/16
        """.trimIndent()
        val result = importText(body)
        assertTrue(result is ImportResult.Profiles)
        val profile = (result as ImportResult.Profiles).profiles.single()
        assertEquals(Protocol.WIREGUARD, profile.protocol)
        assertEquals("2001:db8::1", profile.address)
        assertEquals(51820, profile.port)
        val config = build(profile, Settings(), 1080, null)
        val root = Json.parseToJsonElement(config.json).jsonObject
        val outbound = root["outbounds"]!!.jsonArray[0].jsonObject
        assertEquals("wireguard", outbound["protocol"]!!.jsonPrimitive.content)
        val peer = outbound["settings"]!!.jsonObject["peers"]!!.jsonArray[0].jsonObject
        assertEquals("[2001:db8::1]:51820", peer["endpoint"]!!.jsonPrimitive.content)
        assertEquals("shared-key", peer["preSharedKey"]!!.jsonPrimitive.content)
        assertEquals(
            listOf("10.0.0.0/24", "10.1.0.0/16"),
            peer["allowedIPs"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
    }

    @Test
    fun wireGuardConfigRejectsAControlCharEndpointHost() {
        val body = """
            [Interface]
            PrivateKey = private-key
            Address = 10.0.0.2/32

            [Peer]
            PublicKey = public-key
            Endpoint = ho${'\u0001'}st.example:51820
        """.trimIndent()
        assertTrue(importText(body) is ImportResult.Error)
    }

    @Test
    fun recognisesSubscriptionUrl() {
        val result = importText("https://example.com/sub?token=abc")
        assertTrue(result is ImportResult.SubscriptionUrl)
    }

    @Test
    fun detectsFormats() {
        assertEquals(SubscriptionFormat.CLASH, detectFormat("proxies: []"))
        assertEquals(SubscriptionFormat.SINGBOX, detectFormat("""{"outbounds":[]}"""))
        assertEquals(
            SubscriptionFormat.XRAY,
            detectFormat("""{"outbounds":[{"protocol":"vless","settings":{"vnext":[]}}]}"""),
        )
        assertEquals(SubscriptionFormat.V2RAY, detectFormat("dmxlc3M6Ly8="))
    }

    @Test
    fun importsAnXrayDocumentAsOutboundProfiles() {
        val body = """
            {"outbounds":[
              {"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"example.com","port":443}]}},
              {"tag":"direct","protocol":"freedom","settings":{}}
            ]}
        """.trimIndent()
        val result = importText(body)
        assertTrue(result is ImportResult.Profiles)
        val profile = (result as ImportResult.Profiles).profiles.single()
        assertEquals("proxy", profile.name)
        assertEquals(Protocol.VLESS, profile.protocol)
        assertEquals("example.com", profile.address)
        assertEquals(443, profile.port)
        assertTrue(profile.raw != null)
    }

    @Test
    fun parsesAnXraySubscriptionBody() {
        val body = """{"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"example.com","port":443}]}}]}"""
        val profiles = parseSubscription(body, SubscriptionFormat.XRAY)
        assertEquals("example.com", profiles.single().address)
        assertEquals(SubscriptionFormat.XRAY, detectFormat(body))
    }

    @Test
    fun importsAnXraySnellOutbound() {
        val bodies = listOf(
            """{"outbounds":[{"tag":"snell","protocol":"snell","settings":{"servers":[{"address":"example.com","port":8388}]}}]}""",
            """{"outbounds":[{"tag":"snell","protocol":"snell","settings":{"address":"example.com","port":8388,"psk":"the-psk"}}]}""",
        )
        for (body in bodies) {
            val result = parseXrayConfig(body)
            assertTrue(result is ImportResult.Profiles)
            val profile = (result as ImportResult.Profiles).profiles.single()
            assertEquals(Protocol.SNELL, profile.protocol)
            assertEquals("example.com", profile.address)
            assertEquals(8388, profile.port)
        }
    }

    @Test
    fun doesNotMistakeAnXrayDocumentForSingBox() {
        val xray = """{"outbounds":[{"protocol":"vless","settings":{"vnext":[]}}]}"""
        assertFalse(looksLikeSingBox(xray))
        val routed = """{"routing":{"rules":[{"type":"field","outboundTag":"proxy"}]},"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"example.com","port":443}]}}]}"""
        assertFalse(looksLikeSingBox(routed))
        val imported = importText(routed)
        assertTrue(imported is ImportResult.Profiles)
        assertEquals("example.com", (imported as ImportResult.Profiles).profiles.single().address)
        val singbox = """{"outbounds":[{"type":"vless","server":"example.com","server_port":443}]}"""
        assertTrue(looksLikeSingBox(singbox))
    }

    @Test
    fun extractsEndpointsForRawOnlyProtocols() {
        val xray = """
            {"outbounds":[
              {"protocol":"sstp","tag":"s","settings":{"server":"sstp.example","server_port":444}},
              {"protocol":"openvpn","tag":"o","settings":{"servers":[{"address":"ovpn.example:1195"}]}},
              {"protocol":"openconnect","tag":"c","settings":{"server":"https://oc.example:8443/group"}},
              {"protocol":"slipstream","tag":"l","settings":{"domain":"tunnel.example","resolvers":["192.0.2.9"]}}
            ]}
        """.trimIndent()
        val result = importText(xray)
        assertTrue(result is ImportResult.Profiles)
        val profiles = (result as ImportResult.Profiles).profiles
        assertEquals(Protocol.SSTP, profiles[0].protocol)
        assertEquals("sstp.example", profiles[0].address)
        assertEquals(444, profiles[0].port)
        assertEquals(Protocol.OPENVPN, profiles[1].protocol)
        assertEquals("ovpn.example", profiles[1].address)
        assertEquals(1195, profiles[1].port)
        assertEquals(Protocol.OPENCONNECT, profiles[2].protocol)
        assertEquals("oc.example", profiles[2].address)
        assertEquals(8443, profiles[2].port)
        assertEquals(Protocol.SLIPSTREAM, profiles[3].protocol)
        assertEquals("192.0.2.9", profiles[3].address)
        assertEquals(53, profiles[3].port)

        val singbox = """{"outbounds":[{"type":"sstp","tag":"s","server":"vpn.example","server_port":444,"username":"u","password":"p","tls":{"enabled":true}}]}"""
        val imported = importText(singbox, ImportHint.SINGBOX)
        assertTrue(imported is ImportResult.Profiles)
        val profile = (imported as ImportResult.Profiles).profiles.single()
        assertEquals(Protocol.SSTP, profile.protocol)
        assertEquals("vpn.example", profile.address)
        assertEquals(444, profile.port)
    }
}
