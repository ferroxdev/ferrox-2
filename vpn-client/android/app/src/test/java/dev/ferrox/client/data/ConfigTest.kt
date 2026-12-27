package dev.ferrox.client.data

import dev.ferrox.client.model.DnsSettings
import dev.ferrox.client.model.Profile
import dev.ferrox.client.model.Protocol
import dev.ferrox.client.model.RouteAction
import dev.ferrox.client.model.RouteKind
import dev.ferrox.client.model.RoutingRule
import dev.ferrox.client.model.Settings
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ConfigTest {
    private val parser = Json { ignoreUnknownKeys = true; isLenient = true }

    @Test
    fun buildsSocksInboundAndVlessOutbound() {
        val profile = Profile(
            name = "test",
            protocol = Protocol.VLESS,
            link = "vless://11111111-1111-1111-1111-111111111111@example.com:443" +
                "?security=tls&type=ws&path=%2Fws#test",
        )
        val config = build(profile, Settings(), 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val inbounds = root["inbounds"]!!.jsonArray
        assertEquals(1, inbounds.size)
        assertEquals("socks", inbounds[0].jsonObject["protocol"]!!.jsonPrimitive.content)
        assertEquals("1080", inbounds[0].jsonObject["port"]!!.jsonPrimitive.content)
        val outbounds = root["outbounds"]!!.jsonArray
        assertEquals("vless", outbounds[0].jsonObject["protocol"]!!.jsonPrimitive.content)
        assertEquals("proxy", outbounds[0].jsonObject["tag"]!!.jsonPrimitive.content)
    }

    @Test
    fun buildsVmessOutboundFromLink() {
        val payload = """{"v":"2","ps":"Frankfurt","add":"example.com","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","scy":"auto","net":"ws","type":"none","host":"example.com","path":"/ws","tls":"tls","sni":"example.com"}"""
        val link = "vmess://" + java.util.Base64.getEncoder().encodeToString(payload.toByteArray()) + "#Frankfurt"
        val profile = Profile(name = "vmess", protocol = Protocol.VMESS, link = link)
        val config = build(profile, Settings(), 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val outbound = root["outbounds"]!!.jsonArray[0].jsonObject
        assertEquals("vmess", outbound["protocol"]!!.jsonPrimitive.content)
        val vnext = outbound["settings"]!!.jsonObject["vnext"]!!.jsonArray[0].jsonObject
        assertEquals("example.com", vnext["address"]!!.jsonPrimitive.content)
        assertEquals("443", vnext["port"]!!.jsonPrimitive.content)
        val user = vnext["users"]!!.jsonArray[0].jsonObject
        assertEquals("11111111-1111-1111-1111-111111111111", user["id"]!!.jsonPrimitive.content)
        assertEquals("auto", user["security"]!!.jsonPrimitive.content)
        val stream = outbound["streamSettings"]!!.jsonObject
        assertEquals("ws", stream["network"]!!.jsonPrimitive.content)
        assertEquals("tls", stream["security"]!!.jsonPrimitive.content)
        assertEquals("/ws", stream["wsSettings"]!!.jsonObject["path"]!!.jsonPrimitive.content)
    }

    @Test
    fun vmessHttpLinkKeepsItsMethodAndHeaders() {
        val payload = """{"v":"2","ps":"http","add":"example.com","port":"80","id":"11111111-1111-1111-1111-111111111111","aid":"0","scy":"auto","net":"http","host":"carrier.test","path":"/tunnel","method":"POST","headers":{"X-Test":"yes","X-List":["one","two"]}}"""
        val link = "vmess://" + java.util.Base64.getEncoder().encodeToString(payload.toByteArray())
        val profile = Profile(name = "http", protocol = Protocol.VMESS, link = link)
        val root = parser.parseToJsonElement(build(profile, Settings(), 1080, null).json).jsonObject
        val stream = root["outbounds"]!!.jsonArray[0].jsonObject["streamSettings"]!!.jsonObject
        assertEquals("http", stream["network"]!!.jsonPrimitive.content)
        val http = stream["httpSettings"]!!.jsonObject
        assertEquals("/tunnel", http["path"]!!.jsonPrimitive.content)
        assertEquals("POST", http["method"]!!.jsonPrimitive.content)
        val headers = http["headers"]!!.jsonObject
        assertEquals("yes", headers["X-Test"]!!.jsonPrimitive.content)
        assertEquals(
            listOf("one", "two"),
            headers["X-List"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
    }

    @Test
    fun queryVmessHttpLinkKeepsItsMethodAndHeaders() {
        val link = "vmess://11111111-1111-1111-1111-111111111111@example.com:80" +
            "?type=http&security=none&path=%2Ftunnel&host=carrier.test&method=POST" +
            "&headers=%7B%22X-Test%22%3A%22yes%22%2C%22X-List%22%3A%5B%22one%22%2C%22two%22%5D%7D#http"
        val profile = Profile(name = "http", protocol = Protocol.VMESS, link = link)
        val root = parser.parseToJsonElement(build(profile, Settings(), 1080, null).json).jsonObject
        val outbound = root["outbounds"]!!.jsonArray[0].jsonObject
        assertEquals("vmess", outbound["protocol"]!!.jsonPrimitive.content)
        val http = outbound["streamSettings"]!!.jsonObject["httpSettings"]!!.jsonObject
        assertEquals("/tunnel", http["path"]!!.jsonPrimitive.content)
        assertEquals("POST", http["method"]!!.jsonPrimitive.content)
        val headers = http["headers"]!!.jsonObject
        assertEquals("yes", headers["X-Test"]!!.jsonPrimitive.content)
        assertEquals(
            listOf("one", "two"),
            headers["X-List"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
    }

    @Test
    fun importsHttpH3AndRejectsMalformedHeaders() {
        val h3 = "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=h3&security=none#h3"
        val profile = Profile(name = "h3", protocol = Protocol.VLESS, link = h3)
        val root = parser.parseToJsonElement(build(profile, Settings(), 1080, null).json).jsonObject
        val stream = root["outbounds"]!!.jsonArray[0].jsonObject["streamSettings"]!!.jsonObject
        assertEquals("h3", stream["network"]!!.jsonPrimitive.content)
        assertTrue(stream["httpSettings"]!!.jsonObject.isNotEmpty())
        val bad = "vless://11111111-1111-1111-1111-111111111111@example.com:80?type=http&security=none&headers=not-json#bad"
        assertThrows(ConfigException::class.java) {
            build(Profile(name = "bad", protocol = Protocol.VLESS, link = bad), Settings(), 1080, null)
        }
    }

    @Test
    fun addsTunInboundWhenAFdIsHandedOver() {
        val profile = Profile(
            name = "test",
            protocol = Protocol.TROJAN,
            link = "trojan://secret@example.com:443#test",
        )
        val config = build(profile, Settings(tun = true, allowLan = true), 1080, 42)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val inbounds = root["inbounds"]!!.jsonArray
        assertEquals(2, inbounds.size)
        val tun = inbounds[1].jsonObject
        assertEquals("tun", tun["protocol"]!!.jsonPrimitive.content)
        assertFalse(tun["settings"]!!.jsonObject.containsKey("fd"))
        assertEquals("127.0.0.1", inbounds[0].jsonObject["listen"]!!.jsonPrimitive.content)
    }

    @Test
    fun aStoredZeroTunMtuMeansAutomaticNotTheMinimum() {
        val profile = Profile(
            name = "test",
            protocol = Protocol.TROJAN,
            link = "trojan://secret@example.com:443#test",
        )
        val config = build(profile, Settings(tun = true, tunMtu = 0), 1080, 42)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val tun = root["inbounds"]!!.jsonArray[1].jsonObject["settings"]!!.jsonObject
        assertEquals(1500, tun["mtu"]!!.jsonPrimitive.content.toInt())
    }

    @Test
    fun routesTunDnsToTheDnsOutbound() {
        val profile = Profile(
            name = "test",
            protocol = Protocol.TROJAN,
            link = "trojan://secret@example.com:443#test",
        )
        val config = build(profile, Settings(tun = true), 1080, 42)
        val root = parser.parseToJsonElement(config.json).jsonObject
        assertTrue(
            root["outbounds"]!!.jsonArray.any {
                it.jsonObject["protocol"]?.jsonPrimitive?.content == "dns"
            },
        )
        val rule = root["routing"]!!.jsonObject["rules"]!!.jsonArray[0].jsonObject
        assertEquals("53", rule["port"]!!.jsonPrimitive.content)
        assertEquals("dns-out", rule["outboundTag"]!!.jsonPrimitive.content)
        assertEquals("tun-in", rule["inboundTag"]!!.jsonArray[0].jsonPrimitive.content)
    }

    @Test
    fun routesAnImportedDocumentsTunDnsWithoutItsOwnResolver() {
        val profile = Profile(
            name = "raw",
            protocol = Protocol.VLESS,
            raw = """{"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"example.com","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111"}]}]}}]}""",
        )
        val config = build(profile, Settings(tun = true), 1080, 42)
        val root = parser.parseToJsonElement(config.json).jsonObject
        assertTrue(
            root["outbounds"]!!.jsonArray.any { it.jsonObject["tag"]?.jsonPrimitive?.content == "dns-out" },
        )
        assertEquals(
            DEFAULT_TUN_DNS,
            root["dns"]!!.jsonObject["servers"]!!.jsonArray[0].jsonObject["address"]!!.jsonPrimitive.content,
        )
        val rule = root["routing"]!!.jsonObject["rules"]!!.jsonArray[0].jsonObject
        assertEquals("53", rule["port"]!!.jsonPrimitive.content)
        assertEquals("dns-out", rule["outboundTag"]!!.jsonPrimitive.content)
        assertEquals("tun-in", rule["inboundTag"]!!.jsonArray[0].jsonPrimitive.content)
    }

    @Test
    fun leavesAnImportedPort53RuleAlone() {
        val profile = Profile(
            name = "raw",
            protocol = Protocol.VLESS,
            raw = """{"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[""" +
                """{"address":"example.com","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111"}]}]}},""" +
                """{"tag":"block","protocol":"blackhole"}],""" +
                """"routing":{"rules":[{"type":"field","port":53,"outboundTag":"block"}]}}""",
        )
        val config = build(profile, Settings(tun = true), 1080, 42)
        val root = parser.parseToJsonElement(config.json).jsonObject
        assertFalse(root["outbounds"]!!.jsonArray.any { it.jsonObject["tag"]?.jsonPrimitive?.content == "dns-out" })
        val rule = root["routing"]!!.jsonObject["rules"]!!.jsonArray[0].jsonObject
        assertEquals("block", rule["outboundTag"]!!.jsonPrimitive.content)
    }

    @Test
    fun routesTunDnsPastARuleScopedToAnotherInbound() {
        val profile = Profile(
            name = "raw",
            protocol = Protocol.VLESS,
            raw = """{"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[""" +
                """{"address":"example.com","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111"}]}]}},""" +
                """{"tag":"block","protocol":"blackhole"}],""" +
                """"routing":{"rules":[{"type":"field","inboundTag":["dns-in"],"port":53,"outboundTag":"block"}]}}""",
        )
        val config = build(profile, Settings(tun = true), 1080, 42)
        val root = parser.parseToJsonElement(config.json).jsonObject
        assertTrue(root["outbounds"]!!.jsonArray.any { it.jsonObject["tag"]?.jsonPrimitive?.content == "dns-out" })
        val rule = root["routing"]!!.jsonObject["rules"]!!.jsonArray[0].jsonObject
        assertEquals("dns-out", rule["outboundTag"]!!.jsonPrimitive.content)
        assertEquals("tun-in", rule["inboundTag"]!!.jsonArray[0].jsonPrimitive.content)
    }

    @Test
    fun routesTunDnsThroughADefaultResolverWhenEveryResolverIsCleared() {
        val profile = Profile(
            name = "test",
            protocol = Protocol.TROJAN,
            link = "trojan://secret@example.com:443#test",
        )
        val cleared = DnsSettings(servers = emptyList(), dohServers = emptyList(), dotServers = emptyList())
        val config = build(profile, Settings(tun = true, dns = cleared), 1080, 42)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val server = root["dns"]!!.jsonObject["servers"]!!.jsonArray[0].jsonObject
        assertEquals(DEFAULT_TUN_DNS, server["address"]!!.jsonPrimitive.content)
        val rule = root["routing"]!!.jsonObject["rules"]!!.jsonArray[0].jsonObject
        assertEquals("53", rule["port"]!!.jsonPrimitive.content)
        assertEquals("dns-out", rule["outboundTag"]!!.jsonPrimitive.content)
    }

    @Test
    fun proxyModeGetsADefaultResolverWhenEveryResolverIsCleared() {
        val profile = Profile(
            name = "test",
            protocol = Protocol.TROJAN,
            link = "trojan://secret@example.com:443#test",
        )
        val cleared = DnsSettings(servers = emptyList(), dohServers = emptyList(), dotServers = emptyList())
        val config = build(profile, Settings(tun = false, dns = cleared), 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val server = root["dns"]!!.jsonObject["servers"]!!.jsonArray[0].jsonObject
        assertEquals(DEFAULT_TUN_DNS, server["address"]!!.jsonPrimitive.content)
    }

    @Test
    fun splitDnsWithClearedServersKeepsLocalhostAndAddsADefaultResolver() {
        val profile = Profile(
            name = "test",
            protocol = Protocol.TROJAN,
            link = "trojan://secret@example.com:443#test",
        )
        val cleared = DnsSettings(
            servers = emptyList(),
            dohServers = emptyList(),
            dotServers = emptyList(),
            split = true,
            hosts = listOf("10.0.0.5 nas.local"),
        )
        val config = build(profile, Settings(tun = false, dns = cleared), 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val servers = root["dns"]!!.jsonObject["servers"]!!.jsonArray
        assertEquals("localhost", servers[0].jsonObject["address"]!!.jsonPrimitive.content)
        assertEquals(DEFAULT_TUN_DNS, servers[1].jsonObject["address"]!!.jsonPrimitive.content)
    }

    @Test
    fun tunKeepsHostOverridesAndAddsADefaultResolver() {
        val profile = Profile(
            name = "test",
            protocol = Protocol.TROJAN,
            link = "trojan://secret@example.com:443#test",
        )
        val hosts = DnsSettings(servers = emptyList(), hosts = listOf("10.0.0.5 nas.local"))
        val config = build(profile, Settings(tun = true, dns = hosts), 1080, 42)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val dns = root["dns"]!!.jsonObject
        assertEquals("10.0.0.5", dns["hosts"]!!.jsonObject["nas.local"]!!.jsonArray[0].jsonPrimitive.content)
        assertEquals(DEFAULT_TUN_DNS, dns["servers"]!!.jsonArray[0].jsonObject["address"]!!.jsonPrimitive.content)
    }

    @Test
    fun invalidHostAddressesAreNotEmitted() {
        val profile = Profile(
            name = "test",
            protocol = Protocol.TROJAN,
            link = "trojan://secret@example.com:443#test",
        )
        val hosts = DnsSettings(
            servers = listOf(DEFAULT_TUN_DNS),
            hosts = listOf(
                "999.1.1.1 bad.test",
                "10.0.0.5 nas.test # comment",
                "2001:db8::5 v6.test",
            ),
        )
        val config = build(profile, Settings(dns = hosts), 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val mapped = root["dns"]!!.jsonObject["hosts"]!!.jsonObject
        assertFalse(mapped.containsKey("bad.test"))
        assertEquals("10.0.0.5", mapped["nas.test"]!!.jsonArray[0].jsonPrimitive.content)
        assertEquals("2001:db8::5", mapped["v6.test"]!!.jsonArray[0].jsonPrimitive.content)
    }

    @Test
    fun translatesSingBoxOutbound() {
        val profile = Profile(
            name = "ss",
            protocol = Protocol.SHADOWSOCKS,
            raw = """{"type":"shadowsocks","tag":"ss","server":"example.com","server_port":8388,"method":"aes-256-gcm","password":"secret"}""",
        )
        val config = build(profile, Settings(), 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val outbound = root["outbounds"]!!.jsonArray[0].jsonObject
        assertEquals("shadowsocks", outbound["protocol"]!!.jsonPrimitive.content)
    }

    @Test
    fun translatesPeerOnlySingBoxWireGuard() {
        val profile = Profile(
            name = "wg",
            protocol = Protocol.WIREGUARD,
            raw = """{"type":"wireguard","tag":"wg","private_key":"private","peers":[{"server":"example.com","server_port":51820,"public_key":"public"}]}""",
        )
        val config = build(profile, Settings(), 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val outbound = root["outbounds"]!!.jsonArray[0].jsonObject
        assertEquals("wireguard", outbound["protocol"]!!.jsonPrimitive.content)
        val settings = outbound["settings"]!!.jsonObject
        assertEquals("private", settings["secretKey"]!!.jsonPrimitive.content)
        val peer = settings["peers"]!!.jsonArray[0].jsonObject
        assertEquals("public", peer["publicKey"]!!.jsonPrimitive.content)
        assertEquals("example.com:51820", peer["endpoint"]!!.jsonPrimitive.content)
    }

    @Test
    fun keepsEncodedPasswordAndColonInTrojan() {
        val profile = Profile(
            name = "trojan",
            protocol = Protocol.TROJAN,
            link = "trojan://p%40ss%3Aword@example.com:443#trojan",
        )
        val config = build(profile, Settings(), 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val outbound = root["outbounds"]!!.jsonArray[0].jsonObject
        val server = outbound["settings"]!!.jsonObject["servers"]!!.jsonArray[0].jsonObject
        assertEquals("p@ss:word", server["password"]!!.jsonPrimitive.content)
    }

    @Test
    fun keepsColonInHysteriaAuth() {
        val profile = Profile(
            name = "hysteria",
            protocol = Protocol.HYSTERIA2,
            link = "hysteria2://user%3Apass@example.com:443#hysteria",
        )
        val config = build(profile, Settings(), 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val outbound = root["outbounds"]!!.jsonArray[0].jsonObject
        assertEquals("user:pass", outbound["settings"]!!.jsonObject["auth"]!!.jsonPrimitive.content)
    }

    @Test
    fun keepsVlessFlowAndNormalisesSingBoxTransportAliases() {
        val profile = Profile(
            name = "flow",
            protocol = Protocol.VLESS,
            raw = """{"type":"vless","tag":"flow","server":"example.com","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","flow":"xtls-rprx-vision","transport":{"type":"websocket","path":"/ws","headers":{"Host":"example.com"}}}""",
        )
        val config = build(profile, Settings(), 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val outbound = root["outbounds"]!!.jsonArray[0].jsonObject
        val user = outbound["settings"]!!.jsonObject["vnext"]!!.jsonArray[0]
            .jsonObject["users"]!!.jsonArray[0].jsonObject
        assertEquals("xtls-rprx-vision", user["flow"]!!.jsonPrimitive.content)
        val stream = outbound["streamSettings"]!!.jsonObject
        assertEquals("ws", stream["network"]!!.jsonPrimitive.content)
        assertEquals("/ws", stream["wsSettings"]!!.jsonObject["path"]!!.jsonPrimitive.content)
    }

    @Test
    fun acceptsTuicAliasesFromClash() {
        val profile = Profile(
            name = "tuic",
            protocol = Protocol.TUIC,
            raw = """{"type":"tuic","server":"example.com","port":443,"uuid":"11111111-1111-1111-1111-111111111111","password":"secret","udp-relay-mode":"native","congestion":"bbr","zero-rtt":true}""",
        )
        val config = build(profile, Settings(), 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val settings = root["outbounds"]!!.jsonArray[0].jsonObject["settings"]!!.jsonObject
        assertEquals("native", settings["udp_relay_mode"]!!.jsonPrimitive.content)
        assertEquals("bbr", settings["congestion_control"]!!.jsonPrimitive.content)
        assertEquals("true", settings["zero_rtt_handshake"]!!.jsonPrimitive.content)
    }

    @Test
    fun buildsJuicityOutboundFromLink() {
        val profile = Profile(
            name = "juicity",
            protocol = Protocol.JUICITY,
            link = "juicity://11111111-1111-1111-1111-111111111111:pw@example.com:443" +
                "?peer=edge.example&congestion_control=cubic&enable_0rtt=OFF&heartbeat=15" +
                "&underlay=1&skipVerify=1&pinned_certchain_sha256=chain-pin" +
                "&pinnedPeerCertSha256=AB12&ech=abc&vcn=front.example#J",
        )
        val root = parser.parseToJsonElement(build(profile, Settings(), 1080, null).json).jsonObject
        val outbound = root["outbounds"]!!.jsonArray[0].jsonObject
        assertEquals("juicity", outbound["protocol"]!!.jsonPrimitive.content)
        val settings = outbound["settings"]!!.jsonObject
        assertEquals("example.com", settings["address"]!!.jsonPrimitive.content)
        assertEquals("443", settings["port"]!!.jsonPrimitive.content)
        assertEquals("11111111-1111-1111-1111-111111111111", settings["uuid"]!!.jsonPrimitive.content)
        assertEquals("pw", settings["password"]!!.jsonPrimitive.content)
        assertEquals("cubic", settings["congestion_control"]!!.jsonPrimitive.content)
        assertEquals("false", settings["enable_0rtt"]!!.jsonPrimitive.content)
        assertEquals("15", settings["keep_alive_interval"]!!.jsonPrimitive.content)
        assertEquals("chain-pin", settings["pinned_certchain_sha256"]!!.jsonPrimitive.content)
        assertEquals("true", settings["underlay"]!!.jsonPrimitive.content)
        val stream = outbound["streamSettings"]!!.jsonObject
        assertEquals("tls", stream["security"]!!.jsonPrimitive.content)
        val tls = stream["tlsSettings"]!!.jsonObject
        assertEquals("edge.example", tls["serverName"]!!.jsonPrimitive.content)
        assertEquals(listOf("h3"), tls["alpn"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals("true", tls["allowInsecure"]!!.jsonPrimitive.content)
        assertEquals("AB12", tls["pinnedPeerCertSha256"]!!.jsonPrimitive.content)
        assertEquals("abc", tls["echConfigList"]!!.jsonPrimitive.content)
        assertEquals("front.example", tls["verifyPeerCertByName"]!!.jsonPrimitive.content)
    }

    @Test
    fun acceptsJuicityFromSingBoxAndClash() {
        val sb = """{"type":"juicity","tag":"j","server":"example.com","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","password":"pw","congestion_control":"bbr","enable_0rtt":false,"keep_alive_interval":15,"pinned_certchain_sha256":"chain-pin","underlay":true,"tls":{"enabled":true,"server_name":"edge.example","insecure":true,"pinnedPeerCertSha256":"AB12","ech":"abc","vcn":"front.example"}}"""
        val sbRoot = parser.parseToJsonElement(
            build(Profile(name = "j", protocol = Protocol.JUICITY, raw = sb), Settings(), 1080, null).json,
        ).jsonObject
        val sbOut = sbRoot["outbounds"]!!.jsonArray[0].jsonObject
        assertEquals("juicity", sbOut["protocol"]!!.jsonPrimitive.content)
        val sbSettings = sbOut["settings"]!!.jsonObject
        assertEquals("bbr", sbSettings["congestion_control"]!!.jsonPrimitive.content)
        assertEquals("false", sbSettings["enable_0rtt"]!!.jsonPrimitive.content)
        assertEquals("15", sbSettings["keep_alive_interval"]!!.jsonPrimitive.content)
        assertEquals("chain-pin", sbSettings["pinned_certchain_sha256"]!!.jsonPrimitive.content)
        assertEquals("true", sbSettings["underlay"]!!.jsonPrimitive.content)
        assertEquals("pw", sbSettings["password"]!!.jsonPrimitive.content)
        val sbTls = sbOut["streamSettings"]!!.jsonObject["tlsSettings"]!!.jsonObject
        assertEquals("edge.example", sbTls["serverName"]!!.jsonPrimitive.content)
        assertEquals("true", sbTls["allowInsecure"]!!.jsonPrimitive.content)
        assertEquals("AB12", sbTls["pinnedPeerCertSha256"]!!.jsonPrimitive.content)
        assertEquals("abc", sbTls["echConfigList"]!!.jsonPrimitive.content)
        assertEquals("front.example", sbTls["verifyPeerCertByName"]!!.jsonPrimitive.content)

        val clash = """{"type":"juicity","name":"jc","server":"example.com","port":443,"uuid":"11111111-1111-1111-1111-111111111111","password":"pw","congestion":"bbr","enable-0rtt":false,"heartbeat":15,"pinned-certchain-sha256":"chain-pin","underlay":true,"skip-cert-verify":true,"sni":"edge.example","pinnedPeerCertSha256":"AB12","ech":"abc","vcn":"front.example"}"""
        val clashRoot = parser.parseToJsonElement(
            build(Profile(name = "jc", protocol = Protocol.JUICITY, raw = clash), Settings(), 1080, null).json,
        ).jsonObject
        val clashOut = clashRoot["outbounds"]!!.jsonArray[0].jsonObject
        val clashSettings = clashOut["settings"]!!.jsonObject
        assertEquals("bbr", clashSettings["congestion_control"]!!.jsonPrimitive.content)
        assertEquals("false", clashSettings["enable_0rtt"]!!.jsonPrimitive.content)
        assertEquals("15", clashSettings["keep_alive_interval"]!!.jsonPrimitive.content)
        assertEquals("chain-pin", clashSettings["pinned_certchain_sha256"]!!.jsonPrimitive.content)
        assertEquals("true", clashSettings["underlay"]!!.jsonPrimitive.content)
        val clashTls = clashOut["streamSettings"]!!.jsonObject["tlsSettings"]!!.jsonObject
        assertEquals("edge.example", clashTls["serverName"]!!.jsonPrimitive.content)
        assertEquals("true", clashTls["allowInsecure"]!!.jsonPrimitive.content)
        assertEquals("AB12", clashTls["pinnedPeerCertSha256"]!!.jsonPrimitive.content)
        assertEquals("abc", clashTls["echConfigList"]!!.jsonPrimitive.content)
        assertEquals("front.example", clashTls["verifyPeerCertByName"]!!.jsonPrimitive.content)
    }

    @Test
    fun defaultsAnHttpsLinkPortTo443() {
        val profile = Profile(
            name = "https",
            protocol = Protocol.HTTP,
            link = "https://example.com",
        )
        val config = build(profile, Settings(), 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val server = root["outbounds"]!!.jsonArray[0]
            .jsonObject["settings"]!!.jsonObject["servers"]!!.jsonArray[0].jsonObject
        assertEquals("443", server["port"]!!.jsonPrimitive.content)
    }

    @Test
    fun skipsAnInvalidPortRoutingRule() {
        val profile = Profile(
            name = "trojan",
            protocol = Protocol.TROJAN,
            link = "trojan://secret@example.com:443#trojan",
        )
        val settings = Settings(
            routing = listOf(
                RoutingRule(kind = RouteKind.PORT, value = "not-a-port", action = RouteAction.BLOCK),
            ),
        )
        val config = build(profile, settings, 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        assertTrue(root["routing"]!!.jsonObject["rules"]!!.jsonArray.isEmpty())
    }

    @Test
    fun skipsAnOutOfRangePortRoutingRule() {
        val profile = Profile(
            name = "trojan",
            protocol = Protocol.TROJAN,
            link = "trojan://secret@example.com:443#trojan",
        )
        val settings = Settings(
            routing = listOf(
                RoutingRule(kind = RouteKind.PORT, value = "70000", action = RouteAction.BLOCK),
            ),
        )
        val config = build(profile, settings, 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        assertTrue(root["routing"]!!.jsonObject["rules"]!!.jsonArray.isEmpty())
    }

    @Test
    fun dropsProcessRoutingRulesTheEngineCannotApply() {
        val profile = Profile(
            name = "trojan",
            protocol = Protocol.TROJAN,
            link = "trojan://secret@example.com:443#trojan",
        )
        val settings = Settings(
            routing = listOf(
                RoutingRule(kind = RouteKind.PROCESS, value = "com.example.app", action = RouteAction.DIRECT),
                RoutingRule(kind = RouteKind.PORT, value = "443", action = RouteAction.BLOCK),
            ),
        )
        val config = build(profile, settings, 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val rules = root["routing"]!!.jsonObject["rules"]!!.jsonArray
        assertEquals(1, rules.size)
        assertEquals("443", rules[0].jsonObject["port"]!!.jsonPrimitive.content)
    }

    @Test
    fun extendedRoutingSelectorsReachTheEngine() {
        val profile = Profile(
            name = "trojan",
            protocol = Protocol.TROJAN,
            link = "trojan://secret@example.com:443#trojan",
        )
        val settings = Settings(
            routing = listOf(
                RoutingRule(kind = RouteKind.DOMAIN_REGEX, value = """^ads\."""),
                RoutingRule(kind = RouteKind.PORT, value = "80,8000-8100", action = RouteAction.DIRECT),
                RoutingRule(kind = RouteKind.SOURCE_IP, value = "192.168.1.20", action = RouteAction.DIRECT),
                RoutingRule(kind = RouteKind.SOURCE_PORT, value = "1000-2000", action = RouteAction.DIRECT),
                RoutingRule(kind = RouteKind.INBOUND_TAG, value = "tun-in"),
                RoutingRule(kind = RouteKind.PROTOCOL, value = "bittorrent", action = RouteAction.BLOCK),
                RoutingRule(kind = RouteKind.USER, value = "alice"),
            ),
        )
        val config = build(profile, settings, 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val rules = root["routing"]!!.jsonObject["rules"]!!.jsonArray
        assertEquals("regexp:^ads\\.", rules[0].jsonObject["domain"]!!.jsonArray[0].jsonPrimitive.content)
        assertEquals("80,8000-8100", rules[1].jsonObject["port"]!!.jsonPrimitive.content)
        assertEquals("192.168.1.20", rules[2].jsonObject["source"]!!.jsonArray[0].jsonPrimitive.content)
        assertEquals("1000-2000", rules[3].jsonObject["sourcePort"]!!.jsonPrimitive.content)
        assertEquals("tun-in", rules[4].jsonObject["inboundTag"]!!.jsonArray[0].jsonPrimitive.content)
        assertEquals("bittorrent", rules[5].jsonObject["protocol"]!!.jsonArray[0].jsonPrimitive.content)
        assertEquals("alice", rules[6].jsonObject["user"]!!.jsonArray[0].jsonPrimitive.content)
    }

    @Test
    fun extendedDnsOptionsReachTheDocument() {
        val profile = Profile(
            name = "trojan",
            protocol = Protocol.TROJAN,
            link = "trojan://secret@example.com:443#trojan",
        )
        val settings = Settings(
            dns = DnsSettings(
                servers = listOf("192.0.2.53"),
                strategy = "UseIPv6",
                parallelQuery = true,
                disableFallback = true,
                serveStale = true,
                useSystemHosts = true,
                hosts = listOf("10.0.0.5 example.test alias.test", "nonsense ignored.test"),
            ),
        )
        val config = build(profile, settings, 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val dns = root["dns"]!!.jsonObject
        assertEquals("UseIPv6", dns["queryStrategy"]!!.jsonPrimitive.content)
        assertEquals("true", dns["enableParallelQuery"]!!.jsonPrimitive.content)
        assertEquals("true", dns["disableFallback"]!!.jsonPrimitive.content)
        assertEquals("true", dns["serveStale"]!!.jsonPrimitive.content)
        assertEquals("true", dns["useSystemHosts"]!!.jsonPrimitive.content)
        val hosts = dns["hosts"]!!.jsonObject
        assertEquals("10.0.0.5", hosts["example.test"]!!.jsonArray[0].jsonPrimitive.content)
        assertEquals("10.0.0.5", hosts["alias.test"]!!.jsonArray[0].jsonPrimitive.content)
        assertFalse(hosts.containsKey("ignored.test"))
    }

    @Test
    fun addsMetricsForTunTraffic() {
        val profile = Profile(
            name = "test",
            protocol = Protocol.TROJAN,
            link = "trojan://secret@example.com:443#test",
        )
        val config = build(profile, Settings(), 1080, 42, metricsPort = 9100)
        val root = parser.parseToJsonElement(config.json).jsonObject
        assertEquals(
            "127.0.0.1:9100",
            root["metrics"]!!.jsonObject["listen"]!!.jsonPrimitive.content,
        )
        val system = root["policy"]!!.jsonObject["system"]!!.jsonObject
        assertEquals("true", system["statsInboundUplink"]!!.jsonPrimitive.content)
        assertEquals("true", system["statsInboundDownlink"]!!.jsonPrimitive.content)
        assertEquals("true", system["statsOutboundUplink"]!!.jsonPrimitive.content)
        assertEquals("true", system["statsOutboundDownlink"]!!.jsonPrimitive.content)
        assertTrue(root["stats"]!!.jsonObject.isEmpty())
    }

    @Test
    fun wireGuardLinksKeepReservedAbovePeersAndAllowedIpsOnThePeer() {
        val profile = Profile(
            name = "wg",
            protocol = Protocol.WIREGUARD,
            link = "wg://priv@example.com:51820?publickey=pub&reserved=1,2,3&allowedIPs=10.0.0.0/24,10.1.0.0/16#wg",
        )
        val root = parser.parseToJsonElement(build(profile, Settings(), 1080, null).json).jsonObject
        val settings = root["outbounds"]!!.jsonArray[0].jsonObject["settings"]!!.jsonObject
        assertEquals(
            listOf("1", "2", "3"),
            settings["reserved"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
        val peer = settings["peers"]!!.jsonArray[0].jsonObject
        assertEquals(
            listOf("10.0.0.0/24", "10.1.0.0/16"),
            peer["allowedIPs"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
    }

    @Test
    fun keepsEngineSocksOnLoopbackWithLanCredentials() {
        val profile = Profile(
            name = "test",
            protocol = Protocol.TROJAN,
            link = "trojan://secret@example.com:443#test",
        )
        val settings = Settings(
            allowLan = true,
            proxyUsername = "alice",
            proxyPassword = "s3cr3t",
        )
        val config = build(profile, settings, 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val inbound = root["inbounds"]!!.jsonArray[0].jsonObject
        assertEquals("127.0.0.1", inbound["listen"]!!.jsonPrimitive.content)
        val socks = inbound["settings"]!!.jsonObject
        assertEquals("noauth", socks["auth"]!!.jsonPrimitive.content)
        assertTrue(socks["accounts"] == null)
    }

    @Test
    fun buildsManualSocksProfileWithoutLink() {
        val profile = Profile(
            name = "manual",
            protocol = Protocol.SOCKS,
            address = "127.0.0.1",
            port = 1080,
        )
        val config = build(profile, Settings(), 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        assertEquals("socks", root["outbounds"]!!.jsonArray[0].jsonObject["protocol"]!!.jsonPrimitive.content)
    }

    @Test
    fun rejectsProfileWithoutLinkOrRaw() {
        val profile = Profile(name = "empty", protocol = Protocol.UNKNOWN)
        assertThrows(ConfigException::class.java) {
            build(profile, Settings(), 1080, null)
        }
    }


    @Test
    fun keepsSingBoxShadowsocksPluginAndHysteriaObfs() {
        val ss = Profile(
            name = "ss",
            protocol = Protocol.SHADOWSOCKS,
            raw = """{"type":"shadowsocks","tag":"ss","server":"example.com","server_port":8388,"method":"aes-256-gcm","password":"secret","plugin":"obfs-local","plugin_opts":"obfs=http;obfs-host=example.com"}""",
        )
        val ssRoot = parser.parseToJsonElement(build(ss, Settings(), 1080, null).json).jsonObject
        val ssServer = ssRoot["outbounds"]!!.jsonArray[0].jsonObject["settings"]!!.jsonObject["servers"]!!.jsonArray[0].jsonObject
        assertEquals("obfs-local", ssServer["plugin"]!!.jsonPrimitive.content)
        assertEquals("obfs=http;obfs-host=example.com", ssServer["plugin_opts"]!!.jsonPrimitive.content)

        val hy = Profile(
            name = "hy",
            protocol = Protocol.HYSTERIA2,
            raw = """{"type":"hysteria2","tag":"hy","server":"example.com","server_port":443,"password":"secret","obfs":{"type":"salamander","password":"obfs"}}""",
        )
        val hyRoot = parser.parseToJsonElement(build(hy, Settings(), 1080, null).json).jsonObject
        val tls = hyRoot["outbounds"]!!.jsonArray[0].jsonObject["streamSettings"]!!.jsonObject["tlsSettings"]!!.jsonObject
        assertEquals("salamander", tls["obfs"]!!.jsonPrimitive.content)
        assertEquals("obfs", tls["obfs-password"]!!.jsonPrimitive.content)
    }

    @Test
    fun keepsSingBoxWireGuardReservedAndTlsPin() {
        val wg = Profile(
            name = "wg",
            protocol = Protocol.WIREGUARD,
            raw = """{"type":"wireguard","tag":"wg","server":"example.com","server_port":51820,"private_key":"priv","peer_public_key":"pub","local_address":["10.0.0.2/32"],"reserved":[1,2,3]}""",
        )
        val wgRoot = parser.parseToJsonElement(build(wg, Settings(), 1080, null).json).jsonObject
        val reserved = wgRoot["outbounds"]!!.jsonArray[0].jsonObject["settings"]!!.jsonObject["reserved"]!!.jsonArray
        assertEquals(listOf("1", "2", "3"), reserved.map { it.jsonPrimitive.content })

        val vless = Profile(
            name = "pin",
            protocol = Protocol.VLESS,
            raw = """{"type":"vless","tag":"pin","server":"example.com","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","tls":{"enabled":true,"certificate_sha256":["aa","bb"]}}""",
        )
        val vlessRoot = parser.parseToJsonElement(build(vless, Settings(), 1080, null).json).jsonObject
        val pin = vlessRoot["outbounds"]!!.jsonArray[0].jsonObject["streamSettings"]!!.jsonObject["tlsSettings"]!!.jsonObject["pinnedPeerCertSha256"]!!.jsonPrimitive.content
        assertEquals("aa,bb", pin)
    }

    @Test
    fun rawConfigKeepsItsInboundsAndDropsTheTunFdNumber() {
        val raw = """{"inbounds":[{"tag":"tun","protocol":"tun","settings":{"name":"xray0","mtu":1500}},{"tag":"mixed-in","protocol":"mixed","port":10820}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"edge.example","port":443}}],"routing":{"rules":[{"type":"field","inboundTag":["tun"],"outboundTag":"proxy"}]}}"""
        val profile = Profile(name = "raw", protocol = Protocol.VLESS, raw = raw)
        val root = parser.parseToJsonElement(build(profile, Settings(), 1080, 42).json).jsonObject
        val inbounds = root["inbounds"]!!.jsonArray
        val tun = inbounds.first { it.jsonObject["protocol"]!!.jsonPrimitive.content == "tun" }.jsonObject
        assertFalse(tun["settings"]!!.jsonObject.containsKey("fd"))
        assertTrue(inbounds.any { it.jsonObject["tag"]?.jsonPrimitive?.content == "mixed-in" })
        assertTrue(inbounds.any { it.jsonObject["port"]?.jsonPrimitive?.content == "1080" })
        assertEquals(
            "tun",
            root["routing"]!!.jsonObject["rules"]!!.jsonArray[0].jsonObject["inboundTag"]!!.jsonArray[0].jsonPrimitive.content,
        )
    }

    @Test
    fun rawConfigScopesDnsToItsTunNotTheFront() {
        val raw = """{"inbounds":[{"tag":"tun","protocol":"tun","settings":{}},{"tag":"mixed-in","protocol":"mixed","port":10820}],"outbounds":[{"protocol":"freedom"}],"dns":{"servers":["192.0.2.53"]}}"""
        val profile = Profile(name = "raw-dns", protocol = Protocol.VLESS, raw = raw)
        val config = build(profile, Settings(tun = true), 1080, 42)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val rule = root["routing"]!!.jsonObject["rules"]!!.jsonArray[0].jsonObject
        assertEquals("tun", rule["inboundTag"]!!.jsonArray[0].jsonPrimitive.content)
        assertEquals("dns-out", rule["outboundTag"]!!.jsonPrimitive.content)
    }

    @Test
    fun rawTunNullDnsGetsDefaultResolverAndRoute() {
        val raw = """{"inbounds":[{"tag":"tun","protocol":"tun","settings":{}}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[]}}],"dns":null}"""
        val profile = Profile(name = "raw-dns", protocol = Protocol.VLESS, raw = raw)
        val root = parser.parseToJsonElement(build(profile, Settings(tun = true), 1080, 42).json).jsonObject
        assertEquals(
            DEFAULT_TUN_DNS,
            root["dns"]!!.jsonObject["servers"]!!.jsonArray[0].jsonObject["address"]!!.jsonPrimitive.content,
        )
        assertTrue(root["outbounds"]!!.jsonArray.any { it.jsonObject["tag"]?.jsonPrimitive?.content == "dns-out" })
        val rule = root["routing"]!!.jsonObject["rules"]!!.jsonArray[0].jsonObject
        assertEquals("53", rule["port"]!!.jsonPrimitive.content)
        assertEquals("dns-out", rule["outboundTag"]!!.jsonPrimitive.content)
        assertEquals("tun", rule["inboundTag"]!!.jsonArray[0].jsonPrimitive.content)
    }

    @Test
    fun rawTunEmptyDnsObjectGetsDefaultResolver() {
        val raw = """{"inbounds":[{"tag":"tun","protocol":"tun","settings":{}}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[]}}],"dns":{}}"""
        val profile = Profile(name = "raw-dns", protocol = Protocol.VLESS, raw = raw)
        val root = parser.parseToJsonElement(build(profile, Settings(tun = true), 1080, 42).json).jsonObject
        assertEquals(
            DEFAULT_TUN_DNS,
            root["dns"]!!.jsonObject["servers"]!!.jsonArray[0].jsonObject["address"]!!.jsonPrimitive.content,
        )
    }

    @Test
    fun rawTunWithDnsOutRuleAloneStillGetsDefaultResolver() {
        val raw = """{"inbounds":[{"tag":"tun","protocol":"tun","settings":{}}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[]}},{"tag":"dns-out","protocol":"dns","settings":{}}],"routing":{"rules":[{"type":"field","inboundTag":["tun"],"port":53,"outboundTag":"dns-out"}]}}"""
        val profile = Profile(name = "raw-dns", protocol = Protocol.VLESS, raw = raw)
        val root = parser.parseToJsonElement(build(profile, Settings(tun = true), 1080, 42).json).jsonObject
        assertEquals(
            DEFAULT_TUN_DNS,
            root["dns"]!!.jsonObject["servers"]!!.jsonArray[0].jsonObject["address"]!!.jsonPrimitive.content,
        )
        assertEquals(1, root["outbounds"]!!.jsonArray.count { it.jsonObject["tag"]?.jsonPrimitive?.content == "dns-out" })
    }

    @Test
    fun rawTunWithDnsOutRuleForOtherInboundGetsTunRoute() {
        val raw = """{"inbounds":[{"tag":"tun","protocol":"tun","settings":{}}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[]}},{"tag":"dns-out","protocol":"dns","settings":{}}],"routing":{"rules":[{"type":"field","inboundTag":["other-in"],"port":53,"outboundTag":"dns-out"}]}}"""
        val profile = Profile(name = "raw-dns", protocol = Protocol.VLESS, raw = raw)
        val root = parser.parseToJsonElement(build(profile, Settings(tun = true), 1080, 42).json).jsonObject
        assertEquals(
            DEFAULT_TUN_DNS,
            root["dns"]!!.jsonObject["servers"]!!.jsonArray[0].jsonObject["address"]!!.jsonPrimitive.content,
        )
        val rules = root["routing"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        val tunRule = rules.firstOrNull {
            it["outboundTag"]?.jsonPrimitive?.content == "dns-out" &&
                it["inboundTag"]?.jsonArray?.any { tag -> tag.jsonPrimitive.content == "tun" } == true
        }
        assertTrue("tun-scoped dns-out rule exists", tunRule != null)
        assertEquals(1, root["outbounds"]!!.jsonArray.count { it.jsonObject["tag"]?.jsonPrimitive?.content == "dns-out" })
    }

    @Test
    fun rawTunWithPort53RuleStillGetsDefaultResolver() {
        val raw = """{"inbounds":[{"tag":"tun","protocol":"tun","settings":{}}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[]}},{"tag":"block","protocol":"blackhole"}],"routing":{"rules":[{"type":"field","port":53,"outboundTag":"block"}]}}"""
        val profile = Profile(name = "raw-dns", protocol = Protocol.VLESS, raw = raw)
        val root = parser.parseToJsonElement(build(profile, Settings(tun = true), 1080, 42).json).jsonObject
        assertEquals(
            DEFAULT_TUN_DNS,
            root["dns"]!!.jsonObject["servers"]!!.jsonArray[0].jsonObject["address"]!!.jsonPrimitive.content,
        )
        assertFalse(root["outbounds"]!!.jsonArray.any { it.jsonObject["tag"]?.jsonPrimitive?.content == "dns-out" })
        assertEquals("block", root["routing"]!!.jsonObject["rules"]!!.jsonArray[0].jsonObject["outboundTag"]!!.jsonPrimitive.content)
    }

    @Test
    fun prepareForValidationUsesConfiguredEnginePort() {
        val raw = """{"inbounds":[{"tag":"imported","protocol":"mixed","port":12345}],"outbounds":[{"protocol":"freedom"}]}"""
        val settings = Settings(engineSocksPort = 12345)
        val root = parser.parseToJsonElement(prepareForValidation(raw, settings)).jsonObject
        val inbounds = root["inbounds"]!!.jsonArray.map { it.jsonObject }
        val front = inbounds.first { it["tag"]?.jsonPrimitive?.content == "ferrox-client-in" }
        assertEquals("12345", front["port"]!!.jsonPrimitive.content)
        assertTrue(inbounds.none { it["tag"]?.jsonPrimitive?.content == "imported" })
    }

    @Test
    fun rawConfigWithoutAFdDropsTheDevice() {
        val raw = """{"inbounds":[{"tag":"tun","protocol":"tun","settings":{}},{"tag":"mixed-in","protocol":"mixed","port":10820}],"outbounds":[{"protocol":"freedom"}]}"""
        val profile = Profile(name = "raw", protocol = Protocol.VLESS, raw = raw)
        val inbounds = parser.parseToJsonElement(build(profile, Settings(), 1080, null).json)
            .jsonObject["inbounds"]!!.jsonArray
        assertTrue(inbounds.none { it.jsonObject["protocol"]?.jsonPrimitive?.content == "tun" })
        assertTrue(inbounds.any { it.jsonObject["tag"]?.jsonPrimitive?.content == "mixed-in" })
    }

    @Test
    fun rawConfigKeepsOneFrontInbound() {
        val raw = """{"inbounds":[{"tag":"ferrox-client-in","protocol":"socks","port":1111}],"outbounds":[{"protocol":"freedom"}]}"""
        val profile = Profile(name = "raw", protocol = Protocol.VLESS, raw = raw)
        val inbounds = parser.parseToJsonElement(build(profile, Settings(), 1080, null).json)
            .jsonObject["inbounds"]!!.jsonArray
        val front = inbounds.filter { it.jsonObject["tag"]?.jsonPrimitive?.content == "ferrox-client-in" }
        assertEquals(1, front.size)
        assertEquals("1080", front.single().jsonObject["port"]!!.jsonPrimitive.content)
    }

    @Test
    fun importedListenerOnAFrontPortKeepsTheFront() {
        val raw = """{"inbounds":[{"tag":"mixed-in","protocol":"mixed","port":10808}],"outbounds":[{"protocol":"freedom"}]}"""
        val profile = Profile(name = "raw", protocol = Protocol.VLESS, raw = raw)
        val inbounds = parser.parseToJsonElement(build(profile, Settings(), 1080, null).json)
            .jsonObject["inbounds"]!!.jsonArray
        assertTrue(inbounds.none { it.jsonObject["tag"]?.jsonPrimitive?.content == "mixed-in" })
        assertTrue(inbounds.any { it.jsonObject["port"]?.jsonPrimitive?.content == "1080" })
    }

    @Test
    fun frontTaggedDeviceStillLeavesOneDevice() {
        val raw = """{"inbounds":[{"tag":"ferrox-client-in","protocol":"tun","settings":{}}],"outbounds":[{"protocol":"freedom"}]}"""
        val profile = Profile(name = "raw", protocol = Protocol.VLESS, raw = raw)
        val inbounds = parser.parseToJsonElement(build(profile, Settings(), 1080, 7).json)
            .jsonObject["inbounds"]!!.jsonArray
        val tuns = inbounds.filter { it.jsonObject["protocol"]?.jsonPrimitive?.content == "tun" }
        assertEquals(1, tuns.size)
        assertFalse(tuns.single().jsonObject["settings"]!!.jsonObject.containsKey("fd"))
    }

    @Test
    fun importedTunNeverClaimsADescriptorByNumber() {
        val raw = """{"inbounds":[{"tag":"tun","protocol":"tun","fd":7,"settings":{"fd":8,"file_descriptor":9,"name":"xray0"}}],"outbounds":[{"protocol":"freedom"}]}"""
        val profile = Profile(name = "raw", protocol = Protocol.VLESS, raw = raw)
        val tun = parser.parseToJsonElement(build(profile, Settings(), 1080, 42).json)
            .jsonObject["inbounds"]!!.jsonArray
            .first { it.jsonObject["protocol"]!!.jsonPrimitive.content == "tun" }.jsonObject
        assertFalse(tun.containsKey("fd"))
        val settings = tun["settings"]!!.jsonObject
        assertFalse(settings.containsKey("fd"))
        assertFalse(settings.containsKey("file_descriptor"))
        assertEquals("xray0", settings["name"]!!.jsonPrimitive.content)
    }

    @Test
    fun keepsDefaultRoutingAndDns() {
        val profile = Profile(
            name = "test",
            protocol = Protocol.TROJAN,
            link = "trojan://secret@example.com:443#test",
        )
        val config = build(profile, Settings(), 1080, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        assertTrue(root["routing"]!!.jsonObject["rules"]!!.jsonArray.isNotEmpty())
        assertTrue(root["dns"]!!.jsonObject["servers"]!!.jsonArray.isNotEmpty())
    }

    @Test
    fun aSnellLinkWithoutAPortUsesTheSnellDefault() {
        val profile = Profile(
            name = "snell",
            protocol = Protocol.SNELL,
            link = "snell://the-psk@example.com#snell",
        )
        val outbound = parser.parseToJsonElement(build(profile, Settings(), 1080, null).json)
            .jsonObject["outbounds"]!!.jsonArray[0].jsonObject
        assertEquals(
            "8388",
            outbound["settings"]!!.jsonObject["server_port"]!!.jsonPrimitive.content,
        )
    }

    @Test
    fun anSshLinkWithoutAPortUsesTheSshDefault() {
        val profile = Profile(
            name = "ssh",
            protocol = Protocol.SSH,
            link = "ssh://root:pw@example.com?host_key=ssh-ed25519%20AAAA#ssh",
        )
        val outbound = parser.parseToJsonElement(build(profile, Settings(), 1080, null).json)
            .jsonObject["outbounds"]!!.jsonArray[0].jsonObject
        assertEquals("ssh", outbound["protocol"]!!.jsonPrimitive.content)
        val server = outbound["settings"]!!.jsonObject["servers"]!!.jsonArray[0].jsonObject
        assertEquals("example.com", server["address"]!!.jsonPrimitive.content)
        assertEquals("22", server["port"]!!.jsonPrimitive.content)
        assertEquals("root", server["user"]!!.jsonPrimitive.content)
        assertEquals("ssh-ed25519 AAAA", server["host_key"]!!.jsonPrimitive.content)
    }

    @Test
    fun aSingBoxSnellOutboundKeepsItsObfuscation() {
        val profile = Profile(
            name = "snell",
            protocol = Protocol.SNELL,
            raw = """{"type":"snell","tag":"snell","server":"example.com","server_port":8388,"psk":"the-psk","version":4,"obfs_mode":"http","obfs_host":"cdn.example"}""",
        )
        val outbound = parser.parseToJsonElement(build(profile, Settings(), 1080, null).json)
            .jsonObject["outbounds"]!!.jsonArray[0].jsonObject
        val settings = outbound["settings"]!!.jsonObject
        assertEquals("http", settings["obfs_mode"]!!.jsonPrimitive.content)
        assertEquals("cdn.example", settings["obfs_host"]!!.jsonPrimitive.content)
    }

    @Test
    fun aSingBoxSnellV6ModeIsNotAnObfsMode() {
        val profile = Profile(
            name = "snell",
            protocol = Protocol.SNELL,
            raw = """{"type":"snell","tag":"snell","server":"example.com","server_port":8388,"psk":"the-psk","version":6,"mode":"unshaped"}""",
        )
        val outbound = parser.parseToJsonElement(build(profile, Settings(), 1080, null).json)
            .jsonObject["outbounds"]!!.jsonArray[0].jsonObject
        val settings = outbound["settings"]!!.jsonObject
        assertEquals("unshaped", settings["mode"]!!.jsonPrimitive.content)
        assertFalse(settings.containsKey("obfs_mode"))
    }

    @Test
    fun aSingBoxShadowTlsOutboundKeepsItsVersion() {
        val profile = Profile(
            name = "shadowtls",
            protocol = Protocol.SHADOWTLS,
            raw = """{"type":"shadowtls","tag":"shadowtls","server":"example.com","server_port":443,"password":"the-password","version":3,"tls":{"enabled":true,"server_name":"example.com"}}""",
        )
        val outbound = parser.parseToJsonElement(build(profile, Settings(), 1080, null).json)
            .jsonObject["outbounds"]!!.jsonArray[0].jsonObject
        val server = outbound["settings"]!!.jsonObject["servers"]!!.jsonArray[0].jsonObject
        assertEquals("3", server["version"]!!.jsonPrimitive.content)
    }

    @Test
    fun translatesSingBoxSstpAndSlipstreamRawOutbounds() {
        val sstp = Profile(
            name = "sstp",
            protocol = Protocol.SSTP,
            raw = """{"type":"sstp","tag":"s","server":"vpn.example","server_port":444,"username":"u","password":"p","tls":{"enabled":true,"server_name":"sni.example"}}""",
        )
        val sstpOutbound = parser.parseToJsonElement(build(sstp, Settings(), 1080, null).json)
            .jsonObject["outbounds"]!!.jsonArray[0].jsonObject
        assertEquals("sstp", sstpOutbound["protocol"]!!.jsonPrimitive.content)
        assertEquals("vpn.example", sstpOutbound["server"]!!.jsonPrimitive.content)

        val slipstream = Profile(
            name = "slipstream",
            protocol = Protocol.SLIPSTREAM,
            raw = """{"type":"slipstream","tag":"l","domain":"tunnel.example","resolvers":["192.0.2.9"],"port":5353,"multipath":true}""",
        )
        val slipstreamOutbound = parser.parseToJsonElement(build(slipstream, Settings(), 1080, null).json)
            .jsonObject["outbounds"]!!.jsonArray[0].jsonObject
        assertEquals("slipstream", slipstreamOutbound["protocol"]!!.jsonPrimitive.content)
        val settings = slipstreamOutbound["settings"]!!.jsonObject
        assertEquals("tunnel.example", settings["domain"]!!.jsonPrimitive.content)
        assertEquals("5353", settings["port"]!!.jsonPrimitive.content)
        assertFalse(slipstreamOutbound.containsKey("type"))
    }
}
