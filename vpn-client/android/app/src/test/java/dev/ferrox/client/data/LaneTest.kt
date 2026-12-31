package dev.ferrox.client.data

import dev.ferrox.client.model.FoxyAccount
import dev.ferrox.client.model.LaneKind
import dev.ferrox.client.model.LaneSettings
import dev.ferrox.client.model.Settings
import java.io.File
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LaneTest {
    private val parser = Json { ignoreUnknownKeys = true; isLenient = true }
    private val dir = File(System.getProperty("java.io.tmpdir"), "ferrox-lane-test")

    @Test
    fun buildsWarpLaneWithoutAProfile() {
        val config = buildLane(
            LaneSettings(kind = LaneKind.WARP),
            Settings(),
            1080,
            null,
            dir,
            null,
        )
        val root = parser.parseToJsonElement(config.json).jsonObject
        assertEquals("socks", root["inbounds"]!!.jsonArray[0].jsonObject["protocol"]!!.jsonPrimitive.content)
        val outbound = root["outbounds"]!!.jsonArray[0].jsonObject
        assertEquals("warp", outbound["protocol"]!!.jsonPrimitive.content)
        assertTrue(outbound["settings"]!!.jsonObject.containsKey("identityFile"))
    }

    @Test
    fun buildsFoxyLaneWithASavedAccount() {
        val lane = LaneSettings(kind = LaneKind.FOXY, region = "nl", city = "ams")
        val config = buildLane(lane, Settings(), 1080, null, dir, FoxyAccount("a@b.test", "secret"))
        val root = parser.parseToJsonElement(config.json).jsonObject
        val outbound = root["outbounds"]!!.jsonArray[0].jsonObject
        assertEquals("foxy", outbound["protocol"]!!.jsonPrimitive.content)
        val settings = outbound["settings"]!!.jsonObject
        assertEquals("a@b.test", settings["email"]!!.jsonPrimitive.content)
        assertEquals("NL", settings["country"]!!.jsonPrimitive.content)
        assertEquals("AMS", settings["city"]!!.jsonPrimitive.content)
    }

    @Test
    fun buildsOperaLaneWithTheCountryAndPrivateStateFiles() {
        val lane = LaneSettings(kind = LaneKind.OPERA, region = "de")
        val config = buildLane(lane, Settings(), 1080, null, dir, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val outbound = root["outbounds"]!!.jsonArray[0].jsonObject
        assertEquals("opera", outbound["protocol"]!!.jsonPrimitive.content)
        val settings = outbound["settings"]!!.jsonObject
        assertEquals("DE", settings["country"]!!.jsonPrimitive.content)
        assertTrue(settings["stateFile"]!!.jsonPrimitive.content.contains("opera"))
        assertTrue(settings["apiCacheFile"]!!.jsonPrimitive.content.contains("opera"))
        assertEquals("auto", buildLane(LaneSettings(kind = LaneKind.OPERA), Settings(), 1080, null, dir, null)
            .let { parser.parseToJsonElement(it.json).jsonObject }
            .let { it["outbounds"]!!.jsonArray[0].jsonObject["settings"]!!.jsonObject["country"]!!.jsonPrimitive.content })
    }

    @Test
    fun chainsANonWarpLaneThroughAHiddenWarpHop() {
        val lane = LaneSettings(kind = LaneKind.VEEPN, chainWarp = true)
        val config = buildLane(lane, Settings(), 1080, null, dir, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val hop = root["inbounds"]!!.jsonArray
            .map { it.jsonObject }
            .first { it["tag"]?.jsonPrimitive?.content == "ferrox-warp-hop" }
        assertEquals("127.0.0.1", hop["listen"]!!.jsonPrimitive.content)
        val warp = root["outbounds"]!!.jsonArray
            .map { it.jsonObject }
            .first { it["tag"]?.jsonPrimitive?.content == "warp" }
        assertEquals("warp", warp["protocol"]!!.jsonPrimitive.content)
        val rule = root["routing"]!!.jsonObject["rules"]!!.jsonArray[0].jsonObject
        assertEquals("warp", rule["outboundTag"]!!.jsonPrimitive.content)
    }

    @Test
    fun doesNotChainAWarpLaneThroughItself() {
        val lane = LaneSettings(kind = LaneKind.WARP, chainWarp = true)
        val config = buildLane(lane, Settings(), 1080, null, dir, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        assertTrue(
            root["inbounds"]!!.jsonArray.none {
                it.jsonObject["tag"]?.jsonPrimitive?.content == "ferrox-warp-hop"
            },
        )
        assertEquals(
            "warp",
            root["outbounds"]!!.jsonArray[0].jsonObject["protocol"]!!.jsonPrimitive.content,
        )
    }

    @Test
    fun pointsAChainedLaneAtTheHiddenHop() {
        val lane = LaneSettings(kind = LaneKind.VEEPN, chainWarp = true)
        val config = buildLane(lane, Settings(), 1080, null, dir, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val hop = root["inbounds"]!!.jsonArray
            .map { it.jsonObject }
            .first { it["tag"]?.jsonPrimitive?.content == "ferrox-warp-hop" }
        val port = hop["port"]!!.jsonPrimitive.content
        val proxy = root["outbounds"]!!.jsonArray[0].jsonObject["settings"]!!.jsonObject
        assertEquals("socks5://127.0.0.1:$port", proxy["upstreamProxy"]!!.jsonPrimitive.content)
    }

    @Test
    fun routesUdpThroughAPsiphonListener() {
        val lane = LaneSettings(kind = LaneKind.VEEPN, udpVia = "psiphon")
        val config = buildLane(lane, Settings(), 1080, null, dir, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val udp = root["outbounds"]!!.jsonArray
            .map { it.jsonObject }
            .first { it["tag"]?.jsonPrimitive?.content == "udp-psiphon" }
        assertEquals("psiphon", udp["protocol"]!!.jsonPrimitive.content)
        assertEquals(
            "127.0.0.1:0",
            udp["settings"]!!.jsonObject["listen"]!!.jsonPrimitive.content,
        )
    }

    @Test
    fun chainedLaneKeepsHiddenHopAheadOfUdpRule() {
        val lane = LaneSettings(kind = LaneKind.VEEPN, chainWarp = true, udpVia = "direct")
        val config = buildLane(lane, Settings(), 1080, null, dir, null)
        val root = parser.parseToJsonElement(config.json).jsonObject
        val rules = root["routing"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        val hidden = rules.indexOfFirst {
            it["inboundTag"]?.jsonArray?.any { tag -> tag.jsonPrimitive.content == "ferrox-warp-hop" } == true
        }
        val udp = rules.indexOfFirst { it["network"]?.jsonPrimitive?.content == "udp" }
        assertTrue("hidden hop rule exists", hidden >= 0)
        assertTrue("udp rule exists", udp >= 0)
        assertTrue("hidden hop precedes udp rule", hidden < udp)
        assertEquals("warp", rules[hidden]["outboundTag"]!!.jsonPrimitive.content)
        assertEquals("udp-direct", rules[udp]["outboundTag"]!!.jsonPrimitive.content)
    }

    @Test
    fun routesTunDnsOnALaneToTheDnsOutbound() {
        val lane = LaneSettings(kind = LaneKind.VEEPN)
        val config = buildLane(lane, Settings(tun = true), 1080, 42, dir, null)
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
    fun rejectsAnOffLane() {
        org.junit.Assert.assertThrows(ConfigException::class.java) {
            buildLane(LaneSettings(), Settings(), 1080, null, dir, null)
        }
    }

    @Test
    fun tunConnectStillFetchesNeededRegionList() {
        val fetched = mutableListOf<LaneKind>()
        val target = laneConnectSteps(
            LaneSettings(kind = LaneKind.FOXY),
            tun = true,
            fetchRegions = { fetched += it },
        )
        assertEquals(LaneConnectTarget.TUN, target)
        assertEquals(listOf(LaneKind.FOXY), fetched)
    }

    @Test
    fun proxyConnectFetchesRegionsOnlyForNeededLanes() {
        val fetched = mutableListOf<LaneKind>()
        assertEquals(
            LaneConnectTarget.PROXY,
            laneConnectSteps(
                LaneSettings(kind = LaneKind.VEEPN),
                tun = false,
                fetchRegions = { fetched += it },
            ),
        )
        assertEquals(listOf(LaneKind.VEEPN), fetched)
        assertEquals(
            LaneConnectTarget.PROXY,
            laneConnectSteps(
                LaneSettings(kind = LaneKind.WARP),
                tun = false,
                fetchRegions = { fetched += it },
            ),
        )
        assertEquals(listOf(LaneKind.VEEPN), fetched)
    }
}
