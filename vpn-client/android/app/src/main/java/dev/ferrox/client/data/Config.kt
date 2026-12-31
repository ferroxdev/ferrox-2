package dev.ferrox.client.data

import dev.ferrox.client.model.DnsSettings
import dev.ferrox.client.model.FoxyAccount
import dev.ferrox.client.model.LaneKind
import dev.ferrox.client.model.LaneSettings
import dev.ferrox.client.model.Profile
import dev.ferrox.client.model.Protocol
import dev.ferrox.client.model.RouteAction
import dev.ferrox.client.model.RouteKind
import dev.ferrox.client.model.RoutingRule
import dev.ferrox.client.model.Settings
import dev.ferrox.client.model.effectiveTunMtu
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.util.UUID
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put

enum class EngineKind {
    FERROX,
}

data class EngineConfig(
    val kind: EngineKind,
    val json: String,
    val protocol: Protocol,
)

class ConfigException(message: String) : Exception(message)

internal const val DEFAULT_TUN_DNS = "https://cloudflare-dns.com/dns-query"

private val json = Json {
    ignoreUnknownKeys = true
    isLenient = true
    allowSpecialFloatingPointValues = true
}

private val prettyJson = Json {
    prettyPrint = true
    encodeDefaults = true
}

fun build(
    profile: Profile,
    settings: Settings,
    socksPort: Int,
    tunFd: Int?,
    metricsPort: Int? = null,
): EngineConfig {
    val raw = profile.raw
    if (!raw.isNullOrBlank()) {
        return buildRaw(raw, profile.protocol, settings, socksPort, tunFd, metricsPort, profile.chosenOutbound)
    }
    val link = profile.link?.takeIf { it.isNotBlank() } ?: manualLink(profile) ?: throw ConfigException(
        "profile `${profile.name}` needs a share link, a raw outbound, or a SOCKS/HTTP address",
    )
    if (!profile.protocol.native) {
        throw ConfigException(
            "protocol `${profile.protocol.label}` is not carried by ferrox-app",
        )
    }
    val outbound = outboundFromLink(link, profile.protocol)
    val document = xrayDocument(outbound, settings, socksPort, tunFd, metricsPort)
    return EngineConfig(EngineKind.FERROX, prettyJson.encodeToString(JsonElement.serializer(), document), profile.protocol)
}

private fun manualLink(profile: Profile): String? {
    if (profile.protocol != Protocol.SOCKS && profile.protocol != Protocol.HTTP) return null
    if (profile.address.isBlank() || profile.port !in 1..65535) return null
    val scheme = if (profile.protocol == Protocol.SOCKS) "socks" else "http"
    val host = if (profile.address.contains(':') && !profile.address.startsWith("[")) {
        "[${profile.address}]"
    } else {
        profile.address
    }
    return "$scheme://$host:${profile.port}"
}

fun buildLane(
    lane: LaneSettings,
    settings: Settings,
    socksPort: Int,
    tunFd: Int?,
    laneDir: File,
    foxy: FoxyAccount?,
    metricsPort: Int? = null,
): EngineConfig {
    if (lane.kind.isOff) throw ConfigException("no lane selected")
    val chained = lane.chainWarp && lane.kind != LaneKind.WARP
    // The hidden hop must not collide with the engine socks port, the metrics port, or any enabled front port: all four are loopback listeners in one engine config.
    val hiddenPort = if (chained) {
        val avoid = buildSet {
            add(socksPort)
            metricsPort?.let { add(it) }
            if (settings.localSocksEnabled) add(settings.localSocksPort)
            if (settings.localHttpEnabled) add(settings.localHttpPort)
            if (settings.localMixedEnabled) add(settings.localMixedPort)
        }
        var picked = ephemeralPort()
        var guard = 0
        while (picked in avoid && guard++ < 16) picked = ephemeralPort()
        picked
    } else {
        null
    }
    val upstream = hiddenPort?.let { "socks5://127.0.0.1:$it" }
    val outbounds = mutableListOf<JsonElement>(tagged(laneOutbound(lane, laneDir, foxy, upstream), "proxy"))
    val rules = mutableListOf<JsonElement>()
    val inbounds = mutableListOf<JsonElement>(socksInbound(socksPort))
    if (tunFd != null) inbounds += tunInbound(settings, lane.kind == LaneKind.VEEPN)
    if (settings.dns.fakeDns) {
        val sniffed = applyFakeSniffing(JsonArray(inbounds))
        inbounds.clear()
        inbounds.addAll(sniffed)
    }
    if (hiddenPort != null) {
        inbounds += buildJsonObject {
            put("tag", WARP_HOP_TAG)
            put("listen", "127.0.0.1")
            put("port", hiddenPort)
            put("protocol", "socks")
        }
        outbounds += tagged(warpOutbound(lane, laneDir), "warp")
        rules += buildJsonObject {
            put("type", "field")
            put("inboundTag", buildJsonArray { add(WARP_HOP_TAG) })
            put("outboundTag", "warp")
        }
    }
    if (lane.kind != LaneKind.WARP) {
        applyUdpVia(lane, laneDir, outbounds, rules)
    }
    outbounds += buildJsonObject {
        put("tag", "direct")
        put("protocol", "freedom")
        put("settings", buildJsonObject {})
    }
    outbounds += buildJsonObject {
        put("tag", "block")
        put("protocol", "blackhole")
        put("settings", buildJsonObject {})
    }
    rules.addAll(routingRules(settings.routing))
    val dns = dnsBlockOrDefault(settings.dns, lane.kind != LaneKind.VEEPN)
    if (tunFd != null) routeDns(outbounds, rules, listOf("tun-in"))
    val document = buildJsonObject {
        put("log", buildJsonObject { put("loglevel", settings.logLevel.label) })
        put("inbounds", JsonArray(inbounds))
        put("outbounds", JsonArray(outbounds))
        put("routing", buildJsonObject {
            put("domainStrategy", "AsIs")
            put("rules", JsonArray(rules))
        })
        put("dns", dns)
        fakeDnsBlock(settings.dns)?.let { put("fakeDns", it) }
    }.toMutableMap()
    addMetrics(document, metricsPort)
    return EngineConfig(
        EngineKind.FERROX,
        prettyJson.encodeToString(JsonElement.serializer(), JsonObject(document)),
        Protocol.UNKNOWN,
    )
}

fun psiphonRegionConfig(laneDir: File): String {
    val lane = LaneSettings(kind = LaneKind.PSIPHON)
    val document = buildJsonObject {
        put("inbounds", buildJsonArray {})
        put("outbounds", buildJsonArray { add(psiphonLane(lane, laneDir, null)) })
    }
    return prettyJson.encodeToString(JsonElement.serializer(), document)
}

internal const val WARP_HOP_TAG = "ferrox-warp-hop"

private fun laneOutbound(
    lane: LaneSettings,
    laneDir: File,
    foxy: FoxyAccount?,
    upstream: String?,
): JsonObject = when (lane.kind) {
    LaneKind.OFF -> throw ConfigException("no lane selected")
    LaneKind.FOXY -> foxyLane(lane, laneDir, foxy, upstream)
    LaneKind.VEEPN -> veepnLane(lane, laneDir, upstream)
    LaneKind.PSIPHON, LaneKind.PSIPHON_CDN -> psiphonLane(lane, laneDir, upstream)
    LaneKind.OPERA -> operaLane(lane, laneDir, upstream)
    LaneKind.WARP -> warpOutbound(lane, laneDir)
}

private fun foxyLane(
    lane: LaneSettings,
    laneDir: File,
    foxy: FoxyAccount?,
    upstream: String?,
): JsonObject {
    val account = foxy ?: throw ConfigException("Foxy needs a saved account")
    if (account.email.isBlank()) throw ConfigException("Foxy needs an account email")
    val token = File(laneDir, "foxy-token.json").takeIf { it.isFile }
    if (account.password.isEmpty() && token == null) {
        throw ConfigException("Foxy needs a password or a stored browser grant")
    }
    val settings = buildJsonObject {
        put("email", account.email)
        put("password", account.password)
        put("country", lane.region.uppercase())
        put("carrier", lane.carrier)
        if (lane.city.isNotEmpty()) put("city", lane.city.uppercase())
        token?.let { put("tokenFile", it.absolutePath) }
        upstream?.let { put("upstreamProxy", it) }
    }
    return buildJsonObject {
        put("protocol", "foxy")
        put("settings", settings)
    }
}

private fun veepnLane(lane: LaneSettings, laneDir: File, upstream: String?): JsonObject {
    val settings = buildJsonObject {
        if (lane.region.isNotEmpty()) put("region", lane.region.lowercase())
        stableUdid(laneDir).takeIf { it.isNotEmpty() }?.let { put("udid", it) }
        upstream?.let { put("upstreamProxy", it) }
    }
    return buildJsonObject {
        put("protocol", "veepn")
        put("settings", settings)
    }
}

private fun psiphonLane(
    lane: LaneSettings,
    laneDir: File,
    upstream: String?,
    udp: Boolean = false,
): JsonObject {
    val dataRoot = File(laneDir, "psiphon").apply { mkdirs() }
    val settings = buildJsonObject {
        put("dataRootDirectory", dataRoot.absolutePath)
        if (udp) put("listen", "127.0.0.1:0")
        if (lane.region.isNotEmpty()) put("region", lane.region.uppercase())
        if (lane.kind == LaneKind.PSIPHON_CDN) put("protocolSelection", "cdn_fronting")
        if (lane.psiphonProtocol.isNotEmpty()) put("protocolSelection", lane.psiphonProtocol)
        upstream?.let { put("upstreamProxy", it) }
    }
    return buildJsonObject {
        put("protocol", "psiphon")
        put("settings", settings)
    }
}

private fun operaLane(lane: LaneSettings, laneDir: File, upstream: String?): JsonObject {
    val dir = File(laneDir, "opera").apply { mkdirs() }
    val region = lane.region.trim()
    val country = if (region.isEmpty() || region.equals("auto", ignoreCase = true)) {
        "auto"
    } else {
        region.uppercase()
    }
    val settings = buildJsonObject {
        put("country", country)
        put("stateFile", File(dir, "state.json").absolutePath)
        put("apiCacheFile", File(dir, "api-cache.json").absolutePath)
        upstream?.let { put("upstreamProxy", it) }
    }
    return buildJsonObject {
        put("protocol", "opera")
        put("settings", settings)
    }
}

private fun warpOutbound(lane: LaneSettings, laneDir: File): JsonObject {
    val identity = File(laneDir, "warp-identity.json")
    val mode = lane.warpMode.ifEmpty { "auto" }
    val settings = buildJsonObject {
        put("identityFile", identity.absolutePath)
        put("register", true)
        put("mode", mode)
        if (mode == "gool-classic") put("scan", "balanced")
    }
    return buildJsonObject {
        put("protocol", "warp")
        put("settings", settings)
    }
}

private fun applyUdpVia(
    lane: LaneSettings,
    laneDir: File,
    outbounds: MutableList<JsonElement>,
    rules: MutableList<JsonElement>,
) {
    val rule = when (lane.udpVia) {
        "", "foxy" -> return
        "direct" -> {
            outbounds += buildJsonObject {
                put("tag", "udp-direct")
                put("protocol", "freedom")
            }
            buildJsonObject {
                put("type", "field")
                put("network", "udp")
                put("outboundTag", "udp-direct")
            }
        }
        "block" -> {
            outbounds += buildJsonObject {
                put("tag", "udp-block")
                put("protocol", "blackhole")
            }
            buildJsonObject {
                put("type", "field")
                put("network", "udp")
                put("outboundTag", "udp-block")
            }
        }
        "warp" -> {
            if (outbounds.none { (it as? JsonObject)?.get("tag") == JsonPrimitive("warp") }) {
                outbounds += tagged(warpOutbound(lane, laneDir), "warp")
            }
            buildJsonObject {
                put("type", "field")
                put("network", "udp")
                put("outboundTag", "warp")
            }
        }
        "psiphon", "psiphon-cdn" -> {
            val kind = if (lane.udpVia == "psiphon-cdn") LaneKind.PSIPHON_CDN else LaneKind.PSIPHON
            val tag = "udp-${lane.udpVia}"
            outbounds += tagged(psiphonLane(lane.copy(kind = kind), laneDir, null, udp = true), tag)
            buildJsonObject {
                put("type", "field")
                put("network", "udp")
                put("outboundTag", tag)
            }
        }
        else -> throw ConfigException("unknown UDP lane `${lane.udpVia}`")
    }
    rules.add(rule)
}

private fun stableUdid(laneDir: File): String {
    val path = File(laneDir, "veepn.udid")
    val existing = runCatching { path.readText().trim() }.getOrNull().orEmpty()
    if (existing.isNotEmpty()) return existing
    val value = UUID.randomUUID().toString()
    bestEffort {
        path.parentFile?.mkdirs()
        path.writeText(value)
    }
    return value
}

private fun ephemeralPort(): Int =
    ServerSocket(0, 0, InetAddress.getByName("127.0.0.1")).use { it.localPort }

private fun validationPort(settings: Settings): Int =
    settings.engineSocksPort.takeIf { it in 1..65535 } ?: 1080

fun prepareForValidation(text: String, settings: Settings): String {
    val value = runCatching { json.parseToJsonElement(text) as? JsonObject }.getOrNull() ?: return text
    val port = validationPort(settings)
    return when {
        value.containsKey("inbounds") || value.containsKey("outbounds") -> {
            val document = value.toMutableMap()
            prepareDocument(document, settings, port, null, null)
            prettyJson.encodeToString(JsonElement.serializer(), JsonObject(document))
        }
        value.containsKey("protocol") -> {
            val document = xrayDocument(value, settings, port, null, null)
            prettyJson.encodeToString(JsonElement.serializer(), document)
        }
        value.containsKey("type") -> {
            val outbound = translateOutbound(value)
                ?: throw ConfigException("the sing-box or Clash outbound cannot be translated")
            val document = xrayDocument(outbound, settings, port, null, null)
            prettyJson.encodeToString(JsonElement.serializer(), document)
        }
        else -> text
    }
}

private fun buildRaw(
    raw: String,
    protocol: Protocol,
    settings: Settings,
    socksPort: Int,
    tunFd: Int?,
    metricsPort: Int?,
    chosenOutbound: Int = -1,
): EngineConfig {
    val value = runCatching { json.parseToJsonElement(raw) }.getOrNull() as? JsonObject
        ?: throw ConfigException("raw outbound is not JSON")
    if (value.containsKey("inbounds") || value.containsKey("outbounds")) {
        val document = normalizedXrayDocument(value).toMutableMap()
        prepareDocument(document, settings, socksPort, tunFd, metricsPort, chosenOutbound)
        return EngineConfig(
            EngineKind.FERROX,
            prettyJson.encodeToString(JsonElement.serializer(), JsonObject(document)),
            protocol,
        )
    }
    if (value.containsKey("protocol")) {
        val document = xrayDocument(
            normalizedXrayOutbound(value),
            settings,
            socksPort,
            tunFd,
            metricsPort,
        )
        return EngineConfig(EngineKind.FERROX, prettyJson.encodeToString(JsonElement.serializer(), document), protocol)
    }
    if (value.containsKey("type")) {
        val outbound = translateOutbound(value)
            ?: throw ConfigException("raw outbound could not be translated to xray")
        val document = xrayDocument(outbound, settings, socksPort, tunFd, metricsPort)
        return EngineConfig(EngineKind.FERROX, prettyJson.encodeToString(JsonElement.serializer(), document), protocol)
    }
    throw ConfigException("raw outbound has neither `protocol` (xray) nor `type` (sing-box/clash)")
}

private fun translateOutbound(value: JsonObject): JsonObject? {
    val type = value.str("type")?.lowercase()
    if (type == "sstp" || type == "sstp-client" || type == "slipstream") {
        val outbound = value.toMutableMap()
        outbound.remove("type")
        if (type == "slipstream" && !outbound.containsKey("settings")) {
            val settings = outbound.filterKeys { it != "protocol" }
            outbound.keys.retainAll { it == "protocol" }
            outbound["settings"] = JsonObject(settings)
        }
        outbound["protocol"] = JsonPrimitive(if (type == "sstp-client") "sstp" else type)
        return JsonObject(outbound)
    }
    val pair = if (value.containsKey("server_port") ||
        (type == "wireguard" && value.containsKey("peers"))
    ) {
        shareFromSingBox(value)
    } else {
        shareFromClash(value)
    }
    return pair?.let { (protocol, share) -> outboundFromShare(share, protocol) }
}

private fun shareFromSingBox(value: JsonObject): Pair<Protocol, Share>? {
    val type = value.str("type")?.lowercase() ?: return null
    val peer = (value["peers"] as? JsonArray)?.firstOrNull() as? JsonObject
    val server = (value.str("server") ?: peer?.str("server") ?: peer?.str("address"))
        ?.removeSurrounding("[", "]") ?: return null
    val port = value.int("server_port") ?: value.int("port")
        ?: peer?.int("server_port") ?: peer?.int("port") ?: 0
    val params = mutableMapOf<String, String>()

    val tls = value.obj("tls")
    if (tls != null && tls.bool("enabled") == true) {
        val reality = tls.obj("reality")
        if (reality != null && reality.bool("enabled") == true) {
            params["security"] = "reality"
            reality.str("public_key")?.let { params["pbk"] = it }
            reality.str("short_id")?.let { params["sid"] = it }
        } else {
            params["security"] = "tls"
        }
        (tls.str("server_name") ?: tls.str("peer"))?.let { params["sni"] = it }
        if (tls.bool("insecure") == true || tls.bool("allow_insecure") == true ||
            tls.bool("skip_verify") == true
        ) {
            params["allowinsecure"] = "1"
        }
        tls.arr("alpn")?.let { alpn ->
            params["alpn"] = alpn.mapNotNull { it.stringOrNull() }.joinToString(",")
        }
        tls.obj("utls")?.str("fingerprint")?.let { params["fp"] = it }
        val pinned = tls.str("pinnedPeerCertSha256") ?: tls.str("pinned_peer_cert_sha256")
            ?: tls.str("pcs")
        if (pinned != null) {
            params["pinnedPeerCertSha256"] = pinned
        } else {
            val pins = tls.strings("certificate_sha256")
            if (pins.isNotEmpty()) params["pinnedPeerCertSha256"] = pins.joinToString(",")
        }
        (tls.str("ech") ?: tls.str("echConfigList")
            ?: tls.obj("ech")?.takeIf { it.bool("enabled") != false }?.str("config"))?.let {
            params["ech"] = it
        }
        (tls.str("vcn") ?: tls.str("verifyPeerCertByName")
            ?: tls.str("verify_peer_cert_by_name"))?.let { params["vcn"] = it }
    }

    val transport = value.obj("transport")
    if (transport != null) {
        transport.str("type")?.let { params["type"] = it }
        transport.str("path")?.let { params["path"] = it }
        transport.obj("headers")?.str("Host")?.let { params["host"] = it }
        transport.str("service_name")?.let { params["servicename"] = it }
        transport.str("host")?.let { params["host"] = it }
    }

    val protocol = when (type) {
        "vless" -> Protocol.VLESS
        "vmess" -> Protocol.VMESS
        "trojan" -> Protocol.TROJAN
        "shadowsocks", "ss" -> if (value.str("method")?.startsWith("2022-") == true) {
            Protocol.SHADOWSOCKS2022
        } else {
            Protocol.SHADOWSOCKS
        }
        "hysteria", "hy" -> Protocol.HYSTERIA
        "hysteria2", "hy2" -> Protocol.HYSTERIA2
        "tuic" -> Protocol.TUIC
        "juicity" -> Protocol.JUICITY
        "anytls" -> Protocol.ANYTLS
        "shadowtls", "shadow-tls" -> Protocol.SHADOWTLS
        "naive", "naive+https", "naive+http" -> Protocol.NAIVE
        "snell" -> Protocol.SNELL
        "wireguard", "wg" -> Protocol.WIREGUARD
        "ssh" -> Protocol.SSH
        "socks" -> Protocol.SOCKS
        "http" -> Protocol.HTTP
        "ikev2", "ikev2-client" -> Protocol.IKEV2
        else -> return null
    }

    if (protocol == Protocol.SSH) {
        for (field in listOf(
            "private_key",
            "private_key_path",
            "host_key",
            "host_key_algorithms",
            "client_version",
        )) {
            value.str(field)?.let { params[field] = it }
        }
    }

    val userinfo = when (protocol) {
        Protocol.VLESS, Protocol.VMESS -> value.str("uuid") ?: return null
        Protocol.TROJAN -> value.str("password") ?: return null
        Protocol.SHADOWSOCKS, Protocol.SHADOWSOCKS2022 ->
            "${value.str("method") ?: ""}:${value.str("password") ?: ""}"
        Protocol.HYSTERIA, Protocol.HYSTERIA2 ->
            value.str("auth_str") ?: value.str("password") ?: ""
        Protocol.TUIC -> "${value.str("uuid") ?: ""}:${value.str("password") ?: ""}"
        Protocol.JUICITY -> "${value.str("uuid") ?: return null}:${value.str("password") ?: ""}"
        Protocol.ANYTLS, Protocol.SHADOWTLS -> value.str("password") ?: return null
        Protocol.NAIVE -> "${value.str("username") ?: ""}:${value.str("password") ?: ""}"
        Protocol.SNELL -> value.str("psk") ?: value.str("password") ?: return null
        Protocol.WIREGUARD -> value.str("private_key") ?: return null
        Protocol.SSH -> "${value.str("user") ?: ""}:${value.str("password") ?: ""}"
        Protocol.SOCKS, Protocol.HTTP -> "${value.str("username") ?: ""}:${value.str("password") ?: ""}"
        Protocol.OPENVPN, Protocol.OPENCONNECT, Protocol.SSTP, Protocol.SLIPSTREAM,
        Protocol.IKEV2, Protocol.UNKNOWN -> return null
    }

    when (protocol) {
        Protocol.VLESS -> value.str("flow")?.let { params["flow"] = it }
        Protocol.VMESS -> {
            params["aid"] = value.int("alter_id")?.toString() ?: "0"
            params["scy"] = value.str("security") ?: "auto"
        }
        Protocol.SHADOWSOCKS, Protocol.SHADOWSOCKS2022 -> {
            value.str("plugin")?.let { params["plugin"] = it }
            value.str("plugin_opts")?.let { params["plugin_opts"] = it }
        }
        Protocol.HYSTERIA, Protocol.HYSTERIA2 -> {
            value.int("up_mbps")?.let { params["up"] = it.toString() }
            value.int("down_mbps")?.let { params["down"] = it.toString() }
            value.obj("obfs")?.let { obfs ->
                obfs.str("type")?.let { params["obfs"] = it }
                obfs.str("password")?.let { params["obfs-password"] = it }
            }
        }
        Protocol.TUIC -> {
            value.str("congestion_control")?.let { params["congestion"] = it }
            value.str("udp_relay_mode")?.let { params["udp_relay_mode"] = it }
            if (value.bool("zero_rtt_handshake") == true) params["zero_rtt_handshake"] = "1"
        }
        Protocol.JUICITY -> {
            (value.str("congestion_control") ?: value.str("congestion"))?.let {
                params["congestion_control"] = it
            }
            (value.str("enable_0rtt") ?: value.str("zero-rtt")
                ?: value.str("zero_rtt_handshake"))?.let { params["enable_0rtt"] = it }
            (value.str("keep_alive_interval") ?: value.str("heartbeat"))?.let {
                params["keep_alive_interval"] = it
            }
            (value.str("pinned_certchain_sha256") ?: value.str("pinnedCertChainSha256")
                ?: value.str("pinnedcertchainsha256"))?.let {
                params["pinned_certchain_sha256"] = it
            }
            value.str("underlay")?.let { params["underlay"] = it }
            (value.str("vcn") ?: value.str("verify_peer_cert_by_name"))?.let {
                params["vcn"] = it
            }
        }
        Protocol.SNELL -> {
            value.int("version")?.let { params["version"] = it.toString() }
            (value.str("obfs_mode") ?: value.str("obfs"))?.let { params["obfs"] = it }
            (value.str("obfs_host") ?: value.str("obfs-host"))?.let { params["obfs-host"] = it }
            value.str("obfs_uri")?.let { params["obfs-uri"] = it }
            value.str("mode")?.let { params["mode"] = it }
            value.str("userkey")?.let { params["userkey"] = it }
            if (value.bool("reuse") == true) params["reuse"] = "1"
        }
        Protocol.SHADOWTLS -> {
            value.int("version")?.let { params["version"] = it.toString() }
        }
        Protocol.WIREGUARD -> {
            (value.str("peer_public_key") ?: peer?.str("public_key"))?.let { params["publickey"] = it }
            val local = value.arr("local_address")?.mapNotNull { it.stringOrNull() } ?: emptyList()
            if (local.isNotEmpty()) params["address"] = local.joinToString(",")
            value.int("mtu")?.let { params["mtu"] = it.toString() }
            params["endpoint"] = if (server.contains(':')) "[$server]:$port" else "$server:$port"
            value.int("persistent_keepalive_interval")?.let { params["keepalive"] = it.toString() }
            value.str("pre_shared_key")?.let { params["presharedkey"] = it }
            val reserved = value.strings("reserved")
            if (reserved.isNotEmpty()) params["reserved"] = reserved.joinToString(",")
            val allowed = (
                peer?.strings("allowedIPs").orEmpty() +
                    peer?.strings("allowed_ips").orEmpty() +
                    value.strings("allowedIPs") +
                    value.strings("allowed_ips")
                ).map { it.trim() }.filter { it.isNotEmpty() }
            if (allowed.isNotEmpty()) params["allowedIPs"] = allowed.joinToString(",")
        }
        else -> Unit
    }

    val name = value.str("tag") ?: type
    return protocol to Share(userinfo, server, port, params, name)
}

private fun shareFromClash(value: JsonObject): Pair<Protocol, Share>? {
    val type = value.str("type")?.lowercase() ?: return null
    val server = value.str("server")?.removeSurrounding("[", "]") ?: return null
    val port = value.int("port") ?: 0
    val params = mutableMapOf<String, String>()

    value.str("network")?.let { params["type"] = it }
    if (value.bool("tls") == true) {
        params["security"] = "tls"
        if (value.bool("skip-cert-verify") == true) params["allowinsecure"] = "1"
        value.arr("alpn")?.let { alpn ->
            params["alpn"] = alpn.mapNotNull { it.stringOrNull() }.joinToString(",")
        }
    }
    (value.str("servername") ?: value.str("sni"))?.let { params["sni"] = it }
    value.str("client-fingerprint")?.let { params["fp"] = it }
    value.obj("ws-opts")?.let { ws ->
        ws.str("path")?.let { params["path"] = it }
        ws.obj("headers")?.str("Host")?.let { params["host"] = it }
    }
    value.obj("grpc-opts")?.str("grpc-service-name")?.let { params["servicename"] = it }
    value.obj("reality-opts")?.let { reality ->
        params["security"] = "reality"
        reality.str("public-key")?.let { params["pbk"] = it }
        reality.str("short-id")?.let { params["sid"] = it }
    }

    val protocol = when (type) {
        "vless" -> Protocol.VLESS
        "vmess" -> Protocol.VMESS
        "trojan" -> Protocol.TROJAN
        "ss", "shadowsocks" -> if (value.str("cipher")?.startsWith("2022-") == true) {
            Protocol.SHADOWSOCKS2022
        } else {
            Protocol.SHADOWSOCKS
        }
        "ss2022" -> Protocol.SHADOWSOCKS2022
        "hysteria", "hy" -> Protocol.HYSTERIA
        "hysteria2", "hy2" -> Protocol.HYSTERIA2
        "tuic" -> Protocol.TUIC
        "juicity" -> Protocol.JUICITY
        "anytls" -> Protocol.ANYTLS
        "shadowtls", "shadow-tls" -> Protocol.SHADOWTLS
        "naive", "naive+https", "naive+http" -> Protocol.NAIVE
        "snell" -> Protocol.SNELL
        "wireguard", "wg" -> Protocol.WIREGUARD
        "ssh" -> Protocol.SSH
        "socks", "socks5", "socks5h" -> Protocol.SOCKS
        "http" -> Protocol.HTTP
        "ikev2", "ikev2-client" -> Protocol.IKEV2
        else -> return null
    }

    if (protocol == Protocol.SSH) {
        for ((field, param) in listOf(
            "private-key" to "private_key",
            "host-key" to "host_key",
            "host-key-algorithms" to "host_key_algorithms",
            "client-version" to "client_version",
        )) {
            value.str(field)?.let { params[param] = it }
        }
    }

    val userinfo = when (protocol) {
        Protocol.VLESS, Protocol.VMESS -> value.str("uuid") ?: return null
        Protocol.TROJAN -> value.str("password") ?: return null
        Protocol.SHADOWSOCKS, Protocol.SHADOWSOCKS2022 ->
            "${value.str("cipher") ?: ""}:${value.str("password") ?: ""}"
        Protocol.HYSTERIA, Protocol.HYSTERIA2 ->
            value.str("auth-str") ?: value.str("auth") ?: value.str("password") ?: ""
        Protocol.TUIC -> "${value.str("uuid") ?: ""}:${value.str("password") ?: ""}"
        Protocol.JUICITY -> "${value.str("uuid") ?: return null}:${value.str("password") ?: ""}"
        Protocol.ANYTLS, Protocol.SHADOWTLS -> value.str("password") ?: return null
        Protocol.NAIVE -> "${value.str("username") ?: ""}:${value.str("password") ?: ""}"
        Protocol.SNELL -> value.str("psk") ?: value.str("password") ?: return null
        Protocol.WIREGUARD -> value.str("private-key") ?: return null
        Protocol.SSH -> "${value.str("username") ?: ""}:${value.str("password") ?: ""}"
        Protocol.SOCKS, Protocol.HTTP -> "${value.str("username") ?: ""}:${value.str("password") ?: ""}"
        Protocol.OPENVPN, Protocol.OPENCONNECT, Protocol.SSTP, Protocol.SLIPSTREAM,
        Protocol.IKEV2, Protocol.UNKNOWN -> return null
    }

    when (protocol) {
        Protocol.VLESS -> value.str("flow")?.let { params["flow"] = it }
        Protocol.VMESS -> {
            params["aid"] = value.int("alterId")?.toString() ?: "0"
            params["scy"] = value.str("cipher") ?: "auto"
        }
        Protocol.SHADOWSOCKS, Protocol.SHADOWSOCKS2022 -> {
            value.str("plugin")?.let { params["plugin"] = it }
            val pluginOpts = value.str("plugin-opts") ?: value.str("plugin_opts")
                ?: value.obj("plugin-opts")?.entries?.joinToString(";") { entry ->
                    "${entry.key}=${entry.value.stringOrNull() ?: entry.value.toString()}"
                }
            pluginOpts?.let { params["plugin_opts"] = it }
        }
        Protocol.HYSTERIA, Protocol.HYSTERIA2 -> {
            value.str("up")?.let { params["up"] = it }
            value.str("down")?.let { params["down"] = it }
            value.str("obfs")?.let { params["obfs"] = it }
            (value.str("obfs-password") ?: value.str("obfs_password"))?.let {
                params["obfs-password"] = it
            }
            if (value.bool("skip-cert-verify") == true) params["insecure"] = "1"
        }
        Protocol.TUIC -> {
            (value.str("udp-relay-mode") ?: value.str("udp_relay_mode"))?.let {
                params["udp_relay_mode"] = it
            }
            (value.str("congestion-controller") ?: value.str("congestion"))?.let {
                params["congestion"] = it
            }
            if (value.bool("skip-cert-verify") == true) params["insecure"] = "1"
            if (value.bool("zero-rtt") == true || value.bool("zero_rtt_handshake") == true) {
                params["zero_rtt_handshake"] = "1"
            }
        }
        Protocol.JUICITY -> {
            (value.str("congestion-controller") ?: value.str("congestion_control")
                ?: value.str("congestion"))?.let { params["congestion_control"] = it }
            (value.str("enable-0rtt") ?: value.str("enable_0rtt") ?: value.str("zero-rtt")
                ?: value.str("zero_rtt_handshake"))?.let { params["enable_0rtt"] = it }
            (value.str("keep-alive-interval") ?: value.str("keep_alive_interval")
                ?: value.str("heartbeat"))?.let { params["keep_alive_interval"] = it }
            (value.str("pinned-certchain-sha256") ?: value.str("pinned_certchain_sha256")
                ?: value.str("pinnedCertChainSha256"))?.let {
                params["pinned_certchain_sha256"] = it
            }
            value.str("underlay")?.let { params["underlay"] = it }
            if (value.bool("skip-cert-verify") == true || value.bool("allow_insecure") == true ||
                value.bool("insecure") == true
            ) {
                params["insecure"] = "1"
            }
            (value.str("pinnedPeerCertSha256") ?: value.str("pinned_peer_cert_sha256")
                ?: value.str("pcs") ?: value.str("certificate_sha256"))?.let {
                params["pinnedPeerCertSha256"] = it
            }
            (value.str("ech") ?: value.str("echConfigList")
                ?: value.obj("ech")?.takeIf { it.bool("enabled") != false }?.str("config"))?.let {
                params["ech"] = it
            }
            (value.str("vcn") ?: value.str("verifyPeerCertByName")
                ?: value.str("verify_peer_cert_by_name"))?.let { params["vcn"] = it }
            (value.str("peer") ?: value.str("sni") ?: value.str("servername"))?.let {
                params["sni"] = it
            }
        }
        Protocol.SNELL -> {
            value.int("version")?.let { params["version"] = it.toString() }
            value.str("obfs")?.let { params["obfs"] = it }
            (value.str("obfs-host") ?: value.str("obfs_host"))?.let { params["obfs-host"] = it }
            if (value.bool("reuse") == true) params["reuse"] = "1"
        }
        Protocol.WIREGUARD -> {
            value.str("public-key")?.let { params["publickey"] = it }
            val addresses = mutableListOf<String>()
            value.str("ip")?.let { addresses += it }
            value.str("ipv6")?.let { addresses += it }
            if (addresses.isNotEmpty()) params["address"] = addresses.joinToString(",")
            value.int("mtu")?.let { params["mtu"] = it.toString() }
            value.int("persistent-keepalive")?.let { params["keepalive"] = it.toString() }
            (value.str("pre-shared-key") ?: value.str("presharedkey"))?.let {
                params["presharedkey"] = it
            }
            val reserved = value.strings("reserved")
            if (reserved.isNotEmpty()) params["reserved"] = reserved.joinToString(",")
            val allowed = (
                value.strings("allowed-ips") +
                    value.strings("allowed_ips") +
                    value.strings("allowedIPs")
                ).map { it.trim() }.filter { it.isNotEmpty() }
            if (allowed.isNotEmpty()) params["allowedIPs"] = allowed.joinToString(",")
            params["endpoint"] = if (server.contains(':')) "[$server]:$port" else "$server:$port"
        }
        else -> Unit
    }

    val name = value.str("name") ?: type
    return protocol to Share(userinfo, server, port, params, name)
}

private data class Share(
    val userinfo: String,
    val host: String,
    val port: Int,
    val params: Map<String, String>,
    val name: String,
)

private fun splitShare(link: String): Share {
    val schemeEnd = link.indexOf("://")
    if (schemeEnd <= 0) throw ConfigException("a share link needs a scheme")
    val scheme = link.substring(0, schemeEnd).lowercase()
    val defaultPort = when (scheme) {
        "http" -> 80
        "https" -> 443
        "socks", "socks5", "socks5h" -> 1080
        "ss", "ss2022", "shadowsocks", "snell" -> 8388
        "wireguard", "wg" -> 51820
        "ssh" -> 22
        else -> 443
    }
    val rest = link.substring(schemeEnd + 3)
    val hash = rest.indexOf('#')
    val name = if (hash >= 0) percentDecode(rest.substring(hash + 1)) else ""
    val beforeHash = if (hash >= 0) rest.substring(0, hash) else rest
    val question = beforeHash.indexOf('?')
    val beforeQuery = if (question >= 0) beforeHash.substring(0, question) else beforeHash
    val query = if (question >= 0) beforeHash.substring(question + 1) else ""
    val at = beforeQuery.lastIndexOf('@')
    if ((scheme == "ss" || scheme == "ss2022" || scheme == "shadowsocks") && at < 0) {
        val legacy = legacyShadowsocks(beforeQuery)
            ?: throw ConfigException("ss: body is not a legacy base64 share link")
        return legacy.copy(name = name)
    }
    val userinfo = if (at >= 0) percentDecode(beforeQuery.substring(0, at)) else ""
    val hostPort = if (at >= 0) beforeQuery.substring(at + 1) else beforeQuery
    val host: String
    val port: Int
    if (hostPort.startsWith("[")) {
        val close = hostPort.indexOf(']')
        if (close < 0) throw ConfigException("a share link has an unterminated IPv6 host")
        host = hostPort.substring(1, close)
        if (close + 1 < hostPort.length && hostPort[close + 1] != ':') {
            throw ConfigException("a share link has trailing text after an IPv6 host")
        }
        port = if (close + 1 < hostPort.length) {
            val portText = hostPort.substring(close + 2)
            portText.toIntOrNull() ?: throw ConfigException("`$portText` is not a port")
        } else {
            defaultPort
        }
    } else {
        val colon = hostPort.lastIndexOf(':')
        if (colon >= 0 && hostPort.indexOf(':') != colon) {
            throw ConfigException("a share link must bracket an IPv6 host")
        }
        if (colon >= 0) {
            host = hostPort.substring(0, colon)
            val portText = hostPort.substring(colon + 1)
            port = portText.toIntOrNull() ?: throw ConfigException("`$portText` is not a port")
        } else {
            host = hostPort
            port = defaultPort
        }
    }
    if (host.isEmpty() || host.any { it.isWhitespace() || it == '/' || it == '?' || it == '#' }) {
        throw ConfigException("a share link has an invalid host")
    }
    val cleanHost = host
    val params = mutableMapOf<String, String>()
    for (pair in query.split('&')) {
        if (pair.isEmpty()) continue
        val equals = pair.indexOf('=')
        val key = if (equals >= 0) pair.substring(0, equals) else pair
        val value = if (equals >= 0) pair.substring(equals + 1) else ""
        params[percentDecode(key)] = percentDecode(value)
    }
    return Share(userinfo, cleanHost, port, params, name)
}

private fun legacyShadowsocks(encoded: String): Share? {
    val decoded = decodeBase64(encoded) ?: return null
    val question = decoded.indexOf('?')
    val body = if (question >= 0) decoded.substring(0, question) else decoded
    val at = body.lastIndexOf('@')
    if (at < 0) return null
    val userinfo = body.substring(0, at)
    val parsed = parseImportAuthority(body.substring(at + 1), 8388) ?: return null
    val params = mutableMapOf<String, String>()
    if (question >= 0) {
        for (pair in decoded.substring(question + 1).split('&')) {
            if (pair.isEmpty()) continue
            val equals = pair.indexOf('=')
            val key = if (equals >= 0) pair.substring(0, equals) else pair
            val value = if (equals >= 0) pair.substring(equals + 1) else ""
            params[percentDecode(key)] = percentDecode(value)
        }
    }
    return Share(userinfo, parsed.host, parsed.port, params, "")
}

private fun get(share: Share, key: String): String? =
    (share.params[key] ?: share.params.entries.firstOrNull { it.key.equals(key, true) }?.value)
        ?.takeIf { it.isNotEmpty() }

private fun truthy(value: String?): Boolean =
    value == "1" || value == "true" || value == "yes" || value == "on"

private fun userinfo(share: Share): Pair<String, String?> {
    val colon = share.userinfo.indexOf(':')
    return if (colon >= 0) {
        share.userinfo.substring(0, colon) to share.userinfo.substring(colon + 1)
    } else {
        share.userinfo to null
    }
}

private fun outboundFromLink(link: String, protocol: Protocol): JsonObject {
    if (protocol == Protocol.VMESS) return vmessOutbound(link)
    val share = splitShare(link)
    return outboundFromShare(share, protocol)
}

private fun outboundFromShare(share: Share, protocol: Protocol): JsonObject = when (protocol) {
    Protocol.VLESS -> vlessOutbound(share)
    Protocol.VMESS -> vmessOutboundFromShare(share)
    Protocol.TROJAN -> trojanOutbound(share)
    Protocol.SHADOWSOCKS, Protocol.SHADOWSOCKS2022 -> shadowsocksOutbound(share)
    Protocol.SOCKS -> serverOutbound("socks", share)
    Protocol.SSH -> sshOutbound(share)
    Protocol.HTTP -> serverOutbound("http", share)
    Protocol.HYSTERIA, Protocol.HYSTERIA2 -> hysteriaOutbound(share, protocol)
    Protocol.TUIC -> tuicOutbound(share)
    Protocol.JUICITY -> juicityOutbound(share)
    Protocol.ANYTLS -> anytlsOutbound(share)
    Protocol.SHADOWTLS -> shadowtlsOutbound(share)
    Protocol.NAIVE -> naiveOutbound(share)
    Protocol.SNELL -> snellOutbound(share)
    Protocol.WIREGUARD -> wireguardOutbound(share)
    Protocol.OPENVPN, Protocol.OPENCONNECT, Protocol.SSTP, Protocol.SLIPSTREAM,
    Protocol.IKEV2 -> throw ConfigException("this protocol needs a raw outbound")
    Protocol.UNKNOWN -> throw ConfigException("an unknown protocol needs a raw outbound")
}

private fun vlessOutbound(share: Share): JsonObject {
    val uuid = share.userinfo
    val user = buildJsonObject {
        put("id", uuid)
        put("encryption", get(share, "encryption") ?: "none")
        get(share, "flow")?.let { put("flow", it) }
    }
    return buildJsonObject {
        put("protocol", "vless")
        put("settings", buildJsonObject {
            put("vnext", buildJsonArray {
                add(buildJsonObject {
                    put("address", share.host)
                    put("port", share.port)
                    put("users", buildJsonArray { add(user) })
                })
            })
        })
        put("streamSettings", streamFromShare(share))
    }
}

private fun vmessOutbound(link: String): JsonObject {
    val clean = link.trim()
    val body = clean.substringAfter("://", clean).split('#').first()
    if (body.substringBefore('?').contains('@')) return vmessOutboundFromShare(splitShare(clean))
    val decoded = decodeBase64(body) ?: throw ConfigException("vmess: body is not base64")
    val value = runCatching { json.parseToJsonElement(decoded) }.getOrNull() as? JsonObject
        ?: throw ConfigException("vmess: body is not JSON")
    val text = { key: String -> value.str(key) ?: "" }
    val port = value.int("port") ?: value.str("port")?.toIntOrNull() ?: 0
    val net = text("net").ifEmpty { "tcp" }.lowercase()
    val tls = text("tls")
    val params = mutableMapOf<String, String>()
    params["type"] = net
    params["security"] = if (tls.equals("tls", ignoreCase = true)) "tls" else "none"
    if (tls.equals("tls", ignoreCase = true)) {
        params["sni"] = text("sni").ifEmpty { text("host") }
        if (text("alpn").isNotEmpty()) params["alpn"] = text("alpn")
        if (text("fp").isNotEmpty()) params["fp"] = text("fp")
    }
    when (net) {
        "ws" -> {
            params["path"] = text("path").ifEmpty { "/" }
            params["host"] = text("host")
        }
        "grpc" -> params["servicename"] = text("path")
        "httpupgrade" -> {
            params["path"] = text("path")
            params["host"] = text("host")
        }
        "http", "h2", "h3" -> {
            params["path"] = text("path").ifEmpty { "/" }
            if (text("host").isNotEmpty()) params["host"] = text("host")
            if (text("method").isNotEmpty()) params["method"] = text("method")
            normalizeHttpHeaders(value["headers"])?.let { params["headers"] = it.toString() }
        }
        "kcp" -> params["headertype"] = text("type")
        "quic" -> {
            params["quicsecurity"] = text("host")
            params["key"] = text("path")
            params["headertype"] = text("type")
        }
    }
    params["aid"] = value.int("aid")?.toString() ?: value.str("aid") ?: "0"
    params["scy"] = text("scy").ifEmpty { "auto" }
    val share = Share(text("id"), text("add").removeSurrounding("[", "]"), port, params, text("ps"))
    return vmessOutboundFromShare(share)
}

private fun vmessOutboundFromShare(share: Share): JsonObject {
    val uuid = share.userinfo.substringBefore(':')
    val aid = get(share, "aid")?.toIntOrNull() ?: 0
    val security = get(share, "scy") ?: "auto"
    val user = buildJsonObject {
        put("id", uuid)
        put("alterId", aid)
        put("security", security)
    }
    return buildJsonObject {
        put("protocol", "vmess")
        put("settings", buildJsonObject {
            put("vnext", buildJsonArray {
                add(buildJsonObject {
                    put("address", share.host)
                    put("port", share.port)
                    put("users", buildJsonArray { add(user) })
                })
            })
        })
        put("streamSettings", streamFromShare(share))
    }
}

private fun trojanOutbound(share: Share): JsonObject {
    val password = share.userinfo
    return buildJsonObject {
        put("protocol", "trojan")
        put("settings", buildJsonObject {
            put("servers", buildJsonArray {
                add(buildJsonObject {
                    put("address", share.host)
                    put("port", share.port)
                    put("password", password)
                })
            })
        })
        put("streamSettings", streamFromShare(share, trojan = true))
    }
}

private fun shadowsocksOutbound(share: Share): JsonObject {
    var userinfo = share.userinfo
    var host = share.host
    var port = share.port
    if (userinfo.isEmpty() && port == 0) {
        val decoded = decodeBase64(host) ?: throw ConfigException("ss: body is not base64")
        val at = decoded.lastIndexOf('@')
        if (at < 0) throw ConfigException("ss: legacy body needs method:password@host:port")
        userinfo = decoded.substring(0, at)
        val hostPort = decoded.substring(at + 1)
        val colon = hostPort.lastIndexOf(':')
        if (colon < 0) throw ConfigException("ss: legacy body needs a port")
        host = hostPort.substring(0, colon)
        port = hostPort.substring(colon + 1).toIntOrNull()
            ?: throw ConfigException("ss: legacy port is not a number")
    } else if (!userinfo.contains(':')) {
        userinfo = decodeBase64(userinfo) ?: userinfo
    }
    val method = userinfo.substringBefore(':')
    val password = userinfo.substringAfter(':', "")
    val server = buildJsonObject {
        put("address", host)
        put("port", port)
        put("method", method)
        put("password", password)
        get(share, "plugin")?.let { plugin ->
            val semi = plugin.indexOf(';')
            if (semi >= 0) {
                put("plugin", plugin.substring(0, semi))
                put("plugin_opts", plugin.substring(semi + 1))
            } else {
                put("plugin", plugin)
                get(share, "plugin_opts")?.let { put("plugin_opts", it) }
            }
        }
    }
    return buildJsonObject {
        put("protocol", "shadowsocks")
        put("settings", buildJsonObject {
            put("servers", buildJsonArray { add(server) })
        })
        put("streamSettings", streamFromShare(share))
    }
}

/// TLS pin/ECH entries every bespoke builder must carry: dropping the pin would silently widen trust to any CA-valid certificate for the SNI.
private fun pinEntries(share: Share): List<Pair<String, String>> {
    val out = mutableListOf<Pair<String, String>>()
    (get(share, "pinnedPeerCertSha256") ?: get(share, "pinned_peer_cert_sha256")
        ?: get(share, "pcs") ?: get(share, "certificate_sha256"))?.let {
        out += "pinnedPeerCertSha256" to it
    }
    get(share, "ech")?.let { out += "echConfigList" to it }
    return out
}

private fun serverOutbound(protocol: String, share: Share): JsonObject {
    val (user, pass) = userinfo(share)
    val server = buildJsonObject {
        put("address", share.host)
        put("port", share.port)
        if (user.isNotEmpty()) {
            put("users", buildJsonArray {
                add(buildJsonObject {
                    put("user", user)
                    put("pass", pass ?: "")
                })
            })
        }
    }
    return buildJsonObject {
        put("protocol", protocol)
        put("settings", buildJsonObject {
            put("servers", buildJsonArray { add(server) })
        })
        // A socks/http link's TLS/carrier settings reach the outbound: dropping them would dial plaintext under a link that asked for TLS.
        put("streamSettings", streamFromShare(share))
    }
}

private fun sshOutbound(share: Share): JsonObject {
    val (user, pass) = userinfo(share)
    val server = buildJsonObject {
        put("address", share.host)
        put("port", if (share.port == 0) 22 else share.port)
        if (user.isNotEmpty()) put("user", user)
        if (!pass.isNullOrEmpty()) put("password", pass)
        for (key in listOf(
            "private_key",
            "private_key_path",
            "host_key",
            "host_key_algorithms",
            "client_version",
        )) {
            get(share, key)?.let { put(key, it) }
        }
    }
    return buildJsonObject {
        put("protocol", "ssh")
        put("settings", buildJsonObject {
            put("servers", buildJsonArray { add(server) })
        })
    }
}

private fun hysteriaOutbound(share: Share, protocol: Protocol): JsonObject {
    val auth = share.userinfo
    val version = if (protocol == Protocol.HYSTERIA) 1 else 2
    val settings = buildJsonObject {
        put("version", version)
        put("address", share.host)
        put("port", share.port)
        put("auth", auth)
        get(share, "up")?.let { put("up", it) }
        get(share, "down")?.let { put("down", it) }
    }
    val sni = get(share, "sni") ?: get(share, "peer") ?: share.host
    val tls = buildJsonObject {
        put("serverName", sni)
        put("alpn", buildJsonArray { add("h3") })
        if (truthy(get(share, "insecure") ?: get(share, "allowinsecure"))) {
            put("allowInsecure", true)
        }
        get(share, "obfs")?.let { put("obfs", it) }
        (get(share, "obfs-password") ?: get(share, "obfs_password"))?.let {
            put("obfs-password", it)
        }
        for ((key, value) in pinEntries(share)) put(key, value)
    }
    return buildJsonObject {
        put("protocol", "hysteria")
        put("settings", settings)
        put("streamSettings", buildJsonObject {
            put("network", "hysteria")
            put("security", "tls")
            put("tlsSettings", tls)
            put("hysteriaSettings", buildJsonObject { put("version", version) })
        })
    }
}

private fun tuicOutbound(share: Share): JsonObject {
    val (uuid, password) = userinfo(share)
    val settings = buildJsonObject {
        put("address", share.host)
        put("port", share.port)
        put("uuid", uuid)
        put("password", password ?: "")
        (get(share, "udp_relay_mode") ?: get(share, "udp-relay-mode"))?.let { put("udp_relay_mode", it) }
        (get(share, "congestion_control") ?: get(share, "congestion"))?.let {
            put("congestion_control", it)
        }
        if (truthy(get(share, "zero_rtt_handshake") ?: get(share, "zero-rtt"))) {
            put("zero_rtt_handshake", true)
        }
    }
    val sni = get(share, "sni") ?: share.host
    val tls = buildJsonObject {
        put("serverName", sni)
        put("alpn", buildJsonArray { add("h3") })
        if (truthy(get(share, "allow_insecure") ?: get(share, "insecure"))) {
            put("allowInsecure", true)
        }
        for ((key, value) in pinEntries(share)) put(key, value)
    }
    return buildJsonObject {
        put("protocol", "tuic")
        put("settings", settings)
        put("streamSettings", buildJsonObject {
            put("security", "tls")
            put("tlsSettings", tls)
        })
    }
}

private fun juicityOutbound(share: Share): JsonObject {
    val (uuid, password) = userinfo(share)
    val settings = buildJsonObject {
        put("address", share.host)
        put("port", share.port)
        put("uuid", uuid)
        put("password", password ?: "")
        (get(share, "congestion_control") ?: get(share, "congestion"))?.let {
            put("congestion_control", it)
        }
        (get(share, "enable_0rtt") ?: get(share, "zero-rtt"))?.let { raw ->
            val rtt = raw.trim().lowercase()
            put("enable_0rtt", rtt !in setOf("0", "f", "false", "no", "off"))
        }
        (get(share, "keep_alive_interval") ?: get(share, "heartbeat"))
            ?.toLongOrNull()?.takeIf { it >= 0 }?.let { put("keep_alive_interval", it) }
        (get(share, "pinned_certchain_sha256") ?: get(share, "pinnedcertchainsha256"))?.let {
            put("pinned_certchain_sha256", it)
        }
        if (truthy(get(share, "underlay"))) put("underlay", true)
    }
    val sni = get(share, "sni") ?: get(share, "peer") ?: share.host
    val tls = buildJsonObject {
        put("serverName", sni)
        put("alpn", buildJsonArray { add("h3") })
        if (truthy(
                get(share, "allow_insecure") ?: get(share, "allowinsecure")
                    ?: get(share, "insecure") ?: get(share, "skipverify"),
            )
        ) {
            put("allowInsecure", true)
        }
        for ((key, value) in pinEntries(share)) put(key, value)
        get(share, "vcn")?.let { put("verifyPeerCertByName", it) }
    }
    return buildJsonObject {
        put("protocol", "juicity")
        put("settings", settings)
        put("streamSettings", buildJsonObject {
            put("security", "tls")
            put("tlsSettings", tls)
        })
    }
}

private fun anytlsOutbound(share: Share): JsonObject {
    val (user, rest) = userinfo(share)
    val sni = get(share, "sni") ?: share.host
    val tls = buildJsonObject {
        put("serverName", sni)
        if (truthy(get(share, "insecure") ?: get(share, "allow_insecure") ?: get(share, "allowInsecure"))) {
            put("allowInsecure", true)
        }
        for ((key, value) in pinEntries(share)) put(key, value)
    }
    val settings = buildJsonObject {
        put(
            "servers",
            buildJsonArray {
                add(
                    buildJsonObject {
                        put("address", share.host)
                        put("port", share.port)
                        put("password", rest ?: user)
                    },
                )
            },
        )
        (get(share, "client") ?: get(share, "client_metadata"))?.let { put("client", it) }
        (get(share, "padding_scheme") ?: get(share, "padding-scheme"))?.let { put("padding_scheme", it) }
    }
    return buildJsonObject {
        put("protocol", "anytls")
        put("settings", settings)
        put("streamSettings", buildJsonObject {
            put("security", "tls")
            put("tlsSettings", tls)
        })
    }
}

private fun shadowtlsOutbound(share: Share): JsonObject {
    val (user, rest) = userinfo(share)
    val password = rest ?: user
    val sni = get(share, "sni") ?: share.host
    val version = get(share, "version")?.toIntOrNull()
    val settings = buildJsonObject {
        put(
            "servers",
            buildJsonArray {
                add(
                    buildJsonObject {
                        put("server", share.host)
                        put("server_port", share.port)
                        put("password", password)
                        version?.let { put("version", it) }
                    },
                )
            },
        )
    }
    val tls = buildJsonObject {
        put("serverName", sni)
        if (truthy(get(share, "insecure") ?: get(share, "allow_insecure") ?: get(share, "allowInsecure"))) {
            put("allowInsecure", true)
        }
        for ((key, value) in pinEntries(share)) put(key, value)
    }
    return buildJsonObject {
        put("protocol", "shadowtls")
        put("settings", settings)
        put("streamSettings", buildJsonObject {
            put("security", "tls")
            put("tlsSettings", tls)
        })
    }
}

private fun naiveOutbound(share: Share): JsonObject {
    val (username, password) = userinfo(share)
    val sni = get(share, "sni") ?: share.host
    val tls = buildJsonObject {
        put("serverName", sni)
        if (truthy(get(share, "insecure") ?: get(share, "allow_insecure") ?: get(share, "allowInsecure"))) {
            put("allowInsecure", true)
        }
        for ((key, value) in pinEntries(share)) put(key, value)
    }
    val settings = buildJsonObject {
        put(
            "servers",
            buildJsonArray {
                add(
                    buildJsonObject {
                        put("address", share.host)
                        put("port", share.port)
                        put("username", username)
                        put("password", password ?: "")
                    },
                )
            },
        )
    }
    return buildJsonObject {
        put("protocol", "naive")
        put("settings", settings)
        put("streamSettings", buildJsonObject {
            put("security", "tls")
            put("tlsSettings", tls)
        })
    }
}

private fun snellOutbound(share: Share): JsonObject {
    val psk = share.userinfo.ifEmpty { get(share, "psk") ?: "" }
    val version = get(share, "version")?.toIntOrNull() ?: 4
    val settings = buildJsonObject {
        put("version", version)
        put("psk", psk)
        put("server", share.host)
        put("server_port", share.port)
        (get(share, "userkey") ?: get(share, "user_key"))?.let { put("userkey", it) }
        if (truthy(get(share, "reuse"))) put("reuse", true)
        (get(share, "obfs") ?: get(share, "obfs_mode"))?.let { put("obfs_mode", it) }
        (get(share, "obfs-host") ?: get(share, "obfs_host"))?.let { put("obfs_host", it) }
        (get(share, "obfs-uri") ?: get(share, "obfs_uri"))?.let { put("obfs_uri", it) }
        get(share, "mode")?.let { put("mode", it) }
    }
    return buildJsonObject {
        put("protocol", "snell")
        put("settings", settings)
    }
}

private fun wireguardOutbound(share: Share): JsonObject {
    val secret = share.userinfo
    if (secret.isEmpty()) throw ConfigException("wireguard: a private key is required in the link")
    val public = get(share, "publickey") ?: get(share, "public-key") ?: get(share, "peer")
        ?: throw ConfigException("wireguard: `publickey` is required")
    val endpoint = get(share, "endpoint")
        ?: if (share.host.contains(':')) "[${share.host}]:${share.port}" else "${share.host}:${share.port}"
    val address = get(share, "address")
        ?.split(',')
        ?.map { it.trim() }
        ?.filter { it.isNotEmpty() }
        ?: listOf("10.0.0.2/32")
    val peer = buildJsonObject {
        put("publicKey", public)
        put("endpoint", endpoint)
        (get(share, "keepalive") ?: get(share, "persistentkeepalive")
            ?: get(share, "persistent_keepalive"))
            ?.toIntOrNull()?.let { put("keepAlive", it) }
        (get(share, "presharedkey") ?: get(share, "pre-shared-key"))?.let {
            put("preSharedKey", it)
        }
        val allowed = (get(share, "allowedIPs") ?: get(share, "allowed_ips"))
            ?.split(',')
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            .orEmpty()
        if (allowed.isNotEmpty()) {
            put("allowedIPs", buildJsonArray { allowed.forEach { add(it) } })
        }
    }
    val settings = buildJsonObject {
        put("secretKey", secret)
        put("address", buildJsonArray { address.forEach { add(it) } })
        put("peers", buildJsonArray { add(peer) })
        get(share, "mtu")?.toIntOrNull()?.let { put("mtu", it) }
        get(share, "reserved")?.let { raw ->
            val bytes = raw.split(',').mapNotNull { it.trim().toIntOrNull() }
            if (bytes.size == 3 && bytes.all { it in 0..255 }) {
                put("reserved", buildJsonArray { bytes.forEach { add(it) } })
            } else {
                put("reserved", raw)
            }
        }
    }
    return buildJsonObject {
        put("protocol", "wireguard")
        put("settings", settings)
    }
}

private const val INVALID_HTTP_HEADERS =
    "http headers must be a JSON object or an array of `Name: value` lines"

private fun httpHeaderValue(value: JsonElement): JsonElement? = when (value) {
    is JsonPrimitive -> value.takeIf { it.isString }
    is JsonArray -> if (value.isEmpty() || value.any { (it as? JsonPrimitive)?.isString != true }) {
        null
    } else {
        value
    }
    else -> null
}

private fun normalizeHttpHeaders(element: JsonElement?): JsonObject? {
    if (element == null || element === JsonNull) return null
    val parsed = if (element is JsonPrimitive && element.isString) {
        if (element.content.isBlank()) return null
        runCatching { json.parseToJsonElement(element.content) }.getOrNull()
            ?: throw ConfigException("http headers are not valid JSON")
    } else {
        element
    }
    return when (parsed) {
        is JsonObject -> buildJsonObject {
            parsed.forEach { (name, value) ->
                if (name.isBlank()) throw ConfigException(INVALID_HTTP_HEADERS)
                val header = httpHeaderValue(value) ?: throw ConfigException(INVALID_HTTP_HEADERS)
                put(name, header)
            }
        }
        is JsonArray -> buildJsonObject {
            parsed.forEach { entry ->
                val line = (entry as? JsonPrimitive)?.takeIf { it.isString }?.content
                    ?: throw ConfigException(INVALID_HTTP_HEADERS)
                val colon = line.indexOf(':')
                if (colon <= 0) throw ConfigException(INVALID_HTTP_HEADERS)
                val name = line.substring(0, colon).trim()
                if (name.isEmpty()) throw ConfigException(INVALID_HTTP_HEADERS)
                put(name, line.substring(colon + 1).trim())
            }
        }
        else -> throw ConfigException(INVALID_HTTP_HEADERS)
    }
}

private fun parseHttpHeaders(raw: String): JsonObject? {
    val parsed = runCatching { json.parseToJsonElement(raw) }.getOrNull()
        ?: throw ConfigException("http headers are not valid JSON")
    return normalizeHttpHeaders(parsed)
}

private fun streamFromShare(share: Share, trojan: Boolean = false): JsonObject {
    val network = (get(share, "type") ?: get(share, "network") ?: "tcp").lowercase().let {
        when (it) {
            "websocket" -> "ws"
            "mkcp" -> "kcp"
            "splithttp" -> "xhttp"
            else -> it
        }
    }
    val security = get(share, "security") ?: when {
        get(share, "pbk") != null -> "reality"
        truthy(get(share, "tls")) -> "tls"
        // A trojan link without `security` is TLS (the reference default for the scheme); plaintext would leak the password and kill the lane.
        trojan -> "tls"
        else -> "none"
    }
    val sni = get(share, "sni") ?: get(share, "host") ?: share.host
    val map = mutableMapOf<String, JsonElement>()
    map["network"] = JsonPrimitive(network)
    map["security"] = JsonPrimitive(security)
    when (security) {
        "tls" -> {
            val tls = mutableMapOf<String, JsonElement>()
            tls["serverName"] = JsonPrimitive(sni)
            if (truthy(get(share, "allowinsecure") ?: get(share, "insecure"))) {
                tls["allowInsecure"] = JsonPrimitive(true)
            }
            get(share, "alpn")?.let { alpn ->
                tls["alpn"] = JsonArray(alpn.split(',').map { JsonPrimitive(it.trim()) })
            }
            (get(share, "fp") ?: get(share, "fingerprint"))?.let { tls["fingerprint"] = JsonPrimitive(it) }
            (get(share, "pinnedPeerCertSha256") ?: get(share, "pinned_peer_cert_sha256")
                ?: get(share, "pcs") ?: get(share, "certificate_sha256"))?.let {
                tls["pinnedPeerCertSha256"] = JsonPrimitive(it)
            }
            get(share, "ech")?.let { tls["echConfigList"] = JsonPrimitive(it) }
            get(share, "vcn")?.let { tls["verifyPeerCertByName"] = JsonPrimitive(it) }
            get(share, "cs")?.let { cs ->
                tls["cipherSuites"] = JsonArray(cs.split(',').map { JsonPrimitive(it.trim()) })
            }
            get(share, "cp")?.let { cp ->
                tls["curvePreferences"] = JsonArray(cp.split(',').map { JsonPrimitive(it.trim()) })
            }
            if (truthy(get(share, "esr"))) {
                tls["enableSessionResumption"] = JsonPrimitive(true)
            }
            map["tlsSettings"] = JsonObject(tls)
        }
        "reality" -> {
            val reality = mutableMapOf<String, JsonElement>()
            reality["serverName"] = JsonPrimitive(sni)
            (get(share, "pbk") ?: get(share, "publickey"))?.let {
                reality["publicKey"] = JsonPrimitive(it)
            }
            (get(share, "sid") ?: get(share, "shortid"))?.let {
                reality["shortId"] = JsonPrimitive(it)
            }
            (get(share, "spx") ?: get(share, "spiderx"))?.let {
                reality["spiderX"] = JsonPrimitive(it)
            }
            (get(share, "fp") ?: get(share, "fingerprint"))?.let {
                reality["fingerprint"] = JsonPrimitive(it)
            }
            get(share, "pqv")?.let { reality["mldsa65Verify"] = JsonPrimitive(it) }
            map["realitySettings"] = JsonObject(reality)
        }
        else -> Unit
    }
    when (network) {
        "ws", "websocket" -> {
            val ws = mutableMapOf<String, JsonElement>()
            ws["path"] = JsonPrimitive(get(share, "path") ?: "/")
            get(share, "host")?.let { ws["headers"] = buildJsonObject { put("Host", it) } }
            map["wsSettings"] = JsonObject(ws)
        }
        "grpc" -> map["grpcSettings"] = buildJsonObject {
            put("serviceName", get(share, "servicename") ?: get(share, "path") ?: "")
        }
        "http", "h2", "h3" -> map["httpSettings"] = buildJsonObject {
            put("path", get(share, "path") ?: "/")
            get(share, "host")?.let { put("host", buildJsonArray { add(it) }) }
            get(share, "method")?.let { put("method", it) }
            get(share, "headers")?.let { raw ->
                parseHttpHeaders(raw)?.let { put("headers", it) }
            }
        }
        "httpupgrade" -> map["httpupgradeSettings"] = buildJsonObject {
            put("path", get(share, "path") ?: "/")
            put("host", get(share, "host") ?: "")
        }
        "xhttp", "splithttp" -> map["xhttpSettings"] = buildJsonObject {
            put("path", get(share, "path") ?: "/")
            put("host", get(share, "host") ?: "")
            put("mode", get(share, "mode") ?: "auto")
        }
        "kcp", "mkcp" -> map["kcpSettings"] = buildJsonObject {
            put("header", buildJsonObject { put("type", get(share, "headertype") ?: "none") })
            put("seed", get(share, "seed") ?: "")
        }
        "quic" -> map["quicSettings"] = buildJsonObject {
            put("security", get(share, "quicsecurity") ?: "none")
            put("key", get(share, "key") ?: "")
            put("header", buildJsonObject { put("type", get(share, "headertype") ?: "none") })
        }
        "tcp" -> if (get(share, "headertype") == "http") {
            map["tcpSettings"] = buildJsonObject {
                put("header", buildJsonObject {
                    put("type", "http")
                    put("request", buildJsonObject {
                        put("path", buildJsonArray { add(get(share, "path") ?: "/") })
                        put("headers", buildJsonObject {
                            put("Host", buildJsonArray { add(get(share, "host") ?: share.host) })
                        })
                    })
                })
            }
        }
        else -> Unit
    }
    return JsonObject(map)
}

private fun xrayDocument(
    proxy: JsonObject,
    settings: Settings,
    socksPort: Int,
    tunFd: Int?,
    metricsPort: Int?,
): JsonObject {
    val outbounds = mutableListOf<JsonElement>(
        tagged(proxy, "proxy"),
        buildJsonObject {
            put("tag", "direct")
            put("protocol", "freedom")
            put("settings", buildJsonObject {})
        },
        buildJsonObject {
            put("tag", "block")
            put("protocol", "blackhole")
            put("settings", buildJsonObject {})
        },
    )
    var inbounds = buildJsonArray {
        add(socksInbound(socksPort))
        if (tunFd != null) add(tunInbound(settings))
    }
    if (settings.dns.fakeDns) inbounds = applyFakeSniffing(inbounds)
    val rules = routingRules(settings.routing).toMutableList()
    val dns = dnsBlockOrDefault(settings.dns, true)
    if (tunFd != null) routeDns(outbounds, rules, listOf("tun-in"))
    val map = mutableMapOf<String, JsonElement>()
    map["log"] = buildJsonObject { put("loglevel", settings.logLevel.label) }
    map["inbounds"] = inbounds
    map["outbounds"] = JsonArray(outbounds)
    map["routing"] = buildJsonObject {
        put("domainStrategy", "AsIs")
        put("rules", JsonArray(rules))
    }
    map["dns"] = dns
    fakeDnsBlock(settings.dns)?.let { map["fakeDns"] = it }
    addMetrics(map, metricsPort)
    return JsonObject(map)
}

private fun prepareDocument(
    document: MutableMap<String, JsonElement>,
    settings: Settings,
    socksPort: Int,
    tunFd: Int?,
    metricsPort: Int?,
    chosenOutbound: Int = -1,
) {
    if (!document.containsKey("log")) {
        document["log"] = buildJsonObject { put("loglevel", settings.logLevel.label) }
    }
    if (!document.containsKey("outbounds")) {
        throw ConfigException("raw config has no `outbounds`")
    }
    val kept = mutableListOf<JsonElement>()
    var tunSeen = false
    val frontPorts = mutableSetOf<Int>()
    if (socksPort in 1..65535) frontPorts += socksPort
    if (settings.localSocksEnabled && settings.localSocksPort in 1..65535) frontPorts += settings.localSocksPort
    if (settings.localHttpEnabled && settings.localHttpPort in 1..65535) frontPorts += settings.localHttpPort
    if (settings.localMixedEnabled && settings.localMixedPort in 1..65535) frontPorts += settings.localMixedPort
    if (metricsPort != null && metricsPort in 1..65535) frontPorts += metricsPort
    // The front owns this tag, and its enabled ports in every spelling the engine accepts (number, string, comma list, range; `env:` cannot be resolved here and counts as a potential collision), so an imported listener on any of them fights it.
    val imported = (document["inbounds"] as? JsonArray).orEmpty().filterNot { entry ->
        val inbound = entry as? JsonObject
        if (((inbound?.get("tag") as? JsonPrimitive)?.contentOrNull) == "ferrox-client-in") {
            return@filterNot true
        }
        if (((inbound?.get("protocol") as? JsonPrimitive)?.contentOrNull) in TUN_PROTOCOLS) {
            return@filterNot false
        }
        expandedPorts(inbound?.get("port")).any { it == -1 || it in frontPorts }
    }
    // Kept listeners bind loopback unless LAN mode with credentials explicitly allows otherwise: a listen-less imported inbound would otherwise default-bind 0.0.0.0 unauthenticated.
    val lanAllowed = settings.allowLan && settings.proxyUsername.isNotBlank() && settings.proxyPassword.isNotEmpty()
    for (entry in imported.take(64)) {
        val inbound = entry as? JsonObject
        if ((inbound?.get("protocol") as? JsonPrimitive)?.contentOrNull in TUN_PROTOCOLS) {
            if (tunFd == null || tunSeen) continue
            kept += withoutTunFd(inbound ?: continue, settings)
            tunSeen = true
        } else if (!lanAllowed && inbound != null) {
            val copy = inbound.toMutableMap()
            copy["listen"] = JsonPrimitive("127.0.0.1")
            kept += JsonObject(copy)
        } else if (inbound != null && ((inbound["protocol"] as? JsonPrimitive)?.contentOrNull) in
            setOf("socks", "http", "mixed")) {
            // LAN mode keeps the listen address but must not serve unauthenticated: inject the Front credentials the user set for LAN mode.
            val copy = inbound.toMutableMap()
            val tunSettings = (copy["settings"] as? JsonObject)?.toMutableMap() ?: mutableMapOf<String, JsonElement>()
            tunSettings["auth"] = JsonPrimitive("password")
            tunSettings["accounts"] = buildJsonArray {
                add(buildJsonObject {
                    put("user", settings.proxyUsername.trim())
                    put("pass", settings.proxyPassword)
                })
            }
            copy["settings"] = JsonObject(tunSettings)
            kept += JsonObject(copy)
        } else if (inbound != null) {
            // LAN mode: listeners with no credential shape to inject stay loopback-only rather than binding their listen-less 0.0.0.0 default unauthenticated.
            val copy = inbound.toMutableMap()
            copy["listen"] = JsonPrimitive("127.0.0.1")
            kept += JsonObject(copy)
        } else {
            kept += entry
        }
    }
    if (tunFd != null && !tunSeen) kept += tunInbound(settings)
    kept += socksInbound(socksPort)
    document["inbounds"] = JsonArray(kept)
    addMetrics(document, metricsPort)
    // Route the app front to the profile's chosen outbound explicitly: the engine default is the first outbound, often freedom in imported documents.
    val outbounds = document["outbounds"] as? JsonArray
    if (outbounds != null && chosenOutbound in outbounds.indices) {
        val chosen = outbounds[chosenOutbound] as? JsonObject
        val tag = (chosen?.get("tag") as? JsonPrimitive)?.contentOrNull?.takeIf { it.isNotBlank() }
        val effectiveTag = tag ?: "ferrox-proxy"
        if (tag == null && chosen != null) {
            val copy = chosen.toMutableMap()
            copy["tag"] = JsonPrimitive(effectiveTag)
            val replaced = outbounds.toMutableList()
            replaced[chosenOutbound] = JsonObject(copy)
            document["outbounds"] = JsonArray(replaced)
        }
        val routing = (document["routing"] as? JsonObject)?.toMutableMap() ?: mutableMapOf()
        val rules = ((routing["rules"] as? JsonArray) ?: JsonArray(emptyList())).toMutableList()
        rules.add(
            0,
            buildJsonObject {
                put("type", "field")
                put("inboundTag", JsonArray(listOf(JsonPrimitive("ferrox-client-in"))))
                put("outboundTag", effectiveTag)
            },
        )
        routing["rules"] = JsonArray(rules)
        document["routing"] = JsonObject(routing)
    }
    if (tunFd != null) {
        val current = document["outbounds"] as? JsonArray
        val routing = (document["routing"] as? JsonObject)?.toMutableMap() ?: mutableMapOf()
        val rules = ((routing["rules"] as? JsonArray) ?: JsonArray(emptyList())).toMutableList()
        val tunTags = ((document["inbounds"] as? JsonArray) ?: JsonArray(emptyList())).mapNotNull { entry ->
            val inbound = entry as? JsonObject ?: return@mapNotNull null
            if (((inbound["protocol"] as? JsonPrimitive)?.contentOrNull) !in TUN_PROTOCOLS) return@mapNotNull null
            (inbound["tag"] as? JsonPrimitive)?.contentOrNull
        }
        if (tunTags.isNotEmpty()) {
            // No `dns` section of its own leaves the device's queries on a lane that may refuse UDP; `dns-out` answers them directly, unless the document already decides port 53 itself.
            ensureTunDns(document)
            val needsDnsRoute = !hasDnsOutRoute(rules, tunTags) && !touchesPort53(rules, tunTags)
            if (needsDnsRoute) {
                val outbounds = (current ?: JsonArray(emptyList())).toMutableList()
                routeDns(outbounds, rules, tunTags)
                document["outbounds"] = JsonArray(outbounds)
                routing["rules"] = JsonArray(rules)
                document["routing"] = JsonObject(routing)
            }
        }
    }
}

private fun ensureTunDns(document: MutableMap<String, JsonElement>) {
    val existing = document["dns"] as? JsonObject
    val block = existing?.toMutableMap() ?: mutableMapOf()
    val servers = (block["servers"] as? JsonArray)?.toMutableList() ?: mutableListOf()
    val usable = servers.any { server ->
        val address = when (server) {
            is JsonObject -> (server["address"] as? JsonPrimitive)?.contentOrNull
            is JsonPrimitive -> server.contentOrNull
            else -> null
        }
        !address.isNullOrBlank() && address != "localhost"
    }
    if (!usable) {
        val default = defaultTunDns()
        servers.addAll(default["servers"] as JsonArray)
        block["servers"] = JsonArray(servers)
        if (block["queryStrategy"] == null || block["queryStrategy"] is JsonNull) {
            block["queryStrategy"] = default["queryStrategy"]!!
        }
        if (block["disableCache"] == null || block["disableCache"] is JsonNull) {
            block["disableCache"] = default["disableCache"]!!
        }
    }
    if (!usable || existing == null) document["dns"] = JsonObject(block)
}

private val TUN_PROTOCOLS = setOf("tun", "utun", "wintun", "tun2socks")

/// Expand an imported inbound's `port` field the way the engine reads it; `-1` marks an unresolved `env:` reference (potential collision).
private fun expandedPorts(value: JsonElement?): List<Int> {
    val text = (value as? JsonPrimitive)?.content ?: return emptyList()
    if (text.startsWith("env:")) return listOf(-1)
    val ports = mutableListOf<Int>()
    for (part in text.split(',')) {
        val trimmed = part.trim()
        val range = trimmed.split('-')
        if (range.size == 2) {
            val lo = range[0].trim().toLongOrNull()
            val hi = range[1].trim().toLongOrNull()
            if (lo != null && hi != null) {
                // Parse as Long so an over-Int range still reads as a wide range (potential collision sentinel), never as "not a range at all".
                if (hi >= lo && hi - lo > 4096) {
                    ports += -1
                } else if (hi >= lo) {
                    for (port in lo..hi) {
                        if (port in 0..Int.MAX_VALUE.toLong()) ports += port.toInt()
                    }
                }
                continue
            }
        }
        trimmed.toIntOrNull()?.let { ports += it }
    }
    return ports
}

// The config's own TUN is kept, but must never claim a descriptor by number: the VpnService fd arrives only through the FERROX_TUN_FD handoff, which is the fd actually inherited by the child.
private fun withoutTunFd(inbound: JsonObject, settings: Settings): JsonObject {
    val copy = inbound.toMutableMap()
    val fdKeys = listOf("fd", "file_descriptor", "file-descriptor")
    // Route tables are stripped with the excludes: the engine refuses them under auto_route=false, and the Builder owns routes on Android (an auto_system_routing_table would flip the engine to installing its own).
    val excludeKeys = listOf(
        "route_exclude_address",
        "inet4_route_exclude_address",
        "inet6_route_exclude_address",
        "route_address",
        "inet4_route_address",
        "inet6_route_address",
        "auto_system_routing_table",
        "autoSystemRoutingTable",
    )
    for (key in fdKeys + excludeKeys) copy.remove(key)
    val tunSettings = (copy["settings"] as? JsonObject)?.toMutableMap() ?: mutableMapOf<String, JsonElement>()
    for (key in fdKeys + excludeKeys) tunSettings.remove(key)
    // The Builder owns routes and MTU on Android, and only the native (hev) stack can open the inherited fd: an imported userspace stack name (`gvisor`/`system`/...) with its fd stripped could never open, and imported excludes are inert (the service applies settings.tunExclude at the Builder), so the kept inbound is normalized to the generated shape.
    tunSettings["stack"] = JsonPrimitive("hev")
    tunSettings["auto_route"] = JsonPrimitive(false)
    tunSettings["mtu"] = JsonPrimitive(settings.effectiveTunMtu().coerceIn(576, 9000))
    copy["settings"] = JsonObject(tunSettings)
    if (copy["tag"] == null) copy["tag"] = JsonPrimitive("tun-in")
    return JsonObject(copy)
}

private fun addMetrics(
    document: MutableMap<String, JsonElement>,
    metricsPort: Int?,
) {
    if (metricsPort == null) return
    if (document["stats"] !is JsonObject) document["stats"] = JsonObject(emptyMap())
    document["metrics"] = buildJsonObject { put("listen", "127.0.0.1:$metricsPort") }
    val policy = (document["policy"] as? JsonObject)?.toMutableMap() ?: mutableMapOf()
    val system = (policy["system"] as? JsonObject)?.toMutableMap() ?: mutableMapOf()
    system["statsInboundUplink"] = JsonPrimitive(true)
    system["statsInboundDownlink"] = JsonPrimitive(true)
    system["statsOutboundUplink"] = JsonPrimitive(true)
    system["statsOutboundDownlink"] = JsonPrimitive(true)
    policy["system"] = JsonObject(system)
    document["policy"] = JsonObject(policy)
}

private fun socksInbound(socksPort: Int): JsonObject = buildJsonObject {
    put("tag", "ferrox-client-in")
    put("listen", "127.0.0.1")
    put("port", socksPort)
    put("protocol", "socks")
    put("settings", buildJsonObject {
        put("auth", "noauth")
        put("udp", true)
    })
}

private fun tunInbound(settings: Settings, forceHijack: Boolean = false): JsonObject {
    val addresses = mutableListOf("10.0.0.2/32")
    if (settings.tunIpv6) addresses += "fd00::2/128"
    val settingsObject = buildJsonObject {
        put("name", "")
        put("mtu", settings.effectiveTunMtu().coerceIn(576, 9000))
        put("address", buildJsonArray { addresses.forEach { add(it) } })
        put("auto_route", false)
        put("stack", "hev")
        put("gso", false)
        val hijackAddress = settings.dns.tunDnsHijackAddress.trim()
        if ((settings.dns.tunDnsHijack || forceHijack) && hijackAddress.isNotEmpty()) {
            put("dns_mode", "hijack")
            put("dns_address", buildJsonArray { add(hijackAddress) })
        }
    }
    return buildJsonObject {
        put("tag", "tun-in")
        put("protocol", "tun")
        put("settings", settingsObject)
    }
}

private fun validPortExpression(value: String): Boolean {
    val pieces = value.split(',').map { it.trim() }
    return pieces.isNotEmpty() && pieces.all { piece ->
        if (piece.isEmpty()) {
            false
        } else {
            val range = piece.split('-', limit = 2)
            range.all { part -> part.toIntOrNull()?.let { port -> port in 1..65535 } == true }
        }
    }
}

private fun routingRules(rules: List<RoutingRule>): JsonArray = buildJsonArray {
    val valid = rules.filter {
        it.enabled && it.value.isNotEmpty() && it.kind != RouteKind.PROCESS &&
            (it.kind != RouteKind.PORT && it.kind != RouteKind.SOURCE_PORT || validPortExpression(it.value.trim()))
    }
    for (rule in valid) {
        val value = rule.value.trim()
        val map = mutableMapOf<String, JsonElement>()
        when (rule.kind) {
            RouteKind.DOMAIN -> map["domain"] = JsonArray(listOf(JsonPrimitive("full:$value")))
            RouteKind.DOMAIN_SUFFIX -> map["domain"] = JsonArray(listOf(JsonPrimitive("domain:$value")))
            RouteKind.DOMAIN_KEYWORD -> map["domain"] = JsonArray(listOf(JsonPrimitive("keyword:$value")))
            RouteKind.DOMAIN_REGEX -> map["domain"] = JsonArray(listOf(JsonPrimitive("regexp:$value")))
            RouteKind.IP -> map["ip"] = JsonArray(listOf(JsonPrimitive(value)))
            RouteKind.GEO_IP -> map["ip"] = JsonArray(listOf(JsonPrimitive("geoip:$value")))
            RouteKind.GEOSITE -> map["domain"] = JsonArray(listOf(JsonPrimitive("geosite:$value")))
            RouteKind.PORT -> map["port"] = JsonPrimitive(value)
            RouteKind.PROCESS -> map["process"] = JsonArray(listOf(JsonPrimitive(value)))
            RouteKind.NETWORK -> map["network"] = JsonPrimitive(value)
            RouteKind.SOURCE_IP -> map["source"] = JsonArray(listOf(JsonPrimitive(value)))
            RouteKind.SOURCE_PORT -> map["sourcePort"] = JsonPrimitive(value)
            RouteKind.INBOUND_TAG -> map["inboundTag"] = JsonArray(listOf(JsonPrimitive(value)))
            RouteKind.PROTOCOL -> map["protocol"] = JsonArray(listOf(JsonPrimitive(value)))
            RouteKind.USER -> map["user"] = JsonArray(listOf(JsonPrimitive(value)))
        }
        if (map.isEmpty()) continue
        val tag = when (rule.action) {
            RouteAction.PROXY -> "proxy"
            RouteAction.DIRECT -> "direct"
            RouteAction.BLOCK -> "block"
        }
        map["outboundTag"] = JsonPrimitive(tag)
        add(JsonObject(map))
    }
}

private fun dnsBlock(dns: DnsSettings, udpLane: Boolean): JsonObject? {
    val hosts = hostOverrides(dns.hosts)
    if (dns.servers.isEmpty() && dns.dohServers.isEmpty() && dns.dotServers.isEmpty() &&
        hosts.isEmpty() && !dns.useSystemHosts && !dns.fakeDns
    ) {
        return null
    }
    val encrypted = dns.dohServers.isNotEmpty() || dns.dotServers.isNotEmpty()
    val servers = buildJsonArray {
        if (dns.split) {
            add(buildJsonObject {
                put("address", "localhost")
                put("skipFallback", true)
                put("domains", buildJsonArray {
                    add("domain:local")
                    add("domain:lan")
                    add("domain:home.arpa")
                    add("domain:localhost")
                })
            })
        }
        if (dns.fakeDns) add(buildJsonObject { put("address", "fakedns") })
        for (server in dns.dohServers) {
            val endpoint = if (server.startsWith("https://")) server else "https://$server/dns-query"
            add(buildJsonObject { put("address", endpoint) })
        }
        for (server in dns.dotServers) {
            val address = if (server.startsWith("tcp://") || server.startsWith("tls://")) {
                server
            } else {
                "tls://$server"
            }
            add(buildJsonObject { put("address", address) })
        }
        // A plain server is dialled outside the lane, so the encrypted path must answer first.
        if (udpLane || !encrypted) {
            for (server in dns.servers) add(buildJsonObject { put("address", server) })
        }
    }
    return buildJsonObject {
        put("servers", servers)
        put("queryStrategy", dns.strategy.takeIf { it in setOf("UseIPv4", "UseIPv6", "UseSystem") } ?: "UseIP")
        put("disableCache", !dns.cache)
        if (dns.parallelQuery) put("enableParallelQuery", true)
        if (dns.disableFallback) put("disableFallback", true)
        if (dns.serveStale) put("serveStale", true)
        if (dns.useSystemHosts) put("useSystemHosts", true)
        if (hosts.isNotEmpty()) put("hosts", hosts)
    }
}

private fun dnsBlockOrDefault(dns: DnsSettings, udpLane: Boolean): JsonObject {
    // No DNS block at all leaves resolution to the LAN stub (leak + poisoning on filtered networks), in proxy mode too: always install the encrypted default.
    val block = dnsBlock(dns, udpLane) ?: return defaultTunDns()
    val servers = block["servers"] as? JsonArray
    val onlySplitLocalhost = !servers.isNullOrEmpty() && servers.all {
        ((it as? JsonObject)?.get("address") as? JsonPrimitive)?.contentOrNull == "localhost"
    }
    if (!servers.isNullOrEmpty() && !onlySplitLocalhost) return block
    return buildJsonObject {
        block.forEach { (key, value) -> put(key, value) }
        put("servers", JsonArray(servers.orEmpty() + (defaultTunDns()["servers"] as JsonArray)))
    }
}

private fun defaultTunDns(): JsonObject = buildJsonObject {
    put("servers", buildJsonArray {
        add(buildJsonObject { put("address", DEFAULT_TUN_DNS) })
    })
    put("queryStrategy", "UseIP")
    put("disableCache", true)
}

private fun hostOverrides(lines: List<String>): JsonObject = buildJsonObject {
    for (line in lines) {
        val pieces = line.substringBefore('#').trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
        if (pieces.size < 2 || !isIpLiteral(pieces[0])) continue
        for (name in pieces.drop(1)) put(name, buildJsonArray { add(JsonPrimitive(pieces[0])) })
    }
}

private fun isIpLiteral(text: String): Boolean {
    if (text.contains(':')) {
        if (text.contains('%')) return false
        return runCatching { InetAddress.getByName(text) is java.net.Inet6Address }.getOrDefault(false)
    }
    val parts = text.split('.')
    if (parts.size != 4) return false
    return parts.all { part ->
        part.isNotEmpty() && part.length <= 3 && part.all(Char::isDigit) &&
            (part.length == 1 || part[0] != '0') && part.toInt() in 0..255
    }
}

private const val DNS_OUT_TAG = "dns-out"

// xray's `dns-out`: the engine resolver answers port-53 flows so a TUN works on a lane with no UDP.
private fun routeDns(outbounds: MutableList<JsonElement>, rules: MutableList<JsonElement>, inboundTags: List<String>) {
    if (outbounds.none { ((it as? JsonObject)?.get("tag") as? JsonPrimitive)?.contentOrNull == DNS_OUT_TAG }) {
        outbounds += buildJsonObject {
            put("tag", DNS_OUT_TAG)
            put("protocol", "dns")
            put("settings", buildJsonObject {})
        }
    }
    rules.add(
        0,
        buildJsonObject {
            put("type", "field")
            put("port", 53)
            if (inboundTags.isNotEmpty()) put("inboundTag", JsonArray(inboundTags.map { JsonPrimitive(it) }))
            put("outboundTag", DNS_OUT_TAG)
        },
    )
}

// Whether a document already routes a TUN port-53 query to `dns-out`: a rule scoped to another inbound never sees a TUN query.
private fun hasDnsOutRoute(rules: List<JsonElement>, inboundTags: List<String>): Boolean =
    rules.any { rule ->
        val obj = rule as? JsonObject ?: return@any false
        if (((obj["outboundTag"] as? JsonPrimitive)?.contentOrNull) != DNS_OUT_TAG) return@any false
        val scope = (obj["inboundTag"] as? JsonArray)
            ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
            .orEmpty()
        scope.isEmpty() || scope.any { it in inboundTags }
    }

// Whether a document already decides port-53 flows itself from the tunnel: a `dns-out` rule ahead of those would overrule the document's own choice, while a rule scoped to another inbound never sees a TUN query.
private fun touchesPort53(rules: List<JsonElement>, inboundTags: List<String>): Boolean =
    rules.any { rule ->
        val obj = rule as? JsonObject ?: return@any false
        if (expandedPorts(obj["port"]).none { it == 53 }) return@any false
        val scope = (obj["inboundTag"] as? JsonArray)
            ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
            .orEmpty()
        scope.isEmpty() || scope.any { it in inboundTags }
    }

private fun fakeDnsBlock(dns: DnsSettings): JsonObject? =
    if (dns.fakeDns) {
        buildJsonObject {
            put("ipPool", "198.18.0.0/15")
            put("poolSize", 32768)
        }
    } else {
        null
    }

private fun applyFakeSniffing(inbounds: JsonArray): JsonArray = JsonArray(
    inbounds.map { element ->
        val obj = element as? JsonObject ?: return@map element
        JsonObject(obj.toMutableMap().apply {
            put("sniffing", buildJsonObject {
                put("enabled", true)
                put("destOverride", buildJsonArray { add("fakedns") })
            })
        })
    },
)

private fun tagged(value: JsonObject, tag: String): JsonObject =
    JsonObject(value.toMutableMap().apply { put("tag", JsonPrimitive(tag)) })

private fun JsonObject.str(key: String): String? =
    (this[key] as? JsonPrimitive)?.contentOrNull

private fun JsonObject.int(key: String): Int? {
    val primitive = this[key] as? JsonPrimitive ?: return null
    return primitive.contentOrNull?.toIntOrNull()
}

private fun JsonObject.bool(key: String): Boolean? {
    val primitive = this[key] as? JsonPrimitive ?: return null
    return when (primitive.contentOrNull) {
        "true", "1" -> true
        "false", "0" -> false
        else -> null
    }
}

private fun JsonObject.obj(key: String): JsonObject? = this[key] as? JsonObject

private fun JsonObject.arr(key: String): JsonArray? = this[key] as? JsonArray

private fun JsonObject.strings(key: String): List<String> = when (val value = this[key]) {
    is JsonArray -> value.mapNotNull { it.stringOrNull()?.takeIf(String::isNotBlank) }
    is JsonPrimitive -> listOfNotNull(value.contentOrNull?.takeIf(String::isNotBlank))
    else -> emptyList()
}

private fun JsonElement.stringOrNull(): String? = (this as? JsonPrimitive)?.contentOrNull
