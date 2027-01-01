package dev.ferrox.client.data

import dev.ferrox.client.model.Profile
import dev.ferrox.client.model.Protocol
import dev.ferrox.client.model.SubscriptionFormat
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.add
import kotlinx.serialization.json.put
import org.yaml.snakeyaml.LoaderOptions
import org.yaml.snakeyaml.Yaml
import org.yaml.snakeyaml.constructor.SafeConstructor
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.Base64

enum class ImportHint {
    AUTO,
    LINK,
    CLASH,
    SINGBOX,
    XRAY,
    WIREGUARD,
}

sealed class ImportResult {
    data class Profiles(
        val profiles: List<Profile>,
        val warnings: List<String> = emptyList(),
    ) : ImportResult()

    data class SubscriptionUrl(val url: String) : ImportResult()

    data class Error(val message: String) : ImportResult()
}

private val json = Json {
    ignoreUnknownKeys = true
    isLenient = true
    allowSpecialFloatingPointValues = true
}

private const val MAX_IMPORT_CHARS = 10 * 1024 * 1024
private const val MAX_LINK_CHARS = 8192
private const val MAX_PROFILES = 4096

fun importText(text: String, hint: ImportHint = ImportHint.AUTO): ImportResult {
    val trimmed = text.trim().removePrefix("\uFEFF")
    if (trimmed.isEmpty()) return ImportResult.Error("Nothing to import")
    // Mirror the desktop caps: an oversized import (malicious subscription/file/deep-link) must refuse before any parser allocates proportionally to it.
    if (trimmed.length > MAX_IMPORT_CHARS) {
        return ImportResult.Error("Import is too large")
    }

    if (hint == ImportHint.WIREGUARD || (hint == ImportHint.AUTO && looksLikeWireGuard(trimmed))) {
        return parseWireGuard(trimmed)
    }
    if (hint == ImportHint.XRAY) return parseXrayConfig(trimmed)
    if (hint == ImportHint.CLASH || (hint == ImportHint.AUTO && looksLikeClash(trimmed))) {
        return parseClash(trimmed)
    }
    if (hint == ImportHint.SINGBOX || (hint == ImportHint.AUTO && looksLikeSingBox(trimmed))) {
        return parseSingBox(trimmed)
    }
    if (hint == ImportHint.AUTO && looksLikeXrayConfig(trimmed)) {
        return parseXrayConfig(trimmed)
    }
    if (hint == ImportHint.LINK) {
        val profile = parseLink(trimmed)
        return if (profile != null) {
            ImportResult.Profiles(listOf(profile))
        } else {
            ImportResult.Error("Unrecognised link")
        }
    }

    if (looksLikeSubscriptionUrl(trimmed)) {
        return if (trimmed.startsWith("https://", ignoreCase = true)) {
            ImportResult.SubscriptionUrl(trimmed)
        } else {
            ImportResult.Error("Subscription URLs must use https://")
        }
    }

    if (trimmed.contains("://")) {
        val result = parseLinks(trimmed)
        if (result.profiles.isNotEmpty()) return result
    }

    val decoded = decodeBase64(trimmed)
    if (decoded != null && decoded.contains("://")) {
        val result = parseLinks(decoded)
        if (result.profiles.isNotEmpty()) return result
    }

    return ImportResult.Error("Unrecognised format")
}

fun looksLikeClash(text: String): Boolean =
    Regex("(?m)^\\s*proxies\\s*:", RegexOption.IGNORE_CASE).containsMatchIn(text)

fun looksLikeWireGuard(text: String): Boolean {
    val lower = text.lowercase()
    return lower.contains("[interface]") && lower.contains("[peer]")
}

fun looksLikeSingBox(text: String): Boolean {
    val root = runCatching { json.parseToJsonElement(text) }.getOrNull() ?: return false
    val outbounds: List<JsonElement> = when (root) {
        is JsonArray -> root
        is JsonObject -> (root["outbounds"] as? JsonArray) ?: listOf(root)
        else -> return false
    }
    if (outbounds.isEmpty()) return true
    return outbounds.any { outbound ->
        (outbound as? JsonObject)?.containsKey("type") == true
    }
}

private fun looksLikeSubscriptionUrl(text: String): Boolean {
    if (!text.startsWith("http://", ignoreCase = true) && !text.startsWith("https://", ignoreCase = true)) {
        return false
    }
    if (text.contains('\n') || text.contains(' ')) return false
    val afterScheme = text.substringAfter("://")
    val authorityEnd = afterScheme.indexOfFirst { it == '/' || it == '?' || it == '#' }
    val authority = if (authorityEnd >= 0) afterScheme.substring(0, authorityEnd) else afterScheme
    val rest = if (authorityEnd >= 0) afterScheme.substring(authorityEnd) else ""
    return rest.isNotEmpty()
}

fun parseLinks(text: String): ImportResult.Profiles {
    val profiles = mutableListOf<Profile>()
    val warnings = mutableListOf<String>()
    val tokens = text.split('\n', '\r', '\t', ' ')
    for (token in tokens) {
        val link = token.trim()
        if (link.isEmpty()) continue
        if (link.length > MAX_LINK_CHARS) {
            warnings += "Skipped an oversized link"
            continue
        }
        val profile = parseLink(link)
        if (profile == null) {
            val scheme = link.substringBefore("://")
            warnings += if (link.contains("://") && scheme.isNotEmpty() && scheme.all { it.isLetter() }) {
                "Skipped a $scheme link"
            } else {
                "Skipped a malformed link"
            }
        } else {
            profiles += profile
            if (profiles.size >= MAX_PROFILES) {
                warnings += "Stopped at $MAX_PROFILES profiles"
                break
            }
        }
    }
    if (profiles.isEmpty()) {
        return ImportResult.Profiles(emptyList(), warnings.ifEmpty { listOf("No usable links") })
    }
    return ImportResult.Profiles(profiles, warnings)
}

fun parseLink(rawLink: String): Profile? {
    val link = rawLink.trim()
    val schemeEnd = link.indexOf("://")
    if (schemeEnd <= 0) return null
    val scheme = link.substring(0, schemeEnd).lowercase()
    val rest = link.substring(schemeEnd + 3)
    if (rest.isEmpty()) return null

    if (scheme == "vmess") return parseVmess(link, rest)

    val hash = rest.indexOf('#')
    val fragment = if (hash >= 0) percentDecode(rest.substring(hash + 1)) else ""
    val withoutFragment = if (hash >= 0) rest.substring(0, hash) else rest
    val queryIndex = withoutFragment.indexOf('?')
    val authority = if (queryIndex >= 0) withoutFragment.substring(0, queryIndex) else withoutFragment
    val query = if (queryIndex >= 0) withoutFragment.substring(queryIndex + 1) else ""

    val protocol = when (scheme) {
        "vless" -> Protocol.VLESS
        "trojan" -> Protocol.TROJAN
        "hysteria", "hy" -> Protocol.HYSTERIA
        "hysteria2", "hy2" -> Protocol.HYSTERIA2
        "tuic" -> Protocol.TUIC
        "juicity" -> Protocol.JUICITY
        "anytls" -> Protocol.ANYTLS
        "shadowtls", "shadow-tls" -> Protocol.SHADOWTLS
        "naive+https", "naive+http", "naive" -> Protocol.NAIVE
        "snell" -> Protocol.SNELL
        "wireguard", "wg" -> Protocol.WIREGUARD
        "ssh" -> Protocol.SSH
        "socks", "socks5", "socks5h" -> Protocol.SOCKS
        "http", "https" -> Protocol.HTTP
        "ss", "ss2022", "shadowsocks" -> Protocol.SHADOWSOCKS
        else -> null
    } ?: return null

    if (scheme == "ss" || scheme == "ss2022" || scheme == "shadowsocks") {
        return parseShadowsocks(link, authority, query, fragment, scheme)
    }

    val parsed = parseImportAuthority(authority, defaultPort(protocol, scheme)) ?: return null
    if (parsed.host.isEmpty()) return null
    val name = fragment.ifEmpty { "${parsed.host}:${parsed.port}" }
    return Profile(
        name = name,
        protocol = protocol,
        address = parsed.host,
        port = parsed.port,
        link = link,
    )
}


private fun parseWireGuard(text: String): ImportResult {
    val sections = mutableListOf<Pair<String, MutableMap<String, String>>>()
    var section = ""
    var values = mutableMapOf<String, String>()
    for (raw in text.lines()) {
        val line = raw.trim()
        if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue
        if (line.startsWith("[") && line.endsWith("]")) {
            if (section.isNotEmpty()) sections += section to values
            section = line.substring(1, line.length - 1).lowercase()
            values = mutableMapOf()
            continue
        }
        val equals = line.indexOf('=')
        if (equals <= 0 || section.isEmpty()) continue
        val key = line.substring(0, equals).trim().lowercase()
        val value = line.substring(equals + 1).substringBefore('#').substringBefore(';').trim()
        if (key.isNotEmpty() && value.isNotEmpty()) values[key] = value
    }
    if (section.isNotEmpty()) sections += section to values
    val iface = sections.firstOrNull { it.first == "interface" }?.second
        ?: return ImportResult.Error("WireGuard config has no [Interface]")
    val peer = sections.firstOrNull { it.first == "peer" }?.second
        ?: return ImportResult.Error("WireGuard config has no [Peer]")
    val privateKey = iface["privatekey"] ?: return ImportResult.Error("WireGuard has no PrivateKey")
    val publicKey = peer["publickey"] ?: return ImportResult.Error("WireGuard has no PublicKey")
    val endpoint = peer["endpoint"] ?: return ImportResult.Error("WireGuard has no Endpoint")
    val parsed = parseWireGuardEndpoint(endpoint)
        ?: return ImportResult.Error("WireGuard Endpoint is invalid")
    val addresses = (iface["address"] ?: "")
        .split(',', ' ')
        .map { it.trim() }
        .filter { it.isNotEmpty() }
    val allowedIps = (peer["allowedips"] ?: "")
        .split(',', ' ')
        .map { it.trim() }
        .filter { it.isNotEmpty() }
    val name = "WireGuard ${parsed.first}"
    val raw = buildJsonObject {
        put("type", "wireguard")
        put("tag", name)
        put("server", parsed.first)
        put("server_port", parsed.second)
        put("private_key", privateKey)
        put("peer_public_key", publicKey)
        if (addresses.isNotEmpty()) {
            put("local_address", buildJsonArray { addresses.forEach { add(it) } })
        }
        if (allowedIps.isNotEmpty()) {
            put("allowed_ips", buildJsonArray { allowedIps.forEach { add(it) } })
        }
        iface["mtu"]?.toIntOrNull()?.let { put("mtu", it) }
        peer["presharedkey"]?.let { put("pre_shared_key", it) }
        peer["persistentkeepalive"]?.toIntOrNull()?.let { put("persistent_keepalive_interval", it) }
    }
    val peers = sections.count { it.first == "peer" }
    val warnings = if (peers > 1) listOf("Using the first WireGuard peer only") else emptyList()
    return ImportResult.Profiles(
        listOf(
            Profile(
                name = name,
                protocol = Protocol.WIREGUARD,
                address = parsed.first,
                port = parsed.second,
                raw = raw.toString(),
            ),
        ),
        warnings,
    )
}

private fun parseWireGuardEndpoint(value: String): Pair<String, Int>? {
    val host: String
    val portText: String
    if (value.startsWith("[")) {
        val close = value.indexOf(']')
        if (close < 0 || close + 1 >= value.length || value[close + 1] != ':') return null
        host = value.substring(1, close)
        portText = value.substring(close + 2)
    } else {
        val colon = value.lastIndexOf(':')
        if (colon <= 0) return null
        host = value.substring(0, colon)
        portText = value.substring(colon + 1)
    }
    val port = portText.toIntOrNull() ?: return null
    if (port !in 1..65535) return null
    if (host.isEmpty() || host.any { it <= ' ' || it.isWhitespace() }) return null
    if (host.toByteArray(Charsets.UTF_8).size > 255) return null
    return host to port
}

private fun parseVmess(link: String, rest: String): Profile? {
    val hash = rest.indexOf('#')
    val body = if (hash >= 0) rest.substring(0, hash) else rest
    val fragment = if (hash >= 0) percentDecode(rest.substring(hash + 1)) else ""
    if (body.substringBefore('?').contains('@')) {
        val authority = body.substringBefore('?')
        val at = authority.lastIndexOf('@')
        if (at < 0) return null
        val parsed = parseImportAuthority(authority.substring(at + 1), 443) ?: return null
        if (parsed.host.isEmpty()) return null
        val name = fragment.ifEmpty { "${parsed.host}:${parsed.port}" }
        return Profile(
            name = name,
            protocol = Protocol.VMESS,
            address = parsed.host,
            port = parsed.port,
            link = link,
        )
    }
    val decoded = decodeBase64(body) ?: return null
    val element = runCatching { json.parseToJsonElement(decoded) }.getOrNull() as? JsonObject ?: return null
    val address = element.string("add")?.removeSurrounding("[", "]") ?: return null
    val port = element.int("port") ?: 443
    if (port !in 1..65535) return null
    val name = element.string("ps")?.takeIf { it.isNotBlank() }
        ?: fragment.ifEmpty { "$address:$port" }
    return Profile(
        name = name,
        protocol = Protocol.VMESS,
        address = address,
        port = port,
        link = link,
    )
}

private fun parseShadowsocks(
    link: String,
    authority: String,
    query: String,
    fragment: String,
    scheme: String,
): Profile? {
    var user: String
    var host: String
    var port: Int
    var pluginQuery = query

    if (authority.contains('@')) {
        val at = authority.lastIndexOf('@')
        val userPart = authority.substring(0, at)
        user = if (userPart.contains(':')) {
            percentDecode(userPart)
        } else {
            decodeBase64(userPart) ?: percentDecode(userPart).takeIf { it.contains(':') }
                ?: return null
        }
        val parsed = parseImportAuthority(authority.substring(at + 1), 8388) ?: return null
        host = parsed.host
        port = parsed.port
    } else {
        val decoded = decodeBase64(authority) ?: return null
        val question = decoded.indexOf('?')
        val core = if (question >= 0) decoded.substring(0, question) else decoded
        if (question >= 0) pluginQuery = decoded.substring(question + 1)
        val at = core.lastIndexOf('@')
        if (at < 0) return null
        user = core.substring(0, at)
        val parsed = parseImportAuthority(core.substring(at + 1), 8388) ?: return null
        host = parsed.host
        port = parsed.port
    }

    if (host.isEmpty() || !user.contains(':')) return null
    val method = user.substringBefore(':')
    val password = user.substringAfter(':', "")
    val protocol = if (scheme == "ss2022" || method.contains("2022")) {
        Protocol.SHADOWSOCKS2022
    } else {
        Protocol.SHADOWSOCKS
    }
    val name = fragment.ifEmpty { "$host:$port" }
    val userInfo = base64Url("$method:$password")
    val queryPart = if (pluginQuery.isNotEmpty()) "?$pluginQuery" else ""
    val hostText = if (host.contains(':')) "[$host]" else host
    val normalized = "ss://$userInfo@$hostText:$port$queryPart#${percentEncode(name)}"
    return Profile(
        name = name,
        protocol = protocol,
        address = host,
        port = port,
        link = normalized,
    )
}

internal data class ImportAuthority(val host: String, val port: Int)

internal fun parseImportAuthority(authority: String, defaultPort: Int): ImportAuthority? {
    val at = authority.lastIndexOf('@')
    val hostPort = if (at >= 0) authority.substring(at + 1) else authority
    if (hostPort.isEmpty()) return null
    val host: String
    val portText: String
    if (hostPort.startsWith("[")) {
        val close = hostPort.indexOf(']')
        if (close < 0) return null
        host = hostPort.substring(1, close)
        if (close + 1 < hostPort.length && hostPort[close + 1] != ':') return null
        portText = if (close + 1 < hostPort.length) hostPort.substring(close + 2) else ""
    } else {
        val colon = hostPort.lastIndexOf(':')
        if (colon >= 0 && hostPort.indexOf(':') != colon) return null
        if (colon >= 0) {
            host = hostPort.substring(0, colon)
            portText = hostPort.substring(colon + 1)
        } else {
            host = hostPort
            portText = ""
        }
    }
    if (host.isEmpty() || host.any { it <= ' ' || it.isWhitespace() || it == '/' || it == '?' || it == '#' }) {
        return null
    }
    if (host.toByteArray(Charsets.UTF_8).size > 255) return null
    val port = if (portText.isEmpty()) defaultPort else portText.toIntOrNull() ?: return null
    if (port !in 1..65535) return null
    return ImportAuthority(host, port)
}

private fun defaultPort(protocol: Protocol, scheme: String): Int = when {
    scheme == "https" -> 443
    scheme == "http" -> 80
    protocol == Protocol.SHADOWSOCKS || protocol == Protocol.SHADOWSOCKS2022 -> 8388
    protocol == Protocol.SNELL -> 8388
    protocol == Protocol.WIREGUARD -> 51820
    protocol == Protocol.SSH -> 22
    protocol == Protocol.SOCKS -> 1080
    protocol == Protocol.HTTP -> 8080
    protocol == Protocol.OPENVPN -> 1194
    protocol == Protocol.SLIPSTREAM -> 53
    protocol == Protocol.IKEV2 -> 500
    protocol == Protocol.UNKNOWN -> 0
    else -> 443
}

fun parseClash(text: String): ImportResult {
    val root = runCatching {
        Yaml(SafeConstructor(LoaderOptions())).load<Any?>(text)
    }.getOrNull() as? Map<*, *>
        ?: return ImportResult.Error("Invalid Clash YAML")
    // The conversion below recurses outside the load's protection: a cyclic anchor graph must fail the import here, not overflow the stack.
    if (runCatching { anyToJson(root) }.isFailure) {
        return ImportResult.Error("Invalid Clash YAML")
    }
    val proxies = root["proxies"] as? List<*> ?: return ImportResult.Error("No proxies in Clash config")
    val profiles = mutableListOf<Profile>()
    val warnings = mutableListOf<String>()
    if (proxies.size > MAX_PROFILES) {
        warnings += "Stopped at $MAX_PROFILES proxies"
    }
    for (item in proxies.take(MAX_PROFILES)) {
        val map = item as? Map<*, *> ?: continue
        val type = map["type"]?.toString()?.lowercase() ?: continue
        val name = map["name"]?.toString()?.takeIf { it.isNotBlank() } ?: type
        val server = map["server"]?.toString()?.removeSurrounding("[", "]")?.takeIf { it.isNotBlank() }
            ?: continue
        val port = (map["port"] as? Number)?.toInt() ?: map["port"]?.toString()?.toIntOrNull() ?: 0
        if (port !in 1..65535) {
            warnings += "Skipped $name (invalid port)"
            continue
        }
        val cipher = map["cipher"]?.toString()
        val protocol = clashProtocol(type, cipher)
        if (protocol == null) {
            warnings += "Skipped $name ($type)"
            continue
        }
        val raw = anyToJson(map).toString()
        profiles += Profile(
            name = name,
            protocol = protocol,
            address = server,
            port = port,
            raw = raw,
        )
    }
    if (profiles.isEmpty()) return ImportResult.Error("No usable Clash proxies")
    return ImportResult.Profiles(profiles, warnings)
}

private fun clashProtocol(type: String, cipher: String?): Protocol? = when (type) {
    "vless" -> Protocol.VLESS
    "vmess" -> Protocol.VMESS
    "trojan" -> Protocol.TROJAN
    "ss", "shadowsocks" -> if (cipher?.startsWith("2022-") == true) Protocol.SHADOWSOCKS2022 else Protocol.SHADOWSOCKS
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
    "socks", "socks5" -> Protocol.SOCKS
    "http" -> Protocol.HTTP
    "openvpn" -> Protocol.OPENVPN
    "openconnect" -> Protocol.OPENCONNECT
    "sstp", "sstp-client" -> Protocol.SSTP
    "slipstream" -> Protocol.SLIPSTREAM
    "ikev2", "ikev2-client" -> Protocol.IKEV2
    else -> null
}

fun looksLikeXrayConfig(text: String): Boolean {
    val root = runCatching { json.parseToJsonElement(text) as? JsonObject }.getOrNull() ?: return false
    if (root.containsKey("protocol") && !root.containsKey("type")) return true
    val outbounds = root["outbounds"] as? JsonArray ?: return false
    return outbounds.any { outbound ->
        val obj = outbound as? JsonObject ?: return@any false
        obj.containsKey("protocol") && !obj.containsKey("type")
    }
}

fun parseXrayConfig(text: String): ImportResult {
    val root = runCatching { json.parseToJsonElement(text) as? JsonObject }.getOrNull()
        ?: return ImportResult.Error("Invalid JSON config")
    val outbounds = (root["outbounds"] as? JsonArray)
        ?: (if (root.containsKey("protocol")) JsonArray(listOf(root)) else null)
        ?: return ImportResult.Error("The config has no outbounds")
    if (carriesRoutingShape(root)) {
        val profile = wholeConfigProfile(root, outbounds)
            ?: return ImportResult.Error("No usable xray outbounds")
        return ImportResult.Profiles(listOf(profile))
    }
    val profiles = mutableListOf<Profile>()
    val warnings = mutableListOf<String>()
    if (outbounds.size > MAX_PROFILES) {
        warnings += "Stopped at $MAX_PROFILES profiles"
    }
    for (outbound in outbounds.take(MAX_PROFILES)) {
        val obj = outbound as? JsonObject ?: continue
        val name = obj.string("protocol")?.lowercase() ?: continue
        val protocol = xrayProtocol(name) ?: continue
        val settings = obj["settings"] as? JsonObject
        val endpoint = xrayEndpoint(protocol, settings)
        if (endpoint == null) {
            warnings += "Skipped ${obj.string("tag") ?: name} (no endpoint)"
            continue
        }
        profiles += Profile(
            name = obj.string("tag")?.takeIf { it.isNotBlank() } ?: protocol.label,
            protocol = protocol,
            address = endpoint.first,
            port = endpoint.second,
            raw = normalizedXrayOutbound(obj).toString(),
        )
    }
    if (profiles.isEmpty()) return ImportResult.Error("No usable xray outbounds")
    return ImportResult.Profiles(profiles, warnings)
}

private fun xrayEndpoint(protocol: Protocol, settings: JsonObject?): Pair<String, Int>? {
    if (protocol == Protocol.WIREGUARD) {
        val peers = settings?.get("peers") as? JsonArray ?: return null
        val endpoint = (peers.firstOrNull() as? JsonObject)?.string("endpoint") ?: return null
        return parseHostPort(endpoint)
    }
    if (settings == null) return null
    if (protocol == Protocol.SLIPSTREAM) return slipstreamEndpoint(settings)
    if (protocol == Protocol.SSTP || protocol == Protocol.OPENVPN ||
        protocol == Protocol.OPENCONNECT || protocol == Protocol.IKEV2
    ) {
        return tunnelEndpoint(settings, protocol)
    }
    // A flat `address` on settings is authoritative: without a valid flat port there is no usable endpoint, never a silent fall-through to vnext (identity and dial would disagree).
    if (settings.string("address")?.isNotBlank() == true) {
        return endpointOf(settings)
    }
    val key = if (protocol == Protocol.VLESS || protocol == Protocol.VMESS) "vnext" else "servers"
    val first = (settings[key] as? JsonArray)?.firstOrNull() as? JsonObject ?: return null
    return endpointOf(first)
}

private fun tunnelEndpoint(settings: JsonObject, protocol: Protocol): Pair<String, Int>? {
    val defaultPort = when (protocol) {
        Protocol.OPENVPN -> 1194
        Protocol.IKEV2 -> when (settings.string("transport")?.trim()?.lowercase()) {
            "udp_encapsulation", "udp-encapsulation", "natt", "tcp" -> 4500
            else -> 500
        }
        else -> 443
    }
    val server = (settings["servers"] as? JsonArray)?.firstOrNull() as? JsonObject
        ?: (settings["server"] as? JsonObject)
    val address = server?.string("address") ?: server?.string("server")
        ?: settings.string("address") ?: settings.string("server") ?: return null
    val rawPort = server?.int("port") ?: server?.int("server_port") ?: server?.int("serverPort")
        ?: settings.int("port") ?: settings.int("server_port") ?: settings.int("serverPort")
    val trimmed = address.trim()
    val candidate = if (protocol == Protocol.OPENCONNECT) {
        val rest = when {
            trimmed.startsWith("https://") -> trimmed.removePrefix("https://")
            trimmed.contains("://") -> return null
            else -> trimmed
        }
        val authority = rest.substringBefore('/')
        if (authority.any { it == '?' || it == '#' || it == '@' }) return null
        authority
    } else {
        if (trimmed.contains("://") || trimmed.any { it == '/' || it == '?' || it == '#' || it == '@' }) return null
        trimmed
    }
    val hostPort = parseHostPort(candidate)
    val host = hostPort?.first ?: candidate.removeSurrounding("[", "]")
    if (host.isBlank()) return null
    val port = hostPort?.second ?: rawPort?.takeIf { it in 1..65535 } ?: defaultPort
    return host to port
}

private fun slipstreamEndpoint(settings: JsonObject): Pair<String, Int>? {
    val port = settings.int("port")?.takeIf { it in 1..65535 } ?: 53
    val listed = settings["resolvers"] ?: settings["resolver"]
    val resolver = when (listed) {
        is JsonArray -> listed.firstNotNullOfOrNull { item ->
            (item as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf { it.isNotEmpty() }
        }
        is JsonPrimitive -> listed.contentOrNull?.split(',')?.map { it.trim() }?.firstOrNull { it.isNotEmpty() }
        else -> null
    }
    val address = settings.string("address")?.trim()?.takeIf { it.isNotEmpty() }
        ?: resolver
        ?: settings.string("domain")?.trim()?.takeIf { it.isNotEmpty() }
        ?: settings.string("zone")?.trim()?.takeIf { it.isNotEmpty() }
        ?: return null
    val hostPort = parseHostPort(address)
    if (hostPort != null) return hostPort
    val host = address.removeSurrounding("[", "]")
    return if (host.isNotBlank()) host to port else null
}

// xray's simplified VLESS/VMess form puts `address`/`port` on `settings` itself, and it wins whenever `address` is set, even beside a `vnext`.
private fun endpointOf(entry: JsonObject): Pair<String, Int>? {
    val address = entry.string("address")?.takeIf { it.isNotBlank() } ?: return null
    val port = entry.int("port") ?: return null
    if (port !in 1..65535) return null
    return address to port
}

internal fun normalizedXrayOutbound(value: JsonObject): JsonObject {
    val name = value.string("protocol")?.lowercase() ?: return value
    val canonical = when (name) {
        "ss", "ss2022" -> "shadowsocks"
        "hy", "hysteria2", "hy2" -> "hysteria"
        "shadow-tls" -> "shadowtls"
        "naive+https", "naive+http" -> "naive"
        "wg" -> "wireguard"
        else -> return value
    }
    return JsonObject(value.toMutableMap().apply { put("protocol", JsonPrimitive(canonical)) })
}

internal fun normalizedXrayDocument(root: JsonObject): JsonObject {
    val outbounds = root["outbounds"] as? JsonArray ?: return normalizedXrayOutbound(root)
    val normalized = buildJsonArray {
        for (item in outbounds) {
            add((item as? JsonObject)?.let { normalizedXrayOutbound(it) } ?: item)
        }
    }
    return JsonObject(root.toMutableMap().apply { put("outbounds", normalized) })
}

private fun xrayProtocol(name: String): Protocol? = when (name) {
    "vless" -> Protocol.VLESS
    "vmess" -> Protocol.VMESS
    "trojan" -> Protocol.TROJAN
    "shadowsocks", "ss" -> Protocol.SHADOWSOCKS
    "ss2022" -> Protocol.SHADOWSOCKS2022
    "hysteria", "hy" -> Protocol.HYSTERIA
    "hysteria2", "hy2" -> Protocol.HYSTERIA2
    "tuic" -> Protocol.TUIC
    "juicity" -> Protocol.JUICITY
    "anytls" -> Protocol.ANYTLS
    "shadowtls", "shadow-tls" -> Protocol.SHADOWTLS
    "snell" -> Protocol.SNELL
    "naive", "naive+https", "naive+http" -> Protocol.NAIVE
    "wireguard", "wg" -> Protocol.WIREGUARD
    "ssh" -> Protocol.SSH
    "socks" -> Protocol.SOCKS
    "http" -> Protocol.HTTP
    "openvpn" -> Protocol.OPENVPN
    "openconnect" -> Protocol.OPENCONNECT
    "sstp", "sstp-client" -> Protocol.SSTP
    "slipstream" -> Protocol.SLIPSTREAM
    "ikev2", "ikev2-client" -> Protocol.IKEV2
    else -> null
}

// A document runs whole when it carries entry points, routing or a balancer (or fakeDns/reverse shaping): splitting those to fit the per-outbound cap would drop their rules. Bare metadata keys alone do not collapse a multi-proxy import into one profile.
private fun carriesRoutingShape(root: JsonObject): Boolean {
    fun nonEmpty(key: String) = ((root[key] as? JsonArray)?.size ?: 0) > 0
    return nonEmpty("routing") || nonEmpty("inbounds") || nonEmpty("balancers") ||
        root.containsKey("fakeDns") || root.containsKey("reverse")
}

private fun wholeConfigProfile(root: JsonObject, outbounds: JsonArray): Profile? {
    for ((index, outbound) in outbounds.withIndex()) {
        val obj = outbound as? JsonObject ?: continue
        val name = obj.string("protocol")?.lowercase() ?: continue
        val protocol = xrayProtocol(name) ?: continue
        val endpoint = xrayEndpoint(protocol, obj["settings"] as? JsonObject) ?: continue
        return Profile(
            name = obj.string("tag")?.takeIf { it.isNotBlank() } ?: protocol.label,
            protocol = protocol,
            address = endpoint.first,
            port = endpoint.second,
            raw = normalizedXrayDocument(root).toString(),
            chosenOutbound = index,
        )
    }
    return null
}

private fun parseHostPort(value: String): Pair<String, Int>? {
    val text = value.trim().removePrefix("[").replaceFirst("]:", ":")
    val split = text.lastIndexOf(':')
    if (split <= 0) return null
    val host = text.substring(0, split).removeSurrounding("[", "]")
    val port = text.substring(split + 1).toIntOrNull() ?: return null
    if (host.isBlank() || port !in 1..65535) return null
    return host to port
}

fun parseSingBox(text: String): ImportResult {
    val root = runCatching { json.parseToJsonElement(text) }.getOrNull()
        ?: return ImportResult.Error("Invalid sing-box JSON")
    val outbounds: List<JsonObject> = when (root) {
        is JsonArray -> root.mapNotNull { it as? JsonObject }
        is JsonObject -> {
            val array = root["outbounds"] as? JsonArray
            if (array != null) array.mapNotNull { it as? JsonObject } else listOf(root)
        }
        else -> emptyList()
    }
    val profiles = mutableListOf<Profile>()
    val warnings = mutableListOf<String>()
    if (outbounds.size > MAX_PROFILES) {
        warnings += "Stopped at $MAX_PROFILES profiles"
    }
    for (outbound in outbounds.take(MAX_PROFILES)) {
        val type = outbound.string("type")?.lowercase() ?: continue
        val name = outbound.string("tag")?.takeIf { it.isNotBlank() } ?: type
        val protocol = singBoxProtocol(type, outbound.string("method"))
        if (protocol == null) {
            if (type !in setOf("selector", "urltest", "direct", "block", "dns")) {
                warnings += "Skipped $name ($type)"
            }
            continue
        }
        val peer = (outbound["peers"] as? JsonArray)?.firstOrNull() as? JsonObject
        val tunnelOptions = outbound["settings"] as? JsonObject ?: outbound
        val special = if (
            protocol == Protocol.SSTP ||
            protocol == Protocol.SLIPSTREAM ||
            protocol == Protocol.OPENVPN ||
            protocol == Protocol.OPENCONNECT ||
            protocol == Protocol.IKEV2
        ) {
            xrayEndpoint(protocol, tunnelOptions)
        } else {
            null
        }
        val server = special?.first
            ?: (outbound.string("server") ?: peer?.string("server") ?: peer?.string("address"))
                ?.removeSurrounding("[", "]")?.takeIf { it.isNotBlank() } ?: continue
        val port = special?.second
            ?: (outbound.int("server_port") ?: outbound.int("port")
                ?: peer?.int("server_port") ?: peer?.int("port") ?: 0)
        if (port !in 1..65535) {
            warnings += "Skipped $name (invalid port)"
            continue
        }
        profiles += Profile(
            name = name,
            protocol = protocol,
            address = server,
            port = port,
            raw = outbound.toString(),
        )
    }
    if (profiles.isEmpty()) return ImportResult.Error("No usable sing-box outbounds")
    return ImportResult.Profiles(profiles, warnings)
}

private fun singBoxProtocol(type: String, method: String?): Protocol? = when (type) {
    "vless" -> Protocol.VLESS
    "vmess" -> Protocol.VMESS
    "trojan" -> Protocol.TROJAN
    "shadowsocks", "ss" -> if (method?.startsWith("2022-") == true) {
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
    "openvpn" -> Protocol.OPENVPN
    "openconnect" -> Protocol.OPENCONNECT
    "sstp", "sstp-client" -> Protocol.SSTP
    "slipstream" -> Protocol.SLIPSTREAM
    "ikev2", "ikev2-client" -> Protocol.IKEV2
    else -> null
}

private fun anyToJson(value: Any?): JsonElement = anyToJsonDepth(value, 0, mutableSetOf())

/// Depth- and cycle-bounded conversion: a self-referential YAML anchor graph (or absurd nesting) must fail the import, not overflow the stack outside the YAML load's own protection.
private fun anyToJsonDepth(value: Any?, depth: Int, seen: MutableSet<Any>): JsonElement {
    if (depth > 32) {
        throw IllegalArgumentException("import document nests too deeply")
    }
    return when (value) {
        null -> JsonNull
        is Boolean -> JsonPrimitive(value)
        is Number -> JsonPrimitive(value)
        is String -> JsonPrimitive(value)
        is Map<*, *> -> {
            if (!seen.add(value)) throw IllegalArgumentException("import document contains a cycle")
            try {
                buildJsonObject {
                    value.forEach { (key, child) ->
                        if (key != null) put(key.toString(), anyToJsonDepth(child, depth + 1, seen))
                    }
                }
            } finally {
                seen.remove(value)
            }
        }
        is Iterable<*> -> {
            if (!seen.add(value)) throw IllegalArgumentException("import document contains a cycle")
            try {
                buildJsonArray { value.forEach { add(anyToJsonDepth(it, depth + 1, seen)) } }
            } finally {
                seen.remove(value)
            }
        }
        else -> JsonPrimitive(value.toString())
    }
}

private fun JsonObject.string(key: String): String? =
    (this[key] as? JsonPrimitive)?.contentOrNull

private fun JsonObject.int(key: String): Int? {
    val primitive = this[key] as? JsonPrimitive ?: return null
    return primitive.contentOrNull?.toIntOrNull()
}

fun decodeBase64(text: String): String? {
    val cleaned = text.trim().replace("\n", "").replace("\r", "").replace(" ", "")
    if (cleaned.isEmpty()) return null
    val candidates = listOf(
        runCatching { Base64.getDecoder().decode(cleaned) }.getOrNull(),
        runCatching { Base64.getUrlDecoder().decode(cleaned) }.getOrNull(),
        runCatching { Base64.getMimeDecoder().decode(cleaned) }.getOrNull(),
        runCatching {
            val padded = cleaned.padEnd((cleaned.length + 3) / 4 * 4, '=')
            Base64.getDecoder().decode(padded)
        }.getOrNull(),
    )
    for (bytes in candidates) {
        if (bytes == null || bytes.isEmpty()) continue
        val decoded = runCatching {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        }.getOrNull() ?: continue
        if (decoded.any { (it.code < 0x20 && it != '\n' && it != '\r' && it != '\t') || it.code == 0x7f }) {
            continue
        }
        return decoded
    }
    return null
}

fun percentDecode(text: String): String {
    val out = ByteArrayOutputStream(text.length)
    var index = 0
    while (index < text.length) {
        val char = text[index]
        if (char == '%' && index + 2 < text.length) {
            val high = text[index + 1].digitToIntOrNull(16)
            val low = text[index + 2].digitToIntOrNull(16)
            if (high != null && low != null) {
                out.write((high shl 4) or low)
                index += 3
                continue
            }
        }
        var end = index + 1
        while (end < text.length && text[end] != '%') end++
        val bytes = text.substring(index, end).toByteArray(Charsets.UTF_8)
        out.write(bytes, 0, bytes.size)
        index = end
    }
    return out.toString(Charsets.UTF_8.name())
}

fun percentEncode(text: String): String {
    val out = StringBuilder(text.length)
    for (byte in text.toByteArray(Charsets.UTF_8)) {
        val value = byte.toInt() and 0xff
        val unreserved = value in 'A'.code..'Z'.code ||
            value in 'a'.code..'z'.code ||
            value in '0'.code..'9'.code ||
            value == '-'.code || value == '.'.code || value == '_'.code || value == '~'.code
        if (unreserved) {
            out.append(value.toChar())
        } else {
            out.append('%')
            out.append("0123456789ABCDEF"[value shr 4])
            out.append("0123456789ABCDEF"[value and 0x0f])
        }
    }
    return out.toString()
}

fun base64Url(text: String): String =
    Base64.getUrlEncoder().withoutPadding().encodeToString(text.toByteArray(Charsets.UTF_8))

fun detectFormat(text: String): SubscriptionFormat = when {
    looksLikeSingBox(text) -> SubscriptionFormat.SINGBOX
    looksLikeXrayConfig(text) -> SubscriptionFormat.XRAY
    looksLikeClash(text) -> SubscriptionFormat.CLASH
    else -> SubscriptionFormat.V2RAY
}

fun parseSubscription(text: String, format: SubscriptionFormat): List<Profile> {
    val result = when (format) {
        SubscriptionFormat.V2RAY -> {
            val decoded = decodeBase64(text)?.takeIf { it.contains("://") } ?: text
            parseLinks(decoded)
        }
        SubscriptionFormat.CLASH -> parseClash(text)
        SubscriptionFormat.SINGBOX -> parseSingBox(text)
        SubscriptionFormat.XRAY -> parseXrayConfig(text)
    }
    return when (result) {
        is ImportResult.Profiles -> result.profiles
        is ImportResult.Error -> throw IllegalArgumentException(result.message)
        is ImportResult.SubscriptionUrl -> throw IllegalArgumentException("a subscription URL is not a body")
    }
}
