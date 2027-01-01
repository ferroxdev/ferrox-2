package dev.ferrox.client.data

import dev.ferrox.client.model.Protocol
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
import java.util.Base64

/** The fields a person types; [composeShare] turns them into a share URL. */
data class ShareFields(
    val protocol: Protocol = Protocol.VLESS,
    val name: String = "",
    val host: String = "",
    val port: Int = 0,
    val userinfo: String = "",
    val params: Map<String, String> = emptyMap(),
)

private val shareJson = Json { ignoreUnknownKeys = true }

fun defaultSharePort(protocol: Protocol): Int = when (protocol) {
    Protocol.SHADOWSOCKS, Protocol.SHADOWSOCKS2022, Protocol.SNELL -> 8388
    Protocol.WIREGUARD -> 51820
    Protocol.SSH -> 22
    Protocol.SOCKS -> 1080
    Protocol.HTTP -> 8080
    Protocol.OPENVPN -> 1194
    Protocol.SLIPSTREAM -> 53
    Protocol.IKEV2 -> 500
    else -> 443
}

private fun schemeOf(protocol: Protocol): String? = when (protocol) {
    Protocol.VLESS -> "vless"
    Protocol.VMESS -> "vmess"
    Protocol.TROJAN -> "trojan"
    Protocol.SHADOWSOCKS -> "ss"
    Protocol.SHADOWSOCKS2022 -> "ss2022"
    Protocol.HYSTERIA -> "hysteria"
    Protocol.HYSTERIA2 -> "hysteria2"
    Protocol.TUIC -> "tuic"
    Protocol.JUICITY -> "juicity"
    Protocol.ANYTLS -> "anytls"
    Protocol.SHADOWTLS -> "shadowtls"
    Protocol.SNELL -> "snell"
    Protocol.NAIVE -> "naive"
    Protocol.WIREGUARD -> "wireguard"
    Protocol.SSH -> "ssh"
    Protocol.SOCKS -> "socks"
    Protocol.HTTP -> "http"
    Protocol.OPENVPN,
    Protocol.OPENCONNECT,
    Protocol.SSTP,
    Protocol.SLIPSTREAM,
    Protocol.IKEV2,
    Protocol.UNKNOWN -> null
}

private fun protocolOf(scheme: String): Protocol? = when (scheme) {
    "vless" -> Protocol.VLESS
    "vmess" -> Protocol.VMESS
    "trojan" -> Protocol.TROJAN
    "ss", "shadowsocks" -> Protocol.SHADOWSOCKS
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
    "socks", "socks5", "socks5h" -> Protocol.SOCKS
    "http", "https" -> Protocol.HTTP
    else -> null
}

/** A share URL for a manually typed profile, or null when the host is blank. */
fun composeShare(fields: ShareFields): String? {
    val rawHost = fields.host.trim()
    if (rawHost.isEmpty()) return null
    val host = if (rawHost.contains(':') && !rawHost.startsWith("[")) "[$rawHost]" else rawHost
    val port = if (fields.port in 1..65535) fields.port else defaultSharePort(fields.protocol)
    val name = fields.name.trim()
    if (fields.protocol == Protocol.VMESS) return composeVmess(fields, port, name)
    val scheme = schemeOf(fields.protocol) ?: return null
    val query = fields.params
        .filterValues { it.isNotEmpty() }
        .entries
        .joinToString("&") { "${percentEncode(it.key)}=${percentEncode(it.value)}" }
    val userinfo = fields.userinfo.trim()
    return buildString {
        append(scheme)
        append("://")
        if (userinfo.isNotEmpty()) {
            append(percentEncode(userinfo))
            append('@')
        }
        append(host)
        append(':')
        append(port)
        if (query.isNotEmpty()) {
            append('?')
            append(query)
        }
        if (name.isNotEmpty()) {
            append('#')
            append(percentEncode(name))
        }
    }
}

private fun composeVmess(fields: ShareFields, port: Int, name: String): String {
    val value = buildJsonObject {
        put("v", "2")
        put("ps", name)
        put("add", fields.host.trim())
        put("port", port.toString())
        put("id", fields.userinfo.trim())
        put("aid", fields.params["aid"] ?: "0")
        put("scy", fields.params["scy"] ?: "auto")
        for ((key, target) in listOf(
            "type" to "net",
            "net" to "net",
            "host" to "host",
            "path" to "path",
            "sni" to "sni",
            "tls" to "tls",
            "security" to "tls",
            "alpn" to "alpn",
            "fp" to "fp",
            "headertype" to "type",
            "method" to "method",
        )) {
            val text = fields.params[key]
            if (!text.isNullOrEmpty()) put(target, text)
        }
        fields.params["headers"]?.takeIf { it.isNotEmpty() }?.let { text ->
            put(
                "headers",
                runCatching { shareJson.parseToJsonElement(text) }.getOrNull()
                    ?: JsonPrimitive(text),
            )
        }
    }
    val body = Base64.getEncoder().encodeToString(value.toString().toByteArray(Charsets.UTF_8))
    return if (name.isEmpty()) "vmess://$body" else "vmess://$body#${percentEncode(name)}"
}

/** Read a share URL back into editable fields, or null when it is not one. */
fun decomposeShare(link: String): ShareFields? {
    val trimmed = link.trim()
    val schemeEnd = trimmed.indexOf("://")
    if (schemeEnd <= 0) return null
    val scheme = trimmed.substring(0, schemeEnd).lowercase()
    val protocol = protocolOf(scheme) ?: return null
    if (protocol == Protocol.VMESS && !queryVmess(trimmed)) {
        return decomposeVmess(trimmed, protocol)
    }
    val rest = trimmed.substring(schemeEnd + 3)
    val hash = rest.indexOf('#')
    val name = if (hash >= 0) percentDecode(rest.substring(hash + 1)) else ""
    val beforeHash = if (hash >= 0) rest.substring(0, hash) else rest
    val question = beforeHash.indexOf('?')
    val beforeQuery = if (question >= 0) beforeHash.substring(0, question) else beforeHash
    val query = if (question >= 0) beforeHash.substring(question + 1) else ""
    val at = beforeQuery.lastIndexOf('@')
    val userinfo = if (at >= 0) percentDecode(beforeQuery.substring(0, at)) else ""
    val hostPort = if (at >= 0) beforeQuery.substring(at + 1) else beforeQuery
    val parsed = parseImportAuthority(hostPort, defaultSharePort(protocol)) ?: return null
    val params = mutableMapOf<String, String>()
    for (pair in query.split('&')) {
        if (pair.isEmpty()) continue
        val equals = pair.indexOf('=')
        val key = if (equals >= 0) pair.substring(0, equals) else pair
        val value = if (equals >= 0) pair.substring(equals + 1) else ""
        params[percentDecode(key)] = percentDecode(value)
    }
    return ShareFields(protocol, name, parsed.host, parsed.port, userinfo, params)
}

private fun queryVmess(link: String): Boolean {
    val body = link.substringAfter("://", link).substringBefore('#').substringBefore('?')
    return body.contains('@')
}

private fun decomposeVmess(link: String, protocol: Protocol): ShareFields? {
    val body = link.substringAfter("://", link).substringBefore('#').trim()
    val decoded = decodeBase64(body) ?: return null
    val element = runCatching { shareJson.parseToJsonElement(decoded) as? JsonObject }.getOrNull()
        ?: return null
    fun text(key: String): String =
        (element[key] as? JsonPrimitive)?.contentOrNull.orEmpty()
    val port = text("port").toIntOrNull() ?: 443
    val params = mutableMapOf<String, String>()
    for ((source, target) in listOf(
        "net" to "type",
        "type" to "headertype",
        "host" to "host",
        "path" to "path",
        "sni" to "sni",
        "tls" to "security",
        "alpn" to "alpn",
        "fp" to "fp",
        "scy" to "scy",
        "aid" to "aid",
        "method" to "method",
    )) {
        val value = text(source)
        if (value.isNotEmpty()) params[target] = value
    }
    element["headers"]?.takeIf { it !== JsonNull }?.let { headers ->
        val raw = (headers as? JsonPrimitive)?.content ?: headers.toString()
        if (raw.isNotEmpty()) params["headers"] = raw
    }
    val name = text("ps")
    return ShareFields(
        protocol = protocol,
        name = name,
        host = text("add").removeSurrounding("[", "]"),
        port = port,
        userinfo = text("id"),
        params = params,
    )
}
