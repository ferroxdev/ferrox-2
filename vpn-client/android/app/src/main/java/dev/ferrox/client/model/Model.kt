package dev.ferrox.client.model

import androidx.compose.runtime.Immutable

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import java.util.concurrent.atomic.AtomicLong

private val NEXT_ID = AtomicLong(1)

fun newId(): Long {
    val stamp = System.currentTimeMillis() and 0xffff_ffffL
    val seq = NEXT_ID.getAndIncrement() and 0xffffL
    return (stamp shl 16) or seq
}

fun nowMs(): Long = System.currentTimeMillis()

@Serializable
enum class Protocol {
    @SerialName("vless") VLESS,
    @SerialName("vmess") VMESS,
    @SerialName("trojan") TROJAN,
    @SerialName("shadowsocks") SHADOWSOCKS,
    @SerialName("shadowsocks2022") SHADOWSOCKS2022,
    @SerialName("hysteria") HYSTERIA,
    @SerialName("hysteria2") HYSTERIA2,
    @SerialName("tuic") TUIC,
    @SerialName("juicity") JUICITY,
    @SerialName("anytls") ANYTLS,
    @SerialName("shadowtls") SHADOWTLS,
    @SerialName("naive") NAIVE,
    @SerialName("snell") SNELL,
    @SerialName("wireguard") WIREGUARD,
    @SerialName("ssh") SSH,
    @SerialName("socks") SOCKS,
    @SerialName("http") HTTP,
    @SerialName("openvpn") OPENVPN,
    @SerialName("openconnect") OPENCONNECT,
    @SerialName("sstp") SSTP,
    @SerialName("slipstream") SLIPSTREAM,
    @SerialName("ikev2") IKEV2,
    @SerialName("unknown") UNKNOWN;

    val label: String
        get() = when (this) {
            VLESS -> "VLESS"
            VMESS -> "VMess"
            TROJAN -> "Trojan"
            SHADOWSOCKS -> "Shadowsocks"
            SHADOWSOCKS2022 -> "Shadowsocks 2022"
            HYSTERIA -> "Hysteria"
            HYSTERIA2 -> "Hysteria2"
            TUIC -> "TUIC"
            JUICITY -> "Juicity"
            ANYTLS -> "AnyTLS"
            SHADOWTLS -> "ShadowTLS"
            NAIVE -> "Naive"
            SNELL -> "Snell"
            WIREGUARD -> "WireGuard"
            SSH -> "SSH"
            SOCKS -> "SOCKS"
            HTTP -> "HTTP"
            OPENVPN -> "OpenVPN"
            OPENCONNECT -> "OpenConnect"
            SSTP -> "SSTP"
            SLIPSTREAM -> "SlipStream"
            IKEV2 -> "IKEv2"
            UNKNOWN -> "Custom"
        }

    val native: Boolean
        get() = this != UNKNOWN
}

@Serializable
data class Profile(
    val id: Long = 0,
    val name: String = "",
    val protocol: Protocol = Protocol.UNKNOWN,
    val address: String = "",
    val port: Int = 0,
    val link: String? = null,
    val raw: String? = null,
    @SerialName("chosen_outbound") val chosenOutbound: Int = -1,
    val subscription: Long? = null,
    @SerialName("latency_ms") val latencyMs: Int? = null,
    @SerialName("last_used") val lastUsed: Long? = null,
    val favorite: Boolean = false,
    val enabled: Boolean = true,
) {
    fun endpoint(): String = if (port == 0) address else "$address:$port"

    companion object {
        fun create(name: String, protocol: Protocol): Profile =
            Profile(id = newId(), name = name, protocol = protocol)
    }
}

@Serializable
enum class SubscriptionFormat {
    @SerialName("v2ray") V2RAY,
    @SerialName("clash") CLASH,
    @SerialName("singbox") SINGBOX,
    @SerialName("xray") XRAY,
}

@Serializable
data class Subscription(
    val id: Long = 0,
    val name: String = "",
    val url: String = "",
    val format: SubscriptionFormat = SubscriptionFormat.V2RAY,
    @SerialName("auto_update_minutes") val autoUpdateMinutes: Int = 0,
    @SerialName("last_updated") val lastUpdated: Long? = null,
    @SerialName("profile_count") val profileCount: Int = 0,
    @SerialName("last_error") val lastError: String? = null,
    val enabled: Boolean = true,
)

@Serializable
enum class RouteAction {
    @SerialName("proxy") PROXY,
    @SerialName("direct") DIRECT,
    @SerialName("block") BLOCK,
}

@Serializable
enum class RouteKind {
    @SerialName("domain") DOMAIN,
    @SerialName("domain_suffix") DOMAIN_SUFFIX,
    @SerialName("domain_keyword") DOMAIN_KEYWORD,
    @SerialName("domain_regex") DOMAIN_REGEX,
    @SerialName("ip") IP,
    @SerialName("geo_ip") GEO_IP,
    @SerialName("geosite") GEOSITE,
    @SerialName("port") PORT,
    @SerialName("process") PROCESS,
    @SerialName("network") NETWORK,
    @SerialName("source_ip") SOURCE_IP,
    @SerialName("source_port") SOURCE_PORT,
    @SerialName("inbound_tag") INBOUND_TAG,
    @SerialName("protocol") PROTOCOL,
    @SerialName("user") USER,
}

@Serializable
data class RoutingRule(
    val id: Long = 0,
    val kind: RouteKind = RouteKind.DOMAIN,
    val value: String = "",
    val action: RouteAction = RouteAction.PROXY,
    val enabled: Boolean = true,
) {
    companion object {
        fun create(kind: RouteKind, value: String, action: RouteAction): RoutingRule =
            RoutingRule(id = newId(), kind = kind, value = value, action = action)
    }
}

@Serializable
data class DnsSettings(
    val servers: List<String> = emptyList(),
    @SerialName("doh_servers") val dohServers: List<String> = listOf("https://cloudflare-dns.com/dns-query"),
    @SerialName("dot_servers") val dotServers: List<String> = emptyList(),
    @SerialName("fake_dns") val fakeDns: Boolean = false,
    val cache: Boolean = true,
    val split: Boolean = false,
    @SerialName("tun_dns_hijack") val tunDnsHijack: Boolean = false,
    @SerialName("tun_dns_hijack_address") val tunDnsHijackAddress: String = "1.1.1.1",
    val strategy: String = "UseIP",
    @SerialName("parallel_query") val parallelQuery: Boolean = false,
    @SerialName("disable_fallback") val disableFallback: Boolean = false,
    @SerialName("serve_stale") val serveStale: Boolean = false,
    @SerialName("use_system_hosts") val useSystemHosts: Boolean = false,
    val hosts: List<String> = emptyList(),
)

@Serializable
enum class Theme {
    @SerialName("system") SYSTEM,
    @SerialName("light") LIGHT,
    @SerialName("dark") DARK,
}

@Serializable
enum class ProxyMode {
    @SerialName("system") SYSTEM,
    @SerialName("tun") TUN,
    @SerialName("manual") MANUAL,
}

@Serializable
enum class Language {
    @SerialName("english") ENGLISH,
    @SerialName("persian") PERSIAN,
    @SerialName("chinese") CHINESE,
    @SerialName("russian") RUSSIAN,
    @SerialName("spanish") SPANISH,
    @SerialName("arabic") ARABIC;

    val code: String
        get() = when (this) {
            ENGLISH -> "en"
            PERSIAN -> "fa"
            CHINESE -> "zh"
            RUSSIAN -> "ru"
            SPANISH -> "es"
            ARABIC -> "ar"
        }

    val label: String
        get() = when (this) {
            ENGLISH -> "English"
            PERSIAN -> "فارسی"
            CHINESE -> "简体中文"
            RUSSIAN -> "Русский"
            SPANISH -> "Español"
            ARABIC -> "العربية"
        }

    val rightToLeft: Boolean
        get() = this == PERSIAN || this == ARABIC

    companion object {
        val ALL = entries
    }
}

@Serializable
enum class LogLevel {
    @SerialName("error") ERROR,
    @SerialName("warn") WARN,
    @SerialName("info") INFO,
    @SerialName("debug") DEBUG,
    @SerialName("trace") TRACE;

    val label: String
        get() = if (this == WARN) "warning" else name.lowercase()
}

@Serializable
enum class LaneKind {
    @SerialName("off") OFF,
    @SerialName("foxy") FOXY,
    @SerialName("veepn") VEEPN,
    @SerialName("psiphon") PSIPHON,
    @SerialName("psiphon-cdn") PSIPHON_CDN,
    @SerialName("opera") OPERA,
    @SerialName("warp") WARP;

    val label: String
        get() = when (this) {
            OFF -> "Profiles"
            FOXY -> "Foxy"
            VEEPN -> "VeePN"
            PSIPHON -> "Psiphon"
            PSIPHON_CDN -> "Psiphon CDN"
            OPERA -> "Opera"
            WARP -> "WARP"
        }

    val needsRegion: Boolean
        get() = this == FOXY || this == VEEPN || this == PSIPHON || this == PSIPHON_CDN || this == OPERA

    val isOff: Boolean
        get() = this == OFF

    companion object {
        val ALL = entries
    }
}

@Serializable
data class LaneSettings(
    val kind: LaneKind = LaneKind.OFF,
    val region: String = "",
    val city: String = "",
    val carrier: String = "auto",
    @SerialName("warp_mode") val warpMode: String = "auto",
    @SerialName("chain_warp") val chainWarp: Boolean = false,
    @SerialName("udp_via") val udpVia: String = "",
    @SerialName("psiphon_protocol") val psiphonProtocol: String = "",
)

@Serializable
data class LaneRegion(
    val code: String = "",
    val name: String = "",
)

data class FoxyAccount(
    val email: String = "",
    val password: String = "",
)

@Serializable
data class Settings(
    val language: Language = Language.ENGLISH,
    val theme: Theme = Theme.SYSTEM,
    val mode: ProxyMode = ProxyMode.TUN,
    @SerialName("system_proxy") val systemProxy: Boolean = false,
    val tun: Boolean = true,
    @SerialName("tun_exclude") val tunExclude: List<String> = emptyList(),
    @SerialName("local_socks_port") val localSocksPort: Int = 10808,
    @SerialName("local_http_port") val localHttpPort: Int = 10809,
    @SerialName("local_socks_enabled") val localSocksEnabled: Boolean = true,
    @SerialName("local_http_enabled") val localHttpEnabled: Boolean = true,
    @SerialName("local_mixed_port") val localMixedPort: Int = 10810,
    @SerialName("local_mixed_enabled") val localMixedEnabled: Boolean = true,
    @SerialName("engine_socks_port") val engineSocksPort: Int = 0,
    @SerialName("allow_lan") val allowLan: Boolean = false,
    @SerialName("proxy_username") val proxyUsername: String = "",
    @SerialName("proxy_password") val proxyPassword: String = "",
    val autostart: Boolean = false,
    @SerialName("start_minimized") val startMinimized: Boolean = false,
    @SerialName("auto_connect") val autoConnect: Boolean = false,
    @SerialName("auto_reconnect") val autoReconnect: Boolean = false,
    @SerialName("auto_disable_failed") val autoDisableFailed: Boolean = false,
    @SerialName("auto_update_minutes") val autoUpdateMinutes: Int = 0,
    @SerialName("engine_path") val enginePath: String? = null,
    @SerialName("singbox_path") val singboxPath: String? = null,
    @SerialName("log_level") val logLevel: LogLevel = LogLevel.INFO,
    @SerialName("latency_url") val latencyUrl: String = "http://www.gstatic.com/generate_204",
    @SerialName("update_url") val updateUrl: String = "",
    val routing: List<RoutingRule> = defaultRouting(),
    val dns: DnsSettings = DnsSettings(),
    val lane: LaneSettings = LaneSettings(),
    @SerialName("selected_profile") val selectedProfile: Long? = null,
    val window: WindowState = WindowState(),
    @SerialName("per_app") val perApp: Boolean = false,
    @SerialName("per_app_mode") val perAppMode: String = "exclude",
    @SerialName("per_app_packages") val perAppPackages: List<String> = emptyList(),
    @SerialName("biometric_lock") val biometricLock: Boolean = false,
    @SerialName("tun_mtu") val tunMtu: Int = 1500,
    @SerialName("tun_ipv6") val tunIpv6: Boolean = true,
    val notify: Boolean = true,
    @SerialName("vpn_default_migrated") val vpnDefaultMigrated: Boolean = false,
)

// A stored 0 means automatic (the desktop clients' convention): resolve it to the default instead of clamping to the minimum.
fun Settings.effectiveTunMtu(): Int = tunMtu.takeIf { it > 0 } ?: 1500

@Serializable
data class WindowState(
    val width: Float = 0f,
    val height: Float = 0f,
    val maximized: Boolean = false,
)

@Serializable
data class Store(
    val settings: Settings = Settings(),
    val profiles: List<Profile> = emptyList(),
    val subscriptions: List<Subscription> = emptyList(),
)

sealed class ConnectionState {
    data object Disconnected : ConnectionState()
    data object Connecting : ConnectionState()
    data object Connected : ConnectionState()
    data object Disconnecting : ConnectionState()
    data class Failed(val message: String) : ConnectionState()

    val isBusy: Boolean
        get() = this is Connecting || this is Disconnecting

    val isConnected: Boolean
        get() = this is Connected

    val label: String
        get() = when (this) {
            Disconnected -> "Disconnected"
            Connecting -> "Connecting"
            Connected -> "Connected"
            Disconnecting -> "Disconnecting"
            is Failed -> "Failed"
        }
}

@Serializable
data class ConnectionStat(
    val id: Long = 0,
    val target: String = "",
    @SerialName("started_ms") val startedMs: Long = 0,
    @SerialName("up_bytes") val upBytes: Long = 0,
    @SerialName("down_bytes") val downBytes: Long = 0,
)

@Serializable
data class Stats(
    @SerialName("up_bytes") val upBytes: Long = 0,
    @SerialName("down_bytes") val downBytes: Long = 0,
    @SerialName("up_speed") val upSpeed: Long = 0,
    @SerialName("down_speed") val downSpeed: Long = 0,
    @SerialName("active_connections") val activeConnections: Int = 0,
    @SerialName("total_connections") val totalConnections: Long = 0,
    val connections: List<ConnectionStat> = emptyList(),
    @SerialName("started_ms") val startedMs: Long = 0,
)

@Serializable
enum class ToastLevel {
    @SerialName("info") INFO,
    @SerialName("success") SUCCESS,
    @SerialName("warning") WARNING,
    @SerialName("error") ERROR,
}

data class ToastMessage(
    val level: ToastLevel,
    val message: String,
    val id: Long = newId(),
)

@Serializable
data class LogEntry(
    @SerialName("at_ms") val atMs: Long = 0,
    val level: LogLevel = LogLevel.INFO,
    val source: String = "",
    val message: String = "",
)

data class UpdateInfo(
    val current: String = "",
    val latest: String = "",
    val url: String = "",
)

data class ConfigValid(
    val ok: Boolean = false,
    val message: String = "",
)

data class ExitInfo(
    val ip: String = "",
    val countryCode: String = "",
    val warp: Boolean = false,
    val latencyMs: Int = 0,
)

@Immutable
data class AppState(
    val ready: Boolean = false,
    val store: Store = Store(),
    val connection: ConnectionState = ConnectionState.Disconnected,
    val stats: Stats = Stats(),
    val logs: List<LogEntry> = emptyList(),
    val enginePid: Int = 0,
    val socksPort: Int = 0,
    val httpPort: Int = 0,
    val mixedPort: Int = 0,
    val foxyEmail: String = "",
    val laneRegions: List<LaneRegion> = emptyList(),
    val laneRegionKind: LaneKind? = null,
    val update: UpdateInfo? = null,
    val configValid: ConfigValid? = null,
    val statsDetail: Boolean = false,
    val restarting: Boolean = false,
    val exitInfo: ExitInfo? = null,
) {
    val settings: Settings get() = store.settings
    val profiles: List<Profile> get() = store.profiles
    val subscriptions: List<Subscription> get() = store.subscriptions
}

fun defaultRouting(): List<RoutingRule> = listOf(
    RoutingRule.create(RouteKind.GEOSITE, "private", RouteAction.DIRECT),
    RoutingRule.create(RouteKind.GEO_IP, "private", RouteAction.DIRECT),
)
