package dev.ferrox.client.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.model.AppState
import dev.ferrox.client.model.DnsSettings
import dev.ferrox.client.ui.components.DropdownField
import dev.ferrox.client.ui.components.SectionCard
import dev.ferrox.client.ui.components.ToggleRow
import kotlinx.coroutines.delay

@Composable
fun DnsScreen(client: FerroxClient, state: AppState) {
    val language = state.settings.language
    val t: (String) -> String = { I18n.t(language, it) }
    val dns = state.settings.dns
    var servers by remember(dns) { mutableStateOf(dns.servers.joinToString("\n")) }
    var doh by remember(dns) { mutableStateOf(dns.dohServers.joinToString("\n")) }
    var dot by remember(dns) { mutableStateOf(dns.dotServers.joinToString("\n")) }
    var fakeDns by remember(dns) { mutableStateOf(dns.fakeDns) }
    var cache by remember(dns) { mutableStateOf(dns.cache) }
    var split by remember(dns) { mutableStateOf(dns.split) }
    var tunHijack by remember(dns) { mutableStateOf(dns.tunDnsHijack) }
    var tunHijackAddress by remember(dns) { mutableStateOf(dns.tunDnsHijackAddress) }
    var strategy by remember(dns) { mutableStateOf(dns.strategy) }
    var parallelQuery by remember(dns) { mutableStateOf(dns.parallelQuery) }
    var disableFallback by remember(dns) { mutableStateOf(dns.disableFallback) }
    var serveStale by remember(dns) { mutableStateOf(dns.serveStale) }
    var useSystemHosts by remember(dns) { mutableStateOf(dns.useSystemHosts) }
    var hosts by remember(dns) { mutableStateOf(dns.hosts.joinToString("\n")) }

    fun current(): DnsSettings =
        DnsSettings(
            servers = lines(servers),
            dohServers = lines(doh),
            dotServers = lines(dot),
            fakeDns = fakeDns,
            cache = cache,
            split = split,
            tunDnsHijack = tunHijack,
            tunDnsHijackAddress = tunHijackAddress,
            strategy = strategy,
            parallelQuery = parallelQuery,
            disableFallback = disableFallback,
            serveStale = serveStale,
            useSystemHosts = useSystemHosts,
            hosts = lines(hosts),
        )

    fun apply() {
        client.updateDns(current())
    }

    LaunchedEffect(servers, doh, dot, tunHijackAddress, hosts) {
        delay(600)
        apply()
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        SectionCard(title = t("dns"), subtitle = t("dns_card_hint")) {
            OutlinedTextField(
                value = servers,
                onValueChange = { servers = it },
                label = { Text(t("dns_servers")) },
                modifier = Modifier.fillMaxWidth(),
                minLines = 2,
                maxLines = 4,
            )
            OutlinedTextField(
                value = doh,
                onValueChange = { doh = it },
                label = { Text(t("doh")) },
                modifier = Modifier.fillMaxWidth(),
                minLines = 1,
                maxLines = 3,
            )
            OutlinedTextField(
                value = dot,
                onValueChange = { dot = it },
                label = { Text(t("dot")) },
                modifier = Modifier.fillMaxWidth(),
                minLines = 1,
                maxLines = 3,
            )
            ToggleRow(
                title = t("fake_dns"),
                checked = fakeDns,
                onCheckedChange = { fakeDns = it; apply() },
                subtitle = t("fake_dns_hint"),
            )
            ToggleRow(
                title = t("cache"),
                checked = cache,
                onCheckedChange = { cache = it; apply() },
            )
            ToggleRow(
                title = t("split_dns"),
                checked = split,
                onCheckedChange = { split = it; apply() },
            )
            ToggleRow(
                title = t("tun_dns_hijack"),
                checked = tunHijack,
                onCheckedChange = { tunHijack = it; apply() },
                subtitle = t("tun_dns_hijack_hint"),
            )
            OutlinedTextField(
                value = tunHijackAddress,
                onValueChange = { tunHijackAddress = it },
                label = { Text(t("tun_dns_hijack_address")) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                enabled = tunHijack,
            )
            Text(
                t("dns_advanced"),
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.primary,
            )
            DropdownField(
                label = t("dns_strategy"),
                value = strategy,
                options = listOf(
                    t("strategy_use_ip") to "UseIP",
                    t("strategy_use_ipv4") to "UseIPv4",
                    t("strategy_use_ipv6") to "UseIPv6",
                    t("strategy_use_system") to "UseSystem",
                ),
                onSelect = { strategy = it; apply() },
            )
            ToggleRow(
                title = t("parallel_query"),
                checked = parallelQuery,
                onCheckedChange = { parallelQuery = it; apply() },
                subtitle = t("parallel_query_hint"),
            )
            ToggleRow(
                title = t("disable_fallback"),
                checked = disableFallback,
                onCheckedChange = { disableFallback = it; apply() },
                subtitle = t("disable_fallback_hint"),
            )
            ToggleRow(
                title = t("serve_stale"),
                checked = serveStale,
                onCheckedChange = { serveStale = it; apply() },
                subtitle = t("serve_stale_hint"),
            )
            ToggleRow(
                title = t("use_system_hosts"),
                checked = useSystemHosts,
                onCheckedChange = { useSystemHosts = it; apply() },
                subtitle = t("use_system_hosts_hint"),
            )
            OutlinedTextField(
                value = hosts,
                onValueChange = { hosts = it },
                label = { Text(t("hosts")) },
                supportingText = { Text(t("hosts_hint")) },
                modifier = Modifier.fillMaxWidth(),
                minLines = 1,
                maxLines = 4,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextButton(onClick = {
                    servers = "1.1.1.1\n1.0.0.1"
                    doh = "https://cloudflare-dns.com/dns-query"
                    dot = ""
                    apply()
                }) { Text("Cloudflare") }
                TextButton(onClick = {
                    servers = "8.8.8.8\n8.8.4.4"
                    doh = "https://dns.google/dns-query"
                    dot = ""
                    apply()
                }) { Text("Google") }
                TextButton(onClick = {
                    servers = "9.9.9.9\n149.112.112.112"
                    doh = "https://dns.quad9.net/dns-query"
                    dot = ""
                    apply()
                }) { Text("Quad9") }
                TextButton(onClick = {
                    servers = ""
                    doh = ""
                    dot = ""
                    apply()
                }) { Text(t("clear")) }
            }
            Text(
                "One server per line. DoH entries may be URLs; DoT entries are host names.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

private fun lines(text: String): List<String> =
    text.lines().map { it.trim() }.filter { it.isNotEmpty() }
