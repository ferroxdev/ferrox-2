package dev.ferrox.client.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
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
import dev.ferrox.client.ui.components.SectionCard
import dev.ferrox.client.ui.components.ToggleRow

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
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        SectionCard(title = t("dns"), subtitle = "DNS is applied to the engine configuration.") {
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
                onCheckedChange = { fakeDns = it },
                subtitle = "Answer with synthetic addresses and sniff the real host.",
            )
            ToggleRow(
                title = t("cache"),
                checked = cache,
                onCheckedChange = { cache = it },
            )
            ToggleRow(
                title = t("split_dns"),
                checked = split,
                onCheckedChange = { split = it },
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextButton(onClick = {
                    servers = "1.1.1.1\n1.0.0.1"
                    doh = "https://cloudflare-dns.com/dns-query"
                    dot = ""
                }) { Text("Cloudflare") }
                TextButton(onClick = {
                    servers = "8.8.8.8\n8.8.4.4"
                    doh = "https://dns.google/dns-query"
                    dot = ""
                }) { Text("Google") }
                TextButton(onClick = {
                    servers = "9.9.9.9\n149.112.112.112"
                    doh = "https://dns.quad9.net/dns-query"
                    dot = ""
                }) { Text("Quad9") }
                TextButton(onClick = {
                    servers = ""
                    doh = ""
                    dot = ""
                }) { Text("Clear") }
            }
            Button(onClick = {
                client.updateDns(
                    DnsSettings(
                        servers = lines(servers),
                        dohServers = lines(doh),
                        dotServers = lines(dot),
                        fakeDns = fakeDns,
                        cache = cache,
                        split = split,
                    ),
                )
            }) { Text(t("save")) }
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
