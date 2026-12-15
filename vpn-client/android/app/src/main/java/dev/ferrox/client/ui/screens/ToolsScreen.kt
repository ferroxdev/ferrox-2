package dev.ferrox.client.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Article
import androidx.compose.material.icons.automirrored.filled.AltRoute
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.RestartAlt
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.model.AppState
import dev.ferrox.client.ui.components.SettingRow
import dev.ferrox.client.ui.components.SettingsGroup

@Composable
fun ToolsScreen(client: FerroxClient, state: AppState, onNavigate: (String) -> Unit) {
    val language = state.settings.language
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        SettingsGroup(title = I18n.t(language, "tools")) {
            SettingRow(
                title = I18n.t(language, "routing"),
                subtitle = I18n.t(language, "tools_routing_hint"),
                icon = Icons.AutoMirrored.Filled.AltRoute,
                showChevron = true,
                divider = true,
                onClick = { onNavigate("routing") },
            )
            SettingRow(
                title = I18n.t(language, "dns"),
                subtitle = I18n.t(language, "tools_dns_hint"),
                icon = Icons.Filled.Dns,
                showChevron = true,
                divider = true,
                onClick = { onNavigate("dns") },
            )
            SettingRow(
                title = I18n.t(language, "logs"),
                subtitle = I18n.t(language, "tools_logs_hint"),
                icon = Icons.AutoMirrored.Filled.Article,
                showChevron = true,
                onClick = { onNavigate("logs") },
            )
        }
        SettingsGroup(title = I18n.t(language, "tools_generate")) {
            SettingRow(
                title = I18n.t(language, "new_uuid"),
                icon = Icons.Filled.Key,
                divider = true,
                onClick = { client.generateUuid() },
            )
            SettingRow(
                title = I18n.t(language, "new_wg_keypair"),
                icon = Icons.Filled.Key,
                onClick = { client.generateWgKeys() },
            )
        }
        SettingsGroup(title = I18n.t(language, "tools_maintenance")) {
            SettingRow(
                title = I18n.t(language, "reset_stats"),
                icon = Icons.Filled.RestartAlt,
                divider = true,
                onClick = { client.resetStats() },
            )
            SettingRow(
                title = I18n.t(language, "clear_logs"),
                icon = Icons.Filled.DeleteSweep,
                onClick = { client.clearLogs() },
            )
        }
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(
                I18n.t(language, "tools_hint"),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
