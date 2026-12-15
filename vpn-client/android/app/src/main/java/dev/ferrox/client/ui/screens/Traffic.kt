package dev.ferrox.client.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.model.AppState
import dev.ferrox.client.model.ConnectionStat
import dev.ferrox.client.model.Language
import dev.ferrox.client.model.nowMs
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.ferrox.client.ui.components.LabeledValue
import dev.ferrox.client.ui.components.SectionCard
import dev.ferrox.client.ui.components.Sparkline
import dev.ferrox.client.ui.components.StatTile
import dev.ferrox.client.ui.components.ToggleRow
import dev.ferrox.client.ui.formatBytes
import dev.ferrox.client.ui.formatDuration
import dev.ferrox.client.ui.formatSpeed

@Composable
fun TrafficScreen(client: FerroxClient) {
    val state by client.state.collectAsStateWithLifecycle()
    val t: (String) -> String = { I18n.t(state.settings.language, it) }
    val upHistory = remember { mutableStateListOf<Long>() }
    val downHistory = remember { mutableStateListOf<Long>() }
    LaunchedEffect(state.stats.upSpeed, state.stats.downSpeed) {
        upHistory.add(state.stats.upSpeed)
        downHistory.add(state.stats.downSpeed)
        if (upHistory.size > 90) upHistory.removeAt(0)
        if (downHistory.size > 90) downHistory.removeAt(0)
    }
    val connections = if (state.statsDetail) state.stats.connections.take(200) else emptyList()
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item(key = "speeds") {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                StatTile(t("up"), formatSpeed(state.stats.upSpeed), Modifier.weight(1f))
                StatTile(
                    t("down"),
                    formatSpeed(state.stats.downSpeed),
                    Modifier.weight(1f),
                    accent = MaterialTheme.colorScheme.secondary,
                )
            }
        }
        item(key = "totals") {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                StatTile(
                    t("total"),
                    formatBytes(state.stats.upBytes + state.stats.downBytes),
                    Modifier.weight(1f),
                    accent = MaterialTheme.colorScheme.tertiary,
                )
                StatTile(
                    t("active"),
                    state.stats.activeConnections.toString(),
                    Modifier.weight(1f),
                    accent = MaterialTheme.colorScheme.secondary,
                )
            }
        }
        item(key = "chart") {
            SectionCard(title = t("traffic")) {
                Text(t("up"), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Sparkline(
                    values = upHistory.toList(),
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.fillMaxWidth().height(64.dp),
                )
                Text(t("down"), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Sparkline(
                    values = downHistory.toList(),
                    color = MaterialTheme.colorScheme.secondary,
                    modifier = Modifier.fillMaxWidth().height(64.dp),
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    LabeledValue(t("up"), formatBytes(state.stats.upBytes))
                    LabeledValue(t("down"), formatBytes(state.stats.downBytes))
                    LabeledValue(t("connections"), state.stats.totalConnections.toString())
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { client.refreshStats() }) {
                        Text(t("refresh"))
                    }
                    OutlinedButton(onClick = { client.resetStats() }) {
                        Icon(Icons.Filled.Refresh, contentDescription = null)
                        Text("  ${t("reset")}")
                    }
                }
            }
        }
        item(key = "details") {
            SectionCard(title = t("connections")) {
                ToggleRow(
                    title = t("details"),
                    checked = state.statsDetail,
                    onCheckedChange = { client.setStatsDetail(it) },
                    subtitle = t("flows_hint"),
                )
            }
        }
        if (state.statsDetail) {
            if (connections.isEmpty()) {
                item(key = "empty") {
                    Text(
                        t("no_connections"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            } else {
                items(connections, key = { it.id }) { connection ->
                    ConnectionRow(connection, state.settings.language)
                }
            }
        }
    }
}

@Composable
private fun ConnectionRow(connection: ConnectionStat, language: Language) {
    val t: (String) -> String = { I18n.t(language, it) }
    Surface(
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(
            0.75.dp,
            MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.7f),
        ),
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                connection.target,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(20.dp)) {
                LabeledValue("↑", formatBytes(connection.upBytes))
                LabeledValue("↓", formatBytes(connection.downBytes))
                LabeledValue(t("age"), formatDuration(nowMs() - connection.startedMs))
            }
        }
    }
}
