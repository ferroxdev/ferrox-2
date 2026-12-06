package dev.ferrox.client.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.model.AppState
import dev.ferrox.client.model.ConnectionStat
import dev.ferrox.client.model.nowMs
import dev.ferrox.client.ui.components.LabeledValue
import dev.ferrox.client.ui.components.SectionCard
import dev.ferrox.client.ui.components.Sparkline
import dev.ferrox.client.ui.components.StatTile
import dev.ferrox.client.ui.components.ToggleRow
import dev.ferrox.client.ui.formatBytes
import dev.ferrox.client.ui.formatDuration
import dev.ferrox.client.ui.formatSpeed

@Composable
fun TrafficScreen(client: FerroxClient, state: AppState) {
    val t: (String) -> String = { I18n.t(state.settings.language, it) }
    val upHistory = remember { mutableStateListOf<Long>() }
    val downHistory = remember { mutableStateListOf<Long>() }
    LaunchedEffect(state.stats.upSpeed, state.stats.downSpeed) {
        upHistory.add(state.stats.upSpeed)
        downHistory.add(state.stats.downSpeed)
        if (upHistory.size > 90) upHistory.removeAt(0)
        if (downHistory.size > 90) downHistory.removeAt(0)
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatTile(t("up"), formatSpeed(state.stats.upSpeed), Modifier.weight(1f))
            StatTile(t("down"), formatSpeed(state.stats.downSpeed), Modifier.weight(1f))
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatTile(
                t("total"),
                formatBytes(state.stats.upBytes + state.stats.downBytes),
                Modifier.weight(1f),
            )
            StatTile(
                t("active"),
                state.stats.activeConnections.toString(),
                Modifier.weight(1f),
                accent = MaterialTheme.colorScheme.secondary,
            )
        }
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
        SectionCard(title = t("connections")) {
            ToggleRow(
                title = t("details"),
                checked = state.statsDetail,
                onCheckedChange = { client.setStatsDetail(it) },
                subtitle = "Live flows through the metering front",
            )
            if (state.statsDetail) {
                val connections = state.stats.connections.take(200)
                if (connections.isEmpty()) {
                    Text(
                        "No active connections",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    LazyColumn(
                        modifier = Modifier.fillMaxWidth().height(320.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        items(connections, key = { it.id }) { connection ->
                            ConnectionRow(connection)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ConnectionRow(connection: ConnectionStat) {
    Card(
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
    ) {
        Column(Modifier.fillMaxWidth().padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(
                connection.target,
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.Medium,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                LabeledValue("↑", formatBytes(connection.upBytes))
                LabeledValue("↓", formatBytes(connection.downBytes))
                LabeledValue("age", formatDuration(nowMs() - connection.startedMs))
            }
        }
    }
}
