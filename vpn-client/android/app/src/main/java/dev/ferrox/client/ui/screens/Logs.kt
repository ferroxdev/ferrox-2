package dev.ferrox.client.ui.screens

import dev.ferrox.client.ui.copySensitive

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import android.content.Intent
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.model.AppState
import dev.ferrox.client.model.LogEntry
import dev.ferrox.client.model.LogLevel
import dev.ferrox.client.ui.components.SearchField
import dev.ferrox.client.ui.formatClock

@Composable
fun LogsScreen(client: FerroxClient) {
    val state by client.state.collectAsStateWithLifecycle()
    val t: (String) -> String = { I18n.t(state.settings.language, it) }
    val context = LocalContext.current
    var level by remember { mutableStateOf<LogLevel?>(null) }
    var query by remember { mutableStateOf("") }
    var follow by remember { mutableStateOf(true) }
    var exportText by remember { mutableStateOf("") }
    var confirmingClear by remember { mutableStateOf(false) }
    var menu by remember { mutableStateOf(false) }
    val filtered = remember(state.logs, level, query) {
        state.logs.filter {
            (level == null || it.level == level) &&
                (query.isBlank() || it.message.contains(query, ignoreCase = true) ||
                    it.source.contains(query, ignoreCase = true))
        }
    }
    val exportLogs = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain"),
    ) { uri ->
        if (uri != null) {
            runCatching {
                context.contentResolver.openOutputStream(uri)?.use { it.write(exportText.toByteArray()) }
            }.onSuccess {
                Toast.makeText(context, t("logs_exported"), Toast.LENGTH_SHORT).show()
            }.onFailure {
                Toast.makeText(context, it.message ?: t("export_failed"), Toast.LENGTH_SHORT).show()
            }
        }
    }
    val listState = rememberLazyListState()
    val currentFiltered by rememberUpdatedState(filtered)
    LaunchedEffect(listState) {
        snapshotFlow {
            Triple(listState.firstVisibleItemIndex, listState.isScrollInProgress, currentFiltered.size)
        }.collect { (index, scrolling, count) ->
            if (follow && scrolling && count > 3 && index < count - 3) follow = false
        }
    }
    LaunchedEffect(filtered.size, follow) {
        if (follow && filtered.isNotEmpty()) listState.scrollToItem(filtered.lastIndex)
    }
    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    t("logs"),
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                )
                Text(
                    "${filtered.size} / ${state.logs.size}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            IconButton(onClick = { follow = !follow }) {
                Icon(
                    if (follow) Icons.Filled.Pause else Icons.Filled.PlayArrow,
                    contentDescription = if (follow) t("pause_scroll") else t("resume_scroll"),
                    tint = if (follow) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Box {
                IconButton(onClick = { menu = true }) {
                    Icon(Icons.Filled.MoreVert, contentDescription = t("more"))
                }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    DropdownMenuItem(
                        text = { Text(t("copy")) },
                        leadingIcon = { Icon(Icons.Filled.ContentCopy, contentDescription = null) },
                        onClick = {
                            menu = false
                            copySensitive(context, "Ferrox logs", logsText(filtered))
                        },
                    )
                    DropdownMenuItem(
                        text = { Text(t("share")) },
                        leadingIcon = { Icon(Icons.Filled.Share, contentDescription = null) },
                        onClick = {
                            menu = false
                            val send = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_TEXT, logsText(filtered))
                            }
                            context.startActivity(Intent.createChooser(send, t("share")))
                        },
                    )
                    DropdownMenuItem(
                        text = { Text(t("export")) },
                        leadingIcon = { Icon(Icons.Filled.FileDownload, contentDescription = null) },
                        onClick = {
                            menu = false
                            exportText = logsText(filtered)
                            exportLogs.launch("ferrox-logs.txt")
                        },
                    )
                    DropdownMenuItem(
                        text = { Text(t("clear")) },
                        leadingIcon = { Icon(Icons.Filled.DeleteSweep, contentDescription = null) },
                        onClick = {
                            menu = false
                            confirmingClear = true
                        },
                    )
                }
            }
        }
        SearchField(query, { query = it }, t("search"))
        Row(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
        ) {
            FilterChip(
                selected = level == null,
                onClick = { level = null },
                label = { Text(t("all")) },
            )
            LogLevel.entries.forEach { entry ->
                FilterChip(
                    selected = level == entry,
                    onClick = { level = if (level == entry) null else entry },
                    label = { Text(entry.name) },
                )
            }
        }
        if (filtered.isEmpty()) {
            Text(
                t("no_logs"),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        } else {
            LazyColumn(state = listState, modifier = Modifier.weight(1f)) {
                items(filtered.size) { index ->
                    val entry = filtered[index]
                    LogRow(entry)
                    HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.4f))
                }
            }
        }
    }
    if (confirmingClear) {
        AlertDialog(
            onDismissRequest = { confirmingClear = false },
            title = { Text(t("clear_logs")) },
            text = { Text(t("remove_all_logs_body")) },
            confirmButton = {
                TextButton(onClick = {
                    client.clearLogs()
                    confirmingClear = false
                }) { Text(t("clear")) }
            },
            dismissButton = {
                TextButton(onClick = { confirmingClear = false }) { Text(t("cancel")) }
            },
        )
    }
}

@Composable
private fun LogRow(entry: LogEntry) {
    val color = when (entry.level) {
        LogLevel.ERROR -> MaterialTheme.colorScheme.error
        LogLevel.WARN -> MaterialTheme.colorScheme.tertiary
        LogLevel.INFO -> MaterialTheme.colorScheme.primary
        LogLevel.DEBUG -> MaterialTheme.colorScheme.secondary
        LogLevel.TRACE -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    Column(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(
                formatClock(entry.atMs),
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                entry.level.name,
                style = MaterialTheme.typography.labelSmall,
                color = color,
                fontWeight = FontWeight.Bold,
            )
            if (entry.source.isNotBlank()) {
                Text(
                    entry.source,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        SelectionContainer {
            Text(
                entry.message,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
            )
        }
    }
}

private fun logsText(entries: List<LogEntry>): String =
    entries.joinToString("\n") { entry ->
        "${formatClock(entry.atMs)} ${entry.level.name} ${entry.source} ${entry.message}".trim()
    }

