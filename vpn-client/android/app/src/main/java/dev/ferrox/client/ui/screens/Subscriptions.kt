package dev.ferrox.client.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Cloud
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.model.AppState
import dev.ferrox.client.model.Language
import dev.ferrox.client.model.Subscription
import dev.ferrox.client.model.SubscriptionFormat
import dev.ferrox.client.ui.components.DropdownField
import dev.ferrox.client.ui.components.EmptyState
import dev.ferrox.client.ui.components.ToggleRow
import dev.ferrox.client.ui.formatTime

@Composable
fun SubscriptionsScreen(client: FerroxClient, state: AppState) {
    val language = state.settings.language
    val t: (String) -> String = { I18n.t(language, it) }
    var adding by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf<Subscription?>(null) }
    var deleting by remember { mutableStateOf<Subscription?>(null) }
    Column(
        modifier = Modifier.fillMaxSize().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                t("subscriptions"),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f),
            )
            Button(onClick = { adding = true }) {
                Icon(Icons.Filled.Add, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                Text(t("add"))
            }
            Spacer(Modifier.width(8.dp))
            Button(onClick = { client.updateAllSubscriptions() }) {
                Icon(Icons.Filled.Refresh, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                Text(t("update_all"))
            }
        }
        if (state.subscriptions.isEmpty()) {
            EmptyState(
                icon = Icons.Filled.Cloud,
                title = t("no_subscriptions"),
                body = "Add a subscription URL to refresh profiles automatically.",
            )
        } else {
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                items(state.subscriptions, key = { it.id }) { subscription ->
                    SubscriptionCard(
                        subscription = subscription,
                        language = language,
                        onRefresh = { client.refreshSubscription(subscription.id) },
                        onEdit = { editing = subscription },
                        onDelete = { deleting = subscription },
                        onEnabled = { enabled ->
                            client.updateSubscription(subscription.copy(enabled = enabled))
                        },
                    )
                }
            }
        }
    }
    if (adding) {
        SubscriptionDialog(
            subscription = null,
            language = language,
            onDismiss = { adding = false },
            onSave = {
                client.addSubscription(it)
                adding = false
            },
        )
    }
    editing?.let { subscription ->
        SubscriptionDialog(
            subscription = subscription,
            language = language,
            onDismiss = { editing = null },
            onSave = {
                client.updateSubscription(it)
                editing = null
            },
        )
    }
    deleting?.let { subscription ->
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text(t("delete")) },
            text = { Text(t("remove") + " `${subscription.name}`?") },
            confirmButton = {
                TextButton(onClick = {
                    client.deleteSubscription(subscription.id)
                    deleting = null
                }) { Text(t("delete")) }
            },
            dismissButton = {
                TextButton(onClick = { deleting = null }) { Text(t("cancel")) }
            },
        )
    }
}

@Composable
private fun SubscriptionCard(
    subscription: Subscription,
    language: Language,
    onRefresh: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
    onEnabled: (Boolean) -> Unit,
) {
    val t: (String) -> String = { I18n.t(language, it) }
    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    subscription.name,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Switch(checked = subscription.enabled, onCheckedChange = onEnabled)
            }
            Text(
                subscription.url,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                "${subscription.format.name.lowercase()} · ${subscription.profileCount} profiles · " +
                    formatTime(subscription.lastUpdated ?: 0L),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (subscription.autoUpdateMinutes > 0) {
                Text(
                    "${subscription.autoUpdateMinutes} ${t("minutes")}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            subscription.lastError?.let { error ->
                Text(
                    error,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.error,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                IconButton(onClick = onRefresh) {
                    Icon(Icons.Filled.Refresh, contentDescription = t("refresh"))
                }
                IconButton(onClick = onEdit) {
                    Icon(Icons.Filled.Edit, contentDescription = t("edit"))
                }
                IconButton(onClick = onDelete) {
                    Icon(Icons.Filled.Delete, contentDescription = t("delete"))
                }
            }
        }
    }
}

@Composable
private fun SubscriptionDialog(
    subscription: Subscription?,
    language: Language,
    onDismiss: () -> Unit,
    onSave: (Subscription) -> Unit,
) {
    val t: (String) -> String = { I18n.t(language, it) }
    var name by remember(subscription) { mutableStateOf(subscription?.name.orEmpty()) }
    var url by remember(subscription) { mutableStateOf(subscription?.url.orEmpty()) }
    var format by remember(subscription) {
        mutableStateOf(subscription?.format ?: SubscriptionFormat.V2RAY)
    }
    var minutes by remember(subscription) {
        mutableStateOf(subscription?.autoUpdateMinutes?.takeIf { it > 0 }?.toString().orEmpty())
    }
    var enabled by remember(subscription) { mutableStateOf(subscription?.enabled ?: true) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                if (subscription == null) {
                    I18n.t(language, "add")
                } else {
                    I18n.t(language, "edit")
                },
            )
        },
        text = {
            Column(
                modifier = Modifier.heightIn(max = 420.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text(I18n.t(language, "name")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = url,
                    onValueChange = { url = it },
                    label = { Text(I18n.t(language, "subscription_url")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                DropdownField(
                    label = "Format",
                    value = format,
                    options = SubscriptionFormat.entries.map { it.name.lowercase() to it },
                    onSelect = { format = it },
                )
                OutlinedTextField(
                    value = minutes,
                    onValueChange = { minutes = it.filter(Char::isDigit) },
                    label = { Text(I18n.t(language, "auto_update") + " (" + I18n.t(language, "minutes") + ")") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.fillMaxWidth(),
                )
                ToggleRow(
                    title = t("enabled"),
                    checked = enabled,
                    onCheckedChange = { enabled = it },
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    val base = subscription ?: Subscription()
                    onSave(
                        base.copy(
                            name = name.trim().ifBlank { url.trim() },
                            url = url.trim(),
                            format = format,
                            autoUpdateMinutes = minutes.toIntOrNull() ?: 0,
                            enabled = enabled,
                        ),
                    )
                },
                enabled = url.isNotBlank(),
            ) { Text(I18n.t(language, "save")) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(I18n.t(language, "cancel")) }
        },
    )
}
