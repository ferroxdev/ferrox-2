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
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.automirrored.filled.AltRoute
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.unit.dp
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.model.AppState
import dev.ferrox.client.model.Language
import dev.ferrox.client.model.RouteAction
import dev.ferrox.client.model.RouteKind
import dev.ferrox.client.model.RoutingRule
import dev.ferrox.client.ui.components.DropdownField
import dev.ferrox.client.ui.components.EmptyState
import dev.ferrox.client.ui.components.ToggleRow

private val ROUTING_PRESETS = listOf(
    "preset_ads" to listOf(
        RoutingRule.create(RouteKind.GEOSITE, "category-ads-all", RouteAction.BLOCK),
    ),
    "preset_private" to listOf(
        RoutingRule.create(RouteKind.GEOSITE, "private", RouteAction.DIRECT),
        RoutingRule.create(RouteKind.GEO_IP, "private", RouteAction.DIRECT),
    ),
    "preset_local" to listOf(
        RoutingRule.create(RouteKind.DOMAIN_SUFFIX, "local", RouteAction.DIRECT),
        RoutingRule.create(RouteKind.DOMAIN_SUFFIX, "lan", RouteAction.DIRECT),
    ),
    "preset_ad_domains" to listOf(
        RoutingRule.create(RouteKind.DOMAIN_KEYWORD, "doubleclick", RouteAction.BLOCK),
        RoutingRule.create(RouteKind.DOMAIN_KEYWORD, "googlesyndication", RouteAction.BLOCK),
        RoutingRule.create(RouteKind.DOMAIN_KEYWORD, "adservice", RouteAction.BLOCK),
    ),
)

@Composable
fun RoutingScreen(client: FerroxClient, state: AppState) {
    val language = state.settings.language
    val t: (String) -> String = { I18n.t(language, it) }
    var adding by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf<RoutingRule?>(null) }
    var deleting by remember { mutableStateOf<RoutingRule?>(null) }
    var confirmingClear by remember { mutableStateOf(false) }
    var showPresets by remember { mutableStateOf(false) }
    Column(
        modifier = Modifier.fillMaxSize().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                t("routing"),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f),
            )
            Button(onClick = { adding = true }) {
                Icon(Icons.Filled.Add, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                Text(t("add_rule"))
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(
                onClick = { showPresets = true },
                modifier = Modifier.weight(1f),
            ) { Text(t("presets")) }
            OutlinedButton(
                onClick = { confirmingClear = true },
                enabled = state.settings.routing.isNotEmpty(),
                modifier = Modifier.weight(1f),
            ) { Text(t("clear")) }
        }
        if (state.settings.routing.any { it.kind == RouteKind.PROCESS }) {
            Text(
                t("process_rules_hint"),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }
        if (state.settings.routing.isEmpty()) {
            EmptyState(
                icon = Icons.AutoMirrored.Filled.AltRoute,
                title = t("no_rules"),
                body = t("routing_empty_body"),
            )
        } else {
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                itemsIndexed(state.settings.routing, key = { _, rule -> rule.id }) { index, rule ->
                    RuleCard(
                        rule = rule,
                        language = language,
                        canMoveUp = index > 0,
                        canMoveDown = index < state.settings.routing.lastIndex,
                        onMoveUp = { client.moveRoutingRule(rule.id, index - 1) },
                        onMoveDown = { client.moveRoutingRule(rule.id, index + 1) },
                        onEdit = { editing = rule },
                        onDelete = { deleting = rule },
                        onEnabled = { enabled ->
                            client.updateRoutingRule(rule.copy(enabled = enabled))
                        },
                    )
                }
            }
        }
    }
    if (adding) {
        RuleDialog(
            rule = null,
            language = language,
            onDismiss = { adding = false },
            onSave = {
                client.addRoutingRule(it)
                adding = false
            },
        )
    }
    editing?.let { rule ->
        RuleDialog(
            rule = rule,
            language = language,
            onDismiss = { editing = null },
            onSave = {
                client.updateRoutingRule(it)
                editing = null
            },
        )
    }
    if (showPresets) {
        AlertDialog(
            onDismissRequest = { showPresets = false },
            title = { Text(t("routing_presets")) },
            text = {
                Column(
                    modifier = Modifier.heightIn(max = 420.dp).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    ROUTING_PRESETS.forEach { (name, rules) ->
                        Card(
                            shape = RoundedCornerShape(12.dp),
                            colors = CardDefaults.cardColors(
                                containerColor = MaterialTheme.colorScheme.surfaceVariant,
                            ),
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Text(t(name), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                                Text(
                                    rules.joinToString(" · ") { rule ->
                                        "${kindLabel(t, rule.kind)}: ${rule.value} → ${actionLabel(rule.action)}"
                                    },
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                TextButton(onClick = {
                                    client.addRoutingRules(rules)
                                    showPresets = false
                                }) { Text(t("add_preset")) }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showPresets = false }) { Text(t("close")) }
            },
        )
    }
    if (confirmingClear) {
        AlertDialog(
            onDismissRequest = { confirmingClear = false },
            title = { Text(t("clear_routing_rules")) },
            text = { Text(t("remove_all_routing_rules")) },
            confirmButton = {
                TextButton(onClick = {
                    client.clearRoutingRules()
                    confirmingClear = false
                }) { Text(t("clear")) }
            },
            dismissButton = {
                TextButton(onClick = { confirmingClear = false }) { Text(t("cancel")) }
            },
        )
    }
    deleting?.let { rule ->
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text(t("delete")) },
            text = { Text(t("remove") + " `${kindLabel(t, rule.kind)}`?") },
            confirmButton = {
                TextButton(onClick = {
                    client.deleteRoutingRule(rule.id)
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
private fun RuleCard(
    rule: RoutingRule,
    language: Language,
    canMoveUp: Boolean,
    canMoveDown: Boolean,
    onMoveUp: () -> Unit,
    onMoveDown: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
    onEnabled: (Boolean) -> Unit,
) {
    val t: (String) -> String = { I18n.t(language, it) }
    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(
                    kindLabel(t, rule.kind),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    rule.value.ifBlank { "—" },
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                )
                Text(
                    actionLabel(rule.action),
                    style = MaterialTheme.typography.labelSmall,
                    color = when (rule.action) {
                        RouteAction.PROXY -> MaterialTheme.colorScheme.primary
                        RouteAction.DIRECT -> MaterialTheme.colorScheme.secondary
                        RouteAction.BLOCK -> MaterialTheme.colorScheme.error
                    },
                )
            }
            Switch(checked = rule.enabled, onCheckedChange = onEnabled)
            IconButton(onClick = onMoveUp, enabled = canMoveUp) {
                Icon(Icons.Filled.ArrowUpward, contentDescription = I18n.t(language, "move_rule_up"))
            }
            IconButton(onClick = onMoveDown, enabled = canMoveDown) {
                Icon(Icons.Filled.ArrowDownward, contentDescription = I18n.t(language, "move_rule_down"))
            }
            IconButton(onClick = onEdit) {
                Icon(Icons.Filled.Edit, contentDescription = I18n.t(language, "edit"))
            }
            IconButton(onClick = onDelete) {
                Icon(Icons.Filled.Delete, contentDescription = I18n.t(language, "delete"))
            }
        }
    }
}

@Composable
private fun RuleDialog(
    rule: RoutingRule?,
    language: Language,
    onDismiss: () -> Unit,
    onSave: (RoutingRule) -> Unit,
) {
    val t: (String) -> String = { I18n.t(language, it) }
    var kind by remember(rule) { mutableStateOf(rule?.kind ?: RouteKind.DOMAIN_SUFFIX) }
    var value by remember(rule) { mutableStateOf(rule?.value.orEmpty()) }
    var action by remember(rule) { mutableStateOf(rule?.action ?: RouteAction.PROXY) }
    var enabled by remember(rule) { mutableStateOf(rule?.enabled ?: true) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                if (rule == null) {
                    I18n.t(language, "add_rule")
                } else {
                    I18n.t(language, "edit")
                },
            )
        },
        text = {
            Column(
                modifier = Modifier.heightIn(max = 380.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                DropdownField(
                    label = "Kind",
                    value = kind,
                    options = RouteKind.entries
                        .filter { it != RouteKind.PROCESS }
                        .map { kindLabel(t, it) to it },
                    onSelect = { kind = it },
                )
                OutlinedTextField(
                    value = value,
                    onValueChange = { value = it },
                    label = { Text(valueHint(kind)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                DropdownField(
                    label = I18n.t(language, "action"),
                    value = action,
                    options = RouteAction.entries.map { actionLabel(it) to it },
                    onSelect = { action = it },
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
                    val base = rule ?: RoutingRule()
                    onSave(
                        base.copy(
                            kind = kind,
                            value = value.trim(),
                            action = action,
                            enabled = enabled,
                        ),
                    )
                },
                enabled = value.isNotBlank(),
            ) { Text(I18n.t(language, "save")) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(I18n.t(language, "cancel")) }
        },
    )
}

private fun kindLabel(t: (String) -> String, kind: RouteKind): String = when (kind) {
    RouteKind.DOMAIN -> t("kind_domain")
    RouteKind.DOMAIN_SUFFIX -> t("kind_domain_suffix")
    RouteKind.DOMAIN_KEYWORD -> t("kind_domain_keyword")
    RouteKind.DOMAIN_REGEX -> t("kind_domain_regex")
    RouteKind.IP -> "IP"
    RouteKind.GEO_IP -> "GeoIP"
    RouteKind.GEOSITE -> t("kind_geosite")
    RouteKind.PORT -> t("kind_port")
    RouteKind.PROCESS -> t("kind_process")
    RouteKind.NETWORK -> t("kind_network")
    RouteKind.SOURCE_IP -> t("kind_source_ip")
    RouteKind.SOURCE_PORT -> t("kind_source_port")
    RouteKind.INBOUND_TAG -> t("kind_inbound_tag")
    RouteKind.PROTOCOL -> t("kind_protocol")
    RouteKind.USER -> t("kind_user")
}

private fun actionLabel(action: RouteAction): String = when (action) {
    RouteAction.PROXY -> "Proxy"
    RouteAction.DIRECT -> "Direct"
    RouteAction.BLOCK -> "Block"
}

private fun valueHint(kind: RouteKind): String = when (kind) {
    RouteKind.DOMAIN -> "example.com"
    RouteKind.DOMAIN_SUFFIX -> "example.com"
    RouteKind.DOMAIN_KEYWORD -> "ads"
    RouteKind.DOMAIN_REGEX -> "^(ads|track)\\."
    RouteKind.IP -> "203.0.113.0/24"
    RouteKind.GEO_IP -> "ir"
    RouteKind.GEOSITE -> "category-ads-all"
    RouteKind.PORT -> "443,8000-8100"
    RouteKind.PROCESS -> "com.example.app"
    RouteKind.NETWORK -> "tcp"
    RouteKind.SOURCE_IP -> "192.168.1.20"
    RouteKind.SOURCE_PORT -> "1080,2000-2100"
    RouteKind.INBOUND_TAG -> "tun-in"
    RouteKind.PROTOCOL -> "bittorrent"
    RouteKind.USER -> "alice"
}
