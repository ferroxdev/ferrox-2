package dev.ferrox.client.ui.screens

import dev.ferrox.client.ui.copySensitive

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.QrCode
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.StarBorder
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.data.ImportHint
import dev.ferrox.client.data.ShareFields
import dev.ferrox.client.data.composeShare
import dev.ferrox.client.data.defaultSharePort
import dev.ferrox.client.data.decomposeShare
import dev.ferrox.client.data.qrBitmap
import dev.ferrox.client.model.AppState
import dev.ferrox.client.model.ConfigValid
import dev.ferrox.client.model.Language
import dev.ferrox.client.model.Profile
import dev.ferrox.client.model.Protocol
import dev.ferrox.client.ui.components.DropdownField
import dev.ferrox.client.ui.components.EmptyState
import dev.ferrox.client.ui.components.PulseStatusPill
import dev.ferrox.client.ui.components.SearchField
import dev.ferrox.client.ui.components.ToggleRow
import dev.ferrox.client.ui.components.PasswordField
import dev.ferrox.client.ui.formatTime
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private enum class ProfileSort(val key: String) {
    MANUAL("sort_manual"),
    NAME("name"),
    LATENCY("latency"),
    PROTOCOL("protocol"),
    RECENT("sort_recent"),
    FAVORITE("sort_favorite"),
}

@Composable
fun ProfilesScreen(client: FerroxClient, state: AppState) {
    val language = state.settings.language
    val t: (String) -> String = { I18n.t(language, it) }
    var query by remember { mutableStateOf("") }
    var sort by remember { mutableStateOf(ProfileSort.MANUAL) }
    var adding by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf<Profile?>(null) }
    var importing by remember { mutableStateOf(false) }
    var sharing by remember { mutableStateOf<Profile?>(null) }
    var previewing by remember { mutableStateOf<Profile?>(null) }
    var deleting by remember { mutableStateOf<Profile?>(null) }
    val scan = rememberLauncherForActivityResult(ScanContract()) { result ->
        result.contents?.let { client.importFromText(it) }
    }
    val filtered = remember(state.profiles, query, sort) {
        state.profiles
            .filter { profile ->
                query.isBlank() ||
                    profile.name.contains(query, ignoreCase = true) ||
                    profile.address.contains(query, ignoreCase = true) ||
                    profile.protocol.label.contains(query, ignoreCase = true)
            }
            .let { list ->
                when (sort) {
                    ProfileSort.MANUAL -> list
                    ProfileSort.NAME -> list.sortedBy { it.name.lowercase() }
                    ProfileSort.LATENCY -> list.sortedWith(
                        compareBy({ it.latencyMs == null }, { it.latencyMs ?: Int.MAX_VALUE }, { it.name.lowercase() }),
                    )
                    ProfileSort.PROTOCOL -> list.sortedWith(
                        compareBy({ it.protocol.label }, { it.name.lowercase() }),
                    )
                    ProfileSort.RECENT -> list.sortedWith(
                        compareBy({ it.lastUsed == null }, { -(it.lastUsed ?: 0L) }, { it.name.lowercase() }),
                    )
                    ProfileSort.FAVORITE -> list.sortedWith(
                        compareByDescending<Profile> { it.favorite }.thenBy { it.name.lowercase() },
                    )
                }
            }
    }
    val selected = state.profiles.firstOrNull { it.id == state.settings.selectedProfile && it.enabled }
        ?: state.profiles.firstOrNull { it.favorite && it.enabled }
        ?: state.profiles.firstOrNull { it.enabled }
    val enabledCount = state.profiles.count { it.enabled }
    val manualOrder = sort == ProfileSort.MANUAL && query.isBlank()
    Column(
        modifier = Modifier.fillMaxSize().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    t("profiles"),
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    "$enabledCount ${t("enabled")}" + if (selected != null) " · ${selected.name}" else "",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            PulseStatusPill(
                "${state.profiles.size}",
                MaterialTheme.colorScheme.primary,
                active = state.profiles.isNotEmpty(),
            )
        }
        SearchField(query, { query = it }, t("search"))
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            ProfileSort.entries.forEach { option ->
                val chosen = sort == option
                AssistChip(
                    onClick = { sort = option },
                    modifier = Modifier.semantics { this.selected = chosen },
                    label = { Text(t(option.key)) },
                    leadingIcon = if (chosen) {
                        { Icon(Icons.Filled.Check, contentDescription = null, modifier = Modifier.size(15.dp)) }
                    } else {
                        null
                    },
                    colors = AssistChipDefaults.assistChipColors(
                        containerColor = if (chosen) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.surfaceContainerHigh
                        },
                        labelColor = if (chosen) {
                            MaterialTheme.colorScheme.onPrimary
                        } else {
                            MaterialTheme.colorScheme.onSurface
                        },
                    ),
                )
            }
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Button(
                onClick = { adding = true },
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
            ) {
                Text(t("add"), maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            OutlinedButton(
                onClick = { importing = true },
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
            ) {
                Text(t("import"), maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            FilledTonalIconButton(
                onClick = {
                    val options = ScanOptions().apply {
                        setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                        setPrompt(t("scan_profile"))
                        setBeepEnabled(false)
                        setOrientationLocked(false)
                    }
                    scan.launch(options)
                },
                modifier = Modifier.size(48.dp),
            ) {
                Icon(Icons.Filled.QrCode, contentDescription = t("scan_profile"))
            }
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedButton(
                onClick = { client.testAllLatency() },
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 10.dp),
            ) {
                Text(t("test_all"), maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            OutlinedButton(
                onClick = { client.selectFastestProfile() },
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 10.dp),
            ) {
                Text(t("fastest"), maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        if (filtered.isEmpty()) {
            EmptyState(Icons.AutoMirrored.Filled.List, t("no_profiles"), t("add_profile"))
        } else {
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                items(filtered, key = { it.id }) { profile ->
                    val index = state.profiles.indexOfFirst { it.id == profile.id }
                    ProfileRow(
                        profile = profile,
                        selected = selected?.id == profile.id,
                        language = language,
                        canMoveUp = manualOrder && index > 0,
                        canMoveDown = manualOrder && index >= 0 && index < state.profiles.lastIndex,
                        onSelect = { client.selectProfile(profile.id) },
                        onConnect = { client.connectProfile(profile.id) },
                        onFavorite = { client.toggleFavorite(profile.id) },
                        onToggleEnabled = {
                            client.saveProfile(profile.copy(enabled = !profile.enabled))
                        },
                        onEdit = { editing = profile },
                        onTest = { client.testLatency(profile.id) },
                        onDuplicate = { client.duplicateProfile(profile.id) },
                        onPreview = { previewing = profile },
                        onShare = { sharing = profile },
                        onMoveUp = { client.moveProfile(profile.id, index - 1) },
                        onMoveDown = { client.moveProfile(profile.id, index + 1) },
                        onDelete = { deleting = profile },
                    )
                }
            }
        }
    }
    if (adding) {
        ProfileEditorDialog(
            profile = null,
            language = language,
            onDismiss = { adding = false },
            onSave = {
                client.saveProfile(it)
                adding = false
            },
        )
    }
    editing?.let { profile ->
        ProfileEditorDialog(
            profile = profile,
            language = language,
            onDismiss = { editing = null },
            onSave = {
                client.saveProfile(it)
                editing = null
            },
        )
    }
    if (importing) {
        ImportDialog(
            language = language,
            valid = state.configValid,
            onValidate = client::validateConfig,
            onClearValidate = client::clearConfigValid,
            onDismiss = { importing = false },
            onImport = { text, hint ->
                client.importFromText(text, hint)
                importing = false
            },
        )
    }
    sharing?.let { profile ->
        QrDialog(profile = profile, language = language, onDismiss = { sharing = null })
    }
    previewing?.let { profile ->
        ConfigPreviewDialog(
            profile = profile,
            config = client.previewConfig(profile),
            language = language,
            onDismiss = { previewing = null },
        )
    }
    deleting?.let { profile ->
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text(t("delete")) },
            text = { Text(t("remove") + " `${profile.name}`?") },
            confirmButton = {
                TextButton(onClick = {
                    client.deleteProfile(profile.id)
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
private fun ProfileRow(
    profile: Profile,
    selected: Boolean,
    language: Language,
    canMoveUp: Boolean,
    canMoveDown: Boolean,
    onSelect: () -> Unit,
    onConnect: () -> Unit,
    onFavorite: () -> Unit,
    onToggleEnabled: () -> Unit,
    onEdit: () -> Unit,
    onTest: () -> Unit,
    onDuplicate: () -> Unit,
    onPreview: () -> Unit,
    onShare: () -> Unit,
    onMoveUp: () -> Unit,
    onMoveDown: () -> Unit,
    onDelete: () -> Unit,
) {
    val t: (String) -> String = { I18n.t(language, it) }
    val context = LocalContext.current
    var menu by remember { mutableStateOf(false) }
    val accent = if (profile.enabled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
    Surface(
        onClick = onSelect,
        enabled = profile.enabled,
        modifier = Modifier.semantics { this.selected = selected },
        shape = RoundedCornerShape(22.dp),
        color = if (selected) {
            MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.38f)
        } else {
            MaterialTheme.colorScheme.surfaceContainer
        },
        border = if (selected) {
            BorderStroke(1.2.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.7f))
        } else {
            BorderStroke(0.8.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.55f))
        },
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(start = 12.dp, end = 4.dp, top = 12.dp, bottom = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surfaceContainerHigh,
                border = BorderStroke(0.7.dp, accent.copy(alpha = if (selected) 0f else 0.25f)),
            ) {
                Box(Modifier.size(30.dp), contentAlignment = Alignment.Center) {
                    if (selected) {
                        Icon(
                            Icons.Filled.Check,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onPrimary,
                            modifier = Modifier.size(18.dp),
                        )
                    } else {
                        Box(
                            Modifier
                                .size(8.dp)
                                .background(accent.copy(alpha = if (profile.enabled) 0.9f else 0.4f), RoundedCornerShape(50)),
                        )
                    }
                }
            }
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                    Text(
                        profile.name,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    if (profile.favorite) {
                        Icon(
                            Icons.Filled.Star,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.tertiary,
                            modifier = Modifier.size(15.dp),
                        )
                    }
                    if (!profile.enabled) {
                        PulseStatusPill(t("disabled"), MaterialTheme.colorScheme.error)
                    }
                }
                Text(
                    profile.endpoint(),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Surface(
                        shape = RoundedCornerShape(6.dp),
                        color = accent.copy(alpha = 0.12f),
                        contentColor = accent,
                    ) {
                        Text(
                            profile.protocol.label,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                    profile.latencyMs?.let { latency ->
                        PulseStatusPill(
                            "$latency ms",
                            when {
                                latency <= 150 -> MaterialTheme.colorScheme.tertiary
                                latency <= 400 -> MaterialTheme.colorScheme.primary
                                else -> MaterialTheme.colorScheme.error
                            },
                        )
                    }
                    if (profile.chosenOutbound >= 0) {
                        Text(
                            "${t("outbound_index")} ${profile.chosenOutbound}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.tertiary,
                            maxLines = 1,
                        )
                    }
                    profile.lastUsed?.let { used ->
                        Text(
                            formatTime(used),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                        )
                    }
                }
            }
            IconButton(onClick = onFavorite) {
                Icon(
                    if (profile.favorite) Icons.Filled.Star else Icons.Filled.StarBorder,
                    contentDescription = t("favorite"),
                    tint = if (profile.favorite) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            IconButton(onClick = onConnect, enabled = profile.enabled) {
                Icon(
                    Icons.Filled.PowerSettingsNew,
                    contentDescription = t("connect"),
                    tint = accent,
                )
            }
            Box {
                IconButton(onClick = { menu = true }) {
                    Icon(Icons.Filled.MoreVert, contentDescription = t("more"))
                }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    DropdownMenuItem(
                        text = { Text(if (profile.enabled) t("disable") else t("enable")) },
                        onClick = {
                            menu = false
                            onToggleEnabled()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text(t("edit")) },
                        leadingIcon = { Icon(Icons.Filled.Edit, contentDescription = null) },
                        onClick = {
                            menu = false
                            onEdit()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text(t("connect")) },
                        leadingIcon = { Icon(Icons.Filled.PowerSettingsNew, contentDescription = null) },
                        enabled = profile.enabled,
                        onClick = {
                            menu = false
                            onConnect()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text(t("test")) },
                        leadingIcon = { Icon(Icons.Filled.Speed, contentDescription = null) },
                        onClick = {
                            menu = false
                            onTest()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text(t("move_up")) },
                        leadingIcon = { Icon(Icons.Filled.ArrowUpward, contentDescription = null) },
                        enabled = canMoveUp,
                        onClick = {
                            menu = false
                            onMoveUp()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text(t("move_down")) },
                        leadingIcon = { Icon(Icons.Filled.ArrowDownward, contentDescription = null) },
                        enabled = canMoveDown,
                        onClick = {
                            menu = false
                            onMoveDown()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text(t("duplicate")) },
                        leadingIcon = { Icon(Icons.Filled.ContentCopy, contentDescription = null) },
                        onClick = {
                            menu = false
                            onDuplicate()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text(t("preview_config")) },
                        leadingIcon = { Icon(Icons.AutoMirrored.Filled.List, contentDescription = null) },
                        onClick = {
                            menu = false
                            onPreview()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text(t("copy_link")) },
                        leadingIcon = { Icon(Icons.Filled.ContentCopy, contentDescription = null) },
                        enabled = !profile.link.isNullOrBlank() || !profile.raw.isNullOrBlank(),
                        onClick = {
                            menu = false
                            val text = profile.link ?: profile.raw.orEmpty()
                            if (text.isNotBlank()) {
                                copySensitive(context, profile.name, text)
                                android.widget.Toast.makeText(
                                    context,
                                    t("link_copied"),
                                    android.widget.Toast.LENGTH_SHORT,
                                ).show()
                            }
                        },
                    )
                    DropdownMenuItem(
                        text = { Text(t("share_qr")) },
                        leadingIcon = { Icon(Icons.Filled.QrCode, contentDescription = null) },
                        onClick = {
                            menu = false
                            onShare()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text(t("delete")) },
                        leadingIcon = { Icon(Icons.Filled.Delete, contentDescription = null) },
                        onClick = {
                            menu = false
                            onDelete()
                        },
                    )
                }
            }
        }
    }
}

private val RAW_PROTOCOLS = setOf(
    Protocol.OPENVPN,
    Protocol.OPENCONNECT,
    Protocol.SSTP,
    Protocol.SLIPSTREAM,
    Protocol.IKEV2,
)

private fun jsonField(value: String): String =
    value.replace("\\", "\\\\").replace("\"", "\\\"")

private fun rawProtocolTemplate(protocol: Protocol, host: String): String? {
    val safeHost = jsonField(host.ifBlank { "vpn.example.com" })
    return when (protocol) {
        Protocol.SSTP -> """{"protocol":"sstp","settings":{"server":"$safeHost","server_port":443,"username":"user","password":"pass","auth_methods":["mschapv2"]},"tls":{"enabled":true}}"""
        Protocol.SLIPSTREAM -> """{"protocol":"slipstream","settings":{"domain":"tunnel.example.com","resolvers":["$safeHost"],"port":53,"encoding":"base32"}}"""
        Protocol.IKEV2 -> """{"protocol":"ikev2","settings":{"server":"$safeHost","server_port":500,"transport":"udp","pre_shared_key":"change-me"}}"""
        Protocol.OPENVPN -> """{"protocol":"openvpn","settings":{"servers":[{"address":"$safeHost","port":1194}],"username":"user","password":"pass"}}"""
        Protocol.OPENCONNECT -> """{"protocol":"openconnect","settings":{"server":"https://$safeHost","username":"user","password":"pass"}}"""
        else -> null
    }
}

private fun credentialLabel(t: (String) -> String, protocol: Protocol): String = when (protocol) {
    Protocol.VLESS, Protocol.VMESS -> t("credential_uuid")
    Protocol.SHADOWSOCKS -> t("credential_method_password")
    Protocol.SHADOWSOCKS2022 -> t("credential_method_key")
    Protocol.TUIC, Protocol.JUICITY -> t("credential_uuid_password")
    Protocol.ANYTLS, Protocol.NAIVE -> t("credential_user_password")
    Protocol.SOCKS, Protocol.HTTP -> t("credential_user_password_optional")
    Protocol.SSH -> t("credential_user_password_optional")
    Protocol.SNELL -> t("credential_psk")
    Protocol.HYSTERIA, Protocol.HYSTERIA2 -> t("credential_auth")
    else -> t("credential")
}

@Composable
private fun ProfileEditorDialog(
    profile: Profile?,
    language: Language,
    onDismiss: () -> Unit,
    onSave: (Profile) -> Unit,
) {
    val t: (String) -> String = { I18n.t(language, it) }
    val existing = remember(profile) {
        profile?.link?.takeIf { it.isNotBlank() }?.let { decomposeShare(it) }
    }
    var name by remember(profile) { mutableStateOf(profile?.name.orEmpty()) }
    var protocol by remember(profile) {
        mutableStateOf(existing?.protocol ?: profile?.protocol ?: Protocol.VLESS)
    }
    var address by remember(profile) {
        mutableStateOf(
            existing?.host?.takeIf { it.isNotBlank() } ?: profile?.address.orEmpty(),
        )
    }
    var port by remember(profile) {
        val saved = when {
            existing != null && existing.port in 1..65535 -> existing.port
            (profile?.port ?: 0) > 0 -> profile?.port ?: 0
            else -> defaultSharePort(protocol)
        }
        mutableStateOf(saved.toString())
    }
    var userinfo by remember(profile) { mutableStateOf(existing?.userinfo.orEmpty()) }
    var sni by remember(profile) { mutableStateOf(existing?.params?.get("sni").orEmpty()) }
    var transport by remember(profile) {
        mutableStateOf(existing?.params?.get("type").orEmpty())
    }
    var path by remember(profile) { mutableStateOf(existing?.params?.get("path").orEmpty()) }
    var security by remember(profile) {
        mutableStateOf(existing?.params?.get("security").orEmpty())
    }
    var privateKey by remember(profile) {
        mutableStateOf(existing?.params?.get("private_key").orEmpty())
    }
    var privateKeyPath by remember(profile) {
        mutableStateOf(existing?.params?.get("private_key_path").orEmpty())
    }
    var hostKey by remember(profile) {
        mutableStateOf(existing?.params?.get("host_key").orEmpty())
    }
    var hostKeyAlgorithms by remember(profile) {
        mutableStateOf(existing?.params?.get("host_key_algorithms").orEmpty())
    }
    var clientVersion by remember(profile) {
        mutableStateOf(existing?.params?.get("client_version").orEmpty())
    }
    var link by remember(profile) { mutableStateOf(profile?.link.orEmpty()) }
    var raw by remember(profile) { mutableStateOf(profile?.raw.orEmpty()) }
    var outbound by remember(profile) {
        mutableStateOf(profile?.chosenOutbound?.takeIf { it >= 0 }?.toString().orEmpty())
    }
    var favorite by remember(profile) { mutableStateOf(profile?.favorite ?: false) }
    var enabled by remember(profile) { mutableStateOf(profile?.enabled ?: true) }
    val portValue = port.toIntOrNull()
    val portValid = port.isBlank() || (portValue != null && portValue in 1..65535)
    val credentialNeeded = protocol in setOf(
        Protocol.VLESS,
        Protocol.VMESS,
        Protocol.TROJAN,
        Protocol.SHADOWSOCKS,
        Protocol.SHADOWSOCKS2022,
        Protocol.HYSTERIA,
        Protocol.HYSTERIA2,
        Protocol.TUIC,
        Protocol.JUICITY,
        Protocol.ANYTLS,
        Protocol.SHADOWTLS,
        Protocol.SNELL,
        Protocol.NAIVE,
    )
    val rawProtocol = protocol in RAW_PROTOCOLS
    val manual = protocol != Protocol.WIREGUARD && protocol != Protocol.UNKNOWN && !rawProtocol
    val sshAuthValid = protocol != Protocol.SSH ||
        userinfo.isNotBlank() || privateKey.isNotBlank() || privateKeyPath.isNotBlank()
    val manualValid = manual && address.isNotBlank() &&
        portValue != null && portValue in 1..65535 &&
        (!credentialNeeded || userinfo.isNotBlank()) && sshAuthValid
    val sourceValid = raw.isNotBlank() || (!rawProtocol && (link.isNotBlank() || manualValid))
    val rawOnly = profile?.let { !it.raw.isNullOrBlank() && it.link.isNullOrBlank() } == true
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                if (profile == null) {
                    I18n.t(language, "add_profile")
                } else {
                    I18n.t(language, "edit")
                },
            )
        },
        text = {
            Column(
                modifier = Modifier.heightIn(max = 460.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text(I18n.t(language, "name")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (!rawOnly) {
                DropdownField(
                    label = I18n.t(language, "protocol"),
                    value = protocol,
                    options = Protocol.entries.map { it.label to it },
                    onSelect = { next ->
                        if (port.isBlank() || port == defaultSharePort(protocol).toString()) {
                            port = defaultSharePort(next).toString()
                        }
                        if (next in RAW_PROTOCOLS && raw.isBlank()) {
                            rawProtocolTemplate(next, address.trim())?.let { raw = it }
                        }
                        protocol = next
                    },
                )
                OutlinedTextField(
                    value = address,
                    onValueChange = { address = it },
                    label = { Text(I18n.t(language, "address")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = port,
                    onValueChange = { port = it.filter(Char::isDigit) },
                    label = { Text(I18n.t(language, "port")) },
                    singleLine = true,
                    isError = !portValid,
                    supportingText = if (portValid) null else {
                        { Text(t("port_must_range")) }
                    },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.fillMaxWidth(),
                )
                if (manual) {
                    PasswordField(
                        value = userinfo,
                        onValueChange = { userinfo = it },
                        label = credentialLabel(t, protocol),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (protocol == Protocol.SSH) {
                        OutlinedTextField(
                            value = privateKey,
                            onValueChange = { privateKey = it },
                            label = { Text(t("private_key_optional")) },
                            modifier = Modifier.fillMaxWidth(),
                            maxLines = 5,
                        )
                        OutlinedTextField(
                            value = privateKeyPath,
                            onValueChange = { privateKeyPath = it },
                            label = { Text(t("private_key_path")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = hostKey,
                            onValueChange = { hostKey = it },
                            label = { Text(t("pinned_host_key")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = hostKeyAlgorithms,
                            onValueChange = { hostKeyAlgorithms = it },
                            label = { Text(t("host_key_algorithms")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = clientVersion,
                            onValueChange = { clientVersion = it },
                            label = { Text(t("client_version")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    } else {
                        OutlinedTextField(
                            value = sni,
                            onValueChange = { sni = it },
                            label = { Text("SNI") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = transport,
                            onValueChange = { transport = it },
                            label = { Text(t("transport_label")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = path,
                            onValueChange = { path = it },
                            label = { Text(t("path_label")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = security,
                            onValueChange = { security = it },
                            label = { Text(t("security_label")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
                if (!rawProtocol) {
                    OutlinedTextField(
                        value = link,
                        onValueChange = { link = it },
                        label = { Text(t("share_link")) },
                        modifier = Modifier.fillMaxWidth(),
                        maxLines = 4,
                    )
                }
                }
                OutlinedTextField(
                    value = raw,
                    onValueChange = { raw = it },
                    label = { Text(I18n.t(language, "raw_config")) },
                    modifier = Modifier.fillMaxWidth(),
                    maxLines = 8,
                )
                OutlinedTextField(
                    value = outbound,
                    onValueChange = { outbound = it.filter(Char::isDigit) },
                    label = { Text(t("outbound_index")) },
                    supportingText = { Text(t("outbound_hint")) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.fillMaxWidth(),
                )
                ToggleRow(
                    title = I18n.t(language, "favorite"),
                    checked = favorite,
                    onCheckedChange = { favorite = it },
                )
                ToggleRow(
                    title = t("enabled"),
                    checked = enabled,
                    onCheckedChange = { enabled = it },
                )
                if (!sourceValid) {
                    Text(
                        t("source_required"),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                val base = profile ?: Profile()
                if (rawProtocol) {
                    onSave(
                        base.copy(
                            name = name.trim().ifBlank { address.trim().ifBlank { "Profile" } },
                            protocol = protocol,
                            address = address.trim(),
                            port = portValue ?: 0,
                            link = null,
                            raw = raw.trim(),
                            chosenOutbound = outbound.toIntOrNull() ?: -1,
                            favorite = favorite,
                            enabled = enabled,
                        ),
                    )
                    return@TextButton
                }
                if (rawOnly) {
                    onSave(
                        base.copy(
                            name = name.trim().ifBlank { base.address.trim().ifBlank { "Profile" } },
                            link = null,
                            raw = raw.trim(),
                            chosenOutbound = outbound.toIntOrNull() ?: -1,
                            favorite = favorite,
                            enabled = enabled,
                        ),
                    )
                    return@TextButton
                }
                val params = (existing?.params ?: emptyMap()).toMutableMap()
                fun put(key: String, value: String) {
                    if (value.isBlank()) params.remove(key) else params[key] = value.trim()
                }
                put("sni", sni)
                put("type", transport)
                put("path", path)
                put("security", security)
                if (protocol == Protocol.SSH) {
                    put("private_key", privateKey)
                    put("private_key_path", privateKeyPath)
                    put("host_key", hostKey)
                    put("host_key_algorithms", hostKeyAlgorithms)
                    put("client_version", clientVersion)
                }
                val originalLink = profile?.link.orEmpty()
                val linkChanged = link.trim() != originalLink.trim()
                // Endpoint-relevant dirty check against the initial field snapshot (name/favorite/enabled excluded: a rename alone must not discard a raw document the manual fields cannot reproduce).
                val initialPort = when {
                    existing != null && existing.port in 1..65535 -> existing.port
                    (profile?.port ?: 0) > 0 -> profile?.port ?: 0
                    else -> defaultSharePort(existing?.protocol ?: profile?.protocol ?: Protocol.VLESS)
                }
                val manualChanged = protocol != (existing?.protocol ?: profile?.protocol ?: Protocol.VLESS) ||
                    address.trim() != (existing?.host?.takeIf { it.isNotBlank() } ?: profile?.address.orEmpty()).trim() ||
                    (portValue ?: 0) != initialPort ||
                    userinfo.trim() != existing?.userinfo.orEmpty().trim() ||
                    sni.trim() != existing?.params?.get("sni").orEmpty().trim() ||
                    transport.trim() != existing?.params?.get("type").orEmpty().trim() ||
                    path.trim() != existing?.params?.get("path").orEmpty().trim() ||
                    security.trim() != existing?.params?.get("security").orEmpty().trim() ||
                    privateKey.trim() != existing?.params?.get("private_key").orEmpty().trim() ||
                    privateKeyPath.trim() != existing?.params?.get("private_key_path").orEmpty().trim() ||
                    hostKey.trim() != existing?.params?.get("host_key").orEmpty().trim() ||
                    hostKeyAlgorithms.trim() != existing?.params?.get("host_key_algorithms").orEmpty().trim() ||
                    clientVersion.trim() != existing?.params?.get("client_version").orEmpty().trim()
                val rawChanged = raw.trim() != profile?.raw.orEmpty().trim()
                val composed = if (manual && !rawChanged && (manualChanged || profile?.raw.isNullOrBlank())) {
                    composeShare(
                        ShareFields(
                            protocol = protocol,
                            name = name.trim(),
                            host = address.trim(),
                            port = portValue ?: defaultSharePort(protocol),
                            userinfo = userinfo.trim(),
                            params = params,
                        ),
                    )
                } else {
                    null
                }
                onSave(
                    base.copy(
                        name = name.trim().ifBlank { address.trim().ifBlank { "Profile" } },
                        protocol = protocol,
                        address = address.trim(),
                        port = portValue ?: 0,
                        link = when {
                            linkChanged && link.isNotBlank() -> link.trim()
                            rawOnly && !linkChanged && !manualChanged -> null
                            composed != null -> composed
                            rawChanged -> originalLink.takeIf { it.isNotBlank() }
                            raw.isNotBlank() && !manualChanged -> originalLink.takeIf { it.isNotBlank() }
                            raw.isNotBlank() -> null
                            link.isNotBlank() -> link.trim()
                            else -> null
                        },
                        // A manual/link edit wins over a retained raw document: Config checks raw first, so keeping both would silently dial the old raw outbound.
                        raw = if (linkChanged || composed != null) {
                            null
                        } else {
                            raw.trim().takeIf { it.isNotEmpty() }
                        },
                        chosenOutbound = outbound.toIntOrNull() ?: -1,
                        favorite = favorite,
                        enabled = enabled,
                    ),
                )
            }, enabled = portValid && sourceValid) { Text(I18n.t(language, "save")) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(I18n.t(language, "cancel")) }
        },
    )
}

@Composable
private fun ImportDialog(
    language: Language,
    valid: ConfigValid?,
    onValidate: (String) -> Unit,
    onClearValidate: () -> Unit,
    onDismiss: () -> Unit,
    onImport: (String, ImportHint) -> Unit,
) {
    val context = LocalContext.current
    var text by remember { mutableStateOf("") }
    var hint by remember { mutableStateOf(ImportHint.AUTO) }
    val t: (String) -> String = { I18n.t(language, it) }
    val scope = rememberCoroutineScope()
    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            scope.launch {
                val content = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { reader ->
                            val buffer = CharArray(8192)
                            val out = StringBuilder()
                            var total = 0
                            while (true) {
                                val read = reader.read(buffer)
                                if (read < 0) break
                                total += read
                                if (total > 10 * 1024 * 1024) return@use null
                                out.append(buffer, 0, read)
                            }
                            out.toString()
                        }
                    }.getOrNull()
                }
                if (!content.isNullOrBlank()) {
                    text = content
                    onClearValidate()
                }
            }
        }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(I18n.t(language, "import")) },
        text = {
            Column(
                modifier = Modifier.heightIn(max = 420.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedTextField(
                    value = text,
                    onValueChange = {
                        text = it
                        onClearValidate()
                    },
                    label = { Text(t("import_hint_share")) },
                    modifier = Modifier.fillMaxWidth(),
                    maxLines = 8,
                )
                DropdownField(
                    label = "Format",
                    value = hint,
                    options = listOf(
                        "Auto" to ImportHint.AUTO,
                        "Link" to ImportHint.LINK,
                        "Clash" to ImportHint.CLASH,
                        "sing-box" to ImportHint.SINGBOX,
                        "Xray" to ImportHint.XRAY,
                        "WireGuard" to ImportHint.WIREGUARD,
                    ),
                    onSelect = { hint = it },
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = {
                        val clipboard = context.getSystemService(android.content.ClipboardManager::class.java)
                        val pasted = clipboard?.primaryClip
                            ?.takeIf { it.itemCount > 0 }
                            ?.getItemAt(0)
                            ?.coerceToText(context)
                            ?.toString()
                        if (!pasted.isNullOrBlank()) {
                            text = pasted
                            onClearValidate()
                        }
                    }) { Text(I18n.t(language, "import_clipboard")) }
                    OutlinedButton(onClick = { filePicker.launch(arrayOf("*/*")) }) {
                        Text(t("choose_file"))
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedButton(onClick = { onValidate(text) }, enabled = text.isNotBlank()) {
                        Text(I18n.t(language, "validate"))
                    }
                    valid?.let {
                        Text(
                            it.message,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (it.ok) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                        )
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = { onImport(text, hint) },
                enabled = text.isNotBlank(),
            ) { Text(I18n.t(language, "import")) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(I18n.t(language, "cancel")) }
        },
    )
}

@Composable
private fun ConfigPreviewDialog(profile: Profile, config: String, language: Language, onDismiss: () -> Unit) {
    val t: (String) -> String = { I18n.t(language, it) }
    val context = LocalContext.current
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("${profile.name} config") },
        text = {
            Column(
                modifier = Modifier.heightIn(max = 420.dp).verticalScroll(rememberScrollState()),
            ) {
                Text(
                    t("tun_descriptors_hint"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    config,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                )
            }
        },
        confirmButton = {
            TextButton(onClick = {
                copySensitive(context, "${profile.name} config", config)
                onDismiss()
            }) { Text(t("copy")) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(t("close")) }
        },
    )
}

@Composable
private fun QrDialog(profile: Profile, language: Language, onDismiss: () -> Unit) {
    val t: (String) -> String = { I18n.t(language, it) }
    val context = LocalContext.current
    val text = profile.link ?: profile.raw
    val qr by produceState<Result<android.graphics.Bitmap>?>(initialValue = null, key1 = text) {
        val payload = text
        value = if (payload.isNullOrBlank()) {
            null
        } else {
            withContext(Dispatchers.Default) { runCatching { qrBitmap(payload, 640) } }
        }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(profile.name, textAlign = TextAlign.Start) },
        text = {
            val current = qr
            when {
                text.isNullOrBlank() -> Text(t("no_shareable_link"))
                current == null -> Box(Modifier.fillMaxWidth().padding(24.dp), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator()
                }
                current.isSuccess -> androidx.compose.foundation.Image(
                    bitmap = current.getOrThrow().asImageBitmap(),
                    contentDescription = "QR code",
                    modifier = Modifier.fillMaxWidth().heightIn(max = 360.dp),
                    contentScale = ContentScale.Fit,
                )
                else -> Text(t("qr_could_not_render"))
            }
        },
        confirmButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (!text.isNullOrBlank()) {
                    TextButton(onClick = {
                        copySensitive(context, profile.name, text)
                    }) { Text(t("copy")) }
                    TextButton(onClick = {
                        val send = android.content.Intent(android.content.Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(android.content.Intent.EXTRA_TEXT, text)
                        }
                        context.startActivity(
                            android.content.Intent.createChooser(send, t("share_profile")),
                        )
                    }) { Text(t("share")) }
                }
                TextButton(onClick = onDismiss) { Text(t("close")) }
            }
        },
    )
}
