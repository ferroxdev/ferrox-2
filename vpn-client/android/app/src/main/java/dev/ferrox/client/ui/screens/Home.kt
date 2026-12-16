package dev.ferrox.client.ui.screens

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.Spring
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Article
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.CloudDone
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.model.AppState
import dev.ferrox.client.model.ConnectionState
import dev.ferrox.client.model.LaneKind
import dev.ferrox.client.model.ProxyMode
import dev.ferrox.client.model.nowMs
import dev.ferrox.client.ui.components.ChoiceChip
import dev.ferrox.client.ui.components.SettingsGroup
import dev.ferrox.client.ui.components.passwordVisualTransformation
import dev.ferrox.client.ui.components.TrafficChart
import dev.ferrox.client.ui.components.VSpacer
import dev.ferrox.client.ui.formatBytes
import dev.ferrox.client.ui.formatClock
import dev.ferrox.client.ui.formatDuration
import dev.ferrox.client.ui.formatSpeed
import dev.ferrox.client.ui.theme.LocalFerroxColors
import dev.ferrox.client.vpn.FerroxVpnService
import kotlinx.coroutines.delay

internal fun lanAddress(): String? = runCatching {
    val interfaces = java.net.NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
    for (network in interfaces) {
        if (!network.isUp || network.isLoopback || network.isVirtual) continue
        for (address in network.inetAddresses) {
            if (address is java.net.Inet4Address && !address.isLoopbackAddress) {
                return@runCatching address.hostAddress
            }
        }
    }
    null
}.getOrNull()

@Composable
fun HomeScreen(
    client: FerroxClient,
    onNavigate: (String) -> Unit,
) {
    val state by client.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val t: (String) -> String = { I18n.t(state.settings.language, it) }
    val settings = state.settings
    val lane = settings.lane
    val usingLane = !lane.kind.isOff
    val explicitProfile = state.profiles.firstOrNull { it.id == settings.selectedProfile && it.enabled }
    val selected = explicitProfile
        ?: state.profiles.firstOrNull { it.favorite && it.enabled }
        ?: state.profiles.firstOrNull { it.enabled }
    val wantsTun = settings.tun || settings.mode == ProxyMode.TUN
    val requestNotifications: () -> Unit = {
        if (Build.VERSION.SDK_INT >= 33 &&
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            (context as? Activity)?.requestPermissions(
                arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                7,
            )
        }
    }
    var permissionDenied by remember { mutableStateOf(false) }
    val permission = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        permissionDenied = result.resultCode != Activity.RESULT_OK
        if (!permissionDenied) {
            requestNotifications()
            ContextCompat.startForegroundService(context, Intent(context, FerroxVpnService::class.java))
        }
    }
    val startTunnel: () -> Unit = {
        permissionDenied = false
        val prepare = VpnService.prepare(context)
        if (prepare != null) {
            permission.launch(prepare)
        } else {
            requestNotifications()
            ContextCompat.startForegroundService(context, Intent(context, FerroxVpnService::class.java))
        }
    }
    var foxyEmailInput by remember { mutableStateOf("") }
    var foxyPasswordInput by remember { mutableStateOf("") }
    var profileMenu by remember { mutableStateOf(false) }
    val upHistory = remember { mutableStateListOf<Long>() }
    val downHistory = remember { mutableStateListOf<Long>() }
    var shakeX by remember { mutableStateOf(0f) }
    LaunchedEffect(state.connection) {
        if (state.connection.isConnected) client.checkExit()
        if (state.connection is ConnectionState.Failed) {
            for (offset in listOf(10f, -8f, 6f, -4f, 0f)) {
                shakeX = offset
                delay(45)
            }
        }
    }
    LaunchedEffect(state.stats.upSpeed, state.stats.downSpeed) {
        upHistory.add(state.stats.upSpeed)
        downHistory.add(state.stats.downSpeed)
        if (upHistory.size > 60) upHistory.removeAt(0)
        if (downHistory.size > 60) downHistory.removeAt(0)
    }
    val connected = state.connection.isConnected
    val busy = state.connection.isBusy
    val statusText = when (state.connection) {
        is ConnectionState.Connected -> t("connected")
        is ConnectionState.Connecting -> t("connecting")
        is ConnectionState.Disconnecting -> t("disconnecting")
        is ConnectionState.Failed -> t("failed")
        is ConnectionState.Disconnected -> t("disconnected")
    }
    val ferrox = LocalFerroxColors.current
    val statusColor = when (state.connection) {
        is ConnectionState.Connected -> ferrox.connected
        is ConnectionState.Connecting, is ConnectionState.Disconnecting -> ferrox.warning
        is ConnectionState.Failed -> MaterialTheme.colorScheme.error
        is ConnectionState.Disconnected -> ferrox.neutral
    }
    val heroColor = if (connected) ferrox.connected else MaterialTheme.colorScheme.primary
    val serverName = when {
        usingLane -> lane.kind.label
        selected == null -> t("no_profiles")
        explicitProfile == null -> "${t("automatic")} · ${selected.name}"
        else -> selected.name
    }
    val subtitle = when {
        usingLane -> listOf(lane.region, lane.city).filter { it.isNotBlank() }
            .joinToString(" · ").ifBlank { t("automatic_region") }
        selected != null -> "${selected.protocol.label} · ${selected.endpoint()}"
        else -> t("add_profile")
    }
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item(key = "hero") {
            StatusHero(
                modifier = Modifier.offset(x = shakeX.dp),
                statusText = statusText,
                statusColor = statusColor,
                modeLabel = if (wantsTun) t("tun_mode") else t("local_proxy"),
                serverName = serverName,
                subtitle = subtitle,
                connected = connected,
                busy = busy,
                heroColor = heroColor,
                error = (state.connection as? ConnectionState.Failed)?.message
                    ?: if (permissionDenied && !connected && !busy) t("vpn_permission_required") else null,
                needsProfile = !usingLane && state.profiles.none { it.enabled } && !connected && !busy,
                addProfileLabel = t("add_profile"),
                onAddProfile = { onNavigate("profiles") },
                onPower = {
                    when {
                        connected || busy -> client.disconnect()
                        wantsTun -> startTunnel()
                        else -> client.connect()
                    }
                },
                latency = selected?.latencyMs,
                latencyLabel = t("latency"),
                uptimeLabel = t("uptime"),
                uptimeStart = state.stats.startedMs,
                exitIp = state.exitInfo?.ip,
                exitCountry = state.exitInfo?.countryCode,
                exitLabel = t("exit"),
                onCheckExit = { client.checkExit() },
            )
        }
        if (connected && (state.socksPort > 0 || state.httpPort > 0)) {
            item(key = "local-proxy") {
                var host by remember(state.settings.allowLan, connected) {
                    mutableStateOf(
                        if (state.settings.allowLan) lanAddress() ?: "0.0.0.0" else "127.0.0.1",
                    )
                }
                LaunchedEffect(state.settings.allowLan, connected) {
                    while (true) {
                        host = if (state.settings.allowLan) lanAddress() ?: "0.0.0.0" else "127.0.0.1"
                        delay(5_000)
                    }
                }
                val endpoints = listOfNotNull(
                    state.socksPort.takeIf { it > 0 }?.let { "SOCKS $host:$it" },
                    state.httpPort.takeIf { it > 0 }?.let { "HTTP $host:$it" },
                ).joinToString(" · ")
                Surface(
                    shape = MaterialTheme.shapes.medium,
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    border = BorderStroke(
                        0.75.dp,
                        MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.7f),
                    ),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text(
                            t("local_proxy"),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Spacer(Modifier.weight(1f))
                        SelectionContainer {
                            Text(
                                endpoints,
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.Medium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }
            }
        }
        item(key = "route") {
            RouteCard(
                language = state.settings.language,
                laneKind = lane.kind,
                usingLane = usingLane,
                selectedName = selected?.name ?: t("select"),
                selectedProfile = selected,
                wantsTun = wantsTun,
                busy = busy,
                profileMenu = profileMenu,
                onProfileMenu = { profileMenu = it },
                profiles = state.profiles.filter { it.enabled },
                onSelectProfile = { client.selectProfile(it) },
                onTestAll = { client.testAllLatency() },
                onSelectLane = { kind ->
                    val next = lane.copy(kind = kind)
                    when {
                        kind.isOff || connected || busy -> client.updateLane(next)
                        kind == LaneKind.FOXY && state.foxyEmail.isBlank() -> client.updateLane(next)
                        wantsTun -> {
                            client.quickConnectLane(next)
                            if (VpnService.prepare(context) != null) startTunnel()
                        }
                        else -> client.quickConnectLane(next)
                    }
                },
                onMode = { tun ->
                    if (tun != wantsTun) {
                        client.updateSettings(settings.copy(tun = tun, mode = if (tun) ProxyMode.TUN else ProxyMode.SYSTEM))
                    }
                },
            )
        }
        if (usingLane && (lane.kind == LaneKind.FOXY) && state.foxyEmail.isBlank()) {
            item(key = "foxy") {
                SettingsGroup(title = t("foxy_account")) {
                    Column(
                        Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        OutlinedTextField(
                            value = foxyEmailInput,
                            onValueChange = { foxyEmailInput = it },
                            label = { Text(t("email")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = foxyPasswordInput,
                            onValueChange = { foxyPasswordInput = it },
                            label = { Text(t("password")) },
                            singleLine = true,
                            visualTransformation = passwordVisualTransformation(),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Button(
                            onClick = { client.foxyLogin(foxyEmailInput.trim(), foxyPasswordInput) },
                            enabled = foxyEmailInput.isNotBlank() && foxyPasswordInput.isNotEmpty(),
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text(t("sign_in")) }
                    }
                }
            }
        }
        item(key = "traffic") {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                TrafficStatCard(
                    label = t("down"),
                    value = formatSpeed(state.stats.downSpeed),
                    total = state.stats.downBytes,
                    totalLabel = t("total"),
                    color = MaterialTheme.colorScheme.secondary,
                    modifier = Modifier.weight(1f),
                )
                TrafficStatCard(
                    label = t("up"),
                    value = formatSpeed(state.stats.upSpeed),
                    total = state.stats.upBytes,
                    totalLabel = t("total"),
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.weight(1f),
                )
            }
        }
        item(key = "chart") {
            SettingsGroup {
                Column(Modifier.padding(16.dp)) {
                    TrafficChart(
                        up = upHistory,
                        down = downHistory,
                        modifier = Modifier.fillMaxWidth().height(72.dp),
                    )
                    VSpacer(10)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        CompactMetric(t("server"), if (usingLane) lane.region.ifBlank { "auto" } else selected?.address?.ifBlank { "—" } ?: "—")
                        CompactMetric(t("uptime"), if (state.stats.startedMs > 0) formatDuration(nowMs() - state.stats.startedMs) else "—")
                        CompactMetric(t("connections"), state.stats.activeConnections.toString())
                    }
                }
            }
        }
        item(key = "actions") {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedButton(
                    onClick = { client.testAllLatency() },
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Filled.Bolt, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.size(6.dp))
                    Text(t("test"))
                }
                OutlinedButton(
                    onClick = { client.checkExit() },
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Filled.Public, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.size(6.dp))
                    Text(t("exit"))
                }
                OutlinedButton(
                    onClick = { onNavigate("logs") },
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.AutoMirrored.Filled.Article, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.size(6.dp))
                    Text(t("logs"))
                }
            }
        }
        if (state.profiles.isEmpty() && !usingLane) {
            item(key = "empty") {
                Surface(
                    shape = MaterialTheme.shapes.medium,
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    border = BorderStroke(0.75.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Column(
                        Modifier.fillMaxWidth().padding(20.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(t("no_profiles"), style = MaterialTheme.typography.titleMedium)
                        Text(
                            t("home_empty_hint"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                        Button(onClick = { onNavigate("servers") }) { Text(t("add_profile")) }
                    }
                }
            }
        }
        item(key = "activity") {
            SettingsGroup(title = t("recent_activity")) {
                val recent = state.logs.takeLast(4).reversed()
                if (recent.isEmpty()) {
                    Text(
                        t("no_activity_yet"),
                        modifier = Modifier.padding(16.dp),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    recent.forEachIndexed { index, entry ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 10.dp),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                formatClock(entry.atMs),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Text(
                                entry.message,
                                style = MaterialTheme.typography.bodySmall,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            Text(
                                entry.level.name,
                                style = MaterialTheme.typography.labelSmall,
                                color = when (entry.level) {
                                    dev.ferrox.client.model.LogLevel.ERROR -> MaterialTheme.colorScheme.error
                                    dev.ferrox.client.model.LogLevel.WARN -> ferrox.warning
                                    else -> MaterialTheme.colorScheme.primary
                                },
                            )
                        }
                        if (index != recent.lastIndex) {
                            androidx.compose.material3.HorizontalDivider(
                                color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f),
                            )
                        }
                    }
                    TextButton(
                        onClick = { onNavigate("logs") },
                        modifier = Modifier.padding(horizontal = 8.dp),
                    ) { Text(t("open_logs")) }
                }
            }
        }
    }
}

@Composable
private fun RouteCard(
    language: dev.ferrox.client.model.Language,
    laneKind: LaneKind,
    usingLane: Boolean,
    selectedName: String,
    selectedProfile: dev.ferrox.client.model.Profile?,
    wantsTun: Boolean,
    busy: Boolean,
    profileMenu: Boolean,
    onProfileMenu: (Boolean) -> Unit,
    profiles: List<dev.ferrox.client.model.Profile>,
    onSelectProfile: (Long) -> Unit,
    onTestAll: () -> Unit,
    onSelectLane: (LaneKind) -> Unit,
    onMode: (Boolean) -> Unit,
) {
    val t: (String) -> String = { I18n.t(language, it) }
    SettingsGroup {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
            Text(
                t("server"),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            VSpacer(8)
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                LaneKind.ALL.forEach { kind ->
                    val chosen = laneKind == kind
                    AssistChip(
                        onClick = { onSelectLane(kind) },
                        enabled = !busy,
                        label = { Text(kind.label) },
                        leadingIcon = if (chosen) {
                            { Icon(Icons.Filled.Check, contentDescription = null, modifier = Modifier.size(16.dp)) }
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
            VSpacer(12)
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Box(Modifier.weight(1f)) {
                    OutlinedButton(
                        onClick = { onProfileMenu(true) },
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth(),
                        shape = MaterialTheme.shapes.small,
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                if (usingLane) t("automatic") else selectedName,
                                textAlign = TextAlign.Start,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                if (usingLane) {
                                    laneKind.label
                                } else {
                                    selectedProfile?.let { "${it.protocol.label} · ${it.endpoint()}" } ?: t("select")
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        Icon(Icons.Filled.ExpandMore, contentDescription = null, modifier = Modifier.size(18.dp))
                    }
                    DropdownMenu(expanded = profileMenu, onDismissRequest = { onProfileMenu(false) }) {
                        val fastest = profiles
                            .filter { (it.latencyMs ?: 0) > 0 }
                            .minByOrNull { it.latencyMs ?: Int.MAX_VALUE }
                        DropdownMenuItem(
                            leadingIcon = { Icon(Icons.Filled.Speed, contentDescription = null) },
                            text = {
                                Column {
                                    Text(t("fastest"), maxLines = 1)
                                    Text(
                                        fastest?.let { "${it.name} · ${it.latencyMs} ms" }
                                            ?: t("test_latency_first"),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            },
                            onClick = {
                                onProfileMenu(false)
                                if (fastest != null) onSelectProfile(fastest.id) else onTestAll()
                            },
                        )
                        androidx.compose.material3.HorizontalDivider(
                            color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f),
                        )
                        if (profiles.isEmpty()) {
                            DropdownMenuItem(
                                text = { Text(t("no_profiles")) },
                                onClick = { onProfileMenu(false) },
                            )
                        }
                        profiles.sortedByDescending { it.favorite }.forEach { profile ->
                            DropdownMenuItem(
                                text = {
                                    Column {
                                        Text(profile.name, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        Text(
                                            "${profile.protocol.label} · ${profile.endpoint()}",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                },
                                onClick = {
                                    onProfileMenu(false)
                                    onSelectProfile(profile.id)
                                },
                            )
                        }
                    }
                }
            }
            VSpacer(12)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                ChoiceChip(t("tun_mode"), wantsTun, { onMode(true) }, Modifier.weight(1f), !busy)
                ChoiceChip(t("local_proxy"), !wantsTun, { onMode(false) }, Modifier.weight(1f), !busy)
            }
        }
    }
}

@Composable
private fun StatusHero(
    modifier: Modifier,
    statusText: String,
    statusColor: Color,
    modeLabel: String,
    serverName: String,
    subtitle: String,
    connected: Boolean,
    busy: Boolean,
    heroColor: Color,
    error: String?,
    needsProfile: Boolean,
    addProfileLabel: String,
    onAddProfile: () -> Unit,
    onPower: () -> Unit,
    latency: Int?,
    latencyLabel: String,
    uptimeLabel: String,
    uptimeStart: Long,
    exitIp: String?,
    exitCountry: String?,
    exitLabel: String,
    onCheckExit: () -> Unit,
) {
    val ferrox = LocalFerroxColors.current
    val glow by animateColorAsState(heroColor, tween(360), label = "hero-glow")
    val accent by animateColorAsState(statusColor, tween(260), label = "hero-status")
    val powerInteraction = remember { MutableInteractionSource() }
    val pressed by powerInteraction.collectIsPressedAsState()
    val powerScale by animateFloatAsState(
        targetValue = if (pressed) 0.94f else 1f,
        animationSpec = spring(dampingRatio = 0.55f, stiffness = Spring.StiffnessHigh),
        label = "power-scale",
    )
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(0.75.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.7f)),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .drawBehind {
                    drawRect(
                        Brush.verticalGradient(
                            listOf(glow.copy(alpha = 0.16f), Color.Transparent),
                        ),
                    )
                }
                .padding(22.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Surface(
                    shape = RoundedCornerShape(50),
                    color = accent.copy(alpha = 0.14f),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Box(Modifier.size(7.dp).background(accent, CircleShape))
                        Text(statusText, style = MaterialTheme.typography.labelMedium, color = accent)
                    }
                }
                Surface(
                    shape = RoundedCornerShape(50),
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                ) {
                    Text(
                        modeLabel,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                    )
                }
            }
            VSpacer(8)
            Box(contentAlignment = Alignment.Center) {
                Box(
                    Modifier.size(160.dp).background(
                        Brush.radialGradient(listOf(glow.copy(alpha = 0.26f), Color.Transparent)),
                        CircleShape,
                    ),
                )
                Box(
                    Modifier.size(138.dp).border(1.dp, glow.copy(alpha = 0.28f), CircleShape),
                )
                if (busy) {
                    val transition = rememberInfiniteTransition(label = "ring")
                    val angle by transition.animateFloat(
                        initialValue = 0f,
                        targetValue = 360f,
                        animationSpec = infiniteRepeatable(tween(1300, easing = LinearEasing)),
                        label = "angle",
                    )
                    Canvas(Modifier.size(136.dp)) {
                        drawArc(
                            color = ferrox.warning,
                            startAngle = angle,
                            sweepAngle = 90f,
                            useCenter = false,
                            style = Stroke(width = 4.dp.toPx(), cap = StrokeCap.Round),
                        )
                    }
                }
                Button(
                    onClick = onPower,
                    modifier = Modifier
                        .size(118.dp)
                        .graphicsLayer {
                            scaleX = powerScale
                            scaleY = powerScale
                        },
                    shape = CircleShape,
                    contentPadding = PaddingValues(0.dp),
                    interactionSource = powerInteraction,
                    colors = ButtonDefaults.buttonColors(containerColor = glow),
                ) {
                    if (busy) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(42.dp),
                            color = MaterialTheme.colorScheme.onPrimary,
                            strokeWidth = 3.dp,
                        )
                    } else {
                        Icon(
                            Icons.Filled.PowerSettingsNew,
                            contentDescription = statusText,
                            modifier = Modifier.size(50.dp),
                            tint = if (connected) ferrox.onConnected else MaterialTheme.colorScheme.onPrimary,
                        )
                    }
                }
            }
            VSpacer(8)
            Text(
                serverName,
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold,
                textAlign = TextAlign.Center,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            AnimatedVisibility(
                visible = error != null,
                enter = fadeIn(tween(180)) + expandVertically(tween(200)),
                exit = fadeOut(tween(120)) + shrinkVertically(tween(160)),
            ) {
                Text(
                    error.orEmpty(),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.padding(top = 4.dp),
                )
            }
            AnimatedVisibility(
                visible = needsProfile,
                enter = fadeIn(tween(180)) + expandVertically(tween(200)),
                exit = fadeOut(tween(120)) + shrinkVertically(tween(160)),
            ) {
                TextButton(onClick = onAddProfile) {
                    Text(addProfileLabel)
                }
            }
            VSpacer(10)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceEvenly,
            ) {
                HeroMetric(Icons.Filled.Speed, latencyLabel, latency?.let { "$it ms" } ?: "—")
                HeroMetric(Icons.Filled.CloudDone, uptimeLabel, UptimeText(uptimeStart))
                HeroMetric(
                    Icons.Filled.Public,
                    if (exitCountry.isNullOrBlank()) exitLabel else "$exitLabel · $exitCountry",
                    exitIp ?: "—",
                    onClick = onCheckExit,
                )
            }
        }
    }
}

@Composable
private fun HeroMetric(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    label: String,
    value: String,
    onClick: (() -> Unit)? = null,
) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(2.dp),
        modifier = Modifier
            .padding(4.dp)
            .then(if (onClick != null) Modifier.clip(MaterialTheme.shapes.small).clickable { onClick() } else Modifier),
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(18.dp))
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(
            value,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun UptimeText(startedMs: Long): String {
    var now by remember { mutableLongStateOf(nowMs()) }
    LaunchedEffect(startedMs) {
        if (startedMs <= 0) return@LaunchedEffect
        while (true) {
            now = nowMs()
            delay(1000)
        }
    }
    return if (startedMs > 0) formatDuration(now - startedMs) else "—"
}

@Composable
private fun TrafficStatCard(
    label: String,
    value: String,
    total: Long,
    totalLabel: String,
    color: Color,
    modifier: Modifier,
) {
    Surface(
        modifier = modifier,
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(0.75.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.7f)),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(
                value,
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold,
                color = color,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                "$totalLabel ${formatBytes(total)}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun CompactMetric(label: String, value: String) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, maxLines = 1)
    }
}

