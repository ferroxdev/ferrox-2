package dev.ferrox.client.ui.screens

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.CloudDone
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.onLongClick
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.model.ConnectionState
import dev.ferrox.client.model.LaneKind
import dev.ferrox.client.model.LaneSettings
import dev.ferrox.client.model.Language
import dev.ferrox.client.model.LogLevel
import dev.ferrox.client.model.Profile
import dev.ferrox.client.model.ProxyMode
import dev.ferrox.client.model.nowMs
import dev.ferrox.client.ui.components.FerroxSegmented
import dev.ferrox.client.ui.components.MetricBlock
import dev.ferrox.client.ui.components.PulseStatusPill
import dev.ferrox.client.ui.components.SettingsGroup
import dev.ferrox.client.ui.components.Sparkline
import dev.ferrox.client.ui.components.TrafficChart
import dev.ferrox.client.ui.components.passwordVisualTransformation
import dev.ferrox.client.ui.copyPlain
import dev.ferrox.client.ui.formatBytes
import dev.ferrox.client.ui.formatClock
import dev.ferrox.client.ui.formatDuration
import dev.ferrox.client.ui.formatSpeed
import dev.ferrox.client.ui.theme.LocalFerroxColors
import dev.ferrox.client.vpn.FerroxVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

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
    onAddProfile: () -> Unit,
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
    val connected = state.connection.isConnected
    val busy = state.connection.isBusy
    val ferrox = LocalFerroxColors.current
    val heroColor = if (connected) ferrox.connected else MaterialTheme.colorScheme.primary
    val statusColor = when (state.connection) {
        is ConnectionState.Connected -> ferrox.connected
        is ConnectionState.Connecting, is ConnectionState.Disconnecting -> ferrox.warning
        is ConnectionState.Failed -> MaterialTheme.colorScheme.error
        is ConnectionState.Disconnected -> ferrox.neutral
    }
    val statusText = when (state.connection) {
        is ConnectionState.Connected -> t("connected")
        is ConnectionState.Connecting -> t("connecting")
        is ConnectionState.Disconnecting -> t("disconnecting")
        is ConnectionState.Failed -> t("failed")
        is ConnectionState.Disconnected -> t("disconnected")
    }
    val modeLabel = if (wantsTun) t("tun_mode") else t("local_proxy")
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

    val notificationPermission = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) {}
    val requestNotifications: () -> Unit = {
        if (Build.VERSION.SDK_INT >= 33 &&
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }
    var permissionDenied by remember { mutableStateOf(false) }
    var pendingProfile by remember { mutableStateOf<Long?>(null) }
    var pendingLane by remember { mutableStateOf<LaneSettings?>(null) }
    val permission = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val profileId = pendingProfile
        val laneChoice = pendingLane
        pendingProfile = null
        pendingLane = null
        permissionDenied = result.resultCode != Activity.RESULT_OK
        if (!permissionDenied) {
            requestNotifications()
            when {
                profileId != null -> client.connectProfile(profileId)
                laneChoice != null -> client.quickConnectLane(laneChoice)
                else -> ContextCompat.startForegroundService(
                    context,
                    Intent(context, FerroxVpnService::class.java),
                )
            }
        }
    }
    val startTunnel: () -> Unit = {
        permissionDenied = false
        pendingProfile = null
        pendingLane = null
        val prepare = VpnService.prepare(context)
        if (prepare != null) {
            permission.launch(prepare)
        } else {
            requestNotifications()
            ContextCompat.startForegroundService(context, Intent(context, FerroxVpnService::class.java))
        }
    }
    val power: () -> Unit = {
        when {
            connected || busy -> client.disconnect()
            wantsTun -> startTunnel()
            else -> client.connect()
        }
    }
    val connectProfile: (Long) -> Unit = { id ->
        val prepare = if (wantsTun) VpnService.prepare(context) else null
        if (prepare != null) {
            permissionDenied = false
            pendingProfile = id
            permission.launch(prepare)
        } else {
            client.connectProfile(id)
        }
    }

    var foxyEmailInput by remember { mutableStateOf("") }
    var foxyPasswordInput by remember { mutableStateOf("") }
    var showRoute by rememberSaveable { mutableStateOf(false) }
    var shakeX by remember { mutableStateOf(0f) }
    val upHistory = remember { mutableStateListOf<Long>() }
    val downHistory = remember { mutableStateListOf<Long>() }
    LaunchedEffect(state.connection) {
        if (connected) client.checkExit()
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

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item(key = "core") {
            ConnectionCore(
                modifier = Modifier.offset(x = shakeX.dp),
                statusText = statusText,
                statusColor = statusColor,
                modeLabel = modeLabel,
                serverName = serverName,
                subtitle = subtitle,
                connected = connected,
                busy = busy,
                heroColor = heroColor,
                error = (state.connection as? ConnectionState.Failed)?.message
                    ?: if (permissionDenied && !connected && !busy) t("vpn_permission_required") else null,
                needsProfile = !usingLane && state.profiles.none { it.enabled } && !connected && !busy,
                addProfileLabel = t("add_profile"),
                onAddProfile = onAddProfile,
                onPower = power,
                onLongPress = { showRoute = true },
                onOpenRoute = { showRoute = true },
                latency = if (usingLane) null else selected?.latencyMs,
                latencyLabel = t("latency"),
                uptimeLabel = t("uptime"),
                uptimeStart = state.stats.startedMs,
                exitIp = state.exitInfo?.ip,
                exitCountry = state.exitInfo?.countryCode,
                exitLabel = t("exit"),
                onCheckExit = { client.checkExit() },
            )
        }
        item(key = "route") {
            RouteStrip(
                language = settings.language,
                selected = selected,
                usingLane = usingLane,
                laneKind = lane.kind,
                region = lane.region,
                wantsTun = wantsTun,
                busy = busy,
                onOpenRoute = { showRoute = true },
                onMode = { tun ->
                    if (tun != wantsTun) {
                        client.updateSettings(
                            settings.copy(
                                tun = tun,
                                mode = if (tun) ProxyMode.TUN else ProxyMode.SYSTEM,
                            ),
                        )
                    }
                },
                onTestAll = { client.testAllLatency() },
            )
        }
        if (usingLane && lane.kind == LaneKind.FOXY && state.foxyEmail.isBlank()) {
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
        if (connected && (state.socksPort > 0 || state.httpPort > 0 || state.mixedPort > 0)) {
            item(key = "local-proxy") {
                LocalProxyCard(
                    language = settings.language,
                    allowLan = settings.allowLan,
                    connected = connected,
                    socksPort = state.socksPort,
                    httpPort = state.httpPort,
                    mixedPort = state.mixedPort,
                )
            }
        }
        item(key = "traffic") {
            TrafficOverview(
                language = settings.language,
                upSpeed = state.stats.upSpeed,
                downSpeed = state.stats.downSpeed,
                upTotal = state.stats.upBytes,
                downTotal = state.stats.downBytes,
                upHistory = upHistory,
                downHistory = downHistory,
                server = if (usingLane) lane.region.ifBlank { t("automatic") } else {
                    selected?.address?.ifBlank { "—" } ?: "—"
                },
                uptimeStart = state.stats.startedMs,
                connections = state.stats.activeConnections,
            )
        }
        item(key = "session") {
            SessionCard(
                language = settings.language,
                statusText = statusText,
                statusColor = statusColor,
                server = serverName,
                endpoint = subtitle,
                mode = modeLabel,
                latency = if (usingLane) null else selected?.latencyMs,
                uptimeStart = state.stats.startedMs,
                exitIp = state.exitInfo?.ip,
                exitCountry = state.exitInfo?.countryCode,
                connections = state.stats.activeConnections,
                totalConnections = state.stats.totalConnections,
                socksPort = state.socksPort,
                httpPort = state.httpPort,
                onCheckExit = { client.checkExit() },
            )
        }
        if (state.profiles.isEmpty() && !usingLane) {
            item(key = "empty") {
                Surface(
                    shape = RoundedCornerShape(24.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    border = BorderStroke(0.8.dp, ferrox.cardBorder),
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
                        Button(onClick = onAddProfile) { Text(t("add_profile")) }
                    }
                }
            }
        }
        item(key = "activity") {
            ActivityCard(
                language = settings.language,
                logs = state.logs,
                onOpenLogs = { onNavigate("logs") },
            )
        }
    }

    if (showRoute) {
        RouteSheet(
            language = settings.language,
            profiles = state.profiles.filter { it.enabled },
            selectedId = if (usingLane) null else selected?.id,
            laneKind = lane.kind,
            usingLane = usingLane,
            busy = busy,
            onDismiss = { showRoute = false },
            onSelectProfile = { id ->
                client.selectProfile(id)
                showRoute = false
            },
            onConnectProfile = { id ->
                connectProfile(id)
                showRoute = false
            },
            onTestAll = { client.testAllLatency() },
            onManage = {
                showRoute = false
                onAddProfile()
            },
            onSelectLane = { kind ->
                val next = lane.copy(kind = kind)
                when {
                    kind.isOff || connected || busy -> client.updateLane(next)
                    kind == LaneKind.FOXY && state.foxyEmail.isBlank() -> client.updateLane(next)
                    wantsTun -> {
                        val prepare = VpnService.prepare(context)
                        if (prepare != null) {
                            permissionDenied = false
                            pendingLane = next
                            permission.launch(prepare)
                        } else {
                            client.quickConnectLane(next)
                        }
                    }
                    else -> client.quickConnectLane(next)
                }
                showRoute = false
            },
        )
    }
}

@Composable
private fun ConnectionCore(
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
    onLongPress: () -> Unit,
    onOpenRoute: () -> Unit,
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
    val glow by animateColorAsState(heroColor, tween(360), label = "core-glow")
    val accent by animateColorAsState(statusColor, tween(260), label = "core-status")
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(30.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        border = BorderStroke(0.8.dp, ferrox.cardBorder),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .drawBehind {
                    drawRect(
                        Brush.radialGradient(
                            colors = listOf(glow.copy(alpha = 0.22f), Color.Transparent),
                            center = androidx.compose.ui.geometry.Offset(size.width / 2f, size.height * 0.40f),
                            radius = size.width * 0.74f,
                        ),
                    )
                }
                .padding(horizontal = 20.dp, vertical = 18.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                PulseStatusPill(statusText, accent, active = connected)
                Surface(
                    onClick = onOpenRoute,
                    shape = RoundedCornerShape(50),
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    border = BorderStroke(0.7.dp, ferrox.cardBorder),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp),
                    ) {
                        Text(
                            modeLabel,
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                        )
                        Icon(
                            Icons.Filled.ExpandMore,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(14.dp),
                        )
                    }
                }
            }
            Spacer(Modifier.height(6.dp))
            ConnectionOrb(
                connected = connected,
                busy = busy,
                failed = error != null && !busy && !connected,
                color = glow,
                statusText = statusText,
                onPower = onPower,
                onLongPress = onLongPress,
            )
            Spacer(Modifier.height(8.dp))
            Text(
                serverName,
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.SemiBold,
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
                TextButton(onClick = onAddProfile) { Text(addProfileLabel) }
            }
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                MetricBlock(
                    label = latencyLabel,
                    value = latency?.let { "$it ms" } ?: "—",
                    icon = Icons.Filled.Speed,
                    modifier = Modifier.weight(1f),
                )
                MetricBlock(
                    label = uptimeLabel,
                    value = UptimeText(uptimeStart),
                    icon = Icons.Filled.CloudDone,
                    modifier = Modifier.weight(1f),
                )
            }
            Surface(
                onClick = onCheckExit,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                border = BorderStroke(0.8.dp, ferrox.cardBorder),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(
                        Icons.Filled.Public,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(18.dp),
                    )
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                        Text(
                            if (exitCountry.isNullOrBlank()) exitLabel else "$exitLabel · $exitCountry",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            exitIp ?: "—",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            fontFamily = FontFamily.Monospace,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Icon(
                        Icons.Filled.Refresh,
                        contentDescription = exitLabel,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }
        }
    }
}

@Composable
private fun ConnectionOrb(
    connected: Boolean,
    busy: Boolean,
    failed: Boolean,
    color: Color,
    statusText: String,
    onPower: () -> Unit,
    onLongPress: () -> Unit,
) {
    val haptics = LocalHapticFeedback.current
    var pressed by remember { mutableStateOf(false) }
    val scale by animateFloatAsState(
        targetValue = if (pressed) 0.94f else 1f,
        animationSpec = spring(dampingRatio = 0.55f, stiffness = Spring.StiffnessHigh),
        label = "orb-scale",
    )
    val ring = when {
        failed -> MaterialTheme.colorScheme.error
        connected -> color
        else -> MaterialTheme.colorScheme.outline
    }
    val inner = if (connected) color else MaterialTheme.colorScheme.surfaceContainerHigh
    Box(
        modifier = Modifier
            .size(188.dp)
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
            }
            .semantics {
                role = Role.Button
                contentDescription = statusText
                onClick {
                    onPower()
                    true
                }
                onLongClick {
                    haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                    onLongPress()
                    true
                }
            }
            .pointerInput(statusText) {
                detectTapGestures(
                    onPress = {
                        pressed = true
                        haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        tryAwaitRelease()
                        pressed = false
                    },
                    onTap = { onPower() },
                    onLongPress = {
                        haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                        onLongPress()
                    },
                )
            },
        contentAlignment = Alignment.Center,
    ) {
        Canvas(Modifier.fillMaxSize()) {
            val stroke = 4.dp.toPx()
            drawCircle(
                color = ring.copy(alpha = 0.08f),
                radius = size.minDimension / 2f - stroke,
                style = Stroke(width = 14.dp.toPx()),
            )
            drawCircle(
                color = ring.copy(alpha = 0.22f),
                radius = size.minDimension / 2f - stroke,
                style = Stroke(width = 1.dp.toPx()),
            )
            if (connected) {
                drawArc(
                    brush = Brush.sweepGradient(listOf(ring, ring.copy(alpha = 0.18f), ring)),
                    startAngle = -90f,
                    sweepAngle = 360f,
                    useCenter = false,
                    topLeft = androidx.compose.ui.geometry.Offset(stroke, stroke),
                    size = androidx.compose.ui.geometry.Size(
                        size.width - stroke * 2,
                        size.height - stroke * 2,
                    ),
                    style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round),
                )
            }
            if (failed) {
                drawArc(
                    color = ring.copy(alpha = 0.65f),
                    startAngle = -90f,
                    sweepAngle = 270f,
                    useCenter = false,
                    topLeft = androidx.compose.ui.geometry.Offset(stroke, stroke),
                    size = androidx.compose.ui.geometry.Size(
                        size.width - stroke * 2,
                        size.height - stroke * 2,
                    ),
                    style = Stroke(width = 3.dp.toPx(), cap = StrokeCap.Round),
                )
            }
        }
        if (busy) {
            BusyRing(color = MaterialTheme.colorScheme.primary)
        }
        Box(
            Modifier
                .size(134.dp)
                .clip(CircleShape)
                .background(
                    Brush.radialGradient(
                        colors = listOf(inner.copy(alpha = 0.86f), inner.copy(alpha = 0.42f)),
                    ),
                ),
            contentAlignment = Alignment.Center,
        ) {
            if (busy) {
                CircularProgressIndicator(
                    modifier = Modifier.size(38.dp),
                    color = MaterialTheme.colorScheme.onSurface,
                    strokeWidth = 2.5.dp,
                )
            } else {
                Icon(
                    Icons.Filled.PowerSettingsNew,
                    contentDescription = null,
                    tint = if (connected) LocalFerroxColors.current.onConnected else MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.size(44.dp),
                )
            }
        }
    }
}

@Composable
private fun BusyRing(color: Color) {
    val transition = rememberInfiniteTransition(label = "busy-ring")
    val angle by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(tween(1300, easing = LinearEasing)),
        label = "busy-angle",
    )
    Canvas(Modifier.size(158.dp)) {
        drawArc(
            color = color.copy(alpha = 0.9f),
            startAngle = angle,
            sweepAngle = 86f,
            useCenter = false,
            style = Stroke(width = 3.dp.toPx(), cap = StrokeCap.Round),
        )
    }
}

@Composable
private fun RouteStrip(
    language: Language,
    selected: Profile?,
    usingLane: Boolean,
    laneKind: LaneKind,
    region: String,
    wantsTun: Boolean,
    busy: Boolean,
    onOpenRoute: () -> Unit,
    onMode: (Boolean) -> Unit,
    onTestAll: () -> Unit,
) {
    val t: (String) -> String = { I18n.t(language, it) }
    val ferrox = LocalFerroxColors.current
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Surface(
            onClick = onOpenRoute,
            shape = RoundedCornerShape(22.dp),
            color = MaterialTheme.colorScheme.surfaceContainer,
            border = BorderStroke(0.8.dp, ferrox.cardBorder),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Icon(
                    Icons.Filled.Public,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp),
                )
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        t("server"),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        if (usingLane) laneKind.label else selected?.name ?: t("select"),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        if (usingLane) region.ifBlank { t("automatic_region") } else {
                            selected?.let { "${it.protocol.label} · ${it.endpoint()}" } ?: t("no_profiles")
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                if (!usingLane) {
                    selected?.latencyMs?.takeIf { it > 0 }?.let { latency ->
                        PulseStatusPill("$latency ms", MaterialTheme.colorScheme.primary)
                    }
                }
                Icon(
                    Icons.AutoMirrored.Filled.ArrowForward,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            FerroxSegmented(
                options = listOf(true, false),
                selected = wantsTun,
                label = { if (it) t("tun_mode") else t("local_proxy") },
                onSelect = onMode,
                modifier = Modifier.weight(1f),
                enabled = !busy,
            )
            Surface(
                onClick = onTestAll,
                enabled = !busy,
                shape = CircleShape,
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                border = BorderStroke(0.8.dp, ferrox.cardBorder),
            ) {
                Icon(
                    Icons.Filled.Bolt,
                    contentDescription = t("test_all"),
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.padding(12.dp).size(20.dp),
                )
            }
        }
    }
}

@Composable
private fun LocalProxyCard(
    language: Language,
    allowLan: Boolean,
    connected: Boolean,
    socksPort: Int,
    httpPort: Int,
    mixedPort: Int,
) {
    val t: (String) -> String = { I18n.t(language, it) }
    val context = LocalContext.current
    val ferrox = LocalFerroxColors.current
    val host by produceState(
        initialValue = if (allowLan) "0.0.0.0" else "127.0.0.1",
        key1 = allowLan,
        key2 = connected,
    ) {
        value = if (allowLan) withContext(Dispatchers.IO) { lanAddress() } ?: "0.0.0.0" else "127.0.0.1"
        if (allowLan) {
            while (true) {
                delay(5_000)
                value = withContext(Dispatchers.IO) { lanAddress() } ?: "0.0.0.0"
            }
        }
    }
    val endpoints = buildList {
        socksPort.takeIf { it > 0 }?.let { add("SOCKS" to "$host:$it") }
        httpPort.takeIf { it > 0 }?.let { add("HTTP" to "$host:$it") }
        mixedPort.takeIf { it > 0 }?.let { add("MIXED" to "$host:$it") }
    }
    fun copied(label: String, text: String) {
        copyPlain(context, label, text)
        Toast.makeText(context, t("copied"), Toast.LENGTH_SHORT).show()
    }
    Surface(
        shape = RoundedCornerShape(18.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        border = BorderStroke(0.8.dp, ferrox.cardBorder),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Icon(
                    Icons.Filled.Public,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(18.dp),
                )
                Text(
                    t("local_proxy"),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f),
                )
                if (endpoints.isNotEmpty()) {
                    IconButton(
                        onClick = {
                            copied(t("local_proxy"), endpoints.joinToString("\n") { "${it.first} ${it.second}" })
                        },
                    ) {
                        Icon(
                            Icons.Filled.ContentCopy,
                            contentDescription = t("copy"),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(18.dp),
                        )
                    }
                }
            }
            endpoints.forEach { (protocol, endpoint) ->
                Surface(
                    onClick = { copied(protocol, endpoint) },
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Surface(
                            shape = RoundedCornerShape(6.dp),
                            color = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
                        ) {
                            Text(
                                protocol,
                                modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp),
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                        Text(
                            endpoint,
                            style = MaterialTheme.typography.bodyMedium,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.weight(1f),
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Icon(
                            Icons.Filled.ContentCopy,
                            contentDescription = t("copy"),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(16.dp),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun TrafficOverview(
    language: Language,
    upSpeed: Long,
    downSpeed: Long,
    upTotal: Long,
    downTotal: Long,
    upHistory: List<Long>,
    downHistory: List<Long>,
    server: String,
    uptimeStart: Long,
    connections: Int,
) {
    val t: (String) -> String = { I18n.t(language, it) }
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            TrafficTile(
                label = t("down"),
                speed = downSpeed,
                total = downTotal,
                totalLabel = t("total"),
                color = MaterialTheme.colorScheme.secondary,
                values = downHistory,
                modifier = Modifier.weight(1f),
            )
            TrafficTile(
                label = t("up"),
                speed = upSpeed,
                total = upTotal,
                totalLabel = t("total"),
                color = MaterialTheme.colorScheme.primary,
                values = upHistory,
                modifier = Modifier.weight(1f),
            )
        }
        SettingsGroup(title = t("traffic")) {
            Column(Modifier.padding(16.dp)) {
                TrafficChart(
                    up = upHistory,
                    down = downHistory,
                    modifier = Modifier.fillMaxWidth().height(86.dp),
                )
                Spacer(Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    CompactMetric(t("server"), server)
                    CompactMetric(t("uptime"), UptimeText(uptimeStart))
                    CompactMetric(t("connections"), connections.toString())
                }
            }
        }
    }
}

@Composable
private fun TrafficTile(
    label: String,
    speed: Long,
    total: Long,
    totalLabel: String,
    color: Color,
    values: List<Long>,
    modifier: Modifier,
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(22.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(0.8.dp, color.copy(alpha = 0.22f)),
    ) {
        Column(
            Modifier
                .fillMaxWidth()
                .background(
                    Brush.verticalGradient(
                        listOf(color.copy(alpha = 0.12f), Color.Transparent),
                    ),
                )
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(
                formatSpeed(speed),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                color = color,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                "$totalLabel ${formatBytes(total)}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
            )
            Spacer(Modifier.height(6.dp))
            Sparkline(
                values = values.takeLast(24),
                color = color,
                modifier = Modifier.fillMaxWidth().height(28.dp),
            )
        }
    }
}

@Composable
private fun SessionCard(
    language: Language,
    statusText: String,
    statusColor: Color,
    server: String,
    endpoint: String,
    mode: String,
    latency: Int?,
    uptimeStart: Long,
    exitIp: String?,
    exitCountry: String?,
    connections: Int,
    totalConnections: Long,
    socksPort: Int,
    httpPort: Int,
    onCheckExit: () -> Unit,
) {
    val t: (String) -> String = { I18n.t(language, it) }
    val ferrox = LocalFerroxColors.current
    var expanded by rememberSaveable { mutableStateOf(false) }
    Surface(
        onClick = { expanded = !expanded },
        shape = RoundedCornerShape(22.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(0.8.dp, ferrox.cardBorder),
    ) {
        Column(Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Icon(
                    Icons.Filled.Speed,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(20.dp),
                )
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        t("connection"),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        "$statusText · $endpoint",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                PulseStatusPill(statusText, statusColor, active = statusColor == ferrox.connected)
                Icon(
                    Icons.Filled.ExpandMore,
                    contentDescription = if (expanded) t("hide") else t("details"),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier
                        .size(20.dp)
                        .graphicsLayer { rotationZ = if (expanded) 180f else 0f },
                )
            }
            AnimatedVisibility(
                visible = expanded,
                enter = fadeIn(tween(160)) + expandVertically(tween(220)),
                exit = fadeOut(tween(120)) + shrinkVertically(tween(180)),
            ) {
                Column(
                    Modifier.padding(start = 14.dp, end = 14.dp, bottom = 14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    HorizontalDivider(color = ferrox.cardBorder)
                    InfoLine(t("server"), server)
                    InfoLine(t("mode"), mode)
                    InfoLine(t("latency"), latency?.let { "$it ms" } ?: "—")
                    InfoLine(t("uptime"), UptimeText(uptimeStart))
                    InfoLine(t("exit"), listOfNotNull(exitIp, exitCountry).joinToString(" · ").ifBlank { "—" })
                    InfoLine(t("connections"), "$connections / $totalConnections")
                    val ports = listOfNotNull(
                        socksPort.takeIf { it > 0 }?.let { "SOCKS :$it" },
                        httpPort.takeIf { it > 0 }?.let { "HTTP :$it" },
                    ).joinToString(" · ")
                    if (ports.isNotBlank()) InfoLine(t("local_proxy"), ports)
                    TextButton(onClick = onCheckExit) {
                        Icon(Icons.Filled.Public, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(t("check_exit_ip"))
                    }
                }
            }
        }
    }
}

@Composable
private fun InfoLine(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
        )
        Text(
            value,
            style = MaterialTheme.typography.bodySmall,
            fontWeight = FontWeight.Medium,
            textAlign = TextAlign.End,
            modifier = Modifier.weight(1f),
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun ActivityCard(
    language: Language,
    logs: List<dev.ferrox.client.model.LogEntry>,
    onOpenLogs: () -> Unit,
) {
    val t: (String) -> String = { I18n.t(language, it) }
    val ferrox = LocalFerroxColors.current
    SettingsGroup(title = t("recent_activity")) {
        val recent = logs.takeLast(4).reversed()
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
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 9.dp),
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
                            LogLevel.ERROR -> MaterialTheme.colorScheme.error
                            LogLevel.WARN -> ferrox.warning
                            else -> MaterialTheme.colorScheme.primary
                        },
                    )
                }
                if (index != recent.lastIndex) {
                    HorizontalDivider(color = ferrox.cardBorder)
                }
            }
            TextButton(onClick = onOpenLogs, modifier = Modifier.padding(horizontal = 6.dp)) {
                Text(t("open_logs"))
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun RouteSheet(
    language: Language,
    profiles: List<Profile>,
    selectedId: Long?,
    laneKind: LaneKind,
    usingLane: Boolean,
    busy: Boolean,
    onDismiss: () -> Unit,
    onSelectProfile: (Long) -> Unit,
    onConnectProfile: (Long) -> Unit,
    onTestAll: () -> Unit,
    onManage: () -> Unit,
    onSelectLane: (LaneKind) -> Unit,
) {
    val t: (String) -> String = { I18n.t(language, it) }
    val ferrox = LocalFerroxColors.current
    val fastest = profiles.filter { (it.latencyMs ?: 0) > 0 }.minByOrNull { it.latencyMs ?: Int.MAX_VALUE }
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = MaterialTheme.colorScheme.surface,
    ) {
        LazyColumn(
            contentPadding = PaddingValues(start = 20.dp, end = 20.dp, bottom = 32.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            item(key = "title") {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(t("change_lane"), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold)
                        Text(
                            t("server"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    TextButton(onClick = onTestAll, enabled = !busy) { Text(t("test_all")) }
                }
            }
            item(key = "lanes") {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        t("lane"),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        LaneKind.ALL.forEach { kind ->
                            val chosen = if (kind.isOff) !usingLane else usingLane && laneKind == kind
                            AssistChip(
                                onClick = { onSelectLane(kind) },
                                enabled = !busy,
                                label = { Text(kind.label) },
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
                }
            }
            if (fastest != null) {
                item(key = "fastest") {
                    ProfileChoice(
                        language = language,
                        profile = fastest,
                        label = "${t("fastest")} · ${fastest.name}",
                        selected = fastest.id == selectedId,
                        busy = busy,
                        color = ferrox.connected,
                        onSelect = { onSelectProfile(fastest.id) },
                        onConnect = { onConnectProfile(fastest.id) },
                    )
                }
            }
            item(key = "profiles-header") {
                Text(
                    t("profiles"),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 4.dp),
                )
            }
            if (profiles.isEmpty()) {
                item(key = "empty") {
                    Column(
                        Modifier.fillMaxWidth().padding(vertical = 18.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(t("no_profiles"), style = MaterialTheme.typography.titleSmall)
                        Button(onClick = onManage) { Text(t("add_profile")) }
                    }
                }
            }
            items(profiles, key = { it.id }) { profile ->
                ProfileChoice(
                    language = language,
                    profile = profile,
                    label = profile.name,
                    selected = profile.id == selectedId,
                    busy = busy,
                    color = MaterialTheme.colorScheme.primary,
                    onSelect = { onSelectProfile(profile.id) },
                    onConnect = { onConnectProfile(profile.id) },
                )
            }
            item(key = "manage") {
                TextButton(onClick = onManage, modifier = Modifier.fillMaxWidth()) {
                    Text(t("profiles"))
                }
            }
        }
    }
}

@Composable
private fun ProfileChoice(
    language: Language,
    profile: Profile,
    label: String,
    selected: Boolean,
    busy: Boolean,
    color: Color,
    onSelect: () -> Unit,
    onConnect: () -> Unit,
) {
    val ferrox = LocalFerroxColors.current
    Surface(
        onClick = onSelect,
        enabled = !busy,
        shape = RoundedCornerShape(18.dp),
        color = if (selected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(0.8.dp, if (selected) color.copy(alpha = 0.5f) else ferrox.cardBorder),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(start = 14.dp, end = 6.dp, top = 10.dp, bottom = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    label,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    "${profile.protocol.label} · ${profile.endpoint()}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            profile.latencyMs?.takeIf { it > 0 }?.let {
                PulseStatusPill("$it ms", if (selected) color else MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (selected) {
                Icon(Icons.Filled.Check, contentDescription = null, tint = color, modifier = Modifier.size(18.dp))
            }
            IconButton(onClick = onConnect, enabled = !busy) {
                Icon(
                    Icons.Filled.PowerSettingsNew,
                    contentDescription = I18n.t(language, "connect"),
                    tint = color,
                    modifier = Modifier.size(20.dp),
                )
            }
        }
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
private fun CompactMetric(label: String, value: String) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, maxLines = 1)
    }
}
