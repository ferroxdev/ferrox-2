package dev.ferrox.client.ui.screens

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import dev.ferrox.client.data.FerroxClient
import dev.ferrox.client.data.I18n
import dev.ferrox.client.model.AppState
import dev.ferrox.client.model.ConnectionState
import dev.ferrox.client.model.LaneKind
import dev.ferrox.client.model.ProxyMode
import dev.ferrox.client.model.nowMs
import dev.ferrox.client.ui.components.LabeledValue
import dev.ferrox.client.ui.components.SectionCard
import dev.ferrox.client.ui.components.Sparkline
import dev.ferrox.client.ui.components.StatTile
import dev.ferrox.client.ui.components.StatusPill
import dev.ferrox.client.ui.formatClock
import dev.ferrox.client.ui.formatDuration
import dev.ferrox.client.ui.formatSpeed
import dev.ferrox.client.vpn.FerroxVpnService
import kotlinx.coroutines.delay

// Value-based fields keep PasswordVisualTransformation until they migrate to SecureTextField.
@Suppress("DEPRECATION")
@Composable
private fun passwordTransformation(): VisualTransformation = PasswordVisualTransformation()

@Composable
fun HomeScreen(
    client: FerroxClient,
    state: AppState,
    onNavigate: (String) -> Unit,
) {
    val context = LocalContext.current
    val t: (String) -> String = { I18n.t(state.settings.language, it) }
    val settings = state.settings
    val lane = settings.lane
    val usingLane = !lane.kind.isOff
    val selected = state.profiles.firstOrNull { it.id == settings.selectedProfile && it.enabled }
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
    val permission = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            requestNotifications()
            ContextCompat.startForegroundService(context, Intent(context, FerroxVpnService::class.java))
        }
    }
    val startTunnel: () -> Unit = {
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
    val upHistory = remember { mutableStateListOf<Long>() }
    val downHistory = remember { mutableStateListOf<Long>() }
    var shakeX by remember { mutableStateOf(0f) }
    val spinTransition = rememberInfiniteTransition(label = "connect-spin")
    val spin by spinTransition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(tween(1600, easing = LinearEasing)),
        label = "connect-spin-angle",
    )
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
    val connectionKey = when (state.connection) {
        is ConnectionState.Connected -> "connected"
        is ConnectionState.Connecting -> "connecting"
        is ConnectionState.Disconnecting -> "disconnecting"
        is ConnectionState.Failed -> "failed"
        is ConnectionState.Disconnected -> "disconnected"
    }
    val connectionColor = when (state.connection) {
        is ConnectionState.Connected -> MaterialTheme.colorScheme.primary
        is ConnectionState.Connecting -> MaterialTheme.colorScheme.tertiary
        is ConnectionState.Disconnecting -> MaterialTheme.colorScheme.tertiary
        is ConnectionState.Failed -> MaterialTheme.colorScheme.error
        is ConnectionState.Disconnected -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Box(
            modifier = Modifier
                .offset(x = shakeX.dp)
                .fillMaxWidth()
                .clip(RoundedCornerShape(24.dp))
                .background(
                    Brush.verticalGradient(
                        listOf(
                            MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f),
                            MaterialTheme.colorScheme.surface,
                        ),
                    ),
                ),
        ) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(20.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                StatusPill(t(connectionKey), connectionColor)
                Text(
                    if (usingLane) lane.kind.label else selected?.name ?: t("no_profiles"),
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold,
                    textAlign = TextAlign.Center,
                )
                if (usingLane) {
                    Text(
                        listOf(lane.region, lane.city).filter { it.isNotBlank() }
                            .joinToString(" · ").ifBlank { "Automatic region" },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                    )
                } else if (selected != null) {
                    Text(
                        "${selected.protocol.label} · ${selected.endpoint()}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                    )
                }
                val connected = state.connection.isConnected
                val busy = state.connection.isBusy
                Box(contentAlignment = Alignment.Center) {
                    if (busy) {
                        val spinColor = MaterialTheme.colorScheme.tertiary
                        Canvas(Modifier.size(96.dp)) {
                            drawArc(
                                color = spinColor,
                                startAngle = spin,
                                sweepAngle = 90f,
                                useCenter = false,
                                style = Stroke(width = 4.dp.toPx(), cap = StrokeCap.Round),
                            )
                        }
                    }
                    Button(
                        onClick = {
                            when {
                                connected || busy -> client.disconnect()
                                wantsTun -> startTunnel()
                                else -> client.connect()
                            }
                        },
                        modifier = Modifier.size(84.dp),
                        shape = CircleShape,
                        contentPadding = PaddingValues(0.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (connected) {
                                MaterialTheme.colorScheme.error
                            } else {
                                MaterialTheme.colorScheme.primary
                            },
                        ),
                    ) {
                        Icon(
                            if (connected) Icons.Filled.PowerSettingsNew else Icons.Filled.PlayArrow,
                            contentDescription = null,
                            modifier = Modifier.size(40.dp),
                        )
                    }
                }
                Text(
                    when {
                        connected -> t("disconnect")
                        busy -> t("connecting")
                        else -> t("connect")
                    },
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                (state.connection as? ConnectionState.Failed)?.let {
                    Text(
                        it.message,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                        textAlign = TextAlign.Center,
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    ModeButton(
                        text = t("tun_mode"),
                        selected = wantsTun,
                        enabled = !connected && !busy,
                        modifier = Modifier.weight(1f),
                    ) {
                        if (!wantsTun) {
                            client.updateSettings(settings.copy(tun = true, mode = ProxyMode.TUN))
                        }
                    }
                    ModeButton(
                        text = "Local proxy",
                        selected = !wantsTun,
                        enabled = !connected && !busy,
                        modifier = Modifier.weight(1f),
                    ) {
                        if (wantsTun) {
                            client.updateSettings(settings.copy(tun = false, mode = ProxyMode.SYSTEM))
                        }
                    }
                }
                Text(
                    when {
                        connected || busy -> "Disconnect before changing the mode"
                        wantsTun -> "Routes every app through the engine"
                        else -> "Local proxy · no global system proxy on Android"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                )
                if (state.connection.isConnected && !wantsTun) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(16.dp),
                    ) {
                        LabeledValue("SOCKS", "127.0.0.1:${state.socksPort}")
                        LabeledValue("HTTP", "127.0.0.1:${state.httpPort}")
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatTile(t("up"), formatSpeed(state.stats.upSpeed), Modifier.weight(1f))
                    StatTile(t("down"), formatSpeed(state.stats.downSpeed), Modifier.weight(1f))
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    LabeledValue(
                        t("latency"),
                        selected?.latencyMs?.let { "$it ms" } ?: "—",
                    )
                    LabeledValue(
                        t("uptime"),
                        formatDuration(
                            if (state.stats.startedMs > 0) nowMs() - state.stats.startedMs else 0,
                        ),
                    )
                    LabeledValue(
                        t("server"),
                        if (usingLane) lane.region.ifBlank { "auto" } else selected?.address?.ifBlank { "—" } ?: "—",
                    )
                }
                state.exitInfo?.let { exit ->
                    TextButton(onClick = { client.checkExit() }) {
                        Text(
                            t("exit") + " ${exit.ip}" +
                                (if (exit.countryCode.isNotBlank()) " · ${exit.countryCode}" else "") +
                                (if (exit.warp) " · WARP" else "") +
                                (if (exit.latencyMs > 0) " · ${exit.latencyMs} ms" else ""),
                        )
                    }
                }
                Sparkline(
                    values = upHistory.toList(),
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.fillMaxWidth().height(44.dp),
                )
                Sparkline(
                    values = downHistory.toList(),
                    color = MaterialTheme.colorScheme.secondary,
                    modifier = Modifier.fillMaxWidth().height(44.dp),
                )
            }
        }

        SectionCard(title = t("server")) {
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                LaneKind.ALL.filterNot { it.isOff }.forEach { kind ->
                    AssistChip(
                        onClick = {
                            val next = lane.copy(kind = kind)
                            if (wantsTun) client.updateLane(next) else client.quickConnectLane(next)
                        },
                        label = { Text(kind.label) },
                    )
                }
            }
            OutlinedButton(onClick = { onNavigate("lanes") }) { Text(t("change_lane")) }
            if (lane.kind == LaneKind.FOXY) {
                if (state.foxyEmail.isBlank()) {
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
                        visualTransformation = passwordTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Button(
                        onClick = { client.foxyLogin(foxyEmailInput.trim(), foxyPasswordInput) },
                        enabled = foxyEmailInput.isNotBlank() && foxyPasswordInput.isNotEmpty(),
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text(t("sign_in")) }
                } else {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(state.foxyEmail, style = MaterialTheme.typography.bodyMedium)
                        TextButton(onClick = { client.foxyLogout() }) { Text(t("sign_out")) }
                    }
                }
            }
            if (state.profiles.isEmpty()) {
                Text(t("no_profiles"), color = MaterialTheme.colorScheme.onSurfaceVariant)
                Button(onClick = { onNavigate("profiles") }) { Text(t("add_profile")) }
            } else {
                var expanded by remember { mutableStateOf(false) }
                Box {
                    OutlinedButton(
                        onClick = { expanded = true },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Text(
                            selected?.name ?: t("select"),
                            modifier = Modifier.weight(1f),
                            textAlign = TextAlign.Start,
                        )
                        Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
                    }
                    DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                        state.profiles.filter { it.enabled }.forEach { profile ->
                            DropdownMenuItem(
                                text = { Text(profile.name) },
                                onClick = {
                                    expanded = false
                                    client.selectProfile(profile.id)
                                },
                            )
                        }
                    }
                }
                if (selected != null) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column {
                            Text(selected.protocol.label, style = MaterialTheme.typography.bodyMedium)
                            Text(
                                selected.endpoint(),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Column(horizontalAlignment = Alignment.End) {
                            OutlinedButton(onClick = { client.testLatency(selected.id) }) {
                                Icon(Icons.Filled.Speed, contentDescription = null)
                                Spacer(Modifier.width(6.dp))
                                Text(t("test"))
                            }
                            TextButton(onClick = { client.testAllLatency() }) {
                                Text(t("test_all"))
                            }
                        }
                    }
                }
            }
        }

        SectionCard(title = t("recent_activity")) {
            val recent = state.logs.takeLast(3)
            if (recent.isEmpty()) {
                Text(
                    t("no_activity_yet"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                recent.forEach { entry ->
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            formatClock(entry.atMs),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Text(
                            entry.level.name,
                            style = MaterialTheme.typography.labelSmall,
                            color = when (entry.level) {
                                dev.ferrox.client.model.LogLevel.ERROR -> MaterialTheme.colorScheme.error
                                dev.ferrox.client.model.LogLevel.WARN -> MaterialTheme.colorScheme.tertiary
                                else -> MaterialTheme.colorScheme.primary
                            },
                        )
                        Text(
                            entry.message,
                            style = MaterialTheme.typography.bodySmall,
                            maxLines = 1,
                        )
                    }
                }
            }
            TextButton(onClick = { onNavigate("logs") }) { Text(t("open_logs")) }
        }
    }
}

@Composable
private fun ModeButton(
    text: String,
    selected: Boolean,
    enabled: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier,
        colors = ButtonDefaults.buttonColors(
            containerColor = if (selected) {
                MaterialTheme.colorScheme.primary
            } else {
                MaterialTheme.colorScheme.surfaceVariant
            },
            contentColor = if (selected) {
                MaterialTheme.colorScheme.onPrimary
            } else {
                MaterialTheme.colorScheme.onSurfaceVariant
            },
        ),
    ) {
        Text(text)
    }
}
